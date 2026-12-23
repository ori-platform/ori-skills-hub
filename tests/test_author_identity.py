# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import asyncio
import base64
import hashlib
from collections.abc import Coroutine
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, TypeVar

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from httpx import ASGITransport, AsyncClient
from httpx import Response as HttpxResponse
from sqlalchemy import delete, func, insert, select, update
from sqlalchemy.exc import IntegrityError

from hub.core.errors import ConfigError
from hub.db import Database
from hub.db._identity_repository import AuthorIdentityRepository
from hub.db._models import (
    AuthorCredentialModel,
    AuthorIdentityAuditModel,
    AuthorKeyModel,
    AuthorModel,
)
from hub.db.errors import (
    InvalidStateTransitionError,
    PersistenceConflictError,
    RecordNotFoundError,
)
from hub.security.author_identity import (
    AuthenticatedAuthor,
    AuthorAuthenticationError,
    AuthorIdentity,
    AuthorIdentityService,
    AuthorRegistration,
    InvalidAuthorIdentityError,
)
from hub.security.ed25519_keys import admit_public_key, key_identity
from hub.web.authors import author_authentication_dependency
from hub.web.main import create_app, create_configured_app

_T = TypeVar("_T")


def _public_key_b64(seed: bytes) -> str:
    public_key = Ed25519PrivateKey.from_private_bytes(seed).public_key()
    return base64.b64encode(public_key.public_bytes_raw()).decode("ascii")


_KEY_ONE = _public_key_b64(bytes(range(32)))
_KEY_TWO = _public_key_b64(bytes(reversed(range(32))))
_KEY_THREE = _public_key_b64(bytes(value ^ 0xAA for value in range(32)))
_SEED_ONE = bytes(range(32))


def _negated(public_key_b64: str) -> str:
    """The key's negation: its encoding with bit 255, the sign of x, flipped."""

    raw = base64.b64decode(public_key_b64)
    return base64.b64encode(raw[:31] + bytes([raw[31] ^ 0x80])).decode("ascii")


_ADMIN_KEY = "a" * 48
_ADMIN_ACTOR = "admin:bootstrap"


@dataclass
class MutableClock:
    value: datetime

    def __call__(self) -> datetime:
        return self.value

    def advance(self, *, seconds: int) -> None:
        self.value += timedelta(seconds=seconds)


def _run(awaitable: Coroutine[Any, Any, _T]) -> _T:
    return asyncio.run(awaitable)


def _app_route_paths(app: Any) -> set[str]:
    """Return route paths across FastAPI's flat and included-router entries."""

    paths: set[str] = set()
    for route in app.routes:
        path = getattr(route, "path", None)
        if isinstance(path, str):
            paths.add(path)
            continue
        original_router = getattr(route, "original_router", None)
        for nested_route in getattr(original_router, "routes", []):
            nested_path = getattr(nested_route, "path", None)
            if isinstance(nested_path, str):
                paths.add(nested_path)
    return paths


def _admin_headers(operation: str) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {_ADMIN_KEY}",
        "Idempotency-Key": operation,
        "X-Correlation-ID": operation,
    }


def _tamper_token(token: str) -> str:
    prefix, lookup_id, secret = token.split(".")
    replacement = "A" if secret[0] != "A" else "B"
    return f"{prefix}.{lookup_id}.{replacement}{secret[1:]}"


async def _setup(
    tmp_path: Path,
) -> tuple[
    Database,
    AuthorIdentityRepository,
    AuthorIdentityService,
    MutableClock,
]:
    database = Database(f"sqlite:///{tmp_path / 'identity.db'}")
    await database.bootstrap_schema()
    repository = AuthorIdentityRepository(database)
    clock = MutableClock(datetime(2026, 7, 29, 12, 0, tzinfo=UTC))
    service = AuthorIdentityService(
        database,
        token_ttl_seconds=300,
        clock=clock,
    )
    return database, repository, service, clock


async def _register(
    service: AuthorIdentityService,
    *,
    external_subject: str = "github:123",
    display_handle: str = "ori-author",
    public_key_b64: str = _KEY_ONE,
    idempotency_key: str = "register:github:123",
) -> AuthorRegistration:
    return await service.register(
        external_subject=external_subject,
        display_handle=display_handle,
        public_key_b64=public_key_b64,
        authenticated_actor_id=_ADMIN_ACTOR,
        correlation_id=f"correlation:{external_subject}",
        idempotency_key=idempotency_key,
    )


def test_registration_returns_token_once_and_authenticates_stable_actor(
    tmp_path: Path,
) -> None:
    async def scenario() -> None:
        database, repository, service, _clock = await _setup(tmp_path)
        try:
            registration = await _register(service)
            token = registration.credential.bearer_token
            authenticated = await service.authenticate(token)
            credentials = await repository.get_credentials(
                author_id=registration.author.author_id
            )
            history = await repository.get_identity_history(
                author_id=registration.author.author_id
            )

            assert token.startswith("ori_author_v1.")
            assert token not in repr(registration)
            assert token not in repr(registration.credential)
            assert authenticated == AuthenticatedAuthor(
                actor_id=registration.author.author_id,
                external_subject="github:123",
                display_handle="ori-author",
                public_key_b64=_KEY_ONE,
                credential_id=credentials[0].id,
            )
            assert credentials[0].lookup_id == token.split(".")[1]
            assert credentials[0].credential_hash == (
                f"sha256:{hashlib.sha256(token.encode('ascii')).hexdigest()}"
            )
            assert token not in credentials[0].credential_hash
            assert history[0].actor_id == _ADMIN_ACTOR
            assert history[0].event_type == "registered"
            assert history[0].occurred_at is not None
            assert history[0].new_credential_id == credentials[0].id
        finally:
            await database.dispose()

    _run(scenario())


def test_invalid_key_and_duplicate_identity_fail_without_partial_records(
    tmp_path: Path,
) -> None:
    async def scenario() -> None:
        database, repository, service, _clock = await _setup(tmp_path)
        try:
            with pytest.raises(InvalidAuthorIdentityError, match="Ed25519"):
                await _register(service, public_key_b64="not-a-key")

            first = await _register(service)
            with pytest.raises(PersistenceConflictError):
                await _register(
                    service,
                    external_subject="github:123",
                    display_handle="second-handle",
                    public_key_b64=_KEY_TWO,
                    idempotency_key="duplicate-subject",
                )
            with pytest.raises(PersistenceConflictError):
                await _register(
                    service,
                    external_subject="github:456",
                    display_handle="different-author",
                    public_key_b64=_KEY_ONE,
                    idempotency_key="duplicate-key",
                )

            async with database.transaction() as session:
                author_count = await session.scalar(
                    select(func.count()).select_from(AuthorModel)
                )
                credential_count = await session.scalar(
                    select(func.count()).select_from(AuthorCredentialModel)
                )
                audit_count = await session.scalar(
                    select(func.count()).select_from(AuthorIdentityAuditModel)
                )
            assert first.author.author_id
            assert author_count == 1
            assert credential_count == 1
            assert audit_count == 1
        finally:
            await database.dispose()

    _run(scenario())


def test_expired_and_malformed_credentials_fail_with_one_generic_error(
    tmp_path: Path,
) -> None:
    async def scenario() -> None:
        database, _repository, service, clock = await _setup(tmp_path)
        try:
            registration = await _register(service)
            token = registration.credential.bearer_token

            with pytest.raises(
                AuthorAuthenticationError, match="authentication failed"
            ):
                await service.authenticate("malformed")
            with pytest.raises(
                AuthorAuthenticationError, match="authentication failed"
            ):
                await service.authenticate(_tamper_token(token))

            clock.advance(seconds=300)
            with pytest.raises(
                AuthorAuthenticationError, match="authentication failed"
            ):
                await service.authenticate(token)
        finally:
            await database.dispose()

    _run(scenario())


def test_credential_rotation_revokes_old_token_and_is_fully_audited(
    tmp_path: Path,
) -> None:
    async def scenario() -> None:
        database, repository, service, _clock = await _setup(tmp_path)
        try:
            initial = await _register(service)
            rotated = await service.rotate_credential(
                author_id=initial.author.author_id,
                expected_identity_revision=initial.author.identity_revision,
                authenticated_actor_id=_ADMIN_ACTOR,
                reason="scheduled credential rotation",
                correlation_id="rotate-credential:1",
                idempotency_key="rotate-credential:1",
            )

            with pytest.raises(AuthorAuthenticationError):
                await service.authenticate(initial.credential.bearer_token)
            authenticated = await service.authenticate(rotated.credential.bearer_token)
            credentials = await repository.get_credentials(
                author_id=initial.author.author_id
            )
            history = await repository.get_identity_history(
                author_id=initial.author.author_id
            )

            assert authenticated.actor_id == initial.author.author_id
            credential_by_status = {
                credential.status: credential for credential in credentials
            }
            assert set(credential_by_status) == {"revoked", "active"}
            assert credential_by_status["revoked"].revoked_at is not None
            assert [event.event_type for event in history] == [
                "registered",
                "credential_rotated",
            ]
            assert history[1].prior_credential_id == credential_by_status["revoked"].id
            assert history[1].new_credential_id == credential_by_status["active"].id
            assert rotated.author.identity_revision == 2
        finally:
            await database.dispose()

    _run(scenario())


def test_credential_rotation_replay_rolls_back_without_replacing_valid_token(
    tmp_path: Path,
) -> None:
    async def scenario() -> None:
        database, repository, service, _clock = await _setup(tmp_path)
        try:
            initial = await _register(service)
            rotated = await service.rotate_credential(
                author_id=initial.author.author_id,
                expected_identity_revision=initial.author.identity_revision,
                authenticated_actor_id=_ADMIN_ACTOR,
                reason="scheduled credential rotation",
                correlation_id="rotate-credential:replay",
                idempotency_key="rotate-credential:replay",
            )

            with pytest.raises(PersistenceConflictError):
                await service.rotate_credential(
                    author_id=initial.author.author_id,
                    expected_identity_revision=rotated.author.identity_revision,
                    authenticated_actor_id=_ADMIN_ACTOR,
                    reason="replayed credential rotation",
                    correlation_id="rotate-credential:replay",
                    idempotency_key="rotate-credential:replay",
                )

            authenticated = await service.authenticate(rotated.credential.bearer_token)
            author = await repository.get_author(author_id=initial.author.author_id)
            credentials = await repository.get_credentials(
                author_id=initial.author.author_id
            )
            history = await repository.get_identity_history(
                author_id=initial.author.author_id
            )

            assert authenticated.credential_id == next(
                credential.id
                for credential in credentials
                if credential.status == "active"
            )
            assert len(credentials) == 2
            assert author.identity_revision == 2
            assert [event.event_type for event in history] == [
                "registered",
                "credential_rotated",
            ]
        finally:
            await database.dispose()

    _run(scenario())


def test_stale_credential_rotation_preserves_newer_token_and_history(
    tmp_path: Path,
) -> None:
    async def scenario() -> None:
        database, repository, service, _clock = await _setup(tmp_path)
        try:
            initial = await _register(service)
            rotated = await service.rotate_credential(
                author_id=initial.author.author_id,
                expected_identity_revision=initial.author.identity_revision,
                authenticated_actor_id=_ADMIN_ACTOR,
                reason="first credential rotation",
                correlation_id="rotate-credential:first",
                idempotency_key="rotate-credential:first",
            )
            with pytest.raises(
                InvalidStateTransitionError, match="revision no longer matches"
            ):
                await service.rotate_credential(
                    author_id=initial.author.author_id,
                    expected_identity_revision=initial.author.identity_revision,
                    authenticated_actor_id=_ADMIN_ACTOR,
                    reason="stale credential rotation",
                    correlation_id="rotate-credential:stale",
                    idempotency_key="rotate-credential:stale",
                )

            authenticated = await service.authenticate(rotated.credential.bearer_token)
            credentials = await repository.get_credentials(
                author_id=initial.author.author_id
            )
            history = await repository.get_identity_history(
                author_id=initial.author.author_id
            )
            assert authenticated.credential_id == next(
                credential.id
                for credential in credentials
                if credential.status == "active"
            )
            assert len(credentials) == 2
            assert [entry.event_type for entry in history] == [
                "registered",
                "credential_rotated",
            ]
        finally:
            await database.dispose()

    _run(scenario())


def test_key_rotation_retains_revoked_key_and_updates_auth_context(
    tmp_path: Path,
) -> None:
    async def scenario() -> None:
        database, repository, service, _clock = await _setup(tmp_path)
        try:
            registration = await _register(service)
            rotated = await service.rotate_key(
                author_id=registration.author.author_id,
                public_key_b64=_KEY_TWO,
                expected_identity_revision=registration.author.identity_revision,
                authenticated_actor_id=_ADMIN_ACTOR,
                reason="author proved possession of replacement key",
                correlation_id="rotate-key:1",
                idempotency_key="rotate-key:1",
            )
            authenticated = await service.authenticate(
                registration.credential.bearer_token
            )
            keys = await repository.get_key_history(
                author_id=registration.author.author_id
            )
            history = await repository.get_identity_history(
                author_id=registration.author.author_id
            )

            assert rotated.public_key_b64 == _KEY_TWO
            assert authenticated.public_key_b64 == _KEY_TWO
            key_by_status = {key.status: key for key in keys}
            assert set(key_by_status) == {"revoked", "active"}
            assert key_by_status["revoked"].public_key_b64 == _KEY_ONE
            assert key_by_status["revoked"].revoked_at is not None
            assert history[1].event_type == "key_rotated"
            assert (
                history[1].prior_key_fingerprint,
                history[1].new_key_fingerprint,
            ) == (
                key_by_status["revoked"].fingerprint,
                key_by_status["active"].fingerprint,
            )

            with pytest.raises(PersistenceConflictError):
                await service.rotate_key(
                    author_id=registration.author.author_id,
                    public_key_b64=_KEY_ONE,
                    expected_identity_revision=rotated.identity_revision,
                    authenticated_actor_id=_ADMIN_ACTOR,
                    reason="attempt key reuse",
                    correlation_id="rotate-key:reuse",
                    idempotency_key="rotate-key:reuse",
                )
        finally:
            await database.dispose()

    _run(scenario())


def test_author_revocation_invalidates_token_key_and_future_mutations(
    tmp_path: Path,
) -> None:
    async def scenario() -> None:
        database, repository, service, _clock = await _setup(tmp_path)
        try:
            registration = await _register(service)
            revoked = await service.revoke(
                author_id=registration.author.author_id,
                authenticated_actor_id=_ADMIN_ACTOR,
                reason="author requested account revocation",
                correlation_id="revoke-author:1",
                idempotency_key="revoke-author:1",
            )

            assert revoked.status == "revoked"
            with pytest.raises(AuthorAuthenticationError):
                await service.authenticate(registration.credential.bearer_token)
            with pytest.raises(InvalidStateTransitionError, match="revoked"):
                await service.rotate_credential(
                    author_id=registration.author.author_id,
                    expected_identity_revision=registration.author.identity_revision,
                    authenticated_actor_id=_ADMIN_ACTOR,
                    reason="must fail",
                    correlation_id="rotate-after-revoke",
                    idempotency_key="rotate-after-revoke",
                )
            keys = await repository.get_key_history(
                author_id=registration.author.author_id
            )
            credentials = await repository.get_credentials(
                author_id=registration.author.author_id
            )
            history = await repository.get_identity_history(
                author_id=registration.author.author_id
            )
            assert keys[-1].status == "revoked"
            assert credentials[-1].status == "revoked"
            assert history[-1].event_type == "author_revoked"
        finally:
            await database.dispose()

    _run(scenario())


def test_fingerprint_is_over_the_key_identity(tmp_path: Path) -> None:
    raw = base64.b64decode(_KEY_ONE)
    assert raw[31] & 0x80
    assert key_identity(raw) == key_identity(base64.b64decode(_negated(_KEY_ONE)))
    assert key_identity(raw) == raw[:31] + bytes([raw[31] & 0x7F])

    async def scenario() -> None:
        database, repository, service, _clock = await _setup(tmp_path)
        try:
            registration = await _register(service)
            keys = await repository.get_key_history(
                author_id=registration.author.author_id
            )
            history = await repository.get_identity_history(
                author_id=registration.author.author_id
            )
            expected = f"sha256:{hashlib.sha256(key_identity(raw)).hexdigest()}"
            assert [key.fingerprint for key in keys] == [expected]
            assert history[0].new_key_fingerprint == expected
            assert expected != f"sha256:{hashlib.sha256(raw).hexdigest()}"
        finally:
            await database.dispose()

    _run(scenario())


def test_registration_refuses_a_negated_duplicate_key(tmp_path: Path) -> None:
    async def scenario() -> None:
        database, repository, service, _clock = await _setup(tmp_path)
        try:
            first = await _register(service)
            for key, label in ((_negated(_KEY_ONE), "negated"), (_KEY_ONE, "same")):
                with pytest.raises(PersistenceConflictError):
                    await _register(
                        service,
                        external_subject=f"github:{label}",
                        display_handle=f"{label}-author",
                        public_key_b64=key,
                        idempotency_key=f"duplicate-key:{label}",
                    )

            # The negation stays refused after its holder's author is revoked.
            await service.revoke(
                author_id=first.author.author_id,
                authenticated_actor_id=_ADMIN_ACTOR,
                reason="revoke before negated re-registration",
                correlation_id="revoke:negated",
                idempotency_key="revoke:negated",
            )
            with pytest.raises(PersistenceConflictError):
                await _register(
                    service,
                    external_subject="github:after-revoke",
                    display_handle="after-revoke",
                    public_key_b64=_negated(_KEY_ONE),
                    idempotency_key="duplicate-key:after-revoke",
                )

            async with database.transaction() as session:
                author_count = await session.scalar(
                    select(func.count()).select_from(AuthorModel)
                )
                key_count = await session.scalar(
                    select(func.count()).select_from(AuthorKeyModel)
                )
            assert (author_count, key_count) == (1, 1)
        finally:
            await database.dispose()

    _run(scenario())


def test_rotation_refuses_a_negated_earlier_key(tmp_path: Path) -> None:
    async def scenario() -> None:
        database, repository, service, _clock = await _setup(tmp_path)
        try:
            registration = await _register(service)
            author_id = registration.author.author_id
            other = await _register(
                service,
                external_subject="github:other",
                display_handle="other-author",
                public_key_b64=_KEY_THREE,
                idempotency_key="register:other",
            )

            # The negation of the active key is the active key.
            with pytest.raises(InvalidStateTransitionError):
                await service.rotate_key(
                    author_id=author_id,
                    public_key_b64=_negated(_KEY_ONE),
                    expected_identity_revision=registration.author.identity_revision,
                    authenticated_actor_id=_ADMIN_ACTOR,
                    reason="rotate to the negated active key",
                    correlation_id="rotate-key:negated-active",
                    idempotency_key="rotate-key:negated-active",
                )

            rotated = await service.rotate_key(
                author_id=author_id,
                public_key_b64=_KEY_TWO,
                expected_identity_revision=registration.author.identity_revision,
                authenticated_actor_id=_ADMIN_ACTOR,
                reason="rotate to a fresh key",
                correlation_id="rotate-key:fresh",
                idempotency_key="rotate-key:fresh",
            )
            refused = (
                (_negated(_KEY_ONE), "negated-revoked"),
                (_negated(_KEY_THREE), "negated-other-author"),
                (_KEY_THREE, "other-author"),
            )
            for key, label in refused:
                with pytest.raises(PersistenceConflictError):
                    await service.rotate_key(
                        author_id=author_id,
                        public_key_b64=key,
                        expected_identity_revision=rotated.identity_revision,
                        authenticated_actor_id=_ADMIN_ACTOR,
                        reason=f"attempt {label} key reuse",
                        correlation_id=f"rotate-key:{label}",
                        idempotency_key=f"rotate-key:{label}",
                    )

            keys = await repository.get_key_history(author_id=author_id)
            history = await repository.get_identity_history(author_id=author_id)
            assert sorted(key.public_key_b64 for key in keys) == sorted(
                [_KEY_ONE, _KEY_TWO]
            )
            assert [entry.event_type for entry in history] == [
                "registered",
                "key_rotated",
            ]
            other_keys = await repository.get_key_history(
                author_id=other.author.author_id
            )
            assert [key.public_key_b64 for key in other_keys] == [_KEY_THREE]
        finally:
            await database.dispose()

    _run(scenario())


def test_honest_key_with_bit_255_set_registers_rotates_and_verifies(
    tmp_path: Path,
) -> None:
    message = b"signed under the key as stored"
    signature = Ed25519PrivateKey.from_private_bytes(_SEED_ONE).sign(message)
    assert base64.b64decode(_KEY_ONE)[31] & 0x80

    async def scenario() -> None:
        database, _repository, service, _clock = await _setup(tmp_path)
        try:
            registration = await _register(service, public_key_b64=_KEY_TWO)
            rotated = await service.rotate_key(
                author_id=registration.author.author_id,
                public_key_b64=_KEY_ONE,
                expected_identity_revision=registration.author.identity_revision,
                authenticated_actor_id=_ADMIN_ACTOR,
                reason="rotate to a key with bit 255 set",
                correlation_id="rotate-key:bit-255",
                idempotency_key="rotate-key:bit-255",
            )
            authenticated = await service.authenticate(
                registration.credential.bearer_token
            )
            assert rotated.public_key_b64 == _KEY_ONE
            assert authenticated.public_key_b64 == _KEY_ONE
            admit_public_key(base64.b64decode(authenticated.public_key_b64)).verify(
                signature, message
            )
        finally:
            await database.dispose()

    _run(scenario())


@pytest.mark.parametrize("expected_revision", [0, -1, True])
def test_key_rotation_rejects_invalid_expected_revision_without_partial_history(
    tmp_path: Path, expected_revision: int
) -> None:
    async def scenario() -> None:
        database, repository, service, _clock = await _setup(tmp_path)
        try:
            registration = await _register(service)
            with pytest.raises(InvalidAuthorIdentityError, match="positive integer"):
                await service.rotate_key(
                    author_id=registration.author.author_id,
                    public_key_b64=_KEY_TWO,
                    expected_identity_revision=expected_revision,
                    authenticated_actor_id=_ADMIN_ACTOR,
                    reason="invalid optimistic concurrency precondition",
                    correlation_id="rotate-key:invalid-revision",
                    idempotency_key=f"rotate-key:invalid-revision:{expected_revision}",
                )
            assert (
                len(
                    await repository.get_key_history(
                        author_id=registration.author.author_id
                    )
                )
                == 1
            )
            assert (
                len(
                    await repository.get_identity_history(
                        author_id=registration.author.author_id
                    )
                )
                == 1
            )
        finally:
            await database.dispose()

    _run(scenario())


def test_stale_key_rotation_rejects_without_partial_history(tmp_path: Path) -> None:
    async def scenario() -> None:
        database, repository, service, _clock = await _setup(tmp_path)
        try:
            registration = await _register(service)
            rotated = await service.rotate_key(
                author_id=registration.author.author_id,
                public_key_b64=_KEY_TWO,
                expected_identity_revision=1,
                authenticated_actor_id=_ADMIN_ACTOR,
                reason="first key rotation",
                correlation_id="rotate-key:first",
                idempotency_key="rotate-key:first",
            )
            with pytest.raises(
                InvalidStateTransitionError, match="revision no longer matches"
            ):
                await service.rotate_key(
                    author_id=registration.author.author_id,
                    public_key_b64=_KEY_THREE,
                    expected_identity_revision=1,
                    authenticated_actor_id=_ADMIN_ACTOR,
                    reason="stale key rotation",
                    correlation_id="rotate-key:stale",
                    idempotency_key="rotate-key:stale",
                )
            keys = await repository.get_key_history(
                author_id=registration.author.author_id
            )
            history = await repository.get_identity_history(
                author_id=registration.author.author_id
            )
            assert rotated.identity_revision == 2
            assert len(keys) == 2
            assert [entry.event_type for entry in history] == [
                "registered",
                "key_rotated",
            ]
        finally:
            await database.dispose()

    _run(scenario())


def test_sequential_key_rotation_accepts_latest_returned_revision(
    tmp_path: Path,
) -> None:
    async def scenario() -> None:
        database, repository, service, _clock = await _setup(tmp_path)
        try:
            registration = await _register(service)
            first = await service.rotate_key(
                author_id=registration.author.author_id,
                public_key_b64=_KEY_TWO,
                expected_identity_revision=registration.author.identity_revision,
                authenticated_actor_id=_ADMIN_ACTOR,
                reason="first scheduled rotation",
                correlation_id="rotate-key:sequential:first",
                idempotency_key="rotate-key:sequential:first",
            )
            second = await service.rotate_key(
                author_id=registration.author.author_id,
                public_key_b64=_KEY_THREE,
                expected_identity_revision=first.identity_revision,
                authenticated_actor_id=_ADMIN_ACTOR,
                reason="second scheduled rotation",
                correlation_id="rotate-key:sequential:second",
                idempotency_key="rotate-key:sequential:second",
            )
            keys = await repository.get_key_history(
                author_id=registration.author.author_id
            )
            history = await repository.get_identity_history(
                author_id=registration.author.author_id
            )
            assert second.identity_revision == 3
            assert second.public_key_b64 == _KEY_THREE
            assert [key.status for key in keys].count("active") == 1
            assert len(keys) == 3
            assert [entry.event_type for entry in history] == [
                "registered",
                "key_rotated",
                "key_rotated",
            ]
        finally:
            await database.dispose()

    _run(scenario())


def test_idempotency_conflict_rolls_back_entire_registration(
    tmp_path: Path,
) -> None:
    async def scenario() -> None:
        database, repository, service, _clock = await _setup(tmp_path)
        try:
            await _register(service, idempotency_key="shared-bootstrap")
            with pytest.raises(PersistenceConflictError):
                await _register(
                    service,
                    external_subject="github:456",
                    display_handle="second-author",
                    public_key_b64=_KEY_TWO,
                    idempotency_key="shared-bootstrap",
                )
            with pytest.raises(RecordNotFoundError):
                await repository.get_author(author_id="0" * 32)

            async with database.transaction() as session:
                assert (
                    await session.scalar(select(func.count()).select_from(AuthorModel))
                    == 1
                )
                assert (
                    await session.scalar(
                        select(func.count()).select_from(AuthorKeyModel)
                    )
                    == 1
                )
        finally:
            await database.dispose()

    _run(scenario())


def test_concurrent_key_rotation_has_one_winner_and_no_partial_history(
    tmp_path: Path,
) -> None:
    async def scenario() -> None:
        database, repository, service, _clock = await _setup(tmp_path)
        try:
            registration = await _register(service)

            async def rotate(key: str, suffix: str) -> AuthorIdentity:
                return await service.rotate_key(
                    author_id=registration.author.author_id,
                    public_key_b64=key,
                    expected_identity_revision=registration.author.identity_revision,
                    authenticated_actor_id=_ADMIN_ACTOR,
                    reason=f"concurrent rotation {suffix}",
                    correlation_id=f"rotate-key:{suffix}",
                    idempotency_key=f"rotate-key:{suffix}",
                )

            outcomes = await asyncio.gather(
                rotate(_KEY_TWO, "two"),
                rotate(_KEY_THREE, "three"),
                return_exceptions=True,
            )
            assert sum(isinstance(outcome, AuthorIdentity) for outcome in outcomes) == 1
            assert (
                sum(
                    isinstance(
                        outcome,
                        (InvalidStateTransitionError, PersistenceConflictError),
                    )
                    for outcome in outcomes
                )
                == 1
            )
            keys = await repository.get_key_history(
                author_id=registration.author.author_id
            )
            history = await repository.get_identity_history(
                author_id=registration.author.author_id
            )
            assert [key.status for key in keys].count("active") == 1
            assert len(keys) == 2
            assert [event.event_type for event in history] == [
                "registered",
                "key_rotated",
            ]
        finally:
            await database.dispose()

    _run(scenario())


def test_concurrent_credential_rotation_has_one_winner_and_no_partial_history(
    tmp_path: Path,
) -> None:
    async def scenario() -> None:
        database, repository, service, _clock = await _setup(tmp_path)
        try:
            registration = await _register(service)

            async def rotate(suffix: str) -> AuthorRegistration:
                return await service.rotate_credential(
                    author_id=registration.author.author_id,
                    expected_identity_revision=registration.author.identity_revision,
                    authenticated_actor_id=_ADMIN_ACTOR,
                    reason=f"concurrent credential rotation {suffix}",
                    correlation_id=f"rotate-credential:{suffix}",
                    idempotency_key=f"rotate-credential:{suffix}",
                )

            outcomes = await asyncio.gather(
                rotate("one"),
                rotate("two"),
                return_exceptions=True,
            )
            assert (
                sum(isinstance(outcome, AuthorRegistration) for outcome in outcomes)
                == 1
            )
            assert (
                sum(
                    isinstance(
                        outcome,
                        (InvalidStateTransitionError, PersistenceConflictError),
                    )
                    for outcome in outcomes
                )
                == 1
            )
            credentials = await repository.get_credentials(
                author_id=registration.author.author_id
            )
            history = await repository.get_identity_history(
                author_id=registration.author.author_id
            )
            assert [credential.status for credential in credentials].count(
                "active"
            ) == 1
            assert len(credentials) == 2
            assert [event.event_type for event in history] == [
                "registered",
                "credential_rotated",
            ]
        finally:
            await database.dispose()

    _run(scenario())


def test_database_guards_block_identity_and_history_bypasses(
    tmp_path: Path,
) -> None:
    async def scenario() -> None:
        database, repository, service, _clock = await _setup(tmp_path)
        try:
            registration = await _register(service)
            author_id = registration.author.author_id
            keys = await repository.get_key_history(author_id=author_id)
            credentials = await repository.get_credentials(author_id=author_id)
            history = await repository.get_identity_history(author_id=author_id)

            with pytest.raises(IntegrityError, match="matching audit"):
                async with database.transaction() as session:
                    await session.execute(
                        update(AuthorModel)
                        .where(AuthorModel.id == author_id)
                        .values(
                            status="revoked",
                            identity_revision=2,
                        )
                    )
            with pytest.raises(IntegrityError, match="metadata is immutable"):
                async with database.transaction() as session:
                    await session.execute(
                        update(AuthorModel)
                        .where(AuthorModel.id == author_id)
                        .values(external_subject="github:forged")
                    )
            with pytest.raises(IntegrityError, match="identity is immutable"):
                async with database.transaction() as session:
                    await session.execute(
                        update(AuthorKeyModel)
                        .where(AuthorKeyModel.id == keys[0].id)
                        .values(fingerprint=f"sha256:{'f' * 64}")
                    )
            with pytest.raises(
                IntegrityError,
                match="matching identity audit",
            ):
                async with database.transaction() as session:
                    await session.execute(
                        update(AuthorKeyModel)
                        .where(AuthorKeyModel.id == keys[0].id)
                        .values(
                            status="revoked",
                            revoked_at=func.current_timestamp(),
                        )
                    )
            with pytest.raises(IntegrityError, match="identity is immutable"):
                async with database.transaction() as session:
                    await session.execute(
                        update(AuthorCredentialModel)
                        .where(AuthorCredentialModel.id == credentials[0].id)
                        .values(credential_hash=f"sha256:{'f' * 64}")
                    )
            with pytest.raises(
                IntegrityError,
                match="matching identity audit",
            ):
                async with database.transaction() as session:
                    await session.execute(
                        update(AuthorCredentialModel)
                        .where(AuthorCredentialModel.id == credentials[0].id)
                        .values(
                            status="revoked",
                            revoked_at=func.current_timestamp(),
                        )
                    )
            with pytest.raises(IntegrityError, match="pending registration"):
                async with database.transaction() as session:
                    await session.execute(
                        insert(AuthorModel).values(
                            id="d" * 32,
                            external_subject="github:direct-sql",
                            display_handle="direct-sql",
                            public_key_b64=_KEY_TWO,
                            status="active",
                            identity_revision=1,
                        )
                    )
            with pytest.raises(IntegrityError, match="key must start pending"):
                async with database.transaction() as session:
                    await session.execute(
                        insert(AuthorKeyModel).values(
                            id="d" * 32,
                            author_id=author_id,
                            public_key_b64=_KEY_TWO,
                            fingerprint=(
                                "sha256:"
                                f"{hashlib.sha256(base64.b64decode(_KEY_TWO)).hexdigest()}"
                            ),
                            status="active",
                        )
                    )
            with pytest.raises(IntegrityError, match="credential must start pending"):
                async with database.transaction() as session:
                    await session.execute(
                        insert(AuthorCredentialModel).values(
                            id="d" * 32,
                            author_id=author_id,
                            kind="forged_bearer",
                            lookup_id="forged-lookup",
                            credential_hash=f"sha256:{'d' * 64}",
                            status="active",
                            expires_at=datetime.now(UTC) + timedelta(hours=1),
                        )
                    )
            with pytest.raises(IntegrityError, match="append-only"):
                async with database.transaction() as session:
                    await session.execute(
                        delete(AuthorIdentityAuditModel).where(
                            AuthorIdentityAuditModel.id == history[0].id
                        )
                    )
            with pytest.raises(
                IntegrityError,
                match="timestamps are database-generated",
            ):
                async with database.transaction() as session:
                    await session.execute(
                        insert(AuthorKeyModel).values(
                            id="f" * 32,
                            author_id=author_id,
                            public_key_b64=_KEY_TWO,
                            fingerprint=f"sha256:{'f' * 64}",
                            status="pending",
                        )
                    )
                    await session.execute(
                        insert(AuthorIdentityAuditModel).values(
                            id="f" * 32,
                            author_id=author_id,
                            transition_number=2,
                            actor_id="forged-actor",
                            event_type="key_rotated",
                            reason="attempt forged audit timestamp",
                            occurred_at=datetime(2000, 1, 1, tzinfo=UTC),
                            correlation_id="forged-correlation",
                            idempotency_key="forged-idempotency",
                            prior_key_fingerprint=keys[0].fingerprint,
                            new_key_fingerprint=f"sha256:{'f' * 64}",
                            prior_credential_id=None,
                            new_credential_id=None,
                        )
                    )
            with pytest.raises(IntegrityError, match="invalid author state"):
                async with database.transaction() as session:
                    await session.execute(
                        insert(AuthorIdentityAuditModel).values(
                            id="e" * 32,
                            author_id=author_id,
                            transition_number=1,
                            actor_id="forged-actor",
                            event_type="key_rotated",
                            reason="attempt forged audit ownership",
                            correlation_id="forged-ownership",
                            idempotency_key="forged-ownership",
                            prior_key_fingerprint=keys[0].fingerprint,
                            new_key_fingerprint=f"sha256:{'e' * 64}",
                            prior_credential_id=None,
                            new_credential_id=None,
                        )
                    )
        finally:
            await database.dispose()

    _run(scenario())


def test_direct_orm_identity_changes_require_identity_repository(
    tmp_path: Path,
) -> None:
    async def scenario() -> None:
        database, repository, service, _clock = await _setup(tmp_path)
        try:
            registration = await _register(service)
            author_id = registration.author.author_id
            keys = await repository.get_key_history(author_id=author_id)
            credentials = await repository.get_credentials(author_id=author_id)

            async with database.transaction() as session:
                author = await session.get(AuthorModel, author_id)
                assert author is not None
                author.status = "revoked"
                with pytest.raises(
                    InvalidStateTransitionError,
                    match="AuthorIdentityRepository",
                ):
                    await session.flush()

            async with database.transaction() as session:
                key = await session.get(AuthorKeyModel, keys[0].id)
                assert key is not None
                key.status = "revoked"
                key.revoked_at = datetime.now(UTC)
                with pytest.raises(
                    InvalidStateTransitionError,
                    match="AuthorIdentityRepository",
                ):
                    await session.flush()

            async with database.transaction() as session:
                credential = await session.get(
                    AuthorCredentialModel,
                    credentials[0].id,
                )
                assert credential is not None
                credential.status = "revoked"
                credential.revoked_at = datetime.now(UTC)
                with pytest.raises(
                    InvalidStateTransitionError,
                    match="AuthorIdentityRepository",
                ):
                    await session.flush()

            unchanged = await repository.get_author(author_id=author_id)
            history = await repository.get_identity_history(author_id=author_id)
            assert unchanged.status == "active"
            assert unchanged.identity_revision == 1
            assert [entry.event_type for entry in history] == ["registered"]
        finally:
            await database.dispose()

    _run(scenario())


def test_direct_sql_identity_audit_applies_complete_key_rotation(
    tmp_path: Path,
) -> None:
    async def scenario() -> None:
        database, repository, service, _clock = await _setup(tmp_path)
        try:
            registration = await _register(service)
            author_id = registration.author.author_id
            keys = await repository.get_key_history(author_id=author_id)
            new_fingerprint = (
                f"sha256:{hashlib.sha256(base64.b64decode(_KEY_TWO)).hexdigest()}"
            )

            async with database.transaction() as session:
                await session.execute(
                    insert(AuthorKeyModel).values(
                        id="d" * 32,
                        author_id=author_id,
                        public_key_b64=_KEY_TWO,
                        fingerprint=new_fingerprint,
                        status="pending",
                    )
                )
                await session.execute(
                    insert(AuthorIdentityAuditModel).values(
                        id="e" * 32,
                        author_id=author_id,
                        transition_number=2,
                        actor_id=_ADMIN_ACTOR,
                        event_type="key_rotated",
                        reason="direct database rotation",
                        correlation_id="direct-database-rotation",
                        idempotency_key="direct-database-rotation",
                        prior_key_fingerprint=keys[0].fingerprint,
                        new_key_fingerprint=new_fingerprint,
                        prior_credential_id=None,
                        new_credential_id=None,
                    )
                )

            author = await repository.get_author(author_id=author_id)
            keys = await repository.get_key_history(author_id=author_id)
            history = await repository.get_identity_history(author_id=author_id)
            assert author.public_key_b64 == _KEY_TWO
            assert author.identity_revision == 2
            assert {key.fingerprint: key.status for key in keys} == {
                history[0].new_key_fingerprint: "revoked",
                new_fingerprint: "active",
            }
            assert [entry.event_type for entry in history] == [
                "registered",
                "key_rotated",
            ]
        finally:
            await database.dispose()

    _run(scenario())


def test_direct_sql_cannot_store_a_negated_key_under_its_fingerprint(
    tmp_path: Path,
) -> None:
    async def scenario() -> None:
        database, repository, service, _clock = await _setup(tmp_path)
        try:
            registration = await _register(service)
            author_id = registration.author.author_id
            other = await _register(
                service,
                external_subject="github:other",
                display_handle="other-author",
                public_key_b64=_KEY_TWO,
                idempotency_key="register:other",
            )
            negated = _negated(_KEY_ONE)
            fingerprint = (
                "sha256:"
                + hashlib.sha256(key_identity(base64.b64decode(negated))).hexdigest()
            )
            for owner, record_id in (
                (author_id, "d" * 32),
                (other.author.author_id, "e" * 32),
            ):
                with pytest.raises(IntegrityError):
                    async with database.transaction() as session:
                        await session.execute(
                            insert(AuthorKeyModel).values(
                                id=record_id,
                                author_id=owner,
                                public_key_b64=negated,
                                fingerprint=fingerprint,
                                status="pending",
                            )
                        )
            keys = await repository.get_key_history(author_id=author_id)
            assert [key.public_key_b64 for key in keys] == [_KEY_ONE]
        finally:
            await database.dispose()

    _run(scenario())


def test_environment_backed_app_factory_exposes_author_routes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HUB_ADMIN_API_KEY", _ADMIN_KEY)
    monkeypatch.setenv("HUB_ADMIN_ACTOR_ID", _ADMIN_ACTOR)
    monkeypatch.setenv("HUB_AUTHOR_REGISTRATION_ENABLED", "true")
    monkeypatch.setenv(
        "HUB_DATABASE_URL",
        f"sqlite:///{tmp_path / 'configured-app.db'}",
    )

    configured_app = create_configured_app()
    paths = _app_route_paths(configured_app)
    assert {
        "/api/authors/register",
        "/api/authors/{author_id}/keys/rotate",
        "/api/authors/{author_id}/credentials/rotate",
        "/api/authors/{author_id}/revoke",
    }.issubset(paths)
    assert isinstance(configured_app.state.hub_database, Database)

    _run(configured_app.state.hub_database.dispose())


def test_configured_publish_app_lifespan_starts_and_disposes_once(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HUB_ADMIN_API_KEY", _ADMIN_KEY)
    monkeypatch.setenv("HUB_DATABASE_URL", f"sqlite:///{tmp_path / 'hub.db'}")
    monkeypatch.setenv("HUB_STORAGE_LOCAL_DIR", str(tmp_path / "artifacts"))
    monkeypatch.setenv("HUB_PUBLISH_ENABLED", "true")
    monkeypatch.setenv("HUB_VIRUSTOTAL_API_KEY", "scanner-key")
    monkeypatch.setenv("HUB_ROOT_SIGNING_PRIVATE_KEY_B64", _KEY_ONE)

    configured_app = create_configured_app()
    database = configured_app.state.hub_database
    dispose_calls = 0
    original_dispose = database.dispose

    async def tracked_dispose() -> None:
        nonlocal dispose_calls
        dispose_calls += 1
        await original_dispose()

    monkeypatch.setattr(database, "dispose", tracked_dispose)

    async def scenario() -> None:
        async with configured_app.router.lifespan_context(configured_app):
            paths = _app_route_paths(configured_app)
            assert {
                "/api/authors/register",
                "/api/skills",
                "/api/admin/skills",
            }.issubset(paths)

    _run(scenario())
    assert dispose_calls == 1


def test_configured_publish_app_requires_signing_material(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HUB_ADMIN_API_KEY", _ADMIN_KEY)
    monkeypatch.setenv("HUB_PUBLISH_ENABLED", "true")
    monkeypatch.setenv("HUB_VIRUSTOTAL_API_KEY", "scanner-key")
    monkeypatch.delenv("HUB_ROOT_SIGNING_PRIVATE_KEY_B64", raising=False)
    monkeypatch.delenv("HUB_ROOT_SIGNING_PRIVATE_KEY_FILE", raising=False)
    monkeypatch.delenv("HUB_MANIFEST_SIGNING_PRIVATE_KEY_B64", raising=False)
    monkeypatch.delenv("HUB_MANIFEST_SIGNING_PRIVATE_KEY_FILE", raising=False)
    monkeypatch.delenv("HUB_ARTIFACT_SIGNING_PRIVATE_KEY_B64", raising=False)
    monkeypatch.delenv("HUB_ARTIFACT_SIGNING_PRIVATE_KEY_FILE", raising=False)

    with pytest.raises(ConfigError, match="publish-capable mode requires"):
        create_configured_app()


def test_registration_endpoint_fails_closed_and_never_caches_token(
    tmp_path: Path,
) -> None:
    async def request(
        service: AuthorIdentityService,
        *,
        enabled: bool,
        authorization: str | None,
        idempotency_key: str | None = "register-api",
    ) -> HttpxResponse:
        app = create_app(
            author_identity_service=service,
            admin_api_key=_ADMIN_KEY,
            admin_actor_id=_ADMIN_ACTOR,
            author_registration_enabled=enabled,
        )
        headers = {"X-Correlation-ID": "api:register"}
        if authorization is not None:
            headers["Authorization"] = authorization
        if idempotency_key is not None:
            headers["Idempotency-Key"] = idempotency_key
        async with AsyncClient(
            transport=ASGITransport(app=app),
            base_url="https://hub.test",
        ) as client:
            return await client.post(
                "/api/authors/register",
                headers=headers,
                json={
                    "external_subject": "github:123",
                    "display_handle": "ori-author",
                    "public_key_b64": _KEY_ONE,
                },
            )

    async def scenario() -> None:
        database, _repository, service, _clock = await _setup(tmp_path)
        try:
            unauthenticated = await request(
                service,
                enabled=True,
                authorization=None,
            )
            wrong_key = await request(
                service,
                enabled=True,
                authorization="Bearer wrong-key",
            )
            oversized_key = await request(
                service,
                enabled=True,
                authorization=f"Bearer {'a' * 4097}",
            )
            disabled = await request(
                service,
                enabled=False,
                authorization=f"Bearer {_ADMIN_KEY}",
            )
            missing_idempotency = await request(
                service,
                enabled=True,
                authorization=f"Bearer {_ADMIN_KEY}",
                idempotency_key=None,
            )
            success = await request(
                service,
                enabled=True,
                authorization=f"Bearer {_ADMIN_KEY}",
            )

            assert unauthenticated.status_code == 401
            assert wrong_key.status_code == 401
            assert oversized_key.status_code == 401
            assert disabled.status_code == 503
            assert missing_idempotency.status_code == 400
            assert success.status_code == 201
            assert success.headers["cache-control"] == "no-store"
            assert success.headers["pragma"] == "no-cache"
            payload = success.json()
            assert payload["credential"]["bearer_token"].startswith("ori_author_v1.")

            duplicate = await request(
                service,
                enabled=True,
                authorization=f"Bearer {_ADMIN_KEY}",
                idempotency_key="register-api-duplicate",
            )
            assert duplicate.status_code == 409
            assert "ori_author_v1" not in duplicate.text
        finally:
            await database.dispose()

    _run(scenario())


def test_author_router_rejects_weak_admin_authority(tmp_path: Path) -> None:
    async def scenario() -> None:
        database, _repository, service, _clock = await _setup(tmp_path)
        try:
            with pytest.raises(ValueError, match="between 32 and 4096"):
                create_app(
                    author_identity_service=service,
                    admin_api_key="weak",
                    admin_actor_id=_ADMIN_ACTOR,
                    author_registration_enabled=False,
                )
            with pytest.raises(ValueError, match="without controls"):
                create_app(
                    author_identity_service=service,
                    admin_api_key=_ADMIN_KEY,
                    admin_actor_id=" \n ",
                    author_registration_enabled=False,
                )
        finally:
            await database.dispose()

    _run(scenario())


def test_author_routes_answer_a_negated_key_with_conflict(tmp_path: Path) -> None:
    async def scenario() -> None:
        database, _repository, service, _clock = await _setup(tmp_path)
        app = create_app(
            author_identity_service=service,
            admin_api_key=_ADMIN_KEY,
            admin_actor_id=_ADMIN_ACTOR,
            author_registration_enabled=True,
        )
        try:
            async with AsyncClient(
                transport=ASGITransport(app=app),
                base_url="https://hub.test",
            ) as client:
                registered = await client.post(
                    "/api/authors/register",
                    headers=_admin_headers("api-register"),
                    json={
                        "external_subject": "github:123",
                        "display_handle": "ori-author",
                        "public_key_b64": _KEY_ONE,
                    },
                )
                assert registered.status_code == 201
                author_id = registered.json()["author"]["author_id"]

                second = await client.post(
                    "/api/authors/register",
                    headers=_admin_headers("api-register-negated"),
                    json={
                        "external_subject": "github:456",
                        "display_handle": "negated-author",
                        "public_key_b64": _negated(_KEY_ONE),
                    },
                )
                assert second.status_code == 409

                rotated = await client.post(
                    f"/api/authors/{author_id}/keys/rotate",
                    headers=_admin_headers("api-key-rotate"),
                    json={
                        "public_key_b64": _KEY_TWO,
                        "reason": "scheduled signing-key rotation",
                        "expected_identity_revision": 1,
                    },
                )
                assert rotated.status_code == 200
                for suffix, key in (
                    ("negated-revoked", _negated(_KEY_ONE)),
                    ("negated-active", _negated(_KEY_TWO)),
                ):
                    reuse = await client.post(
                        f"/api/authors/{author_id}/keys/rotate",
                        headers=_admin_headers(f"api-key-rotate-{suffix}"),
                        json={
                            "public_key_b64": key,
                            "reason": "rotate to a known key's negation",
                            "expected_identity_revision": 2,
                        },
                    )
                    assert reuse.status_code == 409
        finally:
            await database.dispose()

    _run(scenario())


def test_admin_endpoints_complete_rotation_and_revocation_lifecycle(
    tmp_path: Path,
) -> None:
    async def scenario() -> None:
        database, repository, service, _clock = await _setup(tmp_path)
        app = create_app(
            author_identity_service=service,
            admin_api_key=_ADMIN_KEY,
            admin_actor_id=_ADMIN_ACTOR,
            author_registration_enabled=True,
        )
        try:
            async with AsyncClient(
                transport=ASGITransport(app=app),
                base_url="https://hub.test",
            ) as client:
                registered = await client.post(
                    "/api/authors/register",
                    headers=_admin_headers("api-register"),
                    json={
                        "external_subject": "github:123",
                        "display_handle": "ori-author",
                        "public_key_b64": _KEY_ONE,
                    },
                )
                assert registered.status_code == 201
                author_id = registered.json()["author"]["author_id"]
                initial_token = registered.json()["credential"]["bearer_token"]

                for suffix, revision_payload in (
                    ("missing", {}),
                    ("zero", {"expected_identity_revision": 0}),
                    ("boolean", {"expected_identity_revision": True}),
                ):
                    invalid_rotation = await client.post(
                        f"/api/authors/{author_id}/keys/rotate",
                        headers=_admin_headers(f"api-key-rotate-{suffix}"),
                        json={
                            "public_key_b64": _KEY_TWO,
                            "reason": "invalid revision precondition",
                            **revision_payload,
                        },
                    )
                    assert invalid_rotation.status_code == 422

                key_rotated = await client.post(
                    f"/api/authors/{author_id}/keys/rotate",
                    headers=_admin_headers("api-key-rotate"),
                    json={
                        "public_key_b64": _KEY_TWO,
                        "reason": "scheduled signing-key rotation",
                        "expected_identity_revision": 1,
                    },
                )
                assert key_rotated.status_code == 200
                assert key_rotated.json()["author"]["public_key_b64"] == _KEY_TWO

                stale_key_rotation = await client.post(
                    f"/api/authors/{author_id}/keys/rotate",
                    headers=_admin_headers("api-key-rotate-stale"),
                    json={
                        "public_key_b64": _KEY_THREE,
                        "reason": "stale signing-key rotation",
                        "expected_identity_revision": 1,
                    },
                )
                assert stale_key_rotation.status_code == 409

                for suffix, revision_payload in (
                    ("missing", {}),
                    ("zero", {"expected_identity_revision": 0}),
                    ("boolean", {"expected_identity_revision": True}),
                ):
                    invalid_credential_rotation = await client.post(
                        f"/api/authors/{author_id}/credentials/rotate",
                        headers=_admin_headers(f"api-credential-rotate-{suffix}"),
                        json={
                            "reason": "invalid revision precondition",
                            **revision_payload,
                        },
                    )
                    assert invalid_credential_rotation.status_code == 422

                credential_rotated = await client.post(
                    f"/api/authors/{author_id}/credentials/rotate",
                    headers=_admin_headers("api-credential-rotate"),
                    json={
                        "reason": "scheduled bearer rotation",
                        "expected_identity_revision": 2,
                    },
                )
                assert credential_rotated.status_code == 200
                assert credential_rotated.headers["cache-control"] == "no-store"
                rotated_token = credential_rotated.json()["credential"]["bearer_token"]
                with pytest.raises(AuthorAuthenticationError):
                    await service.authenticate(initial_token)
                assert (await service.authenticate(rotated_token)).actor_id == author_id

                revoked = await client.post(
                    f"/api/authors/{author_id}/revoke",
                    headers=_admin_headers("api-author-revoke"),
                    json={"reason": "author account closed"},
                )
                assert revoked.status_code == 200
                assert revoked.json()["author"]["status"] == "revoked"
                with pytest.raises(AuthorAuthenticationError):
                    await service.authenticate(rotated_token)

            history = await repository.get_identity_history(author_id=author_id)
            assert [event.event_type for event in history] == [
                "registered",
                "key_rotated",
                "credential_rotated",
                "author_revoked",
            ]
            assert [event.transition_number for event in history] == [1, 2, 3, 4]
        finally:
            await database.dispose()

    _run(scenario())


def test_author_token_cannot_authorize_admin_and_dependency_returns_context(
    tmp_path: Path,
) -> None:
    async def scenario() -> None:
        database, _repository, service, _clock = await _setup(tmp_path)
        try:
            registration = await _register(service)
            token = registration.credential.bearer_token
            app = create_app(
                author_identity_service=service,
                admin_api_key=_ADMIN_KEY,
                admin_actor_id=_ADMIN_ACTOR,
                author_registration_enabled=True,
            )
            async with AsyncClient(
                transport=ASGITransport(app=app),
                base_url="https://hub.test",
            ) as client:
                response = await client.post(
                    f"/api/authors/{registration.author.author_id}/revoke",
                    headers={
                        "Authorization": f"Bearer {token}",
                        "Idempotency-Key": "author-cannot-admin",
                        "X-Correlation-ID": "author-cannot-admin",
                    },
                    json={"reason": "must not be authorized"},
                )
            assert response.status_code == 401

            dependency = author_authentication_dependency(service)
            authenticated = await dependency(authorization=f"Bearer {token}")
            assert authenticated.actor_id == registration.author.author_id
            assert authenticated.public_key_b64 == _KEY_ONE
        finally:
            await database.dispose()

    _run(scenario())


@pytest.mark.parametrize(
    ("handle", "admitted"),
    [
        ("a" * 128, True),
        ("a" * 129, False),
        ("Ori Nexus Systems", True),
        ("José Ñúñez", True),
        ("a\x85b", False),
        ("a\u202eb", False),
        ("a\u200bb", False),
        ("a\u2028b", False),
        ("a\u2029b", False),
        ("a\ud800b", False),
    ],
)
def test_registration_admits_only_handles_a_manifest_author_can_carry(
    tmp_path: Path, handle: str, admitted: bool
) -> None:
    async def scenario() -> None:
        database, _repository, service, _clock = await _setup(tmp_path)
        try:
            if admitted:
                registration = await _register(service, display_handle=handle)
                assert registration.author.display_handle == handle
                return
            with pytest.raises(InvalidAuthorIdentityError, match="display_handle"):
                await _register(service, display_handle=handle)
        finally:
            await database.dispose()

    _run(scenario())
