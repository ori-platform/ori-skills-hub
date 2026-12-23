# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""ed25519-key-admission/v1: no refused key verifies or is stored.

The keyless signature is R = the base point, S = 1. Under the identity key the
library alone accepts it for every message, so each consumer test first shows
that the library accepts the exact bytes, then that the Hub refuses them for
the key, while an honest key still verifies.
"""

from __future__ import annotations

import ast
import asyncio
import base64
import gzip
import hashlib
import io
import json
import tarfile
from collections.abc import Coroutine
from pathlib import Path
from typing import Any, TypeVar, cast

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from fastapi.testclient import TestClient
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select

import hub.security.author_identity as author_identity_module
from hub.core.errors import SignatureVerificationError
from hub.db._models import (
    AuthorCredentialModel,
    AuthorIdentityAuditModel,
    AuthorKeyModel,
    AuthorModel,
)
from hub.db.repository import HubRepository
from hub.db.session import Database
from hub.integrations.scan import ScanResult
from hub.security.author_identity import (
    AuthorIdentityService,
    InvalidAuthorIdentityError,
)
from hub.security.ed25519_keys import (
    CLAUSE_SMALL_ORDER,
    RefusedPublicKeyError,
    admit_public_key,
    key_identity,
    refused_public_key_clause,
)
from hub.security.hub_keys import HubPublicTrustAnchors, HubSigningKeys
from hub.security.signing import (
    ARTIFACT_DIGEST_PREFIX,
    ARTIFACT_SIGNATURE_SCHEMA,
    canonical_manifest_bytes,
    verify_artifact_signature,
    verify_manifest_signature,
)
from hub.storage.objects import ContentAddressedStorage
from hub.web.main import create_app

_T = TypeVar("_T")

REPO = Path(__file__).resolve().parents[1]
VECTOR_DIR = Path(__file__).parent / "fixtures" / "ed25519_key_admission"
VECTOR_PATH = VECTOR_DIR / "vectors-v1.json"
MANIFEST = cast(
    dict[str, Any],
    json.loads((VECTOR_DIR / "MANIFEST.json").read_text(encoding="utf-8")),
)
VECTORS = cast(dict[str, Any], json.loads(VECTOR_PATH.read_text(encoding="utf-8")))

IDENTITY = b"\x01" + bytes(31)
BASE_POINT = bytes.fromhex(
    "5866666666666666666666666666666666666666666666666666666666666666"
)
KEYLESS = BASE_POINT + (1).to_bytes(32, "little")
HONEST_SEED = bytes(range(1, 33))
_ADMIN_KEY = "a" * 48
_ADMIN_ACTOR = "admin:bootstrap"
_REFUSED_KEY_DETAIL = "public key is not valid Ed25519 material"

_MANIFEST_YAML = b"""\
name: energy
version: 1.0.0
author: test-author
triggers:
  - name: threshold
    condition: "value > 1"
    action_tier: A
    safe_default_action: alert_operator
actions:
  available:
    - name: alert_operator
      tier: A
  defaults:
    threshold:
      - alert_operator
"""


def _run(awaitable: Coroutine[Any, Any, _T]) -> _T:
    return asyncio.run(awaitable)


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _honest() -> tuple[Ed25519PrivateKey, bytes]:
    private = Ed25519PrivateKey.from_private_bytes(HONEST_SEED)
    return private, private.public_key().public_bytes_raw()


def _library_accepts(public_key: bytes, signature: bytes, message: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
    except (InvalidSignature, ValueError):
        return False
    return True


def _metadata(message: bytes, signature: bytes) -> dict[str, object]:
    return {
        "artifact_sha256": ARTIFACT_DIGEST_PREFIX + hashlib.sha256(message).hexdigest(),
        "schema": ARTIFACT_SIGNATURE_SCHEMA,
        "signature": "ed25519:" + _b64(signature),
    }


def _key_cases() -> list[dict[str, Any]]:
    return [*VECTORS["public_keys"], *VECTORS["mixed_order"]]


# --- the corpus ---------------------------------------------------------------


def test_vendored_corpus_is_byte_identical_to_its_source() -> None:
    assert MANIFEST["source_repository"] == "ori-platform/ori-specs"
    assert MANIFEST["source_commit"] == "e4c33bdb4a630c0282acaa073eaec70ed1e0a764"
    digest = hashlib.sha256(VECTOR_PATH.read_bytes()).hexdigest()
    assert digest == MANIFEST["files"]["vectors-v1.json"]
    assert VECTORS["contract"] == "ed25519-key-admission/v1"


@pytest.mark.parametrize(
    "case",
    _key_cases(),
    ids=[f"{case['public_key_hex']}" for case in _key_cases()],
)
def test_admission_matches_the_contract_corpus(case: dict[str, Any]) -> None:
    key = bytes.fromhex(case["public_key_hex"])
    clause = refused_public_key_clause(key)
    if case["expected"] == "accepted":
        assert clause is None
        assert isinstance(admit_public_key(key), Ed25519PublicKey)
    else:
        assert case["expected"] == "refused"
        assert clause == case["clause"]
        with pytest.raises(RefusedPublicKeyError) as caught:
            admit_public_key(key)
        assert caught.value.clause == case["clause"]


def test_corpus_covers_every_clause_and_admitted_keys() -> None:
    seen = {case.get("clause") for case in _key_cases()}
    assert seen == {
        None,
        "non_canonical",
        "off_curve",
        "invalid_sign",
        "small_order",
        "mixed_order",
    }


@pytest.mark.parametrize("value", [b"", bytes(31), bytes(33), "not-bytes"])
def test_admission_refuses_wrong_length_and_type(value: Any) -> None:
    with pytest.raises(ValueError):
        refused_public_key_clause(value)
    with pytest.raises(ValueError):
        admit_public_key(value)
    with pytest.raises(ValueError):
        key_identity(value)


def test_a_key_and_its_negation_share_one_identity() -> None:
    for case in VECTORS["negated_keys"]:
        key = bytes.fromhex(case["public_key_hex"])
        negated = bytes.fromhex(case["negated_public_key_hex"])
        assert key != negated
        assert key_identity(key) == key_identity(negated)
        assert key_identity(key)[31] & 0x80 == 0
        assert key_identity(key)[:31] == key[:31]


def test_an_honest_key_and_its_negation_are_admitted_and_verify() -> None:
    private, public = _honest()
    message = b"honest artifact"
    verify_artifact_signature(
        message, _metadata(message, private.sign(message)), _b64(public)
    )

    for case in VECTORS["negated_keys"]:
        assert case["expected"] == "accepted"
        key = bytes.fromhex(case["public_key_hex"])
        negated = bytes.fromhex(case["negated_public_key_hex"])
        assert refused_public_key_clause(key) is None
        assert refused_public_key_clause(negated) is None
        message = bytes.fromhex(case["message_hex"])
        signature = bytes.fromhex(case["signature_hex"])
        verify_artifact_signature(message, _metadata(message, signature), _b64(negated))


def test_a_torsion_shifted_key_is_refused_though_its_seed_signs_under_it() -> None:
    for case in VECTORS["torsion_shift_signatures"]:
        key = bytes.fromhex(case["public_key_hex"])
        message = bytes.fromhex(case["message_hex"])
        signature = bytes.fromhex(case["signature_hex"])
        assert _library_accepts(key, signature, message)
        with pytest.raises(
            SignatureVerificationError, match=_REFUSED_KEY_DETAIL
        ) as caught:
            verify_artifact_signature(message, _metadata(message, signature), _b64(key))
        assert isinstance(caught.value.__cause__, RefusedPublicKeyError)
        assert caught.value.__cause__.clause == case["clause"]


# --- signing.py ---------------------------------------------------------------


def test_skill_signature_refuses_a_small_order_key() -> None:
    parsed_skill: dict[str, object] = {"name": "energy", "version": "1.0.0"}
    canonical = canonical_manifest_bytes(parsed_skill)
    assert _library_accepts(IDENTITY, KEYLESS, canonical)
    with pytest.raises(SignatureVerificationError, match=_REFUSED_KEY_DETAIL) as caught:
        verify_manifest_signature(
            {**parsed_skill, "signature": "ed25519:" + _b64(KEYLESS)}, _b64(IDENTITY)
        )
    assert isinstance(caught.value.__cause__, RefusedPublicKeyError)
    assert caught.value.__cause__.clause == CLAUSE_SMALL_ORDER

    message = b"an artifact"
    assert _library_accepts(IDENTITY, KEYLESS, message)
    with pytest.raises(SignatureVerificationError, match=_REFUSED_KEY_DETAIL):
        verify_artifact_signature(message, _metadata(message, KEYLESS), _b64(IDENTITY))

    private, public = _honest()
    verify_manifest_signature(
        {
            **parsed_skill,
            "signature": "ed25519:" + _b64(private.sign(canonical)),
        },
        _b64(public),
    )


@pytest.mark.parametrize(
    "case",
    VECTORS["keyless_signatures"],
    ids=[case["public_key_hex"] for case in VECTORS["keyless_signatures"]],
)
def test_each_corpus_keyless_signature_is_refused_for_its_key(
    case: dict[str, Any],
) -> None:
    key = bytes.fromhex(case["public_key_hex"])
    message = bytes.fromhex(case["message_hex"])
    signature = bytes.fromhex(case["signature_hex"])
    assert case["expected"] == "refused"
    with pytest.raises(SignatureVerificationError, match=_REFUSED_KEY_DETAIL) as caught:
        verify_artifact_signature(message, _metadata(message, signature), _b64(key))
    assert isinstance(caught.value.__cause__, RefusedPublicKeyError)
    assert caught.value.__cause__.clause == case["clause"]


def test_hub_trust_anchors_refuse_a_small_order_key() -> None:
    _, public = _honest()
    with pytest.raises(SignatureVerificationError, match=_REFUSED_KEY_DETAIL):
        HubPublicTrustAnchors(
            manifest_public_key_b64=_b64(IDENTITY),
            artifact_public_key_b64=_b64(public),
        )
    with pytest.raises(SignatureVerificationError, match=_REFUSED_KEY_DETAIL):
        HubPublicTrustAnchors(
            manifest_public_key_b64=_b64(public),
            artifact_public_key_b64=_b64(IDENTITY),
        )
    HubPublicTrustAnchors(
        manifest_public_key_b64=_b64(public), artifact_public_key_b64=_b64(public)
    )


# --- the upload path ----------------------------------------------------------


def _tarball() -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as archive:
        member = tarfile.TarInfo("skill.yaml")
        member.type = tarfile.REGTYPE
        member.mode = 0o644
        member.size = len(_MANIFEST_YAML)
        archive.addfile(member, io.BytesIO(_MANIFEST_YAML))
    return gzip.compress(raw.getvalue(), compresslevel=9, mtime=0)


class _CleanScanner:
    def scan(self, _payload: bytes) -> ScanResult:
        return ScanResult(status="clean", detail="scanner clean")


@pytest.mark.parametrize(
    "case",
    VECTORS["keyless_signatures"],
    ids=[case["public_key_hex"] for case in VECTORS["keyless_signatures"]],
)
def test_upload_refuses_the_keyless_signature_for_its_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: dict[str, Any]
) -> None:
    """A key stored before admission existed still verifies nothing."""

    key = bytes.fromhex(case["public_key_hex"])
    upload = _tarball()
    if key == IDENTITY:
        assert _library_accepts(key, KEYLESS, upload)

    database = Database(f"sqlite:///{tmp_path / 'hub.db'}")
    _run(database.bootstrap_schema())
    try:
        service = AuthorIdentityService(database, token_ttl_seconds=300)
        with monkeypatch.context() as patch:
            patch.setattr(author_identity_module, "admit_public_key", lambda _key: None)
            registration = _run(
                service.register(
                    external_subject="github:123",
                    display_handle="test-author",
                    public_key_b64=_b64(key),
                    authenticated_actor_id="test-bootstrap",
                    correlation_id="test-bootstrap",
                    idempotency_key="test-bootstrap",
                )
            )
        seed = _b64(HONEST_SEED)
        storage_root = tmp_path / "artifact-store"
        app = create_app(
            author_identity_service=service,
            admin_api_key="b" * 32,
            skill_repository=HubRepository(database),
            artifact_storage=ContentAddressedStorage(storage_root),
            hub_signing_keys=HubSigningKeys.from_base64_seeds(
                manifest_seed_b64=seed, artifact_seed_b64=seed
            ),
            scanner=_CleanScanner(),
        )
        response = TestClient(app).post(
            "/api/skills",
            content=upload,
            headers={
                "Authorization": f"Bearer {registration.credential.bearer_token}",
                "X-Author-Artifact-Metadata": json.dumps(_metadata(upload, KEYLESS)),
                "Idempotency-Key": "publish-1",
                "X-Correlation-ID": "correlation-1",
            },
        )
        assert response.status_code == 422
        assert response.json()["detail"] == _REFUSED_KEY_DETAIL
        assert not any(path.is_file() for path in storage_root.rglob("*"))
        assert TestClient(app).get("/api/skills").json() == {
            "next_cursor": None,
            "skills": [],
            "v": 1,
        }
    finally:
        _run(database.dispose())


# --- author registration and rotation ----------------------------------------


async def _row_counts(database: Database) -> tuple[int | None, ...]:
    async with database.transaction() as session:
        return tuple(
            [
                await session.scalar(select(func.count()).select_from(model))
                for model in (
                    AuthorModel,
                    AuthorKeyModel,
                    AuthorCredentialModel,
                    AuthorIdentityAuditModel,
                )
            ]
        )


_REFUSED_FOR_REGISTRATION = [
    bytes.fromhex(case["public_key_hex"])
    for case in _key_cases()
    if case["expected"] == "refused"
]


def test_author_registration_refuses_a_small_order_key(tmp_path: Path) -> None:
    async def scenario() -> None:
        database = Database(f"sqlite:///{tmp_path / 'identity.db'}")
        await database.bootstrap_schema()
        service = AuthorIdentityService(database, token_ttl_seconds=300)
        try:
            for index, key in enumerate(_REFUSED_FOR_REGISTRATION):
                with pytest.raises(
                    InvalidAuthorIdentityError, match="Ed25519"
                ) as caught:
                    await service.register(
                        external_subject=f"github:{index}",
                        display_handle="ori-author",
                        public_key_b64=_b64(key),
                        authenticated_actor_id=_ADMIN_ACTOR,
                        correlation_id=f"register-{index}",
                        idempotency_key=f"register-{index}",
                    )
                assert isinstance(caught.value.__cause__, RefusedPublicKeyError)
            assert await _row_counts(database) == (0, 0, 0, 0)

            _, honest = _honest()
            registration = await service.register(
                external_subject="github:honest",
                display_handle="ori-author",
                public_key_b64=_b64(honest),
                authenticated_actor_id=_ADMIN_ACTOR,
                correlation_id="register-honest",
                idempotency_key="register-honest",
            )
            before = await _row_counts(database)
            for index, key in enumerate(_REFUSED_FOR_REGISTRATION):
                with pytest.raises(InvalidAuthorIdentityError, match="Ed25519"):
                    await service.rotate_key(
                        author_id=registration.author.author_id,
                        public_key_b64=_b64(key),
                        expected_identity_revision=1,
                        authenticated_actor_id=_ADMIN_ACTOR,
                        reason="rotation to a refused key",
                        correlation_id=f"rotate-{index}",
                        idempotency_key=f"rotate-{index}",
                    )
            assert await _row_counts(database) == before
        finally:
            await database.dispose()

    _run(scenario())


def test_author_routes_refuse_a_small_order_key(tmp_path: Path) -> None:
    async def scenario() -> None:
        database = Database(f"sqlite:///{tmp_path / 'identity.db'}")
        await database.bootstrap_schema()
        service = AuthorIdentityService(database, token_ttl_seconds=300)
        app = create_app(
            author_identity_service=service,
            admin_api_key=_ADMIN_KEY,
            admin_actor_id=_ADMIN_ACTOR,
            author_registration_enabled=True,
        )

        def headers(operation: str) -> dict[str, str]:
            return {
                "Authorization": f"Bearer {_ADMIN_KEY}",
                "Idempotency-Key": operation,
                "X-Correlation-ID": operation,
            }

        try:
            async with AsyncClient(
                transport=ASGITransport(app=app), base_url="https://hub.test"
            ) as client:
                refused = await client.post(
                    "/api/authors/register",
                    headers=headers("register-refused"),
                    json={
                        "external_subject": "github:123",
                        "display_handle": "ori-author",
                        "public_key_b64": _b64(IDENTITY),
                    },
                )
                assert refused.status_code == 422
                assert refused.json()["detail"] == (
                    "public_key_b64 is not a valid Ed25519 key"
                )
                assert await _row_counts(database) == (0, 0, 0, 0)

                _, honest = _honest()
                registered = await client.post(
                    "/api/authors/register",
                    headers=headers("register-honest"),
                    json={
                        "external_subject": "github:123",
                        "display_handle": "ori-author",
                        "public_key_b64": _b64(honest),
                    },
                )
                assert registered.status_code == 201
                author_id = registered.json()["author"]["author_id"]
                before = await _row_counts(database)

                rotated = await client.post(
                    f"/api/authors/{author_id}/keys/rotate",
                    headers=headers("rotate-refused"),
                    json={
                        "public_key_b64": _b64(IDENTITY),
                        "reason": "rotation to a refused key",
                        "expected_identity_revision": 1,
                    },
                )
                assert rotated.status_code == 422
                assert rotated.json()["detail"] == (
                    "public_key_b64 is not a valid Ed25519 key"
                )
                assert await _row_counts(database) == before
        finally:
            await database.dispose()

    _run(scenario())


# --- inventory: no verifier is built outside the admission --------------------

_ADMISSION = ("hub/security/ed25519_keys.py", "admit_public_key")
_LOADERS = frozenset(
    {
        "from_public_bytes",
        "load_der_public_key",
        "load_pem_public_key",
        "load_ssh_public_identity",
        "load_ssh_public_key",
        "VerifyKey",
    }
)


def _loader_uses() -> list[tuple[str, str, str, int]]:
    """(file, enclosing function, loader name, line) for every loader spelling."""

    found: list[tuple[str, str, str, int]] = []
    for path in sorted((REPO / "hub").rglob("*.py")):
        rel = path.relative_to(REPO).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"))
        parents: dict[ast.AST, ast.AST] = {}
        for node in ast.walk(tree):
            for child in ast.iter_child_nodes(node):
                parents[child] = node
        for node in ast.walk(tree):
            name = None
            if isinstance(node, ast.Attribute) and node.attr in _LOADERS:
                name = node.attr
            elif isinstance(node, ast.Name) and node.id in _LOADERS:
                name = node.id
            elif (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and node.value in _LOADERS
            ):
                name = node.value
            elif isinstance(node, ast.alias) and node.name.split(".")[-1] in _LOADERS:
                name = node.name.split(".")[-1]
            if name is None:
                continue
            enclosing = ""
            parent = parents.get(node)
            while parent is not None:
                if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    enclosing = parent.name
                    break
                parent = parents.get(parent)
            found.append((rel, enclosing, name, getattr(node, "lineno", 0)))
    return found


def test_every_public_key_load_is_admitted() -> None:
    outside = [
        f"{rel}:{line} {name} in {enclosing or 'module scope'}"
        for rel, enclosing, name, line in _loader_uses()
        if (rel, enclosing) != _ADMISSION
    ]
    assert not outside, (
        "An Ed25519 public key is loaded outside "
        "hub.security.ed25519_keys.admit_public_key, so a key that "
        "ed25519-key-admission/v1 refuses reaches the library unrefused. "
        "This guard sees these spellings only: "
        + ", ".join(sorted(_LOADERS))
        + f"; outside: {outside}"
    )


def test_inventory_guard_sees_the_admission_itself() -> None:
    assert any(
        (rel, enclosing, name) == (*_ADMISSION, "from_public_bytes")
        for rel, enclosing, name, _ in _loader_uses()
    ), "the guard no longer sees the one permitted loader; it is blind"
