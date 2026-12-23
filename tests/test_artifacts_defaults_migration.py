# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The migrated artifacts table declares no placeholder defaults."""

from __future__ import annotations

import asyncio
import base64
import sqlite3
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_schema_parity import _objects

from hub.core.models import ScannerVerdict, SkillStatus
from hub.db import Database, HubRepository
from hub.security.author_identity import AuthorIdentityService

_PRIOR_REVISION = "e638d9e7e5a4"
_REVISION = "5c1f0e7d2b94"
_DIGEST = f"sha256:{'a' * 64}"
_AUTHOR_PUBLIC_KEY = base64.b64encode(
    Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    .public_key()
    .public_bytes_raw()
).decode("ascii")
_DROPPED = {
    "author_artifact_digest": f"'sha256:{'0' * 64}'",
    "author_artifact_signature": "'unavailable'",
    "scanner_verdict": "'unavailable'",
}


def _config(database_path: Path, monkeypatch: pytest.MonkeyPatch) -> Config:
    monkeypatch.setenv("HUB_DATABASE_URL", f"sqlite:///{database_path}")
    return Config(str(Path(__file__).parents[1] / "alembic.ini"))


def _publish_artifact(database_path: Path) -> None:
    async def scenario() -> None:
        database = Database(f"sqlite:///{database_path}")
        try:
            registration = await AuthorIdentityService(
                database, token_ttl_seconds=300
            ).register(
                external_subject="github:artifact-defaults",
                display_handle="artifact-defaults-author",
                public_key_b64=_AUTHOR_PUBLIC_KEY,
                authenticated_actor_id="test-artifact-defaults",
                correlation_id="test-artifact-defaults",
                idempotency_key="test-artifact-defaults",
            )
            await HubRepository(database).create_publication(
                name="energy",
                version="1.0.0",
                artifact_digest=_DIGEST,
                manifest_digest=f"sha256:{'b' * 64}",
                storage_key="energy/1.0.0/a.tar.gz",
                byte_size=128,
                artifact_signature="artifact-signature",
                manifest_signature="manifest-signature",
                scanner_verdict=ScannerVerdict.CLEAN,
                scanner_detail="scanner clean",
                author_artifact_digest=_DIGEST,
                author_artifact_signature="author-artifact-signature",
                declares_tier_cd=False,
                initial_status=SkillStatus.LISTED,
                authenticated_actor_id=registration.author.author_id,
                reason="validated publication",
                correlation_id="publish:energy:1.0.0",
                idempotency_key="publish-energy-1.0.0",
            )
        finally:
            await database.dispose()

    asyncio.run(scenario())


def _state(database_path: Path) -> tuple[object, ...]:
    with sqlite3.connect(database_path) as connection:
        rows = connection.execute("SELECT * FROM artifacts ORDER BY id").fetchall()
        triggers = connection.execute(
            "SELECT name, sql FROM sqlite_master WHERE type = 'trigger'"
            " AND (tbl_name = 'artifacts' OR sql LIKE '%artifacts%') ORDER BY name"
        ).fetchall()
        indexes = connection.execute(
            "SELECT name, sql FROM sqlite_master WHERE type = 'index'"
            " AND tbl_name = 'artifacts' ORDER BY name"
        ).fetchall()
    return rows, triggers, indexes


def _defaults(database_path: Path) -> dict[str, str | None]:
    with sqlite3.connect(database_path) as connection:
        columns = connection.execute('PRAGMA table_info("artifacts")').fetchall()
    return {column[1]: column[4] for column in columns if column[1] in _DROPPED}


def test_the_migration_drops_the_placeholder_defaults_and_keeps_rows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database_path = tmp_path / "migrated.db"
    config = _config(database_path, monkeypatch)
    command.upgrade(config, _PRIOR_REVISION)
    _publish_artifact(database_path)
    before = _state(database_path)
    assert before[0] and before[1]
    assert _defaults(database_path) == _DROPPED

    command.upgrade(config, _REVISION)

    assert _state(database_path) == before
    assert _defaults(database_path) == dict.fromkeys(_DROPPED)
    with sqlite3.connect(database_path) as connection:
        connection.execute("PRAGMA foreign_keys=ON")
        assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
        with pytest.raises(sqlite3.IntegrityError, match="artifacts are immutable"):
            connection.execute("UPDATE artifacts SET byte_size = 1")
        with pytest.raises(sqlite3.IntegrityError, match="artifacts are immutable"):
            connection.execute("DELETE FROM artifacts")
        (row,) = connection.execute("SELECT * FROM artifacts", ()).fetchall()
        names = [
            d[0] for d in connection.execute("SELECT * FROM artifacts").description
        ]
        for omitted in _DROPPED:
            columns = [name for name in names if name != omitted]
            values = {**dict(zip(names, row, strict=True)), "id": f"x-{omitted}"}
            with pytest.raises(sqlite3.IntegrityError, match=f"NOT NULL.*{omitted}"):
                connection.execute(
                    f"INSERT INTO artifacts ({', '.join(columns)})"
                    f" VALUES ({', '.join('?' for _ in columns)})",
                    [values[name] for name in columns],
                )

    command.downgrade(config, _PRIOR_REVISION)

    assert _state(database_path) == before
    assert _defaults(database_path) == _DROPPED


def test_the_migration_refuses_to_rebuild_with_foreign_keys_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database_path = tmp_path / "migrated.db"
    config = _config(database_path, monkeypatch)
    command.upgrade(config, _PRIOR_REVISION)

    from sqlalchemy import event
    from sqlalchemy.engine import Engine

    def foreign_keys_on(connection: sqlite3.Connection, _record: object) -> None:
        connection.execute("PRAGMA foreign_keys=ON")

    event.listen(Engine, "connect", foreign_keys_on)
    try:
        with pytest.raises(RuntimeError, match="foreign keys off"):
            command.upgrade(config, _REVISION)
    finally:
        event.remove(Engine, "connect", foreign_keys_on)
    with sqlite3.connect(database_path) as connection:
        (revision,) = connection.execute(
            "SELECT version_num FROM alembic_version"
        ).fetchone()
    assert revision == _PRIOR_REVISION


def test_an_empty_database_goes_below_the_artifact_columns_and_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fresh = tmp_path / "fresh.db"
    command.upgrade(_config(fresh, monkeypatch), "head")
    round_trip = tmp_path / "round-trip.db"
    config = _config(round_trip, monkeypatch)
    command.upgrade(config, "head")
    # Below 7a2b9c4d1e05, which added the columns whose defaults this drops.
    command.downgrade(config, "1e9630e268d4")
    with sqlite3.connect(round_trip) as connection:
        columns = {
            column[1] for column in connection.execute('PRAGMA table_info("artifacts")')
        }
    assert not columns & {*_DROPPED, "scanner_detail"}
    command.upgrade(config, "head")
    # Compared by what each object enforces, as the parity test compares the
    # bootstrap schema with the migrated one.
    assert _objects(round_trip) == _objects(fresh)
