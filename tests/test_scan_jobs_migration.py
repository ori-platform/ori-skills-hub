# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The migrated scan_jobs table refuses what the bootstrapped one refuses."""

from __future__ import annotations

import asyncio
import base64
import sqlite3
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import create_engine, inspect

from hub.core.models import ScannerVerdict, SkillStatus
from hub.db import Database, HubRepository
from hub.security.author_identity import AuthorIdentityService

_PRIOR_REVISION = "e3b7c1d95a20"
_REVISION = "e638d9e7e5a4"
_DIGEST = f"sha256:{'a' * 64}"
_AUTHOR_PUBLIC_KEY = base64.b64encode(
    Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    .public_key()
    .public_bytes_raw()
).decode("ascii")
_ADDED_CHECKS = {
    "ck_scan_jobs_provider_analysis_id_bounded": (
        "provider_analysis_id IS NULL OR length(provider_analysis_id) <= 512"
    ),
    "ck_scan_jobs_upload_key_set": "length(author_upload_storage_key) > 0",
}


def _config(database_path: Path, monkeypatch: pytest.MonkeyPatch) -> Config:
    monkeypatch.setenv("HUB_DATABASE_URL", f"sqlite:///{database_path}")
    return Config(str(Path(__file__).parents[1] / "alembic.ini"))


def _publish_artifact(database_path: Path) -> str:
    async def scenario() -> str:
        database = Database(f"sqlite:///{database_path}")
        try:
            registration = await AuthorIdentityService(
                database, token_ttl_seconds=300
            ).register(
                external_subject="github:scan-jobs",
                display_handle="scan-jobs-author",
                public_key_b64=_AUTHOR_PUBLIC_KEY,
                authenticated_actor_id="test-scan-jobs",
                correlation_id="test-scan-jobs",
                idempotency_key="test-scan-jobs",
            )
            author_id = registration.author.author_id
            skill = await HubRepository(database).create_publication(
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
                authenticated_actor_id=author_id,
                reason="validated publication",
                correlation_id="publish:energy:1.0.0",
                idempotency_key="publish-energy-1.0.0",
            )
            return skill.artifact_id
        finally:
            await database.dispose()

    return asyncio.run(scenario())


def _insert_job(
    connection: sqlite3.Connection, artifact_id: str, *, storage_key: str = "k"
) -> None:
    connection.execute(
        "INSERT INTO scan_jobs (id, artifact_id, provider, state, attempt_count,"
        " detail, stats_json, correlation_id, idempotency_key,"
        " author_upload_digest, author_upload_storage_key)"
        " VALUES ('job-1', ?, 'virustotal', 'pending_submission', 0, '', '{}',"
        " 'scan-correlation', 'scan-idempotency', ?, ?)",
        (artifact_id, _DIGEST, storage_key),
    )


def _submit(connection: sqlite3.Connection, analysis_id: str) -> None:
    connection.execute(
        "UPDATE scan_jobs SET state = 'submitted', provider_analysis_id = ?,"
        " submitted_at = CURRENT_TIMESTAMP WHERE id = 'job-1'",
        (analysis_id,),
    )


def _scan_jobs_schema(database_path: Path) -> list[tuple[str, str, str]]:
    with sqlite3.connect(database_path) as connection:
        return connection.execute(
            "SELECT type, name, sql FROM sqlite_master"
            " WHERE type IN ('trigger', 'index')"
            " AND (tbl_name = 'scan_jobs' OR sql LIKE '%scan_jobs%')"
            " ORDER BY type, name"
        ).fetchall()


def _check_constraints(database_path: Path) -> dict[str, str]:
    engine = create_engine(f"sqlite:///{database_path}")
    try:
        with engine.connect() as connection:
            checks = inspect(connection).get_check_constraints("scan_jobs")
    finally:
        engine.dispose()
    return {str(check["name"]): str(check["sqltext"]) for check in checks}


def _revision(database_path: Path) -> str:
    with sqlite3.connect(database_path) as connection:
        (revision,) = connection.execute(
            "SELECT version_num FROM alembic_version"
        ).fetchone()
    return str(revision)


def test_migrated_scan_jobs_hold_the_bootstrap_check_constraints(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    migrated = tmp_path / "migrated.db"
    command.upgrade(_config(migrated, monkeypatch), "head")
    bootstrapped = tmp_path / "bootstrapped.db"

    async def bootstrap() -> None:
        database = Database(f"sqlite:///{bootstrapped}")
        try:
            await database.bootstrap_schema()
        finally:
            await database.dispose()

    asyncio.run(bootstrap())

    migrated_checks = _check_constraints(migrated)
    assert migrated_checks == _check_constraints(bootstrapped)
    assert _ADDED_CHECKS.items() <= migrated_checks.items()


def test_migrated_scan_jobs_refuse_empty_upload_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database_path = tmp_path / "migrated.db"
    command.upgrade(_config(database_path, monkeypatch), "head")
    artifact_id = _publish_artifact(database_path)

    with sqlite3.connect(database_path) as connection:
        with pytest.raises(sqlite3.IntegrityError, match="upload_key_set"):
            _insert_job(connection, artifact_id, storage_key="")
        _insert_job(connection, artifact_id, storage_key="k")


def test_migrated_scan_jobs_refuse_long_analysis_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database_path = tmp_path / "migrated.db"
    command.upgrade(_config(database_path, monkeypatch), "head")
    artifact_id = _publish_artifact(database_path)

    with sqlite3.connect(database_path) as connection:
        _insert_job(connection, artifact_id)
        with pytest.raises(
            sqlite3.IntegrityError, match="provider_analysis_id_bounded"
        ):
            _submit(connection, "x" * 513)
        _submit(connection, "x" * 512)
        (stored,) = connection.execute(
            "SELECT provider_analysis_id FROM scan_jobs WHERE id = 'job-1'"
        ).fetchone()
    assert stored == "x" * 512


@pytest.mark.parametrize(
    ("storage_key", "analysis_id", "constraint"),
    [
        ("", None, "upload_key_set"),
        ("k", "x" * 513, "provider_analysis_id_bounded"),
    ],
    ids=["empty-upload-key", "long-analysis-id"],
)
def test_scan_jobs_check_migration_refuses_a_breaking_row(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    storage_key: str,
    analysis_id: str | None,
    constraint: str,
) -> None:
    database_path = tmp_path / "migrated.db"
    config = _config(database_path, monkeypatch)
    command.upgrade(config, _PRIOR_REVISION)
    artifact_id = _publish_artifact(database_path)
    with sqlite3.connect(database_path) as connection:
        _insert_job(connection, artifact_id, storage_key=storage_key)
        if analysis_id is not None:
            _submit(connection, analysis_id)
    schema = _scan_jobs_schema(database_path)

    with pytest.raises(RuntimeError, match=f"{constraint}: job-1"):
        command.upgrade(config, "head")

    assert _revision(database_path) == _PRIOR_REVISION
    assert _scan_jobs_schema(database_path) == schema
    assert not _ADDED_CHECKS.keys() & _check_constraints(database_path).keys()
    with sqlite3.connect(database_path) as connection:
        row = connection.execute(
            "SELECT author_upload_storage_key, provider_analysis_id FROM scan_jobs"
        ).fetchall()
    assert row == [(storage_key, analysis_id)]


def test_scan_jobs_triggers_and_indexes_survive_the_rebuild(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database_path = tmp_path / "migrated.db"
    config = _config(database_path, monkeypatch)
    command.upgrade(config, _PRIOR_REVISION)
    artifact_id = _publish_artifact(database_path)
    with sqlite3.connect(database_path) as connection:
        _insert_job(connection, artifact_id)
    before = _scan_jobs_schema(database_path)
    assert {name for kind, name, _sql in before if kind == "trigger"} == {
        "scan_jobs_reject_delete",
        "scan_jobs_reject_terminal_rewrite",
        "scan_jobs_validate_initial_state",
        "scan_jobs_validate_state_evidence",
        "scan_jobs_validate_state_transition",
        "skill_transition_audit_require_scan_evidence",
        "skill_versions_require_scan_job",
    }
    assert {"ix_scan_jobs_due", "ix_scan_jobs_lease"} <= {
        name for kind, name, _sql in before if kind == "index"
    }

    command.upgrade(config, _REVISION)

    assert _revision(database_path) == _REVISION
    assert _scan_jobs_schema(database_path) == before
    with sqlite3.connect(database_path) as connection:
        with pytest.raises(sqlite3.IntegrityError, match="durable"):
            connection.execute("DELETE FROM scan_jobs")
        with pytest.raises(sqlite3.IntegrityError, match="initial scan job state"):
            connection.execute(
                "INSERT INTO scan_jobs (id, artifact_id, provider, state,"
                " correlation_id, idempotency_key, author_upload_digest,"
                " author_upload_storage_key) VALUES ('job-2', ?, 'virustotal',"
                " 'submitted', 'c', 'i', ?, 'k')",
                (artifact_id, _DIGEST),
            )
        assert connection.execute("SELECT id FROM scan_jobs").fetchall() == [("job-1",)]

    command.downgrade(config, _PRIOR_REVISION)

    assert _revision(database_path) == _PRIOR_REVISION
    assert _scan_jobs_schema(database_path) == before
    assert not _ADDED_CHECKS.keys() & _check_constraints(database_path).keys()
