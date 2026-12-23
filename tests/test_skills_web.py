# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""HTTP-level tests for the publish router."""

from __future__ import annotations

import asyncio
import base64
import gzip
import hashlib
import io
import json
import re
import tarfile
from collections.abc import Coroutine
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, TypeVar, cast

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import FastAPI
from fastapi.testclient import TestClient

import hub.core.validation as validation
from hub.core.read_limit import ReadLimiter
from hub.db.repository import HubRepository
from hub.db.scans import ScanRepository
from hub.db.session import Database
from hub.integrations.scan import ScanResult
from hub.security.author_identity import AuthorIdentityService
from hub.security.hub_keys import HubSigningKeys
from hub.security.signing import (
    digest_statement_signing_input,
    parse_detached_metadata_json,
    verify_artifact_signature,
)
from hub.storage.objects import ContentAddressedStorage
from hub.storage.tarball import TarballLimits
from hub.web import public_api
from hub.web.main import create_app
from hub.web.skills import create_skill_router

_T = TypeVar("_T")

VECTOR_PATH = Path(__file__).parent / "fixtures" / "skill_signing_vectors_v1.json"
VECTORS = cast(dict[str, object], json.loads(VECTOR_PATH.read_text(encoding="utf-8")))
PUBLIC_KEY_B64 = cast(str, VECTORS["public_key_b64"])
PRIVATE_SEED_B64 = cast(str, VECTORS["private_seed_b64"])

_ADMIN_API_KEY = "a" * 32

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

_TIER_C_MANIFEST_YAML = b"""\
name: guarded-energy
version: 1.0.0
author: test-author
triggers:
  - name: thermal
    condition: "temp > 80"
    action_tier: C
    safe_default_action: alert_operator
actions:
  available:
    - name: alert_operator
      tier: A
  defaults:
    thermal:
      - alert_operator
"""


def _run(awaitable: Coroutine[Any, Any, _T]) -> _T:
    return asyncio.run(awaitable)


def _tarball(manifest_yaml: bytes = _MANIFEST_YAML) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as archive:
        member = tarfile.TarInfo("skill.yaml")
        member.type = tarfile.REGTYPE
        member.mode = 0o644
        member.size = len(manifest_yaml)
        archive.addfile(member, io.BytesIO(manifest_yaml))
    return gzip.compress(raw.getvalue(), compresslevel=9, mtime=0)


def _signing_keys() -> HubSigningKeys:
    return HubSigningKeys.from_base64_seeds(
        manifest_seed_b64=PRIVATE_SEED_B64,
        artifact_seed_b64=PRIVATE_SEED_B64,
    )


class _CleanScanner:
    def scan(self, _payload: bytes) -> ScanResult:
        return ScanResult(status="clean", detail="scanner clean")


class _MustNotScanInline:
    def scan(self, _payload: bytes) -> ScanResult:
        pytest.fail("publish request waited for inline malware scanning")


class _Fixture:
    def __init__(self, tmp_path: Path) -> None:
        self.database = Database(f"sqlite:///{tmp_path / 'hub.db'}")
        _run(self.database.bootstrap_schema())
        self.repository = HubRepository(self.database)
        self.identity_service = AuthorIdentityService(
            self.database, token_ttl_seconds=300
        )
        registration = _run(
            self.identity_service.register(
                external_subject="github:123",
                display_handle="test-author",
                public_key_b64=PUBLIC_KEY_B64,
                authenticated_actor_id="test-bootstrap",
                correlation_id="test-bootstrap",
                idempotency_key="test-bootstrap",
            )
        )
        self.bearer_token = registration.credential.bearer_token
        self.storage = ContentAddressedStorage(tmp_path / "artifact-store")
        self.upload = _tarball()
        self.metadata_json = json.dumps(_signing_keys().sign_artifact(self.upload))

    def app(self, *, read_limiter: ReadLimiter | None = None) -> Any:
        return create_app(
            author_identity_service=self.identity_service,
            admin_api_key=_ADMIN_API_KEY,
            skill_repository=self.repository,
            artifact_storage=self.storage,
            hub_signing_keys=_signing_keys(),
            scanner=_CleanScanner(),
            read_limiter=read_limiter,
        )

    def headers(self, *, idempotency_key: str = "publish-1") -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self.bearer_token}",
            "X-Author-Artifact-Metadata": self.metadata_json,
            "Idempotency-Key": idempotency_key,
            "X-Correlation-ID": "correlation-1",
        }

    @staticmethod
    def admin_headers(*, idempotency_key: str = "review-1") -> dict[str, str]:
        return {
            "Authorization": f"Bearer {_ADMIN_API_KEY}",
            "Idempotency-Key": idempotency_key,
            "X-Correlation-ID": "review-correlation-1",
        }


@pytest.fixture()
def fixture(tmp_path: Path) -> Any:
    harness = _Fixture(tmp_path)
    yield harness
    _run(harness.database.dispose())


def test_publish_happy_path_returns_201_without_signature_values(
    fixture: Any,
) -> None:
    client = TestClient(fixture.app())
    response = client.post(
        "/api/skills", content=fixture.upload, headers=fixture.headers()
    )

    assert response.status_code == 201
    payload = response.json()
    assert payload["name"] == "energy"
    assert payload["status"] == "listed"
    assert payload["artifact_digest"].startswith("sha256:")
    assert payload["manifest_digest"].startswith("sha256:")
    assert "signature" not in payload


def test_async_publish_returns_202_with_durable_nonpublic_scan_job(
    fixture: Any,
) -> None:
    scans = ScanRepository(fixture.database)
    app = create_app(
        author_identity_service=fixture.identity_service,
        admin_api_key=_ADMIN_API_KEY,
        skill_repository=fixture.repository,
        artifact_storage=fixture.storage,
        hub_signing_keys=_signing_keys(),
        scanner=_MustNotScanInline(),
        scan_repository=scans,
    )
    client = TestClient(app)

    response = client.post(
        "/api/skills", content=fixture.upload, headers=fixture.headers()
    )

    assert response.status_code == 202
    payload = response.json()
    assert payload["status"] == "pending_review"
    assert payload["scanner_state"] == "pending_submission"
    assert payload["scan_status_url"] == (f"/api/skills/scans/{payload['scan_job_id']}")
    assert client.get("/api/skills").json() == {
        "next_cursor": None,
        "skills": [],
        "v": 1,
    }
    replay = client.post(
        "/api/skills", content=fixture.upload, headers=fixture.headers()
    )
    assert replay.status_code == 409

    status_response = client.get(
        payload["scan_status_url"],
        headers={"Authorization": f"Bearer {fixture.bearer_token}"},
    )
    assert status_response.status_code == 200
    assert status_response.json()["state"] == "pending_submission"
    assert "analysis" not in status_response.text
    assert _ADMIN_API_KEY not in status_response.text

    metrics_response = client.get(
        "/api/admin/skills/scan-metrics",
        headers={"Authorization": f"Bearer {_ADMIN_API_KEY}"},
    )
    assert metrics_response.status_code == 200
    assert metrics_response.json()["queue_depth"] == 1
    assert metrics_response.json()["worker"]["exhausted"] == 0
    assert metrics_response.headers["cache-control"] == "no-store"
    assert (
        "202"
        in client.get("/openapi.json").json()["paths"]["/api/skills"]["post"][
            "responses"
        ]
    )


def test_publish_requires_author_bearer(fixture: Any) -> None:
    client = TestClient(fixture.app())
    headers = fixture.headers()
    del headers["Authorization"]
    response = client.post("/api/skills", content=fixture.upload, headers=headers)
    assert response.status_code == 401

    response = client.post(
        "/api/skills",
        content=fixture.upload,
        headers={**fixture.headers(), "Authorization": "Bearer wrong"},
    )
    assert response.status_code == 401


@pytest.mark.parametrize(
    "missing_header",
    ["X-Author-Artifact-Metadata", "Idempotency-Key", "X-Correlation-ID"],
)
def test_publish_requires_contract_headers(fixture: Any, missing_header: str) -> None:
    client = TestClient(fixture.app())
    headers = fixture.headers()
    del headers[missing_header]
    response = client.post("/api/skills", content=fixture.upload, headers=headers)
    assert response.status_code == 400


def test_publish_rejects_malformed_metadata_header(fixture: Any) -> None:
    client = TestClient(fixture.app())
    response = client.post(
        "/api/skills",
        content=fixture.upload,
        headers={
            **fixture.headers(),
            "X-Author-Artifact-Metadata": "not json",
        },
    )
    assert response.status_code == 422


def test_publish_accepts_metadata_header_larger_than_general_header_limit(
    fixture: Any,
) -> None:
    client = TestClient(fixture.app())
    headers = fixture.headers()
    headers["X-Author-Artifact-Metadata"] += " " * 300
    response = client.post("/api/skills", content=fixture.upload, headers=headers)
    assert response.status_code == 201


def test_publish_rejects_oversized_metadata_header(fixture: Any) -> None:
    client = TestClient(fixture.app())
    headers = fixture.headers()
    headers["X-Author-Artifact-Metadata"] += " " * 4097
    response = client.post("/api/skills", content=fixture.upload, headers=headers)
    assert response.status_code == 422


@pytest.mark.parametrize("header", ["Idempotency-Key", "X-Correlation-ID"])
def test_publish_rejects_oversized_request_headers(fixture: Any, header: str) -> None:
    client = TestClient(fixture.app())
    headers = fixture.headers()
    headers[header] = "x" * 256
    response = client.post("/api/skills", content=fixture.upload, headers=headers)
    assert response.status_code == 400


def test_publish_rejects_tampered_upload(fixture: Any) -> None:
    client = TestClient(fixture.app())
    response = client.post(
        "/api/skills",
        content=fixture.upload + b"!",
        headers=fixture.headers(),
    )
    assert response.status_code == 422


def test_publish_replay_returns_409(fixture: Any) -> None:
    client = TestClient(fixture.app())
    first = client.post(
        "/api/skills", content=fixture.upload, headers=fixture.headers()
    )
    assert first.status_code == 201
    replay = client.post(
        "/api/skills", content=fixture.upload, headers=fixture.headers()
    )
    assert replay.status_code == 409


def _publish_manifest(
    client: TestClient,
    fixture: Any,
    manifest_yaml: bytes,
    *,
    idempotency_key: str,
) -> None:
    upload = _tarball(manifest_yaml)
    headers = fixture.headers(idempotency_key=idempotency_key)
    headers["X-Author-Artifact-Metadata"] = json.dumps(
        _signing_keys().sign_artifact(upload)
    )
    response = client.post("/api/skills", content=upload, headers=headers)
    assert response.status_code == 201


def test_public_list_and_detail_exclude_pending_review_skills(fixture: Any) -> None:
    client = TestClient(fixture.app())
    _publish_manifest(client, fixture, _MANIFEST_YAML, idempotency_key="listed")
    _publish_manifest(
        client,
        fixture,
        _TIER_C_MANIFEST_YAML,
        idempotency_key="pending-review",
    )

    listing = client.get("/api/skills")
    assert listing.status_code == 200
    assert listing.json() == {
        "next_cursor": None,
        "skills": [{"name": "energy"}],
        "v": 1,
    }

    detail = client.get("/api/skills/energy")
    assert detail.status_code == 200
    assert detail.json() == {
        "name": "energy",
        "next_cursor": None,
        "v": 1,
        "versions": ["1.0.0"],
    }

    assert client.get("/api/skills/guarded-energy").status_code == 404


def test_admin_review_queue_approval_and_unlisting_are_audited(fixture: Any) -> None:
    client = TestClient(fixture.app())
    _publish_manifest(
        client, fixture, _TIER_C_MANIFEST_YAML, idempotency_key="pending-review"
    )

    queue = client.get("/api/admin/skills", headers=fixture.admin_headers())
    assert queue.status_code == 200
    assert queue.headers["cache-control"] == "no-store"
    reviews = queue.json()["skills"]
    assert len(reviews) == 1
    assert reviews[0]["name"] == "guarded-energy"
    assert reviews[0]["version"] == "1.0.0"
    assert reviews[0]["author"] == "test-author"
    assert reviews[0]["declares_tier_cd"] is True
    assert reviews[0]["scanner_verdict"] == "clean"
    assert reviews[0]["scanner_detail"] == "scanner clean"
    assert reviews[0]["published_at"]

    approved = client.post(
        "/api/admin/skills/guarded-energy/1.0.0/approve",
        json={"reason": "review completed"},
        headers=fixture.admin_headers(idempotency_key="approve-1"),
    )
    assert approved.status_code == 200
    assert approved.json()["status"] == "listed"
    assert client.get("/api/skills/guarded-energy").status_code == 200

    unlisted = client.post(
        "/api/admin/skills/guarded-energy/1.0.0/unlist",
        json={"reason": "withdrawn after review"},
        headers=fixture.admin_headers(idempotency_key="unlist-1"),
    )
    assert unlisted.status_code == 200
    assert unlisted.json()["status"] == "unlisted"
    assert client.get("/api/skills/guarded-energy").status_code == 404

    history = _run(
        fixture.repository.get_transition_history(
            name="guarded-energy", version="1.0.0"
        )
    )
    assert [(entry.prior_status, entry.new_status) for entry in history] == [
        (None, "pending_review"),
        ("pending_review", "listed"),
        ("listed", "unlisted"),
    ]
    assert [entry.actor_id for entry in history[1:]] == [
        "bootstrap-admin",
        "bootstrap-admin",
    ]


def test_admin_review_rejects_author_access_and_invalid_or_replayed_transitions(
    fixture: Any,
) -> None:
    client = TestClient(fixture.app())
    _publish_manifest(
        client, fixture, _TIER_C_MANIFEST_YAML, idempotency_key="pending-review"
    )
    path = "/api/admin/skills/guarded-energy/1.0.0/reject"

    assert client.get("/api/admin/skills", headers=fixture.headers()).status_code == 401
    assert (
        client.post(
            path,
            json={"reason": "policy violation"},
            headers=fixture.headers(idempotency_key="author-review"),
        ).status_code
        == 401
    )
    assert (
        client.post(
            path,
            json={"reason": "   "},
            headers=fixture.admin_headers(idempotency_key="empty-reason"),
        ).status_code
        == 422
    )

    rejected = client.post(
        path,
        json={"reason": "policy violation"},
        headers=fixture.admin_headers(idempotency_key="reject-1"),
    )
    assert rejected.status_code == 200
    assert rejected.json()["status"] == "rejected"
    replay = client.post(
        path,
        json={"reason": "policy violation"},
        headers=fixture.admin_headers(idempotency_key="reject-1"),
    )
    assert replay.status_code == 409

    history = _run(
        fixture.repository.get_transition_history(
            name="guarded-energy", version="1.0.0"
        )
    )
    assert len(history) == 2


def test_concurrent_admin_transitions_allow_exactly_one_terminal_state(
    fixture: Any,
) -> None:
    client = TestClient(fixture.app())
    _publish_manifest(
        client, fixture, _TIER_C_MANIFEST_YAML, idempotency_key="pending-review"
    )
    app = fixture.app()

    def transition(action: str) -> int:
        with TestClient(app) as concurrent_client:
            response = concurrent_client.post(
                f"/api/admin/skills/guarded-energy/1.0.0/{action}",
                json={"reason": f"{action} decision"},
                headers=fixture.admin_headers(idempotency_key=f"{action}-1"),
            )
        return int(response.status_code)

    with ThreadPoolExecutor(max_workers=2) as pool:
        status_codes = list(pool.map(transition, ("approve", "reject")))

    assert sorted(status_codes) == [200, 409]
    history = _run(
        fixture.repository.get_transition_history(
            name="guarded-energy", version="1.0.0"
        )
    )
    assert len(history) == 2
    assert history[-1].new_status in {"listed", "rejected"}


def test_admin_transition_trims_and_bounds_audit_reason(fixture: Any) -> None:
    client = TestClient(fixture.app())
    _publish_manifest(
        client, fixture, _TIER_C_MANIFEST_YAML, idempotency_key="pending-review"
    )
    path = "/api/admin/skills/guarded-energy/1.0.0/approve"
    accepted_reason = "a" * 1024

    accepted = client.post(
        path,
        json={"reason": f"  {accepted_reason}  "},
        headers=fixture.admin_headers(idempotency_key="max-reason"),
    )
    assert accepted.status_code == 200
    history = _run(
        fixture.repository.get_transition_history(
            name="guarded-energy", version="1.0.0"
        )
    )
    assert history[-1].reason == accepted_reason


def test_admin_transition_rejects_oversized_audit_reason(fixture: Any) -> None:
    client = TestClient(fixture.app())
    _publish_manifest(
        client, fixture, _TIER_C_MANIFEST_YAML, idempotency_key="pending-review"
    )

    rejected = client.post(
        "/api/admin/skills/guarded-energy/1.0.0/approve",
        json={"reason": "a" * 1025},
        headers=fixture.admin_headers(idempotency_key="oversized-reason"),
    )
    assert rejected.status_code == 422
    skill = _run(fixture.repository.get_skill(name="guarded-energy", version="1.0.0"))
    assert skill.status == "pending_review"


def test_download_returns_exact_listed_artifact_and_increments_once(
    fixture: Any,
) -> None:
    client = TestClient(fixture.app())
    _publish_manifest(client, fixture, _MANIFEST_YAML, idempotency_key="download")
    listed = _run(fixture.repository.get_listed_skill(name="energy", version="1.0.0"))

    response = client.get("/api/skills/energy/download?version=1.0.0")
    assert response.status_code == 200
    assert response.content == fixture.storage.read(listed.artifact_digest)
    assert response.headers["content-type"] == "application/octet-stream"
    assert response.headers["content-disposition"] == 'attachment; filename="energy"'
    assert response.headers["x-content-type-options"] == "nosniff"
    assert "content-encoding" not in response.headers
    raw_metadata = base64.b64decode(
        response.headers["x-hub-artifact-metadata"], validate=True
    )
    assert (
        base64.b64encode(raw_metadata).decode()
        == (response.headers["x-hub-artifact-metadata"])
    )
    metadata = parse_detached_metadata_json(raw_metadata.decode("utf-8"))
    verify_artifact_signature(
        response.content,
        metadata,
        _signing_keys().public_trust_anchors.artifact_public_key_b64,
    )
    stored = _run(fixture.repository.get_skill(name="energy", version="1.0.0"))
    assert stored.downloads == 1


def test_concurrent_public_downloads_return_artifact_and_count_every_response(
    fixture: Any,
) -> None:
    _publish_manifest(
        TestClient(fixture.app()), fixture, _MANIFEST_YAML, idempotency_key="parallel"
    )
    expected = _run(fixture.repository.get_listed_skill(name="energy", version="1.0.0"))
    app = fixture.app()

    def download() -> tuple[int, bytes, str]:
        with TestClient(app) as client:
            response = client.get("/api/skills/energy/download?version=1.0.0")
        return (
            response.status_code,
            response.content,
            response.headers["x-hub-artifact-metadata"],
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        responses = list(pool.map(lambda _index: download(), range(8)))

    trust_anchor = _signing_keys().public_trust_anchors.artifact_public_key_b64
    for status_code, artifact_bytes, raw_metadata in responses:
        assert status_code == 200
        assert artifact_bytes == fixture.storage.read(expected.artifact_digest)
        verify_artifact_signature(
            artifact_bytes,
            parse_detached_metadata_json(base64.b64decode(raw_metadata).decode()),
            trust_anchor,
        )
    stored = _run(fixture.repository.get_skill(name="energy", version="1.0.0"))
    assert stored.downloads == len(responses)


def test_download_hides_missing_or_nonpublic_versions(fixture: Any) -> None:
    client = TestClient(fixture.app())
    _publish_manifest(client, fixture, _TIER_C_MANIFEST_YAML, idempotency_key="pending")

    assert client.get("/api/skills/missing/download?version=1.0.0").status_code == 404
    guarded_download = client.get("/api/skills/guarded-energy/download?version=1.0.0")
    assert guarded_download.status_code == 404
    assert client.get("/api/skills/guarded-energy/download").status_code == 400


def test_download_does_not_increment_when_artifact_is_unavailable(fixture: Any) -> None:
    client = TestClient(fixture.app())
    _publish_manifest(client, fixture, _MANIFEST_YAML, idempotency_key="unavailable")
    listed = _run(fixture.repository.get_listed_skill(name="energy", version="1.0.0"))
    artifact_path = fixture.storage.objects_dir / listed.artifact_digest.removeprefix(
        "sha256:"
    )
    artifact_path.unlink()

    response = client.get("/api/skills/energy/download?version=1.0.0")
    assert response.status_code == 503
    stored = _run(fixture.repository.get_skill(name="energy", version="1.0.0"))
    assert stored.downloads == 0


def test_oversized_upload_is_rejected_at_ingress(tmp_path: Path) -> None:
    harness = _Fixture(tmp_path)
    try:
        app = FastAPI()
        app.include_router(
            create_skill_router(
                harness.identity_service,
                repository=harness.repository,
                storage=harness.storage,
                signing_keys=_signing_keys(),
                scanner=_CleanScanner(),
                tarball_limits=TarballLimits(max_archive_bytes=2048),
                read_limiter=ReadLimiter(
                    reads_per_window=1, window_seconds=60, max_clients=1
                ),
            )
        )
        client = TestClient(app)
        response = client.post(
            "/api/skills",
            content=b"\x00" * 4096,
            headers=harness.headers(),
        )
        assert response.status_code == 413
    finally:
        _run(harness.database.dispose())


# --- skills-hub-api/v1 reads -------------------------------------------------


def _manifest(name: str, version: str, *, tier: str = "A") -> bytes:
    # A JSON string is a YAML double-quoted scalar: it carries any name.
    return f"""\
name: {json.dumps(name)}
version: {version}
author: test-author
triggers:
  - name: threshold
    condition: "value > 1"
    action_tier: {tier}
    safe_default_action: alert_operator
actions:
  available:
    - name: alert_operator
      tier: A
  defaults:
    threshold:
      - alert_operator
""".encode()


def _publish(
    client: TestClient, fixture: Any, name: str, version: str, **kw: str
) -> None:
    upload = _tarball(_manifest(name, version, **kw))
    headers = fixture.headers(
        idempotency_key="publish-"
        + hashlib.sha256(f"{name}@{version}".encode()).hexdigest()
    )
    headers["X-Author-Artifact-Metadata"] = json.dumps(
        _signing_keys().sign_artifact(upload)
    )
    response = client.post("/api/skills", content=upload, headers=headers)
    assert response.status_code == 201, response.text


def _transition(
    client: TestClient, fixture: Any, name: str, version: str, action: str
) -> None:
    response = client.post(
        f"/api/admin/skills/{name}/{version}/{action}",
        json={"reason": f"{action} for the test"},
        headers=fixture.admin_headers(idempotency_key=f"{action}-{name}-{version}"),
    )
    assert response.status_code == 200, response.text


def _walk(client: TestClient, path: str, member: str, limit: int) -> list[object]:
    items: list[object] = []
    cursor: str | None = None
    while True:
        query = f"?limit={limit}" + (f"&cursor={cursor}" if cursor else "")
        response = client.get(path + query)
        assert response.status_code == 200, response.text
        page = response.json()
        assert len(page[member]) <= limit
        items.extend(page[member])
        cursor = page["next_cursor"]
        if cursor is None:
            return items


def test_v1_bodies_are_canonical_json(fixture: Any) -> None:
    client = TestClient(fixture.app())
    _publish(client, fixture, "energy", "1.0.0")

    for path in ("/api/skills", "/api/skills/energy", "/api/skills/missing"):
        response = client.get(path)
        assert response.headers["content-type"] == "application/json"
        assert (
            response.content
            == json.dumps(
                response.json(),
                ensure_ascii=False,
                separators=(",", ":"),
                sort_keys=True,
            ).encode()
        )
    assert client.get("/api/skills/missing").content == b'{"error":"not_found","v":1}'


def test_list_pages_listed_names_in_byte_order(fixture: Any) -> None:
    client = TestClient(fixture.app())
    for name in ("beta", "Alpha", "alpha", "gamma", "delta"):
        _publish(client, fixture, name, "1.0.0")
    _publish(client, fixture, "beta", "2.0.0")
    _publish(client, fixture, "pending", "1.0.0", tier="C")

    expected = [{"name": n} for n in ("Alpha", "alpha", "beta", "delta", "gamma")]
    for limit in (1, 2, 3, 5, 100):
        assert _walk(client, "/api/skills", "skills", limit) == expected
    first = client.get("/api/skills?limit=2").json()
    assert first["skills"] == expected[:2]
    assert first["next_cursor"] is not None


def test_detail_pages_versions_in_listing_order(fixture: Any) -> None:
    client = TestClient(fixture.app())
    _publish(client, fixture, "energy", "2.0.0")
    _publish(client, fixture, "energy", "3.0.0", tier="C")  # held in review
    _publish(client, fixture, "energy", "1.0.0")
    _publish(client, fixture, "energy", "1.5.0")
    _transition(client, fixture, "energy", "3.0.0", "approve")  # listed last
    _publish(client, fixture, "energy", "4.0.0", tier="C")  # never listed
    _transition(client, fixture, "energy", "1.0.0", "unlist")

    expected = ["2.0.0", "1.5.0", "3.0.0"]
    for limit in (1, 2, 3, 100):
        assert _walk(client, "/api/skills/energy", "versions", limit) == expected
    detail = client.get("/api/skills/energy").json()
    assert detail == {
        "name": "energy",
        "next_cursor": None,
        "v": 1,
        "versions": expected,
    }


def test_cursor_is_bound_to_its_path_and_its_position(fixture: Any) -> None:
    client = TestClient(fixture.app())
    for name in ("alpha", "beta", "gamma"):
        _publish(client, fixture, name, "1.0.0")
        _publish(client, fixture, name, "2.0.0")
    list_cursor = client.get("/api/skills?limit=1").json()["next_cursor"]
    detail_cursor = client.get("/api/skills/alpha?limit=1").json()["next_cursor"]

    refused = [
        f"/api/skills/alpha?cursor={list_cursor}",
        f"/api/skills?cursor={detail_cursor}",
        f"/api/skills/beta?cursor={detail_cursor}",
        "/api/skills?cursor=AAAA",
        "/api/skills?cursor=bDpub25l",  # "l:none", a name never listed
        "/api/skills?cursor=bDphbHBoYR",  # "l:alpha" with non-zero padding bits
        "/api/skills/alpha?cursor=ZDow",  # "d:0"
    ]
    for target in refused:
        response = client.get(target)
        assert (response.status_code, response.json()) == (
            400,
            {"error": "bad_cursor", "v": 1},
        ), target
    assert client.get(f"/api/skills?cursor={list_cursor}").status_code == 200

    _transition(client, fixture, "alpha", "1.0.0", "unlist")
    _transition(client, fixture, "alpha", "2.0.0", "unlist")
    # The position the cursor follows is no longer listed: it is not honoured.
    assert client.get(f"/api/skills?cursor={list_cursor}").json()["error"] == (
        "bad_cursor"
    )


def test_download_v1_headers_and_body(fixture: Any) -> None:
    client = TestClient(fixture.app())
    _publish(client, fixture, "energy", "1.0.0")
    listed = _run(fixture.repository.get_listed_skill(name="energy", version="1.0.0"))

    response = client.get("/api/skills/energy/download?version=1.0.0")
    assert response.status_code == 200
    assert response.content == fixture.storage.read(listed.artifact_digest)
    metadata = base64.b64decode(response.headers["x-hub-artifact-metadata"])
    assert json.loads(metadata)["artifact_sha256"] == listed.artifact_digest
    assert len(response.headers["x-hub-artifact-metadata"]) <= 6236


@pytest.mark.parametrize(
    "target",
    [
        "/api/skills/",
        "/api/skills//download?version=1.0.0",
        "/api/skills/en%65rgy",
        "/api/skills/en%2Fergy/download?version=1.0.0",
        "/api/skills/scans%2F" + "0" * 32,
        "/api/skills/scans%2f" + "0" * 32,
        "/api/skills/.energy",
        "/api/skills/-energy",
        "/api/skills/energy%20",
        f"/api/skills/{'a' * 65}",
        "/api/skills/ener gy",
        "/api/skills?limit=0",
        "/api/skills?limit=101",
        "/api/skills?limit=050",
        "/api/skills?limit=",
        "/api/skills?limit=1&limit=2",
        "/api/skills?other=1",
        "/api/skills?limit",
        "/api/skills?limit=1&",
        "/api/skills?cursor=" + "a" * 257,
        "/api/skills?cursor=a.b",
        "/api/skills/energy?version=1.0.0",
        "/api/skills/energy/download",
        "/api/skills/energy/download?version=",
        "/api/skills/energy/download?version=1.0.0&version=1.0.0",
        "/api/skills/energy/download?version=1.0.0&limit=1",
        "/api/skills/energy/download?version=1+0",
        "/api/skills/energy/download?version=1%2e0",
        "/api/skills/energy/download?version=1%2E0",
        "/api/skills?limit=%31",
        "/api/skills/energy/download?version=1%2b0%2B",
        "/api/skills/energy/download?version=1%2",
        "/api/skills/energy/download?version=%20%20",
        "/api/skills/energy/download?version=%FF",
        "/api/skills/energy/download?version=1%00",
        "/api/skills/energy/download?version=1%E2%80%8B",
        "/api/skills/energy/download?version=" + "1" * 33,
    ],
)
def test_request_form_refusals(fixture: Any, target: str) -> None:
    client = TestClient(fixture.app())
    _publish(client, fixture, "energy", "1.0.0")

    response = client.get(target)
    assert (response.status_code, response.content) == (
        400,
        b'{"error":"bad_request","v":1}',
    ), target


def test_request_forms_admitted_at_their_bounds(fixture: Any) -> None:
    client = TestClient(fixture.app())
    name = "A" + "b" * 63
    version = "\U0001f600" * 32
    _publish(client, fixture, name, version)
    _publish(client, fixture, "e.n_e-rgy9", "1.0.0")

    encoded = "%F0%9F%98%80" * 32
    assert (
        client.get(f"/api/skills/{name}/download?version={encoded}").status_code == 200
    )
    assert client.get(f"/api/skills/{name}?limit=100").json()["versions"] == [version]
    assert client.get("/api/skills/e.n_e-rgy9?limit=1").status_code == 200
    assert (
        client.get("/api/skills/e.n_e-rgy9/download?version=1.0.0").status_code == 200
    )


def test_refusal_precedence(fixture: Any) -> None:
    client = TestClient(fixture.app())
    _publish(client, fixture, "energy", "1.0.0")

    cases = {
        # The name's form before the query's, the query's before any state.
        "/api/skills/bad!/download": "bad_request",
        "/api/skills/missing/download": "bad_request",
        "/api/skills/missing?limit=0": "bad_request",
        # A name that is not listed before any cursor.
        "/api/skills/missing?cursor=AAAA": "not_found",
        "/api/skills/energy?cursor=AAAA": "bad_cursor",
    }
    for target, error in cases.items():
        assert client.get(target).json() == {"error": error, "v": 1}, target


def test_identical_answers_per_group(fixture: Any) -> None:
    client = TestClient(fixture.app())
    _publish(client, fixture, "energy", "1.0.0")
    _publish(client, fixture, "energy", "2.0.0")
    _publish(client, fixture, "energy", "3.0.0", tier="C")
    _transition(client, fixture, "energy", "2.0.0", "unlist")
    _publish(client, fixture, "held", "1.0.0", tier="C")
    _publish(client, fixture, "gone", "1.0.0")
    _transition(client, fixture, "gone", "1.0.0", "unlist")
    _publish(client, fixture, "rej", "1.0.0", tier="C")
    _transition(client, fixture, "rej", "1.0.0", "reject")
    _publish(client, fixture, "energy", "5.0.0", tier="C")
    _transition(client, fixture, "energy", "5.0.0", "reject")

    def answer(target: str) -> tuple[int, bytes, list[tuple[str, str]]]:
        response = client.get(target)
        return response.status_code, response.content, sorted(response.headers.items())

    names = ("missing", "held", "gone", "rej")
    groups = [
        [f"/api/skills/{name}" for name in names],
        [f"/api/skills/{name}/download?version=1.0.0" for name in names],
        [
            f"/api/skills/energy/download?version={version}"
            for version in ("2.0.0", "3.0.0", "5.0.0", "9.0.0")
        ],
    ]
    for group in groups:
        answers = {target: answer(target) for target in group}
        assert len(set(map(repr, answers.values()))) == 1, answers
        status_code, content, _headers = next(iter(answers.values()))
        assert (status_code, content) == (404, b'{"error":"not_found","v":1}')


def test_unavailable_artifact_answers_the_refusal_body(fixture: Any) -> None:
    client = TestClient(fixture.app())
    _publish(client, fixture, "energy", "1.0.0")
    listed = _run(fixture.repository.get_listed_skill(name="energy", version="1.0.0"))
    (
        fixture.storage.objects_dir / listed.artifact_digest.removeprefix("sha256:")
    ).unlink()

    response = client.get("/api/skills/energy/download?version=1.0.0")
    assert (response.status_code, response.content) == (
        503,
        b'{"error":"unavailable","v":1}',
    )


def test_skill_named_scans_is_read_like_any_other(fixture: Any) -> None:
    client = TestClient(fixture.app())
    _publish(client, fixture, "scans", "1.0.0")

    assert client.get("/api/skills/scans").json()["versions"] == ["1.0.0"]
    download = client.get("/api/skills/scans/download?version=1.0.0")
    assert download.status_code == 200
    assert download.headers["content-disposition"] == 'attachment; filename="scans"'
    # The scan status route still answers a job id, behind author auth.
    assert client.get(f"/api/skills/scans/{'0' * 32}").status_code == 401


def test_name_and_version_are_matched_exactly(fixture: Any) -> None:
    client = TestClient(fixture.app())
    _publish(client, fixture, "energy", "1.0.0")

    for target in (
        "/api/skills/energy/download?version=%201.0.0",
        "/api/skills/energy/download?version=1.0.0%20",
        "/api/skills/Energy/download?version=1.0.0",
        "/api/skills/ENERGY",
    ):
        response = client.get(target)
        assert (response.status_code, response.content) == (
            404,
            b'{"error":"not_found","v":1}',
        ), target


_OUTSIDE_V1_NAMES = ("café", "a b", "a\x00 b", "x" * 70)
_OUTSIDE_V1_VERSIONS = ("1.0\u200b", "v" * 40)


def test_publication_refuses_names_and_versions_outside_v1_forms(
    fixture: Any,
) -> None:
    client = TestClient(fixture.app())
    for name, version in [(n, "1.0.0") for n in _OUTSIDE_V1_NAMES] + [
        ("zz", v) for v in _OUTSIDE_V1_VERSIONS
    ]:
        upload = _tarball(_manifest(name, version))
        headers = fixture.headers(idempotency_key=f"refused-{len(name)}-{len(version)}")
        headers["X-Author-Artifact-Metadata"] = json.dumps(
            _signing_keys().sign_artifact(upload)
        )
        response = client.post("/api/skills", content=upload, headers=headers)
        assert response.status_code == 422, (name, version, response.text)


def test_reads_show_only_names_and_versions_in_v1_forms(
    fixture: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Rows stored before publication bounded identity fields can hold names and
    # versions skills-hub-api/v1 cannot carry; no v1 read can fetch them, so the
    # list and the detail do not show them.
    client = TestClient(fixture.app())
    with monkeypatch.context() as earlier:
        earlier.setattr(
            validation,
            "_require_identity",
            lambda value, field, _: validation._require_string(
                value, field, identifier=True
            ),
        )
        earlier.setattr(validation, "_SKILL_NAME_RE", re.compile(r".*", re.DOTALL))
        for name in ("alpha", *_OUTSIDE_V1_NAMES, "beta", "a-b_c.d"):
            _publish(client, fixture, name, "1.0.0")
        for version in ("1.0.0", *_OUTSIDE_V1_VERSIONS, "2.0.0"):
            _publish(client, fixture, "zz", version)

    names = [{"name": n} for n in ("a-b_c.d", "alpha", "beta", "zz")]
    for limit in (1, 2, 3, 100):
        assert _walk(client, "/api/skills", "skills", limit) == names
    for limit in (1, 2, 3, 100):
        assert _walk(client, "/api/skills/zz", "versions", limit) == ["1.0.0", "2.0.0"]
    # A page whose every version is hidden still carries the walk on.
    page = client.get("/api/skills/zz?limit=1").json()
    page = client.get(f"/api/skills/zz?limit=1&cursor={page['next_cursor']}").json()
    assert page["versions"] == []
    assert page["next_cursor"] is not None


def test_scan_status_route_takes_only_an_unescaped_target(fixture: Any) -> None:
    client = TestClient(fixture.app())
    assert client.get(f"/api/skills/scans/{'0' * 32}").status_code == 401
    response = client.get("/api/skills/scans%2F" + "0" * 32)
    assert (response.status_code, response.content) == (
        400,
        b'{"error":"bad_request","v":1}',
    )


# --- the digest read ---------------------------------------------------------

#: signing/v3 vectors-v3.json (ori-specs 51fe1c9), skill_digest case
#: s1_accepted_ed25519_key_set_ed25519_set: the Hub artifact anchor's Ed25519
#: seed, the statement it signs and the suite signing input.
_V3_ANCHOR_SEED_HEX = "8d653f75a89ead3519fe0804ffca876f3da5b5a1c3a423f5895eab4ee9effe2b"
_V3_ANCHOR_PUBLIC_B64 = "E3wU12G7uKEqLcyTs8APa3fWXDLOIdJ51C0Pv+mc4Kc="
_V3_DIGEST_STATEMENT_JSON = (
    '{"artifact_sha256":"sha256:36ca43ed4ad5fcb3e2f57195585555ad3d05e'
    '9b62b1f72bde359ec38b7e90017","name":"generator-fuel-watch","sche'
    'ma":"ori.skill_digest_statement.v1","signatures":["ed25519:Ed+1c'
    "ejshIr7cOqDwQ2aTJgTTfesXKznjJNUh6lYXjewC9Y3+N9DwGTLNguaSQQdykk4d"
    'KjEDWbJUn+4rgGSBA=="],"version":"1.4.0"}'
)
_V3_DIGEST_SIGNING_INPUT_B64 = (
    "b3JpLnNpZ25hdHVyZV9zdWl0ZS52MQBlZDI1NTE5AG9yaS5za2lsbF9kaWdlc3Qu"
    "djMAeyJhcnRpZmFjdF9zaGEyNTYiOiJzaGEyNTY6MzZjYTQzZWQ0YWQ1ZmNiM2Uy"
    "ZjU3MTk1NTg1NTU1YWQzZDA1ZTliNjJiMWY3MmJkZTM1OWVjMzhiN2U5MDAxNyIs"
    "Im5hbWUiOiJnZW5lcmF0b3ItZnVlbC13YXRjaCIsInNjaGVtYSI6Im9yaS5za2ls"
    "bF9kaWdlc3Rfc3RhdGVtZW50LnYxIiwidmVyc2lvbiI6IjEuNC4wIn0="
)


def test_digest_statement_matches_the_signing_v3_vector() -> None:
    seed_b64 = base64.b64encode(bytes.fromhex(_V3_ANCHOR_SEED_HEX)).decode()
    keys = HubSigningKeys.from_base64_seeds(
        manifest_seed_b64=seed_b64, artifact_seed_b64=seed_b64
    )
    assert keys.public_trust_anchors.artifact_public_key_b64 == _V3_ANCHOR_PUBLIC_B64
    expected = json.loads(_V3_DIGEST_STATEMENT_JSON)

    statement = keys.sign_digest_statement(
        name=expected["name"],
        version=expected["version"],
        artifact_sha256=expected["artifact_sha256"],
    )

    assert public_api.body(statement) == _V3_DIGEST_STATEMENT_JSON.encode()
    assert digest_statement_signing_input(statement, suite="ed25519") == (
        base64.b64decode(_V3_DIGEST_SIGNING_INPUT_B64)
    )


def test_digest_read_statement_verifies(fixture: Any) -> None:
    client = TestClient(fixture.app())
    _publish(client, fixture, "energy", "1.0.0")

    response = client.get("/api/skills/energy/digest?version=1.0.0")
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/json"
    statement = response.json()
    assert response.content == public_api.body(statement)
    assert len(response.content) <= 8192
    assert set(statement) == {
        "artifact_sha256",
        "name",
        "schema",
        "signatures",
        "version",
    }
    assert (statement["name"], statement["version"]) == ("energy", "1.0.0")
    assert statement["schema"] == "ori.skill_digest_statement.v1"
    download = client.get("/api/skills/energy/download?version=1.0.0").content
    assert statement["artifact_sha256"] == (
        "sha256:" + hashlib.sha256(download).hexdigest()
    )
    [signature] = statement["signatures"]
    identifier, _, encoded = signature.partition(":")
    assert identifier == "ed25519"
    anchor = _signing_keys().public_trust_anchors.artifact_public_key_b64
    Ed25519PublicKey.from_public_bytes(base64.b64decode(anchor)).verify(
        base64.b64decode(encoded, validate=True),
        digest_statement_signing_input(statement, suite="ed25519"),
    )
    # The digest read counts no download.
    stored = _run(fixture.repository.get_skill(name="energy", version="1.0.0"))
    assert stored.downloads == 1


def test_digest_read_refusals_and_their_groups(fixture: Any) -> None:
    client = TestClient(fixture.app())
    _publish(client, fixture, "energy", "1.0.0")
    _publish(client, fixture, "energy", "2.0.0")
    _publish(client, fixture, "energy", "3.0.0", tier="C")  # held in review
    _publish(client, fixture, "energy", "4.0.0", tier="C")
    _transition(client, fixture, "energy", "4.0.0", "reject")
    _transition(client, fixture, "energy", "2.0.0", "unlist")
    _publish(client, fixture, "held", "1.0.0", tier="C")
    _publish(client, fixture, "gone", "1.0.0")
    _transition(client, fixture, "gone", "1.0.0", "unlist")

    def answer(target: str) -> tuple[int, bytes, list[tuple[str, str]]]:
        response = client.get(target)
        return response.status_code, response.content, sorted(response.headers.items())

    groups = {
        (404, b'{"error":"not_found","v":1}'): [
            f"/api/skills/{name}/digest?version=1.0.0"
            for name in ("missing", "held", "gone")
        ],
        (404, b'{"error":"version_unknown","v":1}'): [
            f"/api/skills/energy/digest?version={version}"
            for version in ("3.0.0", "4.0.0", "9.0.0", "%201.0.0")
        ],
        (410, b'{"error":"version_unlisted","v":1}'): [
            "/api/skills/energy/digest?version=2.0.0"
        ],
    }
    for (status_code, content), targets in groups.items():
        answers = {target: answer(target) for target in targets}
        assert len(set(map(repr, answers.values()))) == 1, answers
        assert next(iter(answers.values()))[:2] == (status_code, content)

    for target in (
        "/api/skills/energy/digest",
        "/api/skills/energy/digest?version=",
        "/api/skills/energy/digest?version=1.0.0&limit=1",
        "/api/skills/missing/digest",
    ):
        assert client.get(target).json() == {"error": "bad_request", "v": 1}, target


def test_public_reads_answer_429_past_a_clients_budget(fixture: Any) -> None:
    client = TestClient(
        fixture.app(
            read_limiter=ReadLimiter(
                reads_per_window=2, window_seconds=60, max_clients=10
            )
        )
    )
    assert client.get("/api/skills").status_code == 200
    # A refused read counts against the budget like any other.
    assert client.get("/api/skills/bad!").status_code == 400
    for path in ("/api/skills", "/api/skills/bad!", f"/api/skills/{'x' * 65}"):
        response = client.get(path)
        assert (response.status_code, response.content) == (
            429,
            b'{"error":"rate_limited","v":1}',
        ), path
        assert response.headers["Retry-After"].isdigit()
        assert 1 <= int(response.headers["Retry-After"]) <= 60
    # Only public reads are counted: publishing is not refused.
    _publish(client, fixture, "energy", "1.0.0")


def test_public_reads_answer_503_when_no_client_can_be_tracked(
    fixture: Any,
) -> None:
    app = fixture.app(
        read_limiter=ReadLimiter(reads_per_window=5, window_seconds=60, max_clients=1)
    )
    first = TestClient(app, client=("192.0.2.1", 50000))
    second = TestClient(app, client=("192.0.2.2", 50000))
    assert first.get("/api/skills").status_code == 200
    response = second.get("/api/skills")
    assert (response.status_code, response.content) == (
        503,
        b'{"error":"unavailable","v":1}',
    )
    assert response.headers["Retry-After"].isdigit()
    # The tracked client keeps its own budget.
    assert first.get("/api/skills").status_code == 200


def test_ipv6_peers_in_one_64_share_one_budget(fixture: Any) -> None:
    app = fixture.app(
        read_limiter=ReadLimiter(reads_per_window=1, window_seconds=60, max_clients=10)
    )

    def status_from(host: str) -> int:
        response = TestClient(app, client=(host, 1)).get("/api/skills")
        return int(response.status_code)

    assert status_from("2001:db8::1") == 200
    assert status_from("2001:db8::2") == 429
    assert status_from("2001:db8:0:0:ffff::9") == 429
    assert status_from("2001:db8:0:1::1") == 200
    assert status_from("192.0.2.7") == 200
    assert status_from("::ffff:192.0.2.7") == 429


def _read_scope(path: bytes, client: tuple[str, int] | None) -> dict[str, Any]:
    return {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "https",
        "path": path.decode(),
        "raw_path": path,
        "query_string": b"",
        "root_path": "",
        "headers": [(b"host", b"hub.test")],
        "client": client,
        "server": ("hub.test", 443),
    }


async def _no_body() -> dict[str, Any]:
    return {"type": "http.request", "body": b"", "more_body": False}


def test_a_read_without_a_peer_address_answers_503(fixture: Any) -> None:
    app = fixture.app()
    messages: list[dict[str, Any]] = []

    async def send(message: dict[str, Any]) -> None:
        messages.append(message)

    asyncio.run(app(_read_scope(b"/api/skills", None), _no_body, send))
    assert messages[0]["status"] == 503
    assert b"".join(m.get("body", b"") for m in messages[1:]) == (
        b'{"error":"unavailable","v":1}'
    )


def test_a_read_holds_its_slot_until_its_body_is_sent(fixture: Any) -> None:
    limiter = ReadLimiter(
        reads_per_window=100, window_seconds=60, max_clients=10, max_concurrent=1
    )
    app = fixture.app(read_limiter=limiter)
    held_while_sending: list[bool] = []

    async def send(message: dict[str, Any]) -> None:
        if message["type"] == "http.response.body":
            held_while_sending.append(not limiter.enter())

    asyncio.run(app(_read_scope(b"/api/skills", ("192.0.2.1", 1)), _no_body, send))
    assert held_while_sending == [True]
    assert limiter.enter()
    limiter.leave()

    async def failing_send(message: dict[str, Any]) -> None:
        if message["type"] == "http.response.body":
            raise OSError("the client went away")

    with pytest.raises(OSError):
        asyncio.run(
            app(_read_scope(b"/api/skills", ("192.0.2.1", 1)), _no_body, failing_send)
        )
    assert limiter.enter()
    limiter.leave()

    # The download, whose body is the largest a read sends.
    client = TestClient(app, client=("192.0.2.2", 1))
    _publish(client, fixture, "energy", "1.0.0")
    download = _read_scope(b"/api/skills/energy/download", ("192.0.2.1", 1))
    download["query_string"] = b"version=1.0.0"
    held_while_sending.clear()
    statuses: list[int] = []

    async def download_send(message: dict[str, Any]) -> None:
        if message["type"] == "http.response.start":
            statuses.append(message["status"])
        await send(message)

    asyncio.run(app(download, _no_body, download_send))
    assert statuses == [200]
    assert held_while_sending == [True]
    assert limiter.enter()


def test_public_reads_answer_503_past_the_concurrent_bound(fixture: Any) -> None:
    limiter = ReadLimiter(
        reads_per_window=100, window_seconds=60, max_clients=10, max_concurrent=1
    )
    client = TestClient(fixture.app(read_limiter=limiter))
    assert limiter.enter()
    response = client.get("/api/skills")
    assert (response.status_code, response.content) == (
        503,
        b'{"error":"unavailable","v":1}',
    )
    assert response.headers["Retry-After"] == "1"
    limiter.leave()
    # A slot is given back after a refused read and after an answered one.
    assert client.get("/api/skills/bad!").status_code == 400
    assert client.get("/api/skills/nothing").status_code == 404
    assert client.get("/api/skills").status_code == 200
    assert client.get("/api/skills").status_code == 200
