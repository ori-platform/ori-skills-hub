# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The Hub's skill routes: author publication and the skills-hub-api/v1 reads."""

from __future__ import annotations

from collections.abc import Callable
from typing import Annotated, NoReturn

from fastapi import (
    APIRouter,
    Depends,
    Header,
    HTTPException,
    Request,
    Response,
    status,
)
from fastapi.routing import APIRoute
from starlette.convertors import Convertor, register_url_convertor
from starlette.routing import Match
from starlette.types import Receive, Scope, Send

from hub.core.errors import (
    PublishAuthorMismatchError,
    PublishConflictError,
    PublishReplayError,
    SignatureVerificationError,
    SkillValidationError,
    StorageIntegrityError,
    TarballError,
)
from hub.core.models import PublishResult
from hub.core.publish import Scanner, publish_skill
from hub.core.read_limit import ReadLimiter, Refused, client_key
from hub.db.errors import (
    InvalidStateTransitionError,
    PersistenceConflictError,
    RecordNotFoundError,
)
from hub.db.repository import HubRepository, PublicSkillVersion
from hub.db.scans import ScanRepository
from hub.security.author_identity import AuthenticatedAuthor, AuthorIdentityService
from hub.security.hub_keys import HubSigningKeys
from hub.security.signing import (
    ARTIFACT_SIGNATURE_SCHEMA,
    MAX_DETACHED_METADATA_BYTES,
    parse_detached_metadata_json,
)
from hub.storage.objects import ContentAddressedStorage
from hub.storage.tarball import DEFAULT_TARBALL_LIMITS, TarballLimits
from hub.web import public_api
from hub.web.authors import author_authentication_dependency

_PUBLISH_REASON = "skill publication"
_MAX_REQUEST_HEADER_CHARS = 255
_HUB_ARTIFACT_METADATA_HEADER = "X-Hub-Artifact-Metadata"


def _required_request_header(value: str | None, *, name: str) -> str:
    if value is None or not value.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"{name} header is required",
        )
    if len(value) > _MAX_REQUEST_HEADER_CHARS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"{name} header is too long",
        )
    return value.strip()


def _required_metadata_header(value: str | None) -> str:
    if value is None or not value.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="X-Author-Artifact-Metadata header is required",
        )
    return value


async def _bounded_upload_bytes(request: Request, *, limit: int) -> bytes:
    """Read the request body while enforcing the raw archive limit."""

    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > limit:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail="upload exceeds the archive size limit",
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _raise_http_error(
    exc: SignatureVerificationError
    | TarballError
    | SkillValidationError
    | PublishAuthorMismatchError
    | PublishReplayError
    | PublishConflictError
    | PersistenceConflictError,
) -> NoReturn:
    if isinstance(exc, (PublishReplayError, PublishConflictError)):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    if isinstance(exc, PersistenceConflictError):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="publication conflicts with an existing durable record",
        ) from exc
    raise HTTPException(
        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        detail=str(exc),
    ) from exc


def _publish_payload(result: PublishResult) -> dict[str, object]:
    payload: dict[str, object] = {
        "name": result.name,
        "version": result.version,
        "status": result.status.value,
        "artifact_digest": result.artifact_digest,
        "manifest_digest": result.manifest_digest,
    }
    if result.scan_job_id is not None and result.scanner_state is not None:
        payload.update(
            {
                "scan_job_id": result.scan_job_id,
                "scanner_state": result.scanner_state.value,
                "scan_status_url": f"/api/skills/scans/{result.scan_job_id}",
            }
        )
    return payload


def _not_found() -> NoReturn:
    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail="skill was not found",
    )


def _hub_artifact_metadata_header(skill: PublicSkillVersion) -> str:
    metadata = public_api.body(
        {
            "artifact_sha256": skill.artifact_digest,
            "schema": ARTIFACT_SIGNATURE_SCHEMA,
            "signature": skill.artifact_signature,
        }
    )
    if len(metadata) > MAX_DETACHED_METADATA_BYTES:
        raise RuntimeError("Hub artifact metadata exceeds its response header limit")
    return public_api.metadata_header(metadata)


class _ScanJobIdConvertor(Convertor[str]):
    """A scan job id, the hex of a record id; never ``download``, a read's."""

    regex = "[0-9a-f]{32}"

    def convert(self, value: str) -> str:
        return value

    def to_string(self, value: str) -> str:
        return value


register_url_convertor("scan_job_id", _ScanJobIdConvertor())


class _LiteralPathRoute(APIRoute):
    """A route matched only by a request target written without escapes.

    Starlette matches the decoded path, so ``/api/skills/scans%2F<id>``, a
    detail read of one percent-encoded name, would otherwise reach the scan
    status route; it falls through to the reads, which refuse it.
    """

    def matches(self, scope: Scope) -> tuple[Match, Scope]:
        if b"%" in scope.get("raw_path", b"%"):
            return Match.NONE, {}
        return super().matches(scope)


class _SlotHeldResponse(Response):
    """A response that gives its read slot back once it has been sent, or has
    failed to send."""

    def __init__(self, inner: Response, release: Callable[[], None]) -> None:
        self._inner = inner
        self._release = release
        self.status_code = inner.status_code
        self.background = inner.background
        self.raw_headers = inner.raw_headers

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            if self.background is not None and self._inner.background is None:
                self._inner.background = self.background
            await self._inner(scope, receive, send)
        finally:
            self._release()


def create_skill_router(
    author_identity_service: AuthorIdentityService,
    *,
    repository: HubRepository,
    storage: ContentAddressedStorage,
    signing_keys: HubSigningKeys,
    scanner: Scanner,
    scan_repository: ScanRepository | None = None,
    tarball_limits: TarballLimits = DEFAULT_TARBALL_LIMITS,
    read_limiter: ReadLimiter,
) -> APIRouter:
    """Build publish routes around explicit trusted server components."""

    router = APIRouter(prefix="/api/skills", tags=["skills"])
    require_author = author_authentication_dependency(author_identity_service)

    async def scan_status(
        job_id: str,
        actor: AuthenticatedAuthor = Depends(require_author),  # noqa: B008
    ) -> dict[str, object]:
        if scan_repository is None:
            _not_found()
        try:
            job = await scan_repository.get(job_id)
        except RecordNotFoundError:
            _not_found()
        if job.author_id != actor.actor_id:
            _not_found()
        return {
            "scan_job_id": job.id,
            "name": job.name,
            "version": job.version,
            "state": job.state.value,
            "attempt_count": job.attempt_count,
            "verdict": job.verdict,
            "detail": job.detail,
            "created_at": job.created_at.isoformat(),
            "updated_at": job.updated_at.isoformat(),
            "completed_at": (
                job.completed_at.isoformat() if job.completed_at is not None else None
            ),
        }

    router.add_api_route(
        "/scans/{job_id:scan_job_id}",
        scan_status,
        methods=["GET"],
        route_class_override=_LiteralPathRoute,
    )

    async def list_page(read: public_api.Read) -> Response:
        after = None
        if read.cursor is not None:
            after = public_api.list_cursor_name(read.cursor)
            if not await repository.name_is_listed(name=after):
                raise public_api.bad_cursor()
        names = await repository.list_listed_names(after=after, limit=read.limit + 1)
        page = names[: read.limit]
        next_cursor = (
            public_api.list_cursor(page[-1]) if len(names) > read.limit else None
        )
        return public_api.json_response(
            {"next_cursor": next_cursor, "skills": [{"name": n} for n in page], "v": 1}
        )

    async def detail_page(read: public_api.Read, name: str) -> Response:
        if not await repository.name_is_listed(name=name):
            raise public_api.not_found()
        after = None
        if read.cursor is not None:
            after = public_api.detail_cursor_position(read.cursor)
            if not await repository.listed_position_exists(name=name, position=after):
                raise public_api.bad_cursor()
        versions = await repository.list_listed_version_positions(
            name=name, after=after, limit=read.limit + 1
        )
        # A version outside v1's form is one no v1 read can fetch: it is not
        # shown, and a page may then hold fewer than ``limit`` versions.
        next_cursor = (
            public_api.detail_cursor(versions[read.limit - 1].position)
            if len(versions) > read.limit
            else None
        )
        page = [
            entry
            for entry in versions[: read.limit]
            if public_api.is_version(entry.version)
        ]
        return public_api.json_response(
            {
                "name": name,
                "next_cursor": next_cursor,
                "v": 1,
                "versions": [entry.version for entry in page],
            }
        )

    async def download(name: str, version: str) -> Response:
        try:
            skill = await repository.get_listed_skill(name=name, version=version)
        except (RecordNotFoundError, InvalidStateTransitionError) as exc:
            # One answer for every cause: an unlisted name or version alike.
            raise public_api.not_found() from exc
        try:
            artifact_bytes = storage.read(skill.artifact_digest)
        except (FileNotFoundError, StorageIntegrityError) as exc:
            raise public_api.unavailable() from exc
        if len(artifact_bytes) > public_api.MAX_ARTIFACT_BYTES:
            raise public_api.unavailable()
        try:
            await repository.increment_downloads(name=skill.name, version=skill.version)
        except (RecordNotFoundError, InvalidStateTransitionError) as exc:
            raise public_api.not_found() from exc
        return Response(
            content=artifact_bytes,
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="{skill.name}"',
                "X-Content-Type-Options": "nosniff",
                _HUB_ARTIFACT_METADATA_HEADER: _hub_artifact_metadata_header(skill),
            },
        )

    async def digest(name: str, version: str) -> Response:
        if not await repository.name_is_listed(name=name):
            raise public_api.not_found()
        try:
            skill = await repository.get_listed_skill(name=name, version=version)
        except RecordNotFoundError as exc:
            if await repository.version_is_unlisted(name=name, version=version):
                raise public_api.version_unlisted() from exc
            raise public_api.version_unknown() from exc
        return public_api.json_response(
            signing_keys.sign_digest_statement(
                name=skill.name,
                version=skill.version,
                artifact_sha256=skill.artifact_digest,
            )
        )

    async def answer_read(raw_path: object, raw_query: bytes) -> Response:
        if not isinstance(raw_path, bytes):
            # A server that does not pass the target's bytes cannot be judged.
            raise public_api.unavailable()
        read = public_api.parse_read(raw_path, raw_query)
        if read is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND)
        if read.kind == "list":
            return await list_page(read)
        assert read.name is not None
        if read.kind == "detail":
            return await detail_page(read, read.name)
        assert read.version is not None
        if read.kind == "digest":
            return await digest(read.name, read.version)
        return await download(read.name, read.version)

    async def public_read(request: Request) -> Response:
        try:
            # 429 and 503 may answer any read, outside the refusal order.
            if request.client is None:
                raise public_api.unavailable()
            decision = read_limiter.admit(client_key(request.client.host))
            if isinstance(decision, Refused):
                if decision.error == "rate_limited":
                    raise public_api.rate_limited(
                        retry_after_seconds=decision.retry_after_seconds
                    )
                raise public_api.unavailable(
                    retry_after_seconds=decision.retry_after_seconds
                )
            if not read_limiter.enter():
                raise public_api.unavailable(retry_after_seconds=1)
            try:
                response = await answer_read(
                    request.scope.get("raw_path"), request.scope["query_string"]
                )
            except BaseException:
                read_limiter.leave()
                raise
            # The slot is held until the body has been sent, not only until the
            # answer is built: a download's body is the read's largest cost.
            return _SlotHeldResponse(response, read_limiter.leave)
        except public_api.Refusal as refusal:
            return public_api.refusal_response(refusal)

    # skills-hub-api/v1 judges a read's path from its raw bytes, so one route
    # receives every GET under the prefix that no other route answers.
    router.add_api_route("", public_read, methods=["GET"])
    router.add_api_route(
        "/{_path:path}", public_read, methods=["GET"], include_in_schema=False
    )

    @router.post(
        "",
        status_code=status.HTTP_201_CREATED,
        responses={
            status.HTTP_202_ACCEPTED: {
                "description": "Publication admitted for asynchronous scanning"
            }
        },
    )
    async def publish(
        request: Request,
        response: Response,
        actor: AuthenticatedAuthor = Depends(require_author),  # noqa: B008
        x_author_artifact_metadata: Annotated[
            str | None, Header(alias="X-Author-Artifact-Metadata")
        ] = None,
        idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
        correlation_id: Annotated[str | None, Header(alias="X-Correlation-ID")] = None,
    ) -> dict[str, object]:
        upload_bytes = await _bounded_upload_bytes(
            request, limit=tarball_limits.max_archive_bytes
        )
        try:
            author_metadata = parse_detached_metadata_json(
                _required_metadata_header(x_author_artifact_metadata)
            )
            result = await publish_skill(
                upload_bytes=upload_bytes,
                author_metadata=author_metadata,
                actor=actor,
                repository=repository,
                storage=storage,
                signing_keys=signing_keys,
                scanner=scanner,
                reason=_PUBLISH_REASON,
                correlation_id=_required_request_header(
                    correlation_id, name="X-Correlation-ID"
                ),
                idempotency_key=_required_request_header(
                    idempotency_key, name="Idempotency-Key"
                ),
                tarball_limits=tarball_limits,
                defer_scan=scan_repository is not None,
            )
        except (
            SignatureVerificationError,
            TarballError,
            SkillValidationError,
            PublishAuthorMismatchError,
            PublishReplayError,
            PublishConflictError,
            PersistenceConflictError,
        ) as exc:
            _raise_http_error(exc)
        if scan_repository is not None:
            response.status_code = status.HTTP_202_ACCEPTED
        return _publish_payload(result)

    return router
