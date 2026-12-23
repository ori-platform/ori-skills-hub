# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""skills-hub-api/v1: the public reads' request forms, bodies and cursors.

Every rule here depends only on a request's bytes, so a refusal it raises
discloses nothing about the Hub's state. The reads judge them first, as the
contract's *Precedence* orders.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import unicodedata
from dataclasses import dataclass
from typing import Final, Literal

from fastapi import Response

PREFIX: Final = b"/api/skills"
DEFAULT_LIMIT: Final = 50
MAX_LIMIT: Final = 100
MAX_ARTIFACT_BYTES: Final = 16 * 1024 * 1024
MAX_METADATA_HEADER_CHARS: Final = 6236

_NAME: Final = re.compile(rb"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_LIMIT: Final = re.compile(rb"[1-9][0-9]{0,2}")
_CURSOR: Final = re.compile(rb"[A-Za-z0-9_-]{1,256}")
_HEX: Final = frozenset(b"0123456789ABCDEF")
_UNRESERVED: Final = frozenset(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
)
_MAX_VERSION_CODE_POINTS: Final = 32
_REFUSED_CATEGORIES: Final = frozenset({"Cc", "Cf", "Zl", "Zp", "Cs"})

ReadKind = Literal["list", "detail", "download", "digest"]
#: The query parameters each read names.
_PARAMETERS: Final[dict[ReadKind, frozenset[bytes]]] = {
    "list": frozenset({b"limit", b"cursor"}),
    "detail": frozenset({b"limit", b"cursor"}),
    "download": frozenset({b"version"}),
    "digest": frozenset({b"version"}),
}
_REQUIRED: Final[dict[ReadKind, frozenset[bytes]]] = {
    "list": frozenset(),
    "detail": frozenset(),
    "download": frozenset({b"version"}),
    "digest": frozenset({b"version"}),
}

_LIST_CURSOR_TAG: Final = b"l:"
_DETAIL_CURSOR_TAG: Final = b"d:"


class Refusal(Exception):
    """A read refused with one of the contract's ``error`` reasons."""

    def __init__(
        self, status_code: int, error: str, *, retry_after_seconds: int | None = None
    ) -> None:
        super().__init__(error)
        self.status_code = status_code
        self.error = error
        self.retry_after_seconds = retry_after_seconds


def bad_request() -> Refusal:
    return Refusal(400, "bad_request")


def bad_cursor() -> Refusal:
    return Refusal(400, "bad_cursor")


def not_found() -> Refusal:
    return Refusal(404, "not_found")


def version_unknown() -> Refusal:
    return Refusal(404, "version_unknown")


def version_unlisted() -> Refusal:
    return Refusal(410, "version_unlisted")


def unavailable(*, retry_after_seconds: int | None = None) -> Refusal:
    return Refusal(503, "unavailable", retry_after_seconds=retry_after_seconds)


def rate_limited(*, retry_after_seconds: int) -> Refusal:
    return Refusal(429, "rate_limited", retry_after_seconds=retry_after_seconds)


@dataclass(frozen=True)
class Read:
    """A request for one of the public reads, its form already judged."""

    kind: ReadKind
    name: str | None
    limit: int
    cursor: str | None
    version: str | None


def body(document: object) -> bytes:
    """The document as signing/v2 *Profile 2* canonicalises a manifest."""

    return json.dumps(
        document, ensure_ascii=False, separators=(",", ":"), sort_keys=True
    ).encode("utf-8")


def json_response(document: object, *, status_code: int = 200) -> Response:
    return Response(
        content=body(document), status_code=status_code, media_type="application/json"
    )


def refusal_response(refusal: Refusal) -> Response:
    response = json_response(
        {"error": refusal.error, "v": 1}, status_code=refusal.status_code
    )
    if refusal.retry_after_seconds is not None:
        response.headers["Retry-After"] = str(refusal.retry_after_seconds)
    return response


def parse_read(raw_path: bytes, raw_query: bytes) -> Read | None:
    """Judge a request's bytes; ``None`` when its path is no read's.

    Raises :class:`Refusal` ``bad_request`` for a name, then a query, out of
    its form.
    """

    if raw_path == PREFIX:
        kind: ReadKind = "list"
        name = None
    elif raw_path.startswith(PREFIX + b"/"):
        segments = raw_path[len(PREFIX) + 1 :].split(b"/")
        if len(segments) == 1:
            kind = "detail"
        elif len(segments) == 2 and segments[1] == b"download":
            kind = "download"
        elif len(segments) == 2 and segments[1] == b"digest":
            kind = "digest"
        else:
            return None
        name = _name(segments[0])
    else:
        return None

    parameters = _query(raw_query, kind)
    limit = DEFAULT_LIMIT
    if b"limit" in parameters:
        limit = _limit(parameters[b"limit"])
    cursor = None
    if b"cursor" in parameters:
        if _CURSOR.fullmatch(parameters[b"cursor"]) is None:
            raise bad_request()
        cursor = parameters[b"cursor"].decode("ascii")
    version = None
    if b"version" in parameters:
        version = _version(parameters[b"version"])
    return Read(kind=kind, name=name, limit=limit, cursor=cursor, version=version)


def _name(segment: bytes) -> str:
    if _NAME.fullmatch(segment) is None:
        raise bad_request()
    return segment.decode("ascii")


def _query(raw_query: bytes, kind: ReadKind) -> dict[bytes, bytes]:
    parameters: dict[bytes, bytes] = {}
    if raw_query:
        for pair in raw_query.split(b"&"):
            key, separator, value = pair.partition(b"=")
            if not separator or not value or key not in _PARAMETERS[kind]:
                raise bad_request()
            if key in parameters:
                raise bad_request()
            parameters[key] = _decode_value(value)
    if not _REQUIRED[kind] <= parameters.keys():
        raise bad_request()
    return parameters


def _decode_value(value: bytes) -> bytes:
    """Percent-decode a value written exactly as the contract's *Query* states."""

    decoded = bytearray()
    index = 0
    while index < len(value):
        byte = value[index]
        if byte == ord("%"):
            digits = value[index + 1 : index + 3]
            if len(digits) != 2 or not set(digits) <= _HEX:
                raise bad_request()
            escaped = int(digits, 16)
            # An unreserved byte is written as itself, never escaped.
            if escaped in _UNRESERVED:
                raise bad_request()
            decoded.append(escaped)
            index += 3
        elif byte in _UNRESERVED:
            decoded.append(byte)
            index += 1
        else:
            raise bad_request()
    return bytes(decoded)


def _limit(value: bytes) -> int:
    if _LIMIT.fullmatch(value) is None or int(value) > MAX_LIMIT:
        raise bad_request()
    return int(value)


def is_version(version: str) -> bool:
    """Whether ``version`` holds *Version*'s identity field rules."""

    return (
        1 <= len(version) <= _MAX_VERSION_CODE_POINTS
        and not version.isspace()
        and not any(
            unicodedata.category(char) in _REFUSED_CATEGORIES for char in version
        )
    )


def _version(value: bytes) -> str:
    try:
        version = value.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise bad_request() from exc
    if not is_version(version):
        raise bad_request()
    return version


def list_cursor(name: str) -> str:
    """The cursor after ``name`` on the list."""

    return _encode_cursor(_LIST_CURSOR_TAG + name.encode("ascii"))


def detail_cursor(position: int) -> str:
    """The cursor after the version listed at ``position`` on a detail."""

    return _encode_cursor(_DETAIL_CURSOR_TAG + str(position).encode("ascii"))


def list_cursor_name(cursor: str) -> str:
    """The name a list cursor follows; raises ``bad_cursor`` for any other."""

    payload = _decode_cursor(cursor, _LIST_CURSOR_TAG)
    if _NAME.fullmatch(payload) is None:
        raise bad_cursor()
    return payload.decode("ascii")


def detail_cursor_position(cursor: str) -> int:
    """The position a detail cursor follows; raises ``bad_cursor`` for any other."""

    payload = _decode_cursor(cursor, _DETAIL_CURSOR_TAG)
    if re.fullmatch(rb"[1-9][0-9]{0,18}", payload) is None:
        raise bad_cursor()
    return int(payload)


def _encode_cursor(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _decode_cursor(cursor: str, tag: bytes) -> bytes:
    try:
        raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))
    except (binascii.Error, ValueError) as exc:
        raise bad_cursor() from exc
    # One encoding per cursor: a string that decodes but is not the encoding
    # of its bytes, non-zero padding bits included, was not issued.
    if _encode_cursor(raw) != cursor or not raw.startswith(tag):
        raise bad_cursor()
    return raw[len(tag) :]


def metadata_header(metadata: bytes) -> str:
    """``X-Hub-Artifact-Metadata``: canonical padded base64 of the metadata."""

    value = base64.b64encode(metadata).decode("ascii")
    if len(value) > MAX_METADATA_HEADER_CHARS:
        raise RuntimeError("Hub artifact metadata exceeds its response header bound")
    return value
