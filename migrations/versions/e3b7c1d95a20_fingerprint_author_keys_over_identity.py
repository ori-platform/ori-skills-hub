# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""fingerprint author keys over their identity

Revision ID: e3b7c1d95a20
Revises: c4d2a8f19b73
Create Date: 2026-12-23 12:00:00.000000

ed25519-key-admission/v1 *Recognising a key* compares a key's identity, its 32
bytes with bit 255 cleared, so a key and its negation are one key. The author
key fingerprint, which is unique and which every identity audit row references,
is recomputed over the identity. The upgrade refuses to run while two stored
keys share an identity, rather than choosing one of them.
"""

import base64
import hashlib
from collections.abc import Callable, Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "e3b7c1d95a20"
down_revision: str | None = "c4d2a8f19b73"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_OWNERSHIP_GUARD = """
CREATE TRIGGER author_identity_audit_validate_ownership
BEFORE INSERT ON author_identity_audit
WHEN (
         NEW.event_type = 'registered'
         AND NOT EXISTS (
             SELECT 1
             FROM authors AS author
             JOIN author_keys AS author_key
               ON author_key.author_id = author.id
             JOIN author_credentials AS credential
               ON credential.author_id = author.id
             WHERE author.id = NEW.author_id
               AND author.status = 'pending_registration'
               AND author.identity_revision = 1
               AND NEW.transition_number = 1
               AND author_key.fingerprint = NEW.new_key_fingerprint
               AND author_key.public_key_b64 = author.public_key_b64
               AND author_key.status = 'pending'
               AND credential.id = NEW.new_credential_id
               AND credential.status = 'pending'
         )
     )
     OR (
         NEW.event_type = 'key_rotated'
         AND NOT EXISTS (
             SELECT 1
             FROM authors AS author
             JOIN author_keys AS prior_key
               ON prior_key.author_id = author.id
             JOIN author_keys AS new_key
               ON new_key.author_id = author.id
             WHERE author.id = NEW.author_id
               AND author.status = 'active'
               AND author.identity_revision + 1 = NEW.transition_number
               AND prior_key.fingerprint = NEW.prior_key_fingerprint
               AND prior_key.status = 'active'
               AND new_key.fingerprint = NEW.new_key_fingerprint
               AND new_key.status = 'pending'
               AND new_key.fingerprint <> prior_key.fingerprint
         )
     )
     OR (
         NEW.event_type = 'credential_rotated'
         AND NOT EXISTS (
             SELECT 1
             FROM authors AS author
             JOIN author_credentials AS prior_credential
               ON prior_credential.author_id = author.id
             JOIN author_credentials AS new_credential
               ON new_credential.author_id = author.id
             WHERE author.id = NEW.author_id
               AND author.status = 'active'
               AND author.identity_revision + 1 = NEW.transition_number
               AND prior_credential.id = NEW.prior_credential_id
               AND prior_credential.status = 'active'
               AND new_credential.id = NEW.new_credential_id
               AND new_credential.status = 'pending'
               AND new_credential.kind = prior_credential.kind
         )
     )
     OR (
         NEW.event_type = 'author_revoked'
         AND NOT EXISTS (
             SELECT 1
             FROM authors AS author
             JOIN author_keys AS author_key
               ON author_key.author_id = author.id
             WHERE author.id = NEW.author_id
               AND author.status = 'active'
               AND author.identity_revision + 1 = NEW.transition_number
               AND author_key.fingerprint = NEW.prior_key_fingerprint
               AND author_key.status = 'active'
               AND (
                   (
                       NEW.prior_credential_id IS NULL
                       AND NOT EXISTS (
                           SELECT 1
                           FROM author_credentials
                           WHERE author_id = author.id
                             AND status = 'active'
                       )
                   )
                   OR EXISTS (
                       SELECT 1
                       FROM author_credentials
                       WHERE author_id = author.id
                         AND id = NEW.prior_credential_id
                         AND status = 'active'
                   )
               )
         )
     )
     OR (
         NEW.new_key_fingerprint IS NOT NULL
         AND EXISTS (
             SELECT 1
             FROM author_keys
             WHERE fingerprint = NEW.new_key_fingerprint
               AND author_id <> NEW.author_id
         )
     )
     OR (
         NEW.new_credential_id IS NOT NULL
         AND EXISTS (
             SELECT 1
             FROM author_credentials
             WHERE id = NEW.new_credential_id
               AND author_id <> NEW.author_id
         )
     )
BEGIN
    SELECT RAISE(ABORT, 'identity audit references invalid author state');
END
"""
_LEGACY_OWNERSHIP_GUARD = _OWNERSHIP_GUARD.replace(
    "AND new_key.fingerprint <> prior_key.fingerprint",
    "AND new_key.public_key_b64 <> prior_key.public_key_b64",
)
_KEY_IDENTITY_UPDATE_GUARD = """
CREATE TRIGGER author_keys_reject_identity_update
BEFORE UPDATE OF author_id, public_key_b64, fingerprint ON author_keys
BEGIN
    SELECT RAISE(ABORT, 'author key identity is immutable');
END
"""
_AUDIT_UPDATE_GUARD = """
CREATE TRIGGER author_identity_audit_reject_update
BEFORE UPDATE ON author_identity_audit
BEGIN
    SELECT RAISE(ABORT, 'author identity audit is append-only');
END
"""


def _decode_public_key(key_id: str, public_key_b64: str) -> bytes:
    try:
        raw = base64.b64decode(public_key_b64, validate=True)
    except ValueError as exc:
        raise RuntimeError(f"author key {key_id} is not standard base64") from exc
    if len(raw) != 32 or base64.b64encode(raw).decode("ascii") != public_key_b64:
        raise RuntimeError(f"author key {key_id} is not a canonical 32-byte key")
    return raw


def _identity_fingerprint(raw: bytes) -> str:
    identity = raw[:31] + bytes([raw[31] & 0x7F])
    return f"sha256:{hashlib.sha256(identity).hexdigest()}"


def _encoding_fingerprint(raw: bytes) -> str:
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


def _rewrite_fingerprints(fingerprint_of: Callable[[bytes], str]) -> None:
    bind = op.get_bind()
    rows = bind.execute(
        sa.text("SELECT id, public_key_b64, fingerprint FROM author_keys ORDER BY id")
    ).all()
    stored: dict[str, str] = {}
    recomputed: dict[str, str] = {}
    holders: dict[str, list[str]] = {}
    for key_id, public_key_b64, fingerprint in rows:
        stored[key_id] = fingerprint
        recomputed[key_id] = fingerprint_of(_decode_public_key(key_id, public_key_b64))
        holders.setdefault(recomputed[key_id], []).append(key_id)

    collisions = sorted(ids for ids in holders.values() if len(ids) > 1)
    if collisions:
        listed = "; ".join(", ".join(ids) for ids in collisions)
        raise RuntimeError(
            "author keys share one Ed25519 key identity and cannot be told "
            f"apart; resolve these author key ids before retrying: {listed}"
        )
    changed = {
        key_id: (stored[key_id], recomputed[key_id])
        for key_id in stored
        if stored[key_id] != recomputed[key_id]
    }
    stored_fingerprints = set(stored.values())
    crossed = sorted(
        key_id for key_id, (_old, new) in changed.items() if new in stored_fingerprints
    )
    if crossed:
        raise RuntimeError(
            "recomputed author key fingerprints equal another key's stored "
            f"fingerprint; resolve these author key ids before retrying: "
            f"{', '.join(crossed)}"
        )
    if not changed:
        return

    op.execute("DROP TRIGGER author_keys_reject_identity_update")
    op.execute("DROP TRIGGER author_identity_audit_reject_update")
    for key_id, (old, new) in changed.items():
        bind.execute(
            sa.text("UPDATE author_keys SET fingerprint = :new WHERE id = :id"),
            {"new": new, "id": key_id},
        )
        for column in ("prior_key_fingerprint", "new_key_fingerprint"):
            bind.execute(
                sa.text(
                    f"UPDATE author_identity_audit SET {column} = :new "
                    f"WHERE {column} = :old"
                ),
                {"new": new, "old": old},
            )
    op.execute(_KEY_IDENTITY_UPDATE_GUARD)
    op.execute(_AUDIT_UPDATE_GUARD)


def upgrade() -> None:
    """Apply this schema revision."""

    _rewrite_fingerprints(_identity_fingerprint)
    op.execute("DROP TRIGGER author_identity_audit_validate_ownership")
    op.execute(_OWNERSHIP_GUARD)


def downgrade() -> None:
    """Revert this schema revision."""

    _rewrite_fingerprints(_encoding_fingerprint)
    op.execute("DROP TRIGGER author_identity_audit_validate_ownership")
    op.execute(_LEGACY_OWNERSHIP_GUARD)
