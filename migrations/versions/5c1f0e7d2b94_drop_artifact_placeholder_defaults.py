# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""drop the artifacts placeholder defaults the model does not declare

Revision ID: 5c1f0e7d2b94
Revises: e638d9e7e5a4
Create Date: 2026-12-23 23:00:00.000000

7a2b9c4d1e05 added author_artifact_digest, author_artifact_signature and
scanner_verdict to artifacts with server defaults, so that rows stored before
those columns existed got a value: an all-zero digest, and "unavailable". The
defaults stayed on the columns, so an insert that omits one stores the
placeholder on a migrated database, where a bootstrapped one, whose model
declares no default, refuses it. Rows already stored keep their values.

SQLite drops a column default only by rebuilding the table. The rebuild drops
the table's own triggers, so every trigger that names artifacts is dropped
first and recreated afterwards from its stored SQL. Foreign keys are off on
the migration connection, as the rebuild needs; the upgrade refuses to run with
them on, and checks every reference once the table is back.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "5c1f0e7d2b94"
down_revision: str | None = "e638d9e7e5a4"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_LEGACY_DIGEST_DEFAULT = f"sha256:{'0' * 64}"

# (column, type, the default 7a2b9c4d1e05 gave it)
_COLUMNS = (
    ("author_artifact_digest", sa.String(length=71), _LEGACY_DIGEST_DEFAULT),
    ("author_artifact_signature", sa.String(length=512), "unavailable"),
    ("scanner_verdict", sa.String(length=32), "unavailable"),
)


def _triggers_naming_artifacts() -> list[tuple[str, str]]:
    rows = op.get_bind().execute(
        sa.text(
            "SELECT name, sql FROM sqlite_master WHERE type = 'trigger' "
            "AND (tbl_name = 'artifacts' OR sql LIKE '%artifacts%') ORDER BY name"
        )
    )
    return [(name, sql) for name, sql in rows]


def _rebuild_artifacts(*, with_defaults: bool) -> None:
    bind = op.get_bind()
    if bind.execute(sa.text("PRAGMA foreign_keys")).scalar() != 0:
        raise RuntimeError("rebuilding artifacts needs foreign keys off")
    triggers = _triggers_naming_artifacts()
    for name, _sql in triggers:
        op.execute(sa.text(f'DROP TRIGGER "{name}"'))
    with op.batch_alter_table("artifacts", recreate="always") as batch:
        for column, type_, default in _COLUMNS:
            batch.alter_column(
                column,
                existing_type=type_,
                existing_nullable=False,
                server_default=default if with_defaults else None,
            )
    for _name, sql in triggers:
        op.execute(sa.text(sql))
    broken = bind.execute(sa.text("PRAGMA foreign_key_check")).fetchall()
    if broken:
        raise RuntimeError(f"rebuilding artifacts broke references: {broken}")


def upgrade() -> None:
    """Apply this schema revision."""

    _rebuild_artifacts(with_defaults=False)


def downgrade() -> None:
    """Revert this schema revision."""

    _rebuild_artifacts(with_defaults=True)
