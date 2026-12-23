# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""add the scan_jobs check constraints the model declares

Revision ID: e638d9e7e5a4
Revises: e3b7c1d95a20
Create Date: 2026-12-23 18:00:00.000000

The model bounds a provider analysis id at 512 characters and refuses an empty
author upload storage key. c4d2a8f19b73 created scan_jobs without either
constraint, so a migrated database accepted rows a bootstrapped one refuses.
SQLite adds a CHECK constraint only by rebuilding the table. The rebuild drops
the table's own triggers, and renaming the new table refuses while another
table's trigger names scan_jobs, so every trigger that names scan_jobs is
dropped first and recreated afterwards from its stored SQL. The upgrade
refuses to run while a stored row breaks either constraint, rather than
rewriting or deleting it.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "e638d9e7e5a4"
down_revision: str | None = "e3b7c1d95a20"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_CONSTRAINTS = (
    (
        "provider_analysis_id_bounded",
        "provider_analysis_id IS NULL OR length(provider_analysis_id) <= 512",
    ),
    ("upload_key_set", "length(author_upload_storage_key) > 0"),
)


def _triggers_naming_scan_jobs() -> list[tuple[str, str]]:
    rows = op.get_bind().execute(
        sa.text(
            "SELECT name, sql FROM sqlite_master WHERE type = 'trigger' "
            "AND (tbl_name = 'scan_jobs' OR sql LIKE '%scan_jobs%') ORDER BY name"
        )
    )
    return [(name, sql) for name, sql in rows]


def _rebuild_scan_jobs(*, add: bool) -> None:
    triggers = _triggers_naming_scan_jobs()
    for name, _sql in triggers:
        op.execute(sa.text(f'DROP TRIGGER "{name}"'))
    with op.batch_alter_table("scan_jobs", recreate="always") as batch:
        for name, condition in _CONSTRAINTS:
            if add:
                batch.create_check_constraint(name, condition)
            else:
                batch.drop_constraint(op.f(f"ck_scan_jobs_{name}"), type_="check")
    for _name, sql in triggers:
        op.execute(sa.text(sql))


def upgrade() -> None:
    """Apply this schema revision."""

    bind = op.get_bind()
    breaking = {
        name: [
            job_id
            for (job_id,) in bind.execute(
                sa.text(f"SELECT id FROM scan_jobs WHERE NOT ({condition}) ORDER BY id")
            )
        ]
        for name, condition in _CONSTRAINTS
    }
    listed = "; ".join(
        f"{name}: {', '.join(ids)}" for name, ids in breaking.items() if ids
    )
    if listed:
        raise RuntimeError(
            "scan jobs break a check constraint this revision adds; resolve "
            f"these scan job ids before retrying: {listed}"
        )
    _rebuild_scan_jobs(add=True)


def downgrade() -> None:
    """Revert this schema revision."""

    _rebuild_scan_jobs(add=False)
