# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import asyncio
import re
import sqlite3
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config

from hub.db import Database

# Triggers and indexes are compared by name and by normalised SQL. Tables are
# compared by name and by column (name, type, NOT NULL, primary key position),
# not by their CREATE TABLE text: the text differs today in column order,
# constraint order and the parenthesisation of defaults, none of which changes
# what the database enforces. The CHECK, UNIQUE and FOREIGN KEY constraints
# inside a table are therefore not compared here; they differ between the two
# paths today in ways that change enforcement, so comparing them needs a
# ruling on which side is right.
_KINDS = ("trigger", "table", "index")


def _normalise(sql: str) -> str:
    without_guard = re.sub(r"\bIF\s+NOT\s+EXISTS\b", "", sql, flags=re.IGNORECASE)
    return re.sub(r"\s+", " ", without_guard).strip()


def _objects(database_path: Path) -> dict[str, dict[str, str]]:
    with sqlite3.connect(database_path) as connection:
        rows = connection.execute(
            "SELECT type, name, sql FROM sqlite_master "
            "WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' "
            "AND name != 'alembic_version'"
        ).fetchall()
        found: dict[str, dict[str, str]] = {kind: {} for kind in _KINDS}
        for kind, name, sql in rows:
            if kind == "table":
                columns = connection.execute(f'PRAGMA table_info("{name}")').fetchall()
                found[kind][name] = repr(
                    sorted((c[1], c[2].upper(), c[3], c[5]) for c in columns)
                )
            else:
                found[kind][name] = _normalise(sql)
    return found


def test_bootstrap_schema_matches_migrated_schema(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Triggers, tables and indexes from bootstrap_schema equal those after
    `alembic upgrade head`."""

    migrated_path = tmp_path / "migrated.db"
    bootstrap_path = tmp_path / "bootstrap.db"
    assert migrated_path != bootstrap_path

    monkeypatch.setenv("HUB_DATABASE_URL", f"sqlite:///{migrated_path}")
    config = Config(str(Path(__file__).parents[1] / "alembic.ini"))
    command.upgrade(config, "head")
    with sqlite3.connect(migrated_path) as connection:
        assert connection.execute(
            "SELECT count(*) FROM alembic_version"
        ).fetchone() == (1,)

    database = Database(f"sqlite:///{bootstrap_path}")

    async def build() -> None:
        try:
            await database.bootstrap_schema()
        finally:
            await database.dispose()

    asyncio.run(build())

    migrated = _objects(migrated_path)
    bootstrap = _objects(bootstrap_path)

    # Rule out a vacuous pass: both databases hold objects of every kind.
    for kind in _KINDS:
        assert migrated[kind], f"migrated database has no {kind}"
        assert bootstrap[kind], f"bootstrap database has no {kind}"

    for kind in _KINDS:
        assert set(migrated[kind]) == set(bootstrap[kind]), (
            f"{kind}s differ: only migrated "
            f"{sorted(set(migrated[kind]) - set(bootstrap[kind]))}, only bootstrap "
            f"{sorted(set(bootstrap[kind]) - set(migrated[kind]))}"
        )
        differing = sorted(
            name
            for name in migrated[kind]
            if migrated[kind][name] != bootstrap[kind][name]
        )
        assert not differing, "\n".join(
            f"{kind} {name}:\n  migrated:  {migrated[kind][name]}\n"
            f"  bootstrap: {bootstrap[kind][name]}"
            for name in differing
        )
