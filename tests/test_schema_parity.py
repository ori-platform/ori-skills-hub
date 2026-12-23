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
# compared by what they enforce, not by their CREATE TABLE text, which differs
# in column order, constraint order and the parenthesisation of defaults: each
# column (name, type, NOT NULL, primary key position), each foreign key, each
# UNIQUE constraint and each CHECK expression. Constraint names are not
# compared; they change no enforcement.
_KINDS = ("trigger", "table", "index")


def _normalise(sql: str) -> str:
    without_guard = re.sub(r"\bIF\s+NOT\s+EXISTS\b", "", sql, flags=re.IGNORECASE)
    return re.sub(r"\s+", " ", without_guard).strip()


def _checks(sql: str) -> list[str]:
    """Every CHECK expression in a CREATE TABLE statement, normalised."""

    found: list[str] = []
    for match in re.finditer(r"\bCHECK\s*\(", sql, flags=re.IGNORECASE):
        if _quoted_at(sql, match.start()):
            continue
        depth, index, quote = 1, match.end(), ""
        while depth:
            char = sql[index]
            if quote:
                if char == quote:
                    quote = ""
            elif char in "'\"":
                quote = char
            elif char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
            index += 1
        found.append(_normalise(sql[match.end() : index - 1]))
    return sorted(found)


def _quoted_at(sql: str, position: int) -> bool:
    quote = ""
    for char in sql[:position]:
        if quote:
            if char == quote:
                quote = ""
        elif char in "'\"":
            quote = char
    return bool(quote)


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
                foreign_keys = connection.execute(
                    f'PRAGMA foreign_key_list("{name}")'
                ).fetchall()
                unique = [
                    tuple(
                        column[2]
                        for column in connection.execute(
                            f'PRAGMA index_info("{index[1]}")'
                        )
                    )
                    for index in connection.execute(f'PRAGMA index_list("{name}")')
                    if index[3] == "u"
                ]
                found[kind][name] = repr(
                    (
                        sorted((c[1], c[2].upper(), c[3], c[5]) for c in columns),
                        # (table, from, to, on update, on delete, match), by
                        # position within each key.
                        sorted(tuple(key[1:]) for key in foreign_keys),
                        sorted(unique),
                        _checks(sql),
                    )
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
