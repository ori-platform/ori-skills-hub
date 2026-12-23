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
# in column order, constraint order, where a CHECK is written and the
# parenthesisation of defaults: each column (name, type, NOT NULL, primary key
# position, collation, ON CONFLICT, AUTOINCREMENT), each foreign key and its
# REFERENCES clause with its deferrability, each UNIQUE and PRIMARY KEY
# constraint with its clauses, each CHECK expression and the table options
# after the column list. Constraint names are
# not compared; they change no enforcement. Column defaults are compared apart,
# because some differ today.
_KINDS = ("trigger", "table", "index")

# Column defaults that differ between the two paths today, as
# (table, column): (migrated, bootstrap), each as PRAGMA table_info gives it
# with outer parentheses removed. The test fails if this list is not exact, so
# a new difference and a reconciled one both fail it.
_KNOWN_DEFAULT_DIFFERENCES: dict[tuple[str, str], tuple[str | None, str | None]] = {
    # Added to existing tables by migration with a backfill default; the model
    # declares none.
    ("artifacts", "author_artifact_digest"): (
        "'sha256:0000000000000000000000000000000000000000000000000000000000000000'",
        None,
    ),
    ("artifacts", "author_artifact_signature"): ("'unavailable'", None),
    ("artifacts", "scanner_verdict"): ("'unavailable'", None),
    # The migration declares a server default where the model declares only a
    # Python-side default.
    ("scan_jobs", "attempt_count"): ("'0'", None),
    ("scan_jobs", "detail"): ("''", None),
    ("scan_jobs", "stats_json"): ("'{}'", None),
    # An integer literal on one path and a text literal on the other; the
    # column's integer affinity stores both as 0.
    ("skill_versions", "requires_scan"): ("0", "'0'"),
}


def _normalise(sql: str) -> str:
    without_guard = re.sub(r"\bIF\s+NOT\s+EXISTS\b", "", sql, flags=re.IGNORECASE)
    return re.sub(r"\s+", " ", without_guard).strip()


def _outside_quotes(sql: str) -> list[bool]:
    """For each character, whether it lies outside every quoted token: a
    '...' string, a "...", `...` or [...] identifier."""

    closers = {"'": "'", '"': '"', "`": "`", "[": "]"}
    outside: list[bool] = []
    closer = ""
    for char in sql:
        if closer:
            outside.append(False)
            if char == closer:
                closer = ""
        else:
            closer = closers.get(char, "")
            outside.append(not closer)
    assert not closer, f"unterminated quote in {sql!r}"
    return outside


def _closing_paren(sql: str, outside: list[bool], start: int) -> int:
    """The index of the ``)`` that closes the ``(`` just before ``start``."""

    depth = 1
    for index in range(start, len(sql)):
        if not outside[index]:
            continue
        if sql[index] == "(":
            depth += 1
        elif sql[index] == ")":
            depth -= 1
            if depth == 0:
                return index
    raise AssertionError(f"unbalanced parentheses in {sql!r}")


def _checks(sql: str) -> list[str]:
    """Every CHECK expression in a CREATE TABLE statement, normalised."""

    outside = _outside_quotes(sql)
    found: list[str] = []
    for match in re.finditer(r"\bCHECK\s*\(", sql, flags=re.IGNORECASE):
        if outside[match.start()]:
            end = _closing_paren(sql, outside, match.end())
            found.append(_normalise(sql[match.end() : end]))
    return sorted(found)


def _columns_and_options(
    sql: str,
) -> tuple[dict[str, tuple[str | None, list[str]]], list[str], str]:
    """From a CREATE TABLE statement: each column's collation and its ON
    CONFLICT and AUTOINCREMENT clauses, by column name; each REFERENCES clause
    and each table-level UNIQUE or PRIMARY KEY, normalised without its
    constraint name, which carry deferrability and conflict clauses that no
    PRAGMA reports; and the table options after the column list."""

    outside = _outside_quotes(sql)
    start = next(i for i, char in enumerate(sql) if char == "(" and outside[i]) + 1
    end = _closing_paren(sql, outside, start)
    parts: list[str] = []
    depth, part_start = 0, start
    for index in range(start, end):
        if not outside[index]:
            continue
        if sql[index] == "(":
            depth += 1
        elif sql[index] == ")":
            depth -= 1
        elif sql[index] == "," and depth == 0:
            parts.append(sql[part_start:index])
            part_start = index + 1
    parts.append(sql[part_start:end])
    columns: dict[str, tuple[str | None, list[str]]] = {}
    constraints: list[str] = []
    for part in parts:
        definition = part.strip()
        clause = re.sub(
            r'^CONSTRAINT\s+(\[[^\]]*\]|"(?:[^"]|"")*"|`[^`]*`|\S+)\s+',
            "",
            _normalise(definition).upper(),
        )
        if re.match(r"(UNIQUE|PRIMARY\s+KEY|FOREIGN\s+KEY)\b", clause):
            constraints.append(clause)
        elif references := re.search(r"\bREFERENCES\b.*", clause):
            constraints.append(references.group(0))
        if re.match(
            r"(CONSTRAINT|CHECK|UNIQUE|PRIMARY|FOREIGN)\b", definition, re.IGNORECASE
        ):
            continue
        identifier = re.match(r'\[[^\]]*\]|"(?:[^"]|"")*"|`[^`]*`|\S+', definition)
        assert identifier is not None, definition
        name = identifier.group(0)
        if name[0] in '["`':
            name = name[1:-1].replace(name[0] * 2, name[0])
        collation = re.search(
            r'\bCOLLATE\s+(\[[^\]]*\]|"(?:[^"]|"")*"|`[^`]*`|\w+)',
            definition,
            re.IGNORECASE,
        )
        columns[name] = (
            collation.group(1).strip('[]"`').upper() if collation else None,
            re.findall(r"\bON\s+CONFLICT\s+\w+|\bAUTOINCREMENT\b", clause),
        )
    return columns, sorted(constraints), _normalise(sql[end + 1 :]).upper()


def _default(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip()
    while value.startswith("(") and value.endswith(")"):
        value = value[1:-1].strip()
    return value


def _objects(
    database_path: Path,
) -> tuple[dict[str, dict[str, str]], dict[tuple[str, str], str | None]]:
    with sqlite3.connect(database_path) as connection:
        other = connection.execute(
            "SELECT type, name FROM sqlite_master WHERE type NOT IN "
            "('trigger', 'table', 'index')"
        ).fetchall()
        # The Hub declares no views; one on either path would go uncompared.
        assert not other, f"schema objects of a kind not compared: {other}"
        rows = connection.execute(
            "SELECT type, name, sql FROM sqlite_master "
            "WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' "
            "AND name != 'alembic_version'"
        ).fetchall()
        found: dict[str, dict[str, str]] = {kind: {} for kind in _KINDS}
        defaults: dict[tuple[str, str], str | None] = {}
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
                clauses, constraints, options = _columns_and_options(sql)
                assert set(clauses) == {c[1] for c in columns}, name
                for column in columns:
                    defaults[(name, column[1])] = _default(column[4])
                found[kind][name] = repr(
                    (
                        sorted(
                            (c[1], c[2].upper(), c[3], c[5], clauses[c[1]])
                            for c in columns
                        ),
                        # (table, from, to, on update, on delete, match), by
                        # position within each key.
                        sorted(tuple(key[1:]) for key in foreign_keys),
                        sorted(unique),
                        _checks(sql),
                        constraints,
                        options,
                    )
                )
            else:
                found[kind][name] = _normalise(sql)
    return found, defaults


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

    migrated, migrated_defaults = _objects(migrated_path)
    bootstrap, bootstrap_defaults = _objects(bootstrap_path)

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

    assert set(migrated_defaults) == set(bootstrap_defaults)
    differing_defaults = {
        column: (migrated_defaults[column], bootstrap_defaults[column])
        for column in migrated_defaults
        if migrated_defaults[column] != bootstrap_defaults[column]
    }
    assert differing_defaults == _KNOWN_DEFAULT_DIFFERENCES
