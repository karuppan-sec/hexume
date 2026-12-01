"""Versioned SQLite schemas.

Every database Hexume writes records its schema version (``PRAGMA user_version``) and is brought up to date,
one numbered step at a time, when it is opened. A database made by a newer Hexume is refused with a clear
message instead of being misread or damaged.
"""

from __future__ import annotations

import sqlite3
from typing import Callable

Step = Callable[[sqlite3.Connection], None] | str


class SchemaTooNew(Exception):
    """The database was written by a newer Hexume than this one."""


def version(conn: sqlite3.Connection) -> int:
    return int(conn.execute("PRAGMA user_version").fetchone()[0])


def upgrade(conn: sqlite3.Connection, what: str, schema: str, current: int, steps: dict[int, Step]) -> int:
    """Bring ``conn`` to schema ``current``. Returns the version the database had when opened (0 = new).

    schema   the full current schema, written with CREATE ... IF NOT EXISTS (applied last, adds new tables)
    steps    {n: sql or fn}: what turns version n-1 into version n. Each step runs in its own transaction.
    A database with tables but no version was made before versions existed: it counts as version 1.
    """
    found = version(conn)
    if found == 0:
        has_tables = conn.execute("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'").fetchone()[0]
        if not has_tables:
            conn.executescript(schema)
            conn.execute(f"PRAGMA user_version = {int(current)}")
            return 0
        found = 1
    if found > current:
        raise SchemaTooNew(f"This {what} was written by a newer version of Hexume (format {found}; this version "
                           f"reads up to {current}). Update Hexume to open it.")
    for n in range(found + 1, current + 1):
        step = steps.get(n)
        conn.execute("BEGIN IMMEDIATE")
        try:
            if callable(step):
                step(conn)
            elif step:
                for stmt in _statements(step):
                    conn.execute(stmt)
            conn.execute(f"PRAGMA user_version = {n}")
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
    conn.executescript(schema)
    if version(conn) != current:
        conn.execute(f"PRAGMA user_version = {int(current)}")
    return found


def _statements(sql: str) -> list[str]:
    out, buf = [], ""
    for line in sql.splitlines(keepends=True):
        buf += line
        if sqlite3.complete_statement(buf):
            if buf.strip():
                out.append(buf.strip())
            buf = ""
    if buf.strip():
        out.append(buf.strip())
    return out
