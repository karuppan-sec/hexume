"""The examiner's own work in a case: tags, notes on tagged items, case notes and an activity log.

Kept in ``<case>/examiner.db``, apart from case.db, because processing rebuilds case.db's artifact tables (and
renumbers their rows) while this file holds work that exists nowhere else. Nothing in processing writes here.

Reliability rules:
* A tagged item keeps a snapshot of what was tagged (columns + values) and a fingerprint of its values, so it
  survives reprocessing: :meth:`ExaminerDB.relink` finds the row again under its new row number, and if the row
  is gone the snapshot still says exactly what was tagged (the item is marked ``missing``, never dropped).
* The activity log is append-only: triggers refuse any change or deletion.
* A copy (examiner.db.bak) is written when the case is closed after changes.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import sqlite3
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .dbschema import upgrade

log = logging.getLogger("dfir.examiner")

SCHEMA_VERSION = 1
MIGRATIONS: dict = {}

SCHEMA = """
CREATE TABLE IF NOT EXISTS tags (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    color TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    sort INTEGER NOT NULL DEFAULT 0,
    in_report INTEGER NOT NULL DEFAULT 1,
    created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS items (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,                 -- row | fact | story | file
    src_table TEXT NOT NULL,            -- artifact table (or mimir_facts, mimir_story, files)
    src_rowid INTEGER,                  -- current row number in src_table; NULL when missing
    fingerprint TEXT NOT NULL,          -- SHA-1 of the tagged values: finds the row again after reprocessing
    anchor_col TEXT NOT NULL DEFAULT '',   -- one distinctive column/value to look the row up by quickly
    anchor_val TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    source_title TEXT NOT NULL DEFAULT '',
    ts INTEGER,                         -- main time, microseconds since 1970 UTC
    path TEXT NOT NULL DEFAULT '',
    sha256 TEXT NOT NULL DEFAULT '',
    columns TEXT NOT NULL DEFAULT '[]', -- snapshot: column names (JSON)
    snapshot TEXT NOT NULL DEFAULT '[]',-- snapshot: values (JSON)
    note TEXT NOT NULL DEFAULT '',
    note_by TEXT NOT NULL DEFAULT '',
    note_at TEXT NOT NULL DEFAULT '',
    missing INTEGER NOT NULL DEFAULT 0, -- the source row was not found after reprocessing
    sort INTEGER NOT NULL DEFAULT 0,    -- order in the report
    created TEXT NOT NULL,
    created_by TEXT NOT NULL DEFAULT '',
    UNIQUE (kind, src_table, fingerprint)
);
CREATE INDEX IF NOT EXISTS items_src ON items(src_table, src_rowid);
CREATE TABLE IF NOT EXISTS item_tags (
    item_id INTEGER NOT NULL REFERENCES items(id) ON DELETE CASCADE,
    tag_id INTEGER NOT NULL REFERENCES tags(id) ON DELETE CASCADE,
    created TEXT NOT NULL,
    created_by TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (item_id, tag_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS item_tags_tag ON item_tags(tag_id);
CREATE TABLE IF NOT EXISTS case_notes (
    id INTEGER PRIMARY KEY,
    text TEXT NOT NULL,
    created TEXT NOT NULL,
    created_by TEXT NOT NULL DEFAULT '',
    edited TEXT NOT NULL DEFAULT '',
    edited_by TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS activity (
    id INTEGER PRIMARY KEY,
    at TEXT NOT NULL,
    examiner TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT ''
);
CREATE TRIGGER IF NOT EXISTS activity_no_update BEFORE UPDATE ON activity
BEGIN SELECT RAISE(ABORT, 'The activity log cannot be changed'); END;
CREATE TRIGGER IF NOT EXISTS activity_no_delete BEFORE DELETE ON activity
BEGIN SELECT RAISE(ABORT, 'The activity log cannot be changed'); END;
"""

DEFAULT_TAGS = (
    ("Key evidence", "#E5484D", "Central to the findings", 1),
    ("Of interest", "#F5A524", "Worth mentioning", 1),
    ("Review later", "#3B82F6", "Look at again before the report", 1),
    ("Exclude from report", "#8B8D98", "Looked at and set aside", 0),
)

_TIME = re.compile(r"^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}")


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def fingerprint(values) -> str:
    h = hashlib.sha1()
    for v in values:
        h.update(b"\x00" if v is None else str(v).encode("utf-8", "surrogatepass"))
        h.update(b"\x1f")
    return h.hexdigest()


def _anchor(columns: list[str], values) -> tuple[str, str]:
    """A column/value that narrows the row down quickly: the first time value, else the longest short value."""
    pairs = [(c, "" if v is None else str(v)) for c, v in zip(columns, values)]
    for c, v in pairs:
        if _TIME.match(v):
            return c, v
    best = max(((c, v) for c, v in pairs if 3 < len(v) <= 400), key=lambda cv: len(cv[1]), default=None)
    return best if best else ("", "")


@dataclass
class ItemRef:
    """What is being tagged. ``columns``/``values`` are the snapshot kept with the tag."""
    kind: str                      # row | fact | story | file
    src_table: str
    src_rowid: int | None
    columns: list[str] = field(default_factory=list)
    values: list = field(default_factory=list)
    title: str = ""
    source_title: str = ""         # e.g. "Event logs - Security"
    ts: int | None = None          # microseconds since 1970 UTC
    path: str = ""
    sha256: str = ""
    key: str = ""                  # identity when values are not a row (e.g. a Mimir story); defaults to values

    def fingerprint(self) -> str:
        return fingerprint([self.key]) if self.key else fingerprint(self.values)


def _q(ident: str) -> str:
    return '"' + ident.replace('"', '""') + '"'


class ExaminerDB:
    def __init__(self, path: Path):
        self.path = Path(path)
        self._lock = threading.RLock()
        self._changed = False
        conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None, timeout=30)
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=FULL")         # small, precious: every change reaches the disk
            conn.execute("PRAGMA foreign_keys=ON")
            found = upgrade(conn, "examiner file", SCHEMA, SCHEMA_VERSION, MIGRATIONS)
        except Exception:
            conn.close()
            raise
        self.conn = conn
        if found == 0:
            with self._tx():
                for i, (name, color, desc, rep) in enumerate(DEFAULT_TAGS):
                    conn.execute("INSERT INTO tags(name, color, description, sort, in_report, created) "
                                 "VALUES (?,?,?,?,?,?)", (name, color, desc, i, rep, now()))

    # -- plumbing -----------------------------------------------------------------
    class _Tx:
        def __init__(self, db: "ExaminerDB"):
            self.db = db

        def __enter__(self):
            self.db._lock.acquire()
            try:
                self.db.conn.execute("BEGIN IMMEDIATE")
            except Exception:
                self.db._lock.release()
                raise
            return self.db.conn

        def __exit__(self, exc_type, *_):
            try:
                self.db.conn.execute("ROLLBACK" if exc_type else "COMMIT")
                if not exc_type:
                    self.db._changed = True
            finally:
                self.db._lock.release()
            return False

    def _tx(self) -> "_Tx":
        return ExaminerDB._Tx(self)

    def _log(self, conn, examiner: str, action: str, target: str = "", detail: dict | None = None) -> None:
        conn.execute("INSERT INTO activity(at, examiner, action, target, detail) VALUES (?,?,?,?,?)",
                     (now(), examiner or "", action, target, json.dumps(detail or {}, ensure_ascii=False)))

    def _rows(self, sql: str, params=()) -> list[dict]:
        with self._lock:
            cur = self.conn.execute(sql, params)
            names = [d[0] for d in cur.description]
            return [dict(zip(names, r)) for r in cur.fetchall()]

    def close(self, backup: bool = False) -> None:
        with self._lock:
            if self.conn is None:
                return
            if backup and self._changed:
                try:
                    dest = sqlite3.connect(self.path.with_name(self.path.name + ".bak"))
                    self.conn.backup(dest)
                    dest.close()
                except Exception as e:                     # a failed copy must not stop the case from closing
                    log.warning("Could not write the examiner.db copy: %s", e)
            self.conn.close()
            self.conn = None

    # -- tags ---------------------------------------------------------------------
    def tags(self) -> list[dict]:
        return self._rows("SELECT t.id, t.name, t.color, t.description, t.sort, t.in_report, "
                          "(SELECT COUNT(*) FROM item_tags it WHERE it.tag_id = t.id) AS items "
                          "FROM tags t ORDER BY t.sort, t.id")

    def add_tag(self, name: str, color: str, description: str = "", in_report: bool = True,
                examiner: str = "") -> int:
        name = name.strip()
        if not name:
            raise ValueError("A tag needs a name")
        with self._tx() as c:
            sort = c.execute("SELECT COALESCE(MAX(sort), -1) + 1 FROM tags").fetchone()[0]
            cur = c.execute("INSERT INTO tags(name, color, description, sort, in_report, created) VALUES (?,?,?,?,?,?)",
                            (name, color, description, sort, int(in_report), now()))
            self._log(c, examiner, "tag created", name, {"color": color})
            return int(cur.lastrowid)

    def update_tag(self, tag_id: int, examiner: str = "", **fields) -> None:
        allowed = {"name", "color", "description", "sort", "in_report"}
        fields = {k: v for k, v in fields.items() if k in allowed}
        if not fields:
            return
        with self._tx() as c:
            old = c.execute("SELECT name FROM tags WHERE id = ?", (tag_id,)).fetchone()
            if not old:
                raise KeyError(tag_id)
            c.execute(f"UPDATE tags SET {', '.join(f'{k} = ?' for k in fields)} WHERE id = ?",
                      (*fields.values(), tag_id))
            self._log(c, examiner, "tag changed", old[0], fields)

    def delete_tag(self, tag_id: int, examiner: str = "") -> None:
        """Remove a tag from every item. Items left with no tag and no note are removed too."""
        with self._tx() as c:
            old = c.execute("SELECT name FROM tags WHERE id = ?", (tag_id,)).fetchone()
            if not old:
                return
            n = c.execute("SELECT COUNT(*) FROM item_tags WHERE tag_id = ?", (tag_id,)).fetchone()[0]
            c.execute("DELETE FROM tags WHERE id = ?", (tag_id,))
            self._drop_orphans(c)
            self._log(c, examiner, "tag deleted", old[0], {"items": n})

    @staticmethod
    def _drop_orphans(c) -> None:
        c.execute("DELETE FROM items WHERE note = '' AND id NOT IN (SELECT item_id FROM item_tags)")

    # -- tagged items -----------------------------------------------------------------
    def _item_id(self, c, ref: ItemRef, examiner: str) -> int:
        fp = ref.fingerprint()
        row = c.execute("SELECT id FROM items WHERE kind = ? AND src_table = ? AND fingerprint = ?",
                        (ref.kind, ref.src_table, fp)).fetchone()
        if row:
            c.execute("UPDATE items SET src_rowid = ?, missing = 0 WHERE id = ?", (ref.src_rowid, row[0]))
            return int(row[0])
        acol, aval = _anchor(ref.columns, ref.values)
        sort = c.execute("SELECT COALESCE(MAX(sort), -1) + 1 FROM items").fetchone()[0]
        cur = c.execute(
            "INSERT INTO items(kind, src_table, src_rowid, fingerprint, anchor_col, anchor_val, title, source_title, "
            "ts, path, sha256, columns, snapshot, sort, created, created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (ref.kind, ref.src_table, ref.src_rowid, fp, acol, aval, ref.title, ref.source_title, ref.ts, ref.path,
             ref.sha256, json.dumps(list(ref.columns), ensure_ascii=False),
             json.dumps([None if v is None else str(v) for v in ref.values], ensure_ascii=False),
             sort, now(), examiner or ""))
        return int(cur.lastrowid)

    def tag(self, refs: list[ItemRef], tag_id: int, examiner: str = "") -> list[int]:
        """Tag one or more items (already tagged: no change). Returns their item ids."""
        ids = []
        with self._tx() as c:
            name = c.execute("SELECT name FROM tags WHERE id = ?", (tag_id,)).fetchone()
            if not name:
                raise KeyError(tag_id)
            for ref in refs:
                iid = self._item_id(c, ref, examiner)
                cur = c.execute("INSERT OR IGNORE INTO item_tags(item_id, tag_id, created, created_by) VALUES (?,?,?,?)",
                                (iid, tag_id, now(), examiner or ""))
                if cur.rowcount:
                    self._log(c, examiner, "tagged", name[0], {"item": iid, "table": ref.src_table,
                                                               "row": ref.src_rowid, "title": ref.title})
                ids.append(iid)
        return ids

    def untag(self, item_ids: list[int], tag_id: int, examiner: str = "") -> None:
        with self._tx() as c:
            name = c.execute("SELECT name FROM tags WHERE id = ?", (tag_id,)).fetchone()
            for iid in item_ids:
                cur = c.execute("DELETE FROM item_tags WHERE item_id = ? AND tag_id = ?", (iid, tag_id))
                if cur.rowcount:
                    self._log(c, examiner, "untagged", name[0] if name else str(tag_id), {"item": iid})
            self._drop_orphans(c)

    def set_note(self, ref_or_id: ItemRef | int, text: str, examiner: str = "") -> int:
        """Note on an item (an ItemRef is added as an item if it is not one yet). Empty text clears the note."""
        text = text.strip()
        with self._tx() as c:
            iid = ref_or_id if isinstance(ref_or_id, int) else self._item_id(c, ref_or_id, examiner)
            old = c.execute("SELECT note FROM items WHERE id = ?", (iid,)).fetchone()
            if old is None:
                raise KeyError(iid)
            if old[0] == text:
                return iid
            c.execute("UPDATE items SET note = ?, note_by = ?, note_at = ? WHERE id = ?",
                      (text, examiner or "", now() if text else "", iid))
            self._log(c, examiner, "note changed" if old[0] else "note added", str(iid),
                      {"item": iid, "before": old[0], "after": text})
            self._drop_orphans(c)
            return iid

    def items(self, tag_id: int | None = None) -> list[dict]:
        """Tagged / noted items in report order, each with its tag ids."""
        where = "WHERE i.id IN (SELECT item_id FROM item_tags WHERE tag_id = ?)" if tag_id is not None else ""
        rows = self._rows(f"SELECT i.* FROM items i {where} ORDER BY i.sort, i.id",
                          (tag_id,) if tag_id is not None else ())
        links: dict[int, list[int]] = {}
        for iid, tid in self._lock_exec("SELECT item_id, tag_id FROM item_tags"):
            links.setdefault(iid, []).append(tid)
        for r in rows:
            r["columns"] = json.loads(r["columns"] or "[]")
            r["snapshot"] = json.loads(r["snapshot"] or "[]")
            r["tags"] = links.get(r["id"], [])
        return rows

    def _lock_exec(self, sql, params=()):
        with self._lock:
            return self.conn.execute(sql, params).fetchall()

    def tagged_rows(self, src_table: str) -> dict[int, list[int]]:
        """{row number: [tag ids]} for one table, to mark tagged rows while scrolling."""
        out: dict[int, list[int]] = {}
        for rid, tid in self._lock_exec(
                "SELECT i.src_rowid, it.tag_id FROM items i JOIN item_tags it ON it.item_id = i.id "
                "JOIN tags t ON t.id = it.tag_id WHERE i.src_table = ? AND i.src_rowid IS NOT NULL "
                "ORDER BY t.sort", (src_table,)):
            out.setdefault(int(rid), []).append(int(tid))
        return out

    def move_item(self, item_id: int, new_sort: int, examiner: str = "") -> None:
        with self._tx() as c:
            c.execute("UPDATE items SET sort = sort + 1 WHERE sort >= ?", (new_sort,))
            c.execute("UPDATE items SET sort = ? WHERE id = ?", (new_sort, item_id))

    # -- after reprocessing ------------------------------------------------------------------
    def relink(self, case_db: Path) -> dict:
        """Find every tagged row again in the (possibly rebuilt) case.db. Returns counts.

        A row still at its number with the same values: unchanged. Otherwise it is looked up by its anchor value
        and matched by fingerprint; if no row matches, the item is marked missing (its snapshot stays).
        """
        stats = {"checked": 0, "moved": 0, "missing": 0, "found_again": 0}
        src = sqlite3.connect(f"file:{Path(case_db).as_posix()}?mode=ro", uri=True)
        try:
            tables = {r[0] for r in src.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
            items = self._rows("SELECT id, src_table, src_rowid, fingerprint, anchor_col, anchor_val, columns, missing "
                               "FROM items WHERE kind = 'row'")
            updates = []
            for it in items:
                stats["checked"] += 1
                cols = json.loads(it["columns"] or "[]")
                t = it["src_table"]
                found = None
                if t in tables and cols:
                    try:
                        sel = ", ".join(_q(c) for c in cols)
                        if it["src_rowid"] is not None:
                            row = src.execute(f"SELECT {sel} FROM {_q(t)} WHERE rowid = ?", (it["src_rowid"],)).fetchone()
                            if row is not None and fingerprint(row) == it["fingerprint"]:
                                found = it["src_rowid"]
                        if found is None:
                            if it["anchor_col"] and it["anchor_col"] in cols:
                                cand = src.execute(f"SELECT rowid, {sel} FROM {_q(t)} WHERE {_q(it['anchor_col'])} = ?",
                                                   (it["anchor_val"],))
                            else:
                                cand = src.execute(f"SELECT rowid, {sel} FROM {_q(t)}")
                            for r in cand:
                                if fingerprint(r[1:]) == it["fingerprint"]:
                                    found = r[0]
                                    break
                    except sqlite3.Error:            # columns changed (another tool version): treat as not found
                        found = None
                if found is None:
                    if not it["missing"]:
                        stats["missing"] += 1
                        updates.append((None, 1, it["id"]))
                elif found != it["src_rowid"] or it["missing"]:
                    stats["found_again" if it["missing"] else "moved"] += 1
                    updates.append((found, 0, it["id"]))
        finally:
            src.close()
        if updates:
            with self._tx() as c:
                c.executemany("UPDATE items SET src_rowid = ?, missing = ? WHERE id = ?", updates)
                self._log(c, "", "relinked after processing", "", stats)
        return stats

    # -- case notes ------------------------------------------------------------------------
    def add_case_note(self, text: str, examiner: str = "") -> int:
        text = text.strip()
        if not text:
            raise ValueError("The note is empty")
        with self._tx() as c:
            cur = c.execute("INSERT INTO case_notes(text, created, created_by) VALUES (?,?,?)",
                            (text, now(), examiner or ""))
            self._log(c, examiner, "case note added", str(cur.lastrowid), {"text": text})
            return int(cur.lastrowid)

    def edit_case_note(self, note_id: int, text: str, examiner: str = "") -> None:
        text = text.strip()
        with self._tx() as c:
            old = c.execute("SELECT text FROM case_notes WHERE id = ?", (note_id,)).fetchone()
            if old is None:
                raise KeyError(note_id)
            if old[0] == text:
                return
            c.execute("UPDATE case_notes SET text = ?, edited = ?, edited_by = ? WHERE id = ?",
                      (text, now(), examiner or "", note_id))
            self._log(c, examiner, "case note edited", str(note_id), {"before": old[0], "after": text})

    def case_notes(self) -> list[dict]:
        return self._rows("SELECT * FROM case_notes ORDER BY created, id")

    # -- activity log ------------------------------------------------------------------------
    def activity(self, limit: int = 500) -> list[dict]:
        rows = self._rows("SELECT * FROM activity ORDER BY id DESC LIMIT ?", (limit,))
        for r in rows:
            r["detail"] = json.loads(r["detail"] or "{}")
        return rows
