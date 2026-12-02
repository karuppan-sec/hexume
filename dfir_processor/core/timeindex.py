"""Time index: every time in every artifact table, as a number, in time order.

Kept in ``<case>/index/timeline.db`` (a cache: delete it and it is rebuilt):

    timeline          (ts, src, rid)  WITHOUT ROWID, stored in time order. ts = microseconds since 1970 UTC,
                      src = which table + column (timeline_sources.id), rid = the row in that table.
    timeline_sources  one row per (artifact table, time column): what the time means, its layer, how many times
    timeline_buckets  (b, src, n): how many times fall in each 15-minute slot, per source. Draws the activity map
                      for any time zone (offsets are multiples of 15 minutes) without touching the big table.

The text times EZ tools write ('2024-03-01 10:11:12.1234567', UTC) are turned into numbers inside SQLite, so a
build never loops over rows in Python. It is written to its own file so it never holds case.db's write lock,
and it is built under new table names and swapped in at the end, so readers always see a complete index.
"""

from __future__ import annotations

import bisect
import calendar
import json
import logging
import re
import sqlite3
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Callable

from .dbschema import upgrade

log = logging.getLogger("dfir.timeindex")

VERSION = 1                      # bump to force a rebuild when what is indexed changes
BUCKET_US = 15 * 60 * 1_000_000
MIN_US = 631_152_000 * 1_000_000        # 1990-01-01: earlier values are placeholders (1601, 1970)
MAX_US = 4_102_444_800 * 1_000_000      # 2100-01-01

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS timeline_sources (
    id INTEGER PRIMARY KEY, table_name TEXT NOT NULL, column_name TEXT NOT NULL, label TEXT NOT NULL,
    layer TEXT NOT NULL, title TEXT NOT NULL, rows INTEGER NOT NULL, first_ts INTEGER, last_ts INTEGER
);
CREATE TABLE IF NOT EXISTS timeline (
    ts INTEGER NOT NULL, src INTEGER NOT NULL, rid INTEGER NOT NULL, PRIMARY KEY (ts, src, rid)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS timeline_buckets (
    b INTEGER NOT NULL, src INTEGER NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (b, src)
) WITHOUT ROWID;
"""

# What a time column means, in plain words. (tool, column) first, then column alone; anything else that holds
# times is named from its column ("LastVisitTime" -> "Last visit time").
LABELS_BY_TOOL = {
    ("JLECmd", "CreationTime"): "Item first opened (jump list)",
    ("JLECmd", "LastModified"): "Item last opened (jump list)",
    ("WxTCmd", "StartTime"): "Activity started",
    ("WxTCmd", "EndTime"): "Activity ended",
    ("WxTCmd", "LastModifiedTime"): "Activity updated",
    ("SrumECmd", "Timestamp"): "SRUM record written",
    ("SrumECmd", "ConnectStartTime"): "Network connection started",
    ("SrumECmd", "StartTime"): "Started",
    ("SrumECmd", "EndTime"): "Ended",
    ("SrumECmd", "EventTimestamp"): "Energy event",
    ("RECmd", "Timestamp"): "Registry key written",
    ("SBECmd", "LastWriteTime"): "Folder key written",
    ("SBECmd", "CreatedOn"): "Folder created (as recorded)",
    ("SBECmd", "ModifiedOn"): "Folder modified (as recorded)",
    ("SBECmd", "AccessedOn"): "Folder accessed (as recorded)",
}
LABELS = {
    "TimeCreated": "Event recorded",
    "RunTime": "Program run", "LastRun": "Program run (last)",
    **{f"PreviousRun{i}": "Program run (earlier)" for i in range(8)},
    "SourceCreated": "Artifact file created", "SourceModified": "Artifact file modified",
    "SourceAccessed": "Artifact file accessed",
    "TargetCreated": "Target created (as recorded)", "TargetModified": "Target modified (as recorded)",
    "TargetAccessed": "Target accessed (as recorded)",
    "TrackerCreatedOn": "Tracker ID created",
    "LastWriteTimestamp": "Registry key written",
    **{f"Volume{i}Created": "Volume created (as recorded)" for i in range(8)},
    "Created0x10": "Created ($SI)", "Created0x30": "Created ($FN)",
    "LastModified0x10": "Modified ($SI)", "LastModified0x30": "Modified ($FN)",
    "LastRecordChange0x10": "Record changed ($SI)", "LastRecordChange0x30": "Record changed ($FN)",
    "LastAccess0x10": "Accessed ($SI)", "LastAccess0x30": "Accessed ($FN)",
    "UpdateTimestamp": "File system change (USN)",
    "FileKeyLastWriteTimestamp": "Amcache entry written", "KeyLastWriteTimestamp": "Amcache entry written",
    "LinkDate": "Program compiled (link date)", "InstallDate": "Installed",
    "LastModifiedTimeUTC": "File modified (ShimCache)",
    "DeletedOn": "Deleted to the Recycle Bin",
    "FirstInteracted": "Folder first opened", "LastInteracted": "Folder last opened",
    "LastVisitTime": "Web page visited", "VisitTime": "Web page visited", "visit_time": "Web page visited",
    "last_visit_time": "Web page visited", "DateAdded": "Bookmark added",
}

# Columns that look like times but only add noise.
SKIP = {"ExeTimestamp", "ExpirationTime", "ExpireTime", "expires_utc", "Expires", "PathValidated"}

_CANDIDATE = re.compile(r"(time|date|stamp|created|modified|accessed|changed|written|deleted|visit|run$|"
                        r"previousrun|interacted|lastwrite|start|end|^last|^first|0x10$|0x30$)", re.I)

GLOB = "[12][0-9][0-9][0-9]-[01][0-9]-[0-3][0-9][ T][0-2][0-9]:[0-5][0-9]:[0-5][0-9]*"


def q(ident: str) -> str:
    return '"' + ident.replace('"', '""') + '"'


def ts_expr(col: str) -> str:
    """SQL turning an EZ text time in ``col`` into microseconds since 1970 UTC (NULL if it is not a time)."""
    c = q(col)
    return (f"(CASE WHEN {c} GLOB '{GLOB}' THEN unixepoch(substr({c}, 1, 10) || ' ' || substr({c}, 12, 8)) * 1000000 "
            f"+ (CASE WHEN substr({c}, 20, 1) = '.' THEN CAST(substr(substr({c}, 21, 6) || '000000', 1, 6) AS INTEGER) "
            f"ELSE 0 END) END)")


def label_for(tool: str, column: str) -> str:
    if (tool, column) in LABELS_BY_TOOL:
        return LABELS_BY_TOOL[(tool, column)]
    if column in LABELS:
        return LABELS[column]
    words = re.sub(r"(?<=[a-z0-9])(?=[A-Z])|_+", " ", column).strip()
    words = re.sub(r"\bUTC\b|\bUtc\b", "", words).strip()
    return (words[:1].upper() + words[1:].lower()) if words else column


def path(case_root: Path) -> Path:
    return Path(case_root) / "index" / "timeline.db"


def signature(conn: sqlite3.Connection, schema: str = "main") -> str:
    rows = conn.execute(f"SELECT table_name, row_count FROM {schema}.artifact_tables ORDER BY table_name").fetchall()
    return json.dumps({"v": VERSION, "tables": rows})


def _open(p: Path, readonly: bool = False) -> sqlite3.Connection:
    if readonly:
        return sqlite3.connect(f"file:{p.as_posix()}?mode=ro", uri=True, check_same_thread=False)
    p.parent.mkdir(parents=True, exist_ok=True)
    # uri=True: the ATTACH of case.db below must be read as a URI ("?mode=ro"), never as a file name
    conn = sqlite3.connect(f"file:{p.as_posix()}", uri=True, isolation_level=None, timeout=30, check_same_thread=False)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    upgrade(conn, "time index", SCHEMA, 1, {})
    return conn


def needs_build(case_root: Path, case_db_path: Path | None = None) -> bool:
    p = path(case_root)
    if not p.exists():
        return True
    try:
        cdb = sqlite3.connect(f"file:{Path(case_db_path or Path(case_root) / 'case.db').as_posix()}?mode=ro", uri=True)
        try:
            want = signature(cdb)
        finally:
            cdb.close()
        idx = _open(p, readonly=True)
        try:
            row = idx.execute("SELECT value FROM meta WHERE key = 'signature'").fetchone()
        finally:
            idx.close()
        return not row or row[0] != want
    except sqlite3.Error:
        return True


def detect(conn: sqlite3.Connection, schema: str = "c") -> list[dict]:
    """Time columns of every artifact table: [{table_name, column_name, label, layer, title}]."""
    out = []
    tables = conn.execute(f"SELECT table_name, module, category, title, columns FROM {schema}.artifact_tables "
                          "ORDER BY category, title").fetchall()
    for table, tool, category, title, cols in tables:
        for col in json.loads(cols or "[]"):
            if col in SKIP or not (_CANDIDATE.search(col) or col in LABELS):
                continue
            sample = conn.execute(
                f"SELECT COUNT(*), SUM({q(col)} GLOB '{GLOB}') FROM "
                f"(SELECT {q(col)} FROM {schema}.{q(table)} WHERE {q(col)} IS NOT NULL AND {q(col)} != '' LIMIT 200)"
            ).fetchone()
            n, good = sample[0] or 0, sample[1] or 0
            if n and good >= 0.9 * n:
                out.append({"table_name": table, "column_name": col, "label": label_for(tool or "", col),
                            "layer": category or "Other", "title": title or table})
    return out


_build_locks: dict[str, threading.Lock] = {}
_locks_guard = threading.Lock()


def _lock_for(case_root: Path) -> threading.Lock:
    key = str(Path(case_root).resolve()).lower()
    with _locks_guard:
        return _build_locks.setdefault(key, threading.Lock())


def build(case_root: Path, progress: Callable[[str, int, int], None] | None = None,
          cancel: threading.Event | None = None, wait: bool = True) -> dict | None:
    """(Re)build the time index. Returns stats, or None when another build of this case is running and
    ``wait`` is False, or when cancelled."""
    lock = _lock_for(case_root)
    if not lock.acquire(blocking=wait):
        return None
    try:
        return _build(Path(case_root), progress or (lambda m, d, t: None), cancel or threading.Event())
    finally:
        lock.release()


def _build(case_root: Path, progress, cancel: threading.Event) -> dict | None:
    t0 = time.time()
    case_db = case_root / "case.db"
    if not case_db.exists():
        raise FileNotFoundError(case_db)
    conn = _open(path(case_root))
    try:
        conn.execute("ATTACH DATABASE ? AS c", (f"file:{case_db.as_posix()}?mode=ro",))
        conn.execute("PRAGMA temp_store = FILE")
        conn.execute("PRAGMA cache_size = -65536")              # 64 MiB
        sig = signature(conn, "c")
        sources = detect(conn)
        conn.execute("DROP TABLE IF EXISTS temp.stage")
        conn.execute("CREATE TEMP TABLE stage (ts INTEGER NOT NULL, src INTEGER NOT NULL, rid INTEGER NOT NULL)")
        total = 0
        conn.execute("BEGIN")
        for i, s in enumerate(sources):
            if cancel.is_set():
                conn.execute("ROLLBACK")
                return None
            progress(f"Indexing times: {s['title']}", i, len(sources) + 2)
            s["id"] = i + 1
            e = ts_expr(s["column_name"])
            before = conn.execute("SELECT COALESCE(MAX(rowid), 0) FROM temp.stage").fetchone()[0]
            try:
                cur = conn.execute(f"INSERT INTO temp.stage SELECT ts, {s['id']}, rowid FROM "
                                   f"(SELECT {e} AS ts, rowid FROM c.{q(s['table_name'])}) "
                                   f"WHERE ts BETWEEN {MIN_US} AND {MAX_US}")
                s["rows"] = cur.rowcount
                s["first"], s["last"] = conn.execute(
                    "SELECT MIN(ts), MAX(ts) FROM temp.stage WHERE rowid > ?", (before,)).fetchone()
            except sqlite3.Error as ex:                     # one odd table must not stop the rest
                log.warning("Time index: %s.%s skipped: %s", s["table_name"], s["column_name"], ex)
                s["rows"] = 0
            total += s["rows"]
        conn.execute("COMMIT")
        sources = [s for s in sources if s["rows"]]

        progress("Indexing times: sorting", len(sources), len(sources) + 2)
        conn.execute("BEGIN")
        for t in ("timeline_new", "timeline_sources_new", "timeline_buckets_new"):
            conn.execute(f"DROP TABLE IF EXISTS {t}")
        conn.execute("CREATE TABLE timeline_new (ts INTEGER NOT NULL, src INTEGER NOT NULL, rid INTEGER NOT NULL, "
                     "PRIMARY KEY (ts, src, rid)) WITHOUT ROWID")
        conn.execute("INSERT INTO timeline_new SELECT ts, src, rid FROM temp.stage ORDER BY ts, src, rid")
        conn.execute("CREATE TABLE timeline_buckets_new (b INTEGER NOT NULL, src INTEGER NOT NULL, n INTEGER NOT NULL, "
                     "PRIMARY KEY (b, src)) WITHOUT ROWID")
        conn.execute(f"INSERT INTO timeline_buckets_new SELECT ts / {BUCKET_US}, src, COUNT(*) FROM temp.stage "
                     "GROUP BY 1, 2 ORDER BY 1, 2")
        conn.execute("CREATE TABLE timeline_sources_new (id INTEGER PRIMARY KEY, table_name TEXT NOT NULL, "
                     "column_name TEXT NOT NULL, label TEXT NOT NULL, layer TEXT NOT NULL, title TEXT NOT NULL, "
                     "rows INTEGER NOT NULL, first_ts INTEGER, last_ts INTEGER)")
        conn.executemany("INSERT INTO timeline_sources_new VALUES (?,?,?,?,?,?,?,?,?)",
                         [(s["id"], s["table_name"], s["column_name"], s["label"], s["layer"], s["title"], s["rows"],
                           s["first"], s["last"]) for s in sources])
        if cancel.is_set():
            conn.execute("ROLLBACK")
            return None
        progress("Indexing times: finishing", len(sources) + 1, len(sources) + 2)
        # swap: readers see the old index until this commits, then the new one
        for t in ("timeline", "timeline_sources", "timeline_buckets"):
            conn.execute(f"DROP TABLE IF EXISTS {t}")
            conn.execute(f"ALTER TABLE {t}_new RENAME TO {t}")
        stats = {"times": total, "sources": len(sources), "seconds": round(time.time() - t0, 1)}
        conn.execute("INSERT OR REPLACE INTO meta VALUES ('signature', ?)", (sig,))
        conn.execute("INSERT OR REPLACE INTO meta VALUES ('stats', ?)", (json.dumps(stats),))
        conn.execute("COMMIT")
        conn.execute("DROP TABLE IF EXISTS temp.stage")
        log.info("Time index built: %s times from %s columns in %s s", total, len(sources), stats["seconds"])
        return stats
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


# -- reading ---------------------------------------------------------------------------------
class TimeIndex:
    """Read-only access for the GUI (its own connection; safe to use from one thread at a time)."""

    def __init__(self, case_root: Path):
        self.path = path(case_root)
        self.conn = _open(self.path, readonly=True)

    def close(self) -> None:
        self.conn.close()

    def sources(self) -> list[dict]:
        cur = self.conn.execute("SELECT * FROM timeline_sources ORDER BY layer, title, label")
        names = [d[0] for d in cur.description]
        return [dict(zip(names, r)) for r in cur.fetchall()]

    def span(self) -> tuple[int | None, int | None]:
        return self.conn.execute("SELECT MIN(ts), MAX(ts) FROM timeline").fetchone()

    def count(self, start: int | None, end: int | None, srcs: list[int] | None = None) -> int:
        where, params = _range(start, end, srcs)
        return self.conn.execute(f"SELECT COUNT(*) FROM timeline{where}", params).fetchone()[0]

    def buckets(self, srcs: list[int] | None = None) -> list[tuple[int, int]]:
        """[(15-minute slot, count)] over the chosen sources, in time order."""
        if srcs is None:
            sql, params = "SELECT b, SUM(n) FROM timeline_buckets GROUP BY b ORDER BY b", ()
        else:
            ph = ",".join("?" * len(srcs)) or "NULL"
            sql, params = f"SELECT b, SUM(n) FROM timeline_buckets WHERE src IN ({ph}) GROUP BY b ORDER BY b", srcs
        return self.conn.execute(sql, params).fetchall()

    def page(self, start: int | None, end: int | None, after: tuple[int, int, int] | None = None,
             limit: int = 500, srcs: list[int] | None = None) -> list[tuple[int, int, int]]:
        """Times in order, ``limit`` at a time, continuing after the (ts, src, rid) key ``after``."""
        where, params = _range(start, end, srcs)
        if after is not None:
            where += (" AND " if where else " WHERE ") + "(ts, src, rid) > (?, ?, ?)"
            params += list(after)
        return self.conn.execute(f"SELECT ts, src, rid FROM timeline{where} ORDER BY ts, src, rid LIMIT {int(limit)}",
                                 params).fetchall()


    def latest(self, before: int | None = None) -> int | None:
        """The newest time, ignoring times after ``before`` (e.g. now: certificate and licence expiry dates
        lie in the future and are not activity)."""
        if before is None:
            return self.conn.execute("SELECT MAX(ts) FROM timeline").fetchone()[0]
        return self.conn.execute("SELECT MAX(ts) FROM timeline WHERE ts <= ?", (int(before),)).fetchone()[0]

    def bucket_rows(self) -> list[tuple[int, int, int]]:
        """[(15-minute slot, source id, count)]: everything the activity map draws, in one small query."""
        return self.conn.execute("SELECT b, src, n FROM timeline_buckets").fetchall()

    def view(self, start: int | None, end: int | None, srcs: list[int] | None) -> "TimelineView":
        return TimelineView(self.conn, start, end, srcs)


class TimelineView:
    """The times in a range, for chosen sources, as a numbered list: row n can be read without counting the rows
    before it. The per-slot counts (timeline_buckets) say which 15-minute slot row n falls in, so a read skips at
    most one slot's rows. Opening a view costs one small query, whatever the size of the index."""

    def __init__(self, conn: sqlite3.Connection, start: int | None, end: int | None, srcs: list[int] | None):
        self.conn, self.start, self.end = conn, start, end
        self.srcs = None if srcs is None else sorted({int(s) for s in srcs})
        self.slots: list[int] = []
        self.cum: list[int] = []
        if self.srcs == []:
            self.total = 0
            return
        conds, params = [], []
        if self.srcs is not None:
            conds.append(f"src IN ({','.join(str(s) for s in self.srcs)})")
        if start is not None:
            conds.append("b >= ?")
            params.append(start // BUCKET_US)
        if end is not None:
            conds.append("b <= ?")
            params.append(end // BUCKET_US)
        where = (" WHERE " + " AND ".join(conds)) if conds else ""
        rows = conn.execute(f"SELECT b, SUM(n) FROM timeline_buckets{where} GROUP BY b ORDER BY b", params).fetchall()
        self.slots = [r[0] for r in rows]
        counts = [r[1] for r in rows]
        # a range that starts or ends inside a slot: count that slot's rows exactly
        edges = set()
        if start is not None and self.slots and self.slots[0] == start // BUCKET_US:
            edges.add(0)
        if end is not None and self.slots and self.slots[-1] == end // BUCKET_US:
            edges.add(len(self.slots) - 1)
        for i in edges:
            lo = max(self.slots[i] * BUCKET_US, start if start is not None else 0)
            hi = min((self.slots[i] + 1) * BUCKET_US - 1, end if end is not None else MAX_US)
            counts[i] = self._count(lo, hi)
        total, self.cum = 0, []
        for n in counts:
            total += n
            self.cum.append(total)
        self.total = total

    def _src_sql(self) -> str:
        return "" if self.srcs is None else f" AND src IN ({','.join(str(s) for s in self.srcs)})"

    def _count(self, lo: int, hi: int) -> int:
        return self.conn.execute(f"SELECT COUNT(*) FROM timeline WHERE ts BETWEEN ? AND ?{self._src_sql()}",
                                 (lo, hi)).fetchone()[0]

    def rows(self, first: int, n: int) -> list[tuple[int, int, int]]:
        """Rows first .. first + n - 1 (0-based) as (ts, src, rid)."""
        if first < 0 or first >= self.total or n <= 0:
            return []
        i = bisect.bisect_right(self.cum, first)
        skip = first - (self.cum[i - 1] if i else 0)
        lo = self.slots[i] * BUCKET_US
        if self.start is not None:
            lo = max(lo, self.start)
        sql = f"SELECT ts, src, rid FROM timeline WHERE ts >= ?{self._src_sql()}"
        params: list = [lo]
        if self.end is not None:
            sql += " AND ts <= ?"
            params.append(self.end)
        sql += f" ORDER BY ts, src, rid LIMIT {int(n)} OFFSET {int(skip)}"
        return self.conn.execute(sql, params).fetchall()

    def position(self, ts: int) -> int:
        """The row number of the first time at or after ``ts`` (total when there is none)."""
        if not self.total:
            return 0
        b = ts // BUCKET_US
        i = bisect.bisect_left(self.slots, b)
        before = self.cum[i - 1] if i else 0
        if i < len(self.slots) and self.slots[i] == b:
            lo = self.slots[i] * BUCKET_US
            if self.start is not None:
                lo = max(lo, self.start)
            if ts > lo:
                before += self._count(lo, ts - 1)
        return min(before, self.total)


def parse_us(text) -> int | None:
    """An EZ text time ('2024-03-01 10:11:12.1234567', UTC) as microseconds since 1970; None if it is not one.
    The same rule as ts_expr(), for single values in Python."""
    if not text:
        return None
    s = str(text)
    m = _TIME.match(s)
    if not m:
        return None
    y, mo, d, h, mi, sec, frac = m.groups()
    try:
        whole = calendar.timegm(datetime(int(y), int(mo), int(d), int(h), int(mi), int(sec)).timetuple())
    except ValueError:                                   # 31 February, hour 25 ...
        return None
    us = whole * 1_000_000 + (int((frac or "")[:6].ljust(6, "0")) if frac else 0)
    return us if MIN_US <= us <= MAX_US else None


_TIME = re.compile(r"([12]\d{3})-([01]\d)-([0-3]\d)[ T]([0-2]\d):([0-5]\d):([0-5]\d)(?:\.(\d+))?")


# -- what a row is about, in one line --------------------------------------------------------
# The columns that say what a row is about, per tool, in the order they are shown. Missing or empty ones are
# skipped; other tools fall back to the first few columns that are not times, file names of the artifact
# itself or internal numbers.
SUMMARY = {
    "EvtxECmd": ("EventId", "MapDescription", "UserName", "RemoteHost", "PayloadData1", "PayloadData2"),
    "PECmd": ("ExecutableName", "RunCount"),
    "SrumECmd": ("ExeInfo", "UserName", "ProfileName"),
    "RECmd": ("Description", "Url", "ValueName", "ValueData", "BatchKeyPath", "KeyPath"),
    "JLECmd": ("AppIdDescription", "Path", "LocalPath", "TargetIDAbsolutePath", "EntryName", "Arguments"),
    "LECmd": ("LocalPath", "TargetIDAbsolutePath", "NetworkPath", "Arguments"),
    "SBECmd": ("AbsolutePath", "Value"),
    "RBCmd": ("FileName", "FileSize"),
    "MFTECmd": ("ParentPath", "FileName", "Name", "UpdateReasons", "FileSize"),
    "AmcacheParser": ("FullPath", "Name", "ProductName", "SHA1"),
    "AppCompatCacheParser": ("Path", "Executed"),
    "RecentFileCacheParser": ("SourceFile",),
    "WxTCmd": ("Executable", "DisplayText", "ContentInfo"),
    "SQLECmd": ("URL", "Url", "Title", "url", "title"),
}
_NOT_SUMMARY = re.compile(r"^(source(file|filename|name|created|modified|accessed)|id|.*id$|.*number$|hash|"
                          r"chunknumber|keywords|payload|renderinginfo|extradataoffset|hiddenrecord)$", re.I)


def summary(tool: str, columns: list[str], values, limit: int = 4) -> str:
    """One line saying what a row is about, e.g. 'Event 4624 · Successful logon · alice · 10.0.0.5'."""
    row = {c: ("" if v is None else str(v).strip()) for c, v in zip(columns, values)}
    parts: list[str] = []
    wanted = SUMMARY.get(tool)
    if wanted:
        parent, name = row.get("ParentPath", ""), row.get("FileName", "")
        for c in wanted:
            v = row.get(c, "")
            if not v or v in parts:
                continue
            if c == "ParentPath" and name:                       # $MFT: one path, not two fields
                v = parent.rstrip("\\") + "\\" + name
            elif c == "FileName" and parent and tool == "MFTECmd":
                continue
            elif c == "EventId":
                v = f"Event {v}"
            elif c == "RunCount":
                v = f"run {v} time{'s' if v != '1' else ''}"
            elif c == "FileSize":
                v = f"{v} bytes"
            parts.append(v)
            if len(parts) >= limit + 2:
                break
    if not parts:
        for c in columns:
            v = row.get(c, "")
            if not v or _NOT_SUMMARY.match(c) or (_CANDIDATE.search(c) and parse_us(v) is not None):
                continue
            parts.append(v)
            if len(parts) >= limit:
                break
    text = " · ".join(p if len(p) <= 160 else p[:160] + "…" for p in parts)
    return text


def _range(start, end, srcs) -> tuple[str, list]:
    conds, params = [], []
    if start is not None:
        conds.append("ts >= ?")
        params.append(int(start))
    if end is not None:
        conds.append("ts <= ?")
        params.append(int(end))
    if srcs is not None:
        conds.append(f"src IN ({','.join('?' * len(srcs)) or 'NULL'})")
        params += list(srcs)
    return (" WHERE " + " AND ".join(conds), params) if conds else ("", params)
