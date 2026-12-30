"""Case workspace: a folder holding everything Hexume produces.

    <case>/
      case.json          case + evidence metadata (from the Imager's .case.json if present)
      case.db            SQLite: extracted files, artifact tables, YARA hits, job log
      examiner.db        the examiner's own work: tags, notes, activity log (never touched by processing)
      index/             rebuildable caches, e.g. the time index (safe to delete)
      extracted/         artifact files copied out of the image (original hierarchy kept)
      ez_output/<tool>/  CSV output of Eric Zimmerman's tools
      logs/              tool stdout/stderr and the processor log

The evidence image itself is never modified; it is only ever opened read-only.
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3
import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .. import APP_NAME, __version__
from .dbschema import upgrade

# Version of case.db's layout. Raise it with a step in MIGRATIONS whenever the layout changes; cases made by
# older versions are upgraded when opened, and older versions refuse cases they cannot read.
SCHEMA_VERSION = 2
MIGRATIONS = {
    2: "CREATE INDEX IF NOT EXISTS extracted_files_path ON extracted_files(image_path);",
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    module TEXT, status TEXT, started TEXT, finished TEXT, message TEXT
);
CREATE TABLE IF NOT EXISTS extracted_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    category TEXT,          -- target group, e.g. "Registry", "Event logs"
    image_path TEXT,        -- path inside the image, e.g. C:/Windows/System32/config/SYSTEM
    local_path TEXT,        -- path inside the case folder
    size INTEGER,
    sha256 TEXT,
    mtime TEXT, atime TEXT, ctime TEXT, btime TEXT
);
CREATE TABLE IF NOT EXISTS artifact_tables (
    table_name TEXT PRIMARY KEY,
    module TEXT,            -- e.g. "PECmd"
    category TEXT,          -- e.g. "Execution"
    title TEXT,             -- human readable
    source_csv TEXT,
    row_count INTEGER,
    columns TEXT            -- JSON list
);
CREATE TABLE IF NOT EXISTS artifact_groups (
    table_name TEXT,        -- artifact table split into views, e.g. evtx__eventlogs
    column_name TEXT,       -- column the views filter on, e.g. "Channel"
    value TEXT,             -- e.g. "Microsoft-Windows-PowerShell/Operational"
    title TEXT,             -- human readable, e.g. "PowerShell (Operational)"
    row_count INTEGER,
    sort_key INTEGER,       -- display order within the table's group
    PRIMARY KEY (table_name, value)
);
CREATE TABLE IF NOT EXISTS yara_hits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule TEXT, namespace TEXT, tags TEXT, meta TEXT,
    image_path TEXT, size INTEGER, sha256 TEXT, mtime TEXT,
    matched_strings TEXT, scanned TEXT
);
CREATE INDEX IF NOT EXISTS extracted_files_path ON extracted_files(image_path);
"""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class CaseInfo:
    case_number: str = ""
    evidence_number: str = ""
    investigator: str = ""
    entity: str = ""
    description: str = ""
    notes: str = ""
    primary_copy_serial: str = ""
    image_path: str = ""
    image_md5: str = ""
    image_sha1: str = ""
    image_blake3: str = ""
    imager_record: str = ""          # path of the Imager's .case.json, if found
    created: str = field(default_factory=utc_now)
    processor_version: str = __version__

    @staticmethod
    def from_imager_record(record_path: Path, image_path: Path) -> "CaseInfo":
        """Pre-fill from the Hexume Imager's <name>.case.json next to the image."""
        data = json.loads(record_path.read_text(encoding="utf-8"))
        c = data.get("case", {})
        a = data.get("acquisition", {})
        acq = a.get("hashes") or a.get("containerHashes") or {}     # disk image / collection container
        return CaseInfo(
            case_number=c.get("caseNumber", ""),
            evidence_number=c.get("evidenceNumber", ""),
            investigator=c.get("investigator", ""),
            entity=c.get("entity", ""),
            description=c.get("description", ""),
            notes=c.get("notes", ""),
            primary_copy_serial=c.get("primaryCopyStorage", {}).get("serial", ""),
            image_path=str(image_path),
            image_md5=acq.get("md5", ""),
            image_sha1=acq.get("sha1", ""),
            image_blake3=acq.get("blake3", ""),
            imager_record=str(record_path),
        )


def find_imager_record(image_path: Path) -> Path | None:
    """<name>.E01 -> <name>.case.json (written by the Hexume Imager)."""
    stem = image_path.name
    stem = re.sub(r"\.(E01|Ex01|e01|dd|raw|img|001|zip)$", "", stem)
    candidate = image_path.with_name(stem + ".case.json")
    return candidate if candidate.exists() else None


class Case:
    """A case workspace. Thread-safe for the simple writes the pipeline does."""

    def __init__(self, root: Path):
        self.root = Path(root)
        self.extracted = self.root / "extracted"
        self.ez_output = self.root / "ez_output"
        self.logs = self.root / "logs"
        self.index_dir = self.root / "index"
        self.db_path = self.root / "case.db"
        self._lock = threading.RLock()
        self._db: sqlite3.Connection | None = None
        self._examiner = None
        self.info = CaseInfo()

    # ------------------------------------------------------------------ setup
    @classmethod
    def create(cls, root: Path, info: CaseInfo) -> "Case":
        root = Path(root)
        if (root / "case.json").exists():
            raise FileExistsError(f"A case already exists in {root}")
        case = cls(root)
        for d in (case.root, case.extracted, case.ez_output, case.logs):
            d.mkdir(parents=True, exist_ok=True)
        case.info = info
        case.save_info()
        case.db  # create schema
        case.set_meta("created_by", f"{APP_NAME} {__version__}")
        return case

    @classmethod
    def open(cls, root: Path) -> "Case":
        case = cls(root)
        data = json.loads((case.root / "case.json").read_text(encoding="utf-8"))
        known = {k: v for k, v in data.items() if k in CaseInfo.__dataclass_fields__}
        case.info = CaseInfo(**known)
        case.db                 # upgrade an older case now, or refuse one from a newer Hexume, before anything reads it
        return case

    def save_info(self) -> None:
        (self.root / "case.json").write_text(json.dumps(asdict(self.info), indent=2), encoding="utf-8")

    # --------------------------------------------------------------- database
    @property
    def db(self) -> sqlite3.Connection:
        with self._lock:
            if self._db is None:
                db = sqlite3.connect(self.db_path, check_same_thread=False, isolation_level=None, timeout=30)
                try:
                    db.execute("PRAGMA journal_mode=WAL")
                    db.execute("PRAGMA synchronous=NORMAL")
                    found = upgrade(db, "case", SCHEMA, SCHEMA_VERSION, MIGRATIONS)
                except Exception:
                    db.close()
                    raise
                self._db = db
                if 0 < found < SCHEMA_VERSION:
                    self.log(f"Case format upgraded from {found} to {SCHEMA_VERSION}")
            return self._db

    @property
    def examiner(self):
        """The examiner's own work (tags, notes, activity log) in examiner.db, opened on first use."""
        with self._lock:
            if self._examiner is None:
                from .examiner import ExaminerDB
                self._examiner = ExaminerDB(self.root / "examiner.db")
            return self._examiner

    def close(self) -> None:
        with self._lock:
            if self._examiner is not None:
                self._examiner.close(backup=True)
                self._examiner = None
            if self._db is not None:
                self._db.close()
                self._db = None

    def execute(self, sql: str, params: tuple | list = ()) -> sqlite3.Cursor:
        with self._lock:
            return self.db.execute(sql, params)

    def set_meta(self, key: str, value: str) -> None:
        self.execute("INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)", (key, value))

    def get_meta(self, key: str, default: str = "") -> str:
        row = self.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row[0] if row else default

    # ------------------------------------------------------------------- jobs
    def job_started(self, module: str) -> int:
        cur = self.execute("INSERT INTO jobs(module, status, started) VALUES (?, 'running', ?)", (module, utc_now()))
        return int(cur.lastrowid)

    def job_finished(self, job_id: int, status: str, message: str = "") -> None:
        self.execute("UPDATE jobs SET status = ?, finished = ?, message = ? WHERE id = ?",
                     (status, utc_now(), message, job_id))

    def processing_summary(self) -> dict:
        """What processing has done in this case, from the job log.

        processed   False until a processing module has run (or artifacts exist from an older case)
        finished    when the last module finished (ISO UTC), "" if unknown
        modules     modules that have run, by key, with their latest status
        failed      keys whose latest run failed
        stopped     the last run was stopped before every module ran
        unfinished  a module was still marked running (the app closed mid-run)
        """
        rows = self.execute("SELECT module, status, finished, message FROM jobs WHERE module != 'extract' "
                            "ORDER BY id").fetchall()
        latest: dict[str, tuple[str, str, str]] = {}
        for module, status, finished, message in rows:
            latest[module] = (status or "", finished or "", message or "")
        has_tables = self.execute("SELECT COUNT(*) FROM artifact_tables").fetchone()[0] > 0
        return {
            "processed": bool(latest) or has_tables,
            "finished": max((f for _s, f, _m in latest.values() if f), default=""),
            "modules": {k: s for k, (s, _f, _m) in latest.items()},
            "failed": [k for k, (s, _f, _m) in latest.items() if s == "failed"],
            "stopped": any(s == "skipped" and m == "Cancelled" for s, _f, m in latest.values()),
            "unfinished": any(s == "running" for s, _f, _m in latest.values()),
        }

    # -------------------------------------------------------------- artifacts
    def artifact_tables(self) -> list[dict]:
        rows = self.execute(
            "SELECT table_name, module, category, title, source_csv, row_count, columns "
            "FROM artifact_tables ORDER BY category, title").fetchall()
        keys = ("table_name", "module", "category", "title", "source_csv", "row_count", "columns")
        out = []
        for r in rows:
            d = dict(zip(keys, r))
            d["columns"] = json.loads(d["columns"] or "[]")
            out.append(d)
        return out

    def artifact_groups(self) -> dict[str, list[dict]]:
        """Views of split tables (e.g. one per event log), by table name, in display order."""
        rows = self.execute("SELECT table_name, column_name, value, title, row_count FROM artifact_groups "
                            "ORDER BY table_name, sort_key, row_count DESC, title").fetchall()
        out: dict[str, list[dict]] = {}
        for t, col, val, title, n in rows:
            out.setdefault(t, []).append({"table_name": t, "column": col, "value": val, "title": title,
                                          "row_count": n})
        return out

    def log(self, message: str) -> None:
        logging.getLogger("dfir.case").info("[%s] %s", self.root.name, message)    # app log copy
        with self._lock:
            with open(self.logs / "processor.log", "a", encoding="utf-8") as f:
                f.write(f"{utc_now()}  {message}\n")
