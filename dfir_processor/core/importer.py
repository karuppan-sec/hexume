"""Loads the CSV output of EZ tools into case.db - one table per CSV."""

from __future__ import annotations

import csv
import json
import re
import sys
from pathlib import Path

from .case import Case
from .eventlogs import build_groups, is_event_log_table
from .eztools import MODULES_BY_KEY

csv.field_size_limit(min(sys.maxsize, 2**31 - 1))

# Friendly titles for well-known EZ output files (by suffix after the timestamp).
TITLES = {
    "mft": "$MFT entries", "usnjrnl": "USN journal",
    "pecmd_output": "Prefetch - files", "pecmd_output_timeline": "Prefetch - run timeline",
    "amcache_associatedfileentries": "Amcache - associated files",
    "amcache_unassociatedfileentries": "Amcache - unassociated files",
    "amcache_programentries": "Amcache - programs", "amcache_shortcuts": "Amcache - shortcuts",
    "amcache_devicecontainers": "Amcache - device containers", "amcache_devicepnps": "Amcache - PnP devices",
    "amcache_drivebinaries": "Amcache - drivers", "amcache_driverpackages": "Amcache - driver packages",
    "appcompatcache": "AppCompatCache", "recmd_batch_kroll_batch_output": "Registry (Kroll batch)",
    "lecmd_output": "LNK files", "automaticdestinations": "Jump lists - automatic",
    "customdestinations": "Jump lists - custom", "eventlogs": "All event logs",
    "classiceventlogs": "All classic event logs (.evt)", "rbcmd_output": "Recycle Bin",
    "activity": "Timeline - activity", "activity_packageids": "Timeline - package IDs",
}


def _table_name(module: str, csv_path: Path) -> str:
    stem = re.sub(r"^\d{14}_", "", csv_path.stem)          # EZ timestamp prefix
    name = f"{module}__{stem}".lower()
    name = re.sub(r"[^a-z0-9_]+", "_", name).strip("_")
    if name.startswith("sqlite_"):            # SQLite reserves every name starting with "sqlite_" (browser module)
        name = "sqlecmd" + name[len("sqlite"):]
    return name


def _title(module: str, csv_path: Path) -> str:
    key = re.sub(r"^\d{14}_", "", csv_path.stem).lower()
    if key in TITLES:
        return TITLES[key]
    m = MODULES_BY_KEY.get(module)
    base = m.title if m else module
    pretty = re.sub(r"[_]+", " ", re.sub(r"^\d{14}_", "", csv_path.stem))
    return f"{base} - {pretty}"


def _columns(header: list[str]) -> list[str]:
    cols, seen = [], {}
    for i, h in enumerate(header):
        c = (h or f"col{i}").strip() or f"col{i}"
        n = seen.get(c.lower(), 0)
        seen[c.lower()] = n + 1
        cols.append(c if n == 0 else f"{c}_{n}")
    return cols


def _path_mapper(case: Case):
    """EZ tools see the working copy (<case>/extracted/C/Users/...). Rewrite such
    values to the path inside the evidence (C:/Users/... style) so results read like
    the original system."""
    roots = {str(case.extracted) + "\\", str(case.extracted).replace("\\", "/") + "/"}
    low = [(r.lower(), len(r)) for r in roots]

    def fix(v: str) -> str:
        if len(v) < 4 or v[1:3] not in (":\\", ":/"):
            return v
        lv = v[:len(max(roots, key=len)) + 2].lower()
        for r, n in low:
            if lv.startswith(r):
                rest = v[n:]
                if len(rest) >= 1 and rest[0].isalpha() and (len(rest) == 1 or rest[1] in "\\/"):
                    return rest[0].upper() + ":" + rest[1:].replace("%3A", ":")
        return v
    return fix


def import_csv(case: Case, module: str, csv_path: Path, category: str | None = None) -> tuple[str, int]:
    table = _table_name(module, csv_path)
    fix = _path_mapper(case)
    with open(csv_path, "r", encoding="utf-8-sig", errors="replace", newline="") as f:
        reader = csv.reader(f)
        header = next(reader, None)
        if not header:
            return table, 0
        cols = _columns(header)
        quoted = ['"' + c.replace('"', '""') + '"' for c in cols]
        qcols = ", ".join(quoted)
        with case._lock:
            db = case.db
            db.execute(f'DROP TABLE IF EXISTS "{table}"')
            db.execute(f'CREATE TABLE "{table}" ({", ".join(q + " TEXT" for q in quoted)})')
            ph = ", ".join("?" * len(cols))
            rows = 0
            batch: list[list[str]] = []
            db.execute("BEGIN")
            try:
                for rec in reader:
                    if len(rec) < len(cols):
                        rec = rec + [""] * (len(cols) - len(rec))
                    elif len(rec) > len(cols):
                        rec = rec[:len(cols)]
                    batch.append([fix(v) for v in rec])
                    if len(batch) >= 5000:
                        db.executemany(f'INSERT INTO "{table}" ({qcols}) VALUES ({ph})', batch)
                        rows += len(batch)
                        batch.clear()
                if batch:
                    db.executemany(f'INSERT INTO "{table}" ({qcols}) VALUES ({ph})', batch)
                    rows += len(batch)
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
            mod = MODULES_BY_KEY.get(module)
            db.execute(
                "INSERT OR REPLACE INTO artifact_tables(table_name, module, category, title, source_csv, row_count, columns) "
                "VALUES (?,?,?,?,?,?,?)",
                (table, mod.tool if mod else module, category or (mod.category if mod else "Other"),
                 _title(module, csv_path), str(csv_path.relative_to(case.root)), rows, json.dumps(cols)))
    if is_event_log_table(module, cols):          # one view per log (Security, System, PowerShell, ...)
        build_groups(case, table)
    return table, rows


def import_module_output(case: Case, module: str) -> list[tuple[str, int]]:
    out = []
    folder = case.ez_output / module
    for csv_path in sorted(folder.rglob("*.csv")):
        out.append(import_csv(case, module, csv_path))
    return out
