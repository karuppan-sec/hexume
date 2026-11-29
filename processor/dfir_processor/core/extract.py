"""Copies artifact files out of the evidence into <case>/extracted.

The original hierarchy is kept (extracted/C/Windows/System32/config/SYSTEM),
every file is hashed (SHA-256) and logged in case.db with its timestamps from
the image, so any finding can be traced back to the source file.
"""

from __future__ import annotations

import hashlib
import threading
from pathlib import Path
from typing import Callable, Iterable

from .case import Case
from .evidence import EvidenceSource, copy_stream, split_drive
from .targets import TARGETS_BY_KEY, Target

Progress = Callable[[str, int, int], None]   # (message, done, total)


def local_path_for(case: Case, image_path: str) -> Path:
    drive, rest = split_drive(image_path)
    safe = [p.replace(":", "%3A") for p in rest.split("/") if p]   # ADS-like names, e.g. $UsnJrnl:$J
    return case.extracted.joinpath((drive or "C:")[0], *safe)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for buf in iter(lambda: f.read(4 * 1024 * 1024), b""):
            h.update(buf)
    return h.hexdigest()


def resolve(source: EvidenceSource, target: Target) -> list[str]:
    """Image paths matching a target (files only)."""
    sysdrive = source.info.system_drive
    found: list[str] = []
    if target.scope == "system":
        for pat in target.patterns:
            found += [p for p in source.glob(f"{sysdrive}/{pat}") if source.is_file(p)]
    elif target.scope == "user":
        for _user, home in source.users():
            for pat in target.patterns:
                found += [p for p in source.glob(f"{home}/{pat}") if source.is_file(p)]
    seen, out = set(), []
    for p in found:
        if p.lower() not in seen:
            seen.add(p.lower())
            out.append(p)
    return out


class Extractor:
    def __init__(self, case: Case, source: EvidenceSource, cancel: threading.Event | None = None):
        self.case = case
        self.source = source
        self.cancel = cancel or threading.Event()

    def extract(self, keys: Iterable[str], progress: Progress | None = None) -> dict[str, list[Path]]:
        """Extract the given targets. Returns target key -> local files."""
        keys = list(dict.fromkeys(keys))
        plan: list[tuple[Target, str]] = []
        results: dict[str, list[Path]] = {k: [] for k in keys}
        for k in keys:
            t = TARGETS_BY_KEY[k]
            if t.scope == "special":
                plan += [(t, name) for name in t.patterns]
            else:
                plan += [(t, p) for p in resolve(self.source, t)]
        total = len(plan)
        for i, (t, item) in enumerate(plan):
            if self.cancel.is_set():
                break
            if progress:
                progress(f"Extracting {item}", i, total)
            try:
                if t.scope == "special":
                    path = self._extract_special(t, item)
                else:
                    path = self._extract_file(t, item)
                if path:
                    results[t.key].append(path)
            except Exception as e:  # keep going: one locked/corrupt file must not stop the run
                self.case.log(f"WARNING extract {item}: {e}")
        if progress:
            progress("Extraction finished", total, total)
        return results

    # ---------------------------------------------------------------------
    def _record(self, t: Target, image_path: str, local: Path, stat=None) -> None:
        self.case.execute(
            "INSERT INTO extracted_files(category, image_path, local_path, size, sha256, mtime, atime, ctime, btime) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (t.category, image_path, str(local.relative_to(self.case.root)), local.stat().st_size, sha256_file(local),
             getattr(stat, "mtime", ""), getattr(stat, "atime", ""), getattr(stat, "ctime", ""),
             getattr(stat, "btime", "")))

    def _extract_file(self, t: Target, image_path: str) -> Path | None:
        dest = local_path_for(self.case, image_path)
        if dest.exists():
            return dest
        self.source.copy_out(image_path, dest)
        try:
            st = self.source.stat(image_path)
        except Exception:
            st = None
        self._record(t, image_path, dest, st)
        return dest

    def _extract_special(self, t: Target, name: str) -> Path | None:
        sysdrive = self.source.info.system_drive
        rel = {"$MFT": "$MFT", "$LogFile": "$LogFile", "$J": "$Extend/$UsnJrnl:$J"}[name]
        image_path = f"{sysdrive}/{rel}"
        dest = local_path_for(self.case, image_path)
        if dest.exists():
            return dest
        stream = self.source.open_special(name)
        if stream is None:
            self.case.log(f"{name} not available in this evidence")
            return None
        with stream:
            copy_stream(stream, dest, skip_leading_zeros=(name == "$J"))
        self._record(t, image_path, dest)
        return dest
