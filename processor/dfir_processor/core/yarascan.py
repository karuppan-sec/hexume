"""User-files bucket: YARA-X scan of files read straight from the evidence.

Nothing is extracted or executed: each file's bytes are read from the image
(up to a size limit) and handed to the YARA-X scanner in memory. The user
supplies the rules (a folder of .yar / .yara files, e.g. YARA Forge or
signature-base). Rule files that fail to compile are reported and skipped.
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .case import Case, utc_now
from .evidence import EvidenceSource
from .targets import USER_FILE_FOLDERS

Progress = Callable[[str, int, int], None]


@dataclass
class RuleSet:
    rules: object = None
    files_ok: list[str] = field(default_factory=list)
    errors: list[tuple[str, str]] = field(default_factory=list)   # (file, error)

    @property
    def count(self) -> int:
        return len(self.files_ok)


def compile_rules(folder: Path) -> RuleSet:
    try:
        import yara_x
    except ImportError as e:  # pragma: no cover
        raise RuntimeError("yara-x is not installed (pip install yara-x)") from e
    rs = RuleSet()
    files = sorted(p for p in Path(folder).rglob("*") if p.suffix.lower() in (".yar", ".yara") and p.is_file())
    good: list[tuple[str, str]] = []
    for p in files:
        try:
            src = p.read_text(encoding="utf-8", errors="replace")
            c = yara_x.Compiler()           # validate each file on its own first
            c.add_source(src, origin=str(p))
            c.build()
            good.append((str(p), src))
        except Exception as e:
            rs.errors.append((str(p), str(e).strip().splitlines()[0] if str(e).strip() else type(e).__name__))
    if good:
        compiler = yara_x.Compiler()
        for path, src in good:
            ns = Path(path).stem.replace(" ", "_")
            compiler.new_namespace(ns)
            try:
                compiler.add_source(src, origin=path)
                rs.files_ok.append(path)
            except Exception as e:   # e.g. duplicate rule names across files in one namespace
                rs.errors.append((path, str(e).strip().splitlines()[0]))
        rs.rules = compiler.build()
    return rs


def default_scope(source: EvidenceSource) -> list[str]:
    """User files of every profile; the whole of every drive when the evidence has no user profiles
    (data disks, USB sticks, installer media)."""
    roots = []
    users = source.users()
    for _user, home in users:
        for sub in USER_FILE_FOLDERS:
            p = f"{home}/{sub}"
            if source.is_dir(p):
                roots.append(p)
    if not users:
        roots = [f"{d}/" for d in source.info.drives]
        logging.getLogger("dfir.yara").info("No user profiles in the evidence - scanning whole drives: %s", roots)
    return roots


class YaraScanner:
    def __init__(self, case: Case, source: EvidenceSource, ruleset: RuleSet,
                 max_size: int = 64 * 1024 * 1024, cancel: threading.Event | None = None):
        self.case = case
        self.source = source
        self.ruleset = ruleset
        self.max_size = max_size
        self.cancel = cancel or threading.Event()
        self.scanned = 0
        self.skipped = 0
        self.hits = 0

    def scan(self, roots: list[str], progress: Progress | None = None) -> int:
        import yara_x
        scanner = yara_x.Scanner(self.ruleset.rules)
        scanner.set_timeout(30)
        files: list[str] = []
        for root in roots:                       # enumerate first so progress has a total
            for dirpath, _dirs, names in self.source.walk(root):
                if self.cancel.is_set():
                    return self.hits
                files += [f"{dirpath}/{n}" for n in names]
                if progress:
                    progress(f"Listing {dirpath}", 0, 0)
        total = len(files)
        for i, path in enumerate(files):
            if self.cancel.is_set():
                break
            if progress and (i % 25 == 0 or i == total - 1):
                progress(path, i, total)
            try:
                st = self.source.stat(path)
                if st.size > self.max_size or st.size == 0:
                    self.skipped += 1
                    continue
                with self.source.open(path) as fh:
                    data = fh.read(self.max_size)
                result = scanner.scan(data)
                self.scanned += 1
            except Exception as e:
                self.skipped += 1
                self.case.log(f"YARA skip {path}: {e}")
                continue
            matches = list(result.matching_rules)
            if not matches:
                continue
            sha = hashlib.sha256(data).hexdigest()
            for rule in matches:
                strings = []
                for pat in rule.patterns:
                    for m in list(pat.matches)[:5]:
                        strings.append(f"{pat.identifier}@{m.offset}")
                self.case.execute(
                    "INSERT INTO yara_hits(rule, namespace, tags, meta, image_path, size, sha256, mtime, matched_strings, scanned) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (rule.identifier, rule.namespace, ", ".join(rule.tags),
                     json.dumps({k: v for k, v in rule.metadata}, default=str),
                     path, st.size, sha, st.mtime, ", ".join(strings), utc_now()))
                self.hits += 1
        if progress:
            progress("Scan finished", total, total)
        return self.hits
