"""Orchestrates a processing run: extract -> EZ tools -> import into case.db."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Callable

from .case import Case
from .evidence import EvidenceSource
from .extract import Extractor
from .eztools import MODULES_BY_KEY, Runner, ToolSet
from .importer import import_module_output
from . import timeindex


@dataclass
class ModuleEvent:
    module: str
    status: str        # "pending" | "running" | "done" | "failed" | "skipped"
    message: str = ""
    rows: int = 0


class ProcessingRun:
    def __init__(self, case: Case, source: EvidenceSource, tools: ToolSet, modules: list[str],
                 on_module: Callable[[ModuleEvent], None] | None = None,
                 on_progress: Callable[[str, int, int], None] | None = None):
        self.case = case
        self.source = source
        self.tools = tools
        self.modules = [MODULES_BY_KEY[k] for k in modules]
        self.on_module = on_module or (lambda e: None)
        self.on_progress = on_progress or (lambda m, d, t: None)
        self.cancel = threading.Event()
        self.runner = Runner(case, tools, self.cancel)

    def stop(self) -> None:
        self.cancel.set()
        self.runner.stop()

    def run(self) -> dict[str, ModuleEvent]:
        results: dict[str, ModuleEvent] = {}
        for m in self.modules:
            results[m.key] = ModuleEvent(m.key, "pending")
            self.on_module(results[m.key])

        # 1. Extract everything the selected modules need (once).
        job = self.case.job_started("extract")
        targets = [t for m in self.modules for t in m.targets]
        self.case.log(f"Extracting targets: {', '.join(dict.fromkeys(targets))}")
        inputs = Extractor(self.case, self.source, self.cancel).extract(targets, self.on_progress)
        n_files = sum(len(v) for v in inputs.values())
        self.case.job_finished(job, "done", f"{n_files} files")

        # 2. Run each module and import its CSV output.
        for i, m in enumerate(self.modules):
            if self.cancel.is_set():
                results[m.key] = ModuleEvent(m.key, "skipped", "Cancelled")
                self.on_module(results[m.key])
                continue
            results[m.key] = ModuleEvent(m.key, "running")
            self.on_module(results[m.key])
            self.on_progress(f"{m.title}", i, len(self.modules))
            job = self.case.job_started(m.key)
            try:
                ok, msg = self.runner.run_module(m, inputs)
                rows = 0
                if ok:
                    rows = sum(r for _t, r in import_module_output(self.case, m.key))
                    if not msg and rows == 0:
                        msg = "No records"
                status = "done" if ok else "failed"
                if ok and rows == 0 and msg.startswith("No input"):
                    status = "skipped"          # nothing to parse in this evidence
                ev = ModuleEvent(m.key, status, msg, rows)
            except Exception as e:
                ev = ModuleEvent(m.key, "failed", str(e))
            self.case.job_finished(job, ev.status, ev.message)
            results[m.key] = ev
            self.on_module(ev)
        # 3. Index every time in the artifact tables, and find tagged rows again (their row numbers changed).
        self.after_processing()
        self.on_progress("Processing finished", len(self.modules), len(self.modules))
        return results

    def after_processing(self) -> None:
        n = len(self.modules)
        try:
            stats = timeindex.build(self.case.root, progress=lambda m, d, t: self.on_progress(m, n, n),
                                    cancel=self.cancel)
            if stats:
                self.case.log(f"Time index built: {stats['times']:,} times from {stats['sources']} columns, "
                              f"{stats['seconds']} s")
        except Exception as e:                  # the index is a cache: the app rebuilds it later
            self.case.log(f"Time index could not be built: {e}")
        if (self.case.root / "examiner.db").exists():
            try:
                st = self.case.examiner.relink(self.case.db_path)
                if st["moved"] or st["missing"] or st["found_again"]:
                    self.case.log(f"Tagged items checked after processing: {st['moved']} moved, "
                                  f"{st['found_again']} found again, {st['missing']} no longer found")
            except Exception as e:
                self.case.log(f"Tagged items could not be checked: {e}")
