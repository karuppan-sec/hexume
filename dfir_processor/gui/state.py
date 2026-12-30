"""Application state shared by all pages."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QObject, QSettings, Signal

from .. import SETTINGS
from ..core.case import Case
from ..core.evidence import EvidenceSource
from ..core.eztools import ToolSet


class AppState(QObject):
    caseChanged = Signal()       # a case was opened / closed
    dataChanged = Signal()       # processing or a scan added data
    busyChanged = Signal(bool)   # a background task started / finished
    processingChanged = Signal()  # a processing run started, moved on or finished
    themeChanged = Signal()      # light / dark switched: pages re-render the colours they paint
    verificationChanged = Signal()   # the evidence was verified (or a check was stopped)
    timeIndexChanged = Signal()      # the time index (index/timeline.db) was built or rebuilt
    timeRangeChanged = Signal()      # the time range shared by Artifacts, Timeline and Mimir changed

    def __init__(self):
        super().__init__()
        self.settings = QSettings(*SETTINGS)
        self.case: Case | None = None
        self.source: EvidenceSource | None = None
        self.evidence_error = ""     # why the case's evidence is not open, when it is not
        self.processing: dict | None = None   # {"message", "done", "total", "fraction"} while a run is going
        self._busy = False
        self.time_range: tuple[int | None, int | None] | None = None   # microseconds UTC; None = all times
        self._time_index = None
        self.caseChanged.connect(self._drop_time_index)          # connected first: runs before the pages reload
        self.timeIndexChanged.connect(self._drop_time_index)
        self.tools = ToolSet.discover(self.ez_folder)

    # -- settings -------------------------------------------------------------
    @property
    def ez_folder(self) -> str:
        return str(self.settings.value("eztools/folder", "") or "")

    @ez_folder.setter
    def ez_folder(self, path: str) -> None:
        self.settings.setValue("eztools/folder", path)
        self.tools = ToolSet.discover(path)

    @property
    def rules_folder(self) -> str:
        return str(self.settings.value("yara/rules", "") or "")

    @rules_folder.setter
    def rules_folder(self, path: str) -> None:
        self.settings.setValue("yara/rules", path)

    @property
    def debug_logging(self) -> bool:
        return self.settings.value("log/debug", False) in (True, "true", "1", 1)

    @debug_logging.setter
    def debug_logging(self, on: bool) -> None:
        from ..core import applog
        self.settings.setValue("log/debug", bool(on))
        applog.set_debug(bool(on))

    @property
    def verify_sha256(self) -> bool:
        """Compute SHA-256 as well as MD5 and SHA-1 when verifying (same single read, a little more CPU)."""
        return self.settings.value("verify/sha256", True) in (True, "true", "1", 1)

    @verify_sha256.setter
    def verify_sha256(self, on: bool) -> None:
        self.settings.setValue("verify/sha256", bool(on))

    @property
    def verify_blake3(self) -> bool:
        """Compute BLAKE3 too (one recorded at acquisition always is). Saved in the case, it allows a quick check."""
        return self.settings.value("verify/blake3", True) in (True, "true", "1", 1)

    @verify_blake3.setter
    def verify_blake3(self, on: bool) -> None:
        self.settings.setValue("verify/blake3", bool(on))

    @property
    def verify_required(self) -> bool:
        """The guided intake offers no "Skip for now" on the Verify step."""
        return self.settings.value("verify/required", False) in (True, "true", "1", 1)

    @verify_required.setter
    def verify_required(self, on: bool) -> None:
        self.settings.setValue("verify/required", bool(on))

    @property
    def aim_folder(self) -> str:
        return str(self.settings.value("aim/folder", "") or "")

    @aim_folder.setter
    def aim_folder(self, path: str) -> None:
        self.settings.setValue("aim/folder", path)

    # -- case -------------------------------------------------------------------
    def set_case(self, case: Case | None, source: EvidenceSource | None, error: str = "") -> None:
        if self.source and self.source is not source:
            self.source.close()
        if self.case and self.case is not case:
            self.case.close()
        self.case, self.source = case, source
        self.time_range = None
        if case and source and getattr(source.info, "timezone", ""):
            case.set_meta("time_zone", source.info.timezone)  # kept, so it is known while the evidence is away
        self.evidence_error = error if case and not source else ""
        if case:
            recent = [p for p in self.recent_cases() if p != str(case.root)]
            self.settings.setValue("cases/recent", [str(case.root)] + recent[:7])
        self.caseChanged.emit()

    def recent_cases(self) -> list[str]:
        v = self.settings.value("cases/recent", []) or []
        if isinstance(v, str):
            v = [v]
        return [p for p in v if (Path(p) / "case.json").exists()]

    # -- time ---------------------------------------------------------------------
    def set_time_range(self, rng: tuple[int | None, int | None] | None) -> None:
        """Show only what happened between start and end (microseconds UTC, either may be None); None = all."""
        if rng is not None:
            a, b = rng
            if a is None and b is None:
                rng = None
            elif a is not None and b is not None and b < a:
                rng = (b, a)
        if rng != self.time_range:
            self.time_range = rng
            self.timeRangeChanged.emit()

    def time_index(self):
        """The case's time index for reading, or None while it does not exist yet."""
        if self._time_index is None and self.case:
            from ..core import timeindex
            if timeindex.path(self.case.root).exists():
                try:
                    self._time_index = timeindex.TimeIndex(self.case.root)
                    self._time_index.sources()                 # an index from an interrupted build: no tables
                except Exception:
                    self._drop_time_index()
        return self._time_index

    def _drop_time_index(self) -> None:
        if self._time_index is not None:
            try:
                self._time_index.close()
            except Exception:
                pass
            self._time_index = None

    @property
    def time_zone(self) -> str:
        """The evidence's Windows time zone name, "" when not known."""
        return self.case.get_meta("time_zone", "") if self.case else ""

    # -- busy ---------------------------------------------------------------------
    @property
    def busy(self) -> bool:
        return self._busy

    def set_busy(self, b: bool) -> None:
        self._busy = b
        self.busyChanged.emit(b)

    def set_processing(self, progress: dict | None) -> None:
        self.processing = progress
        self.processingChanged.emit()
