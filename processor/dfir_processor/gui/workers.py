"""Background threads so the window never freezes."""

from __future__ import annotations

import logging
import traceback
from typing import Callable

from PySide6.QtCore import QThread, Signal

from ..core.applog import describe

log = logging.getLogger("dfir.task")


class Task(QThread):
    """Runs fn(task) in a worker thread. fn reports through task.report()/task.event()."""

    progress = Signal(str, int, int)      # message, done, total
    event = Signal(object)                # arbitrary payload (e.g. ModuleEvent)
    succeeded = Signal(object)            # return value
    failed = Signal(str)

    def __init__(self, fn: Callable, parent=None):
        super().__init__(parent)
        self._fn = fn
        self.stopper: Callable[[], None] | None = None
        self.trace = ""                   # full traceback of a failure, for "Show Details"

    def report(self, message: str, done: int, total: int) -> None:
        self.progress.emit(message, done, total)

    def run(self) -> None:
        import threading
        name = getattr(self._fn, "__qualname__", "task").replace(".<locals>.<lambda>", "").split(".")[-1]
        threading.current_thread().name = f"task:{name}"      # readable thread names in the log
        try:
            self.succeeded.emit(self._fn(self))
        except Exception as e:  # surfaced to the user (with the root cause); full traceback in the log
            self.trace = traceback.format_exc()
            log.error("Task %s failed: %s", getattr(self._fn, "__qualname__", "?"), describe(e), exc_info=True)
            self.failed.emit(describe(e))

    def stop(self) -> None:
        if self.stopper:
            self.stopper()
