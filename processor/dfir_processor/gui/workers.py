"""Background threads so the window never freezes."""

from __future__ import annotations

import traceback
from typing import Callable

from PySide6.QtCore import QThread, Signal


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

    def report(self, message: str, done: int, total: int) -> None:
        self.progress.emit(message, done, total)

    def run(self) -> None:
        try:
            self.succeeded.emit(self._fn(self))
        except Exception as e:  # surfaced to the user, full trace in the log
            traceback.print_exc()
            self.failed.emit(f"{type(e).__name__}: {e}")

    def stop(self) -> None:
        if self.stopper:
            self.stopper()
