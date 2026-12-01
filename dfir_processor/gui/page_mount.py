"""Mount: present the evidence as a read-only, no-execute drive - one click.

If the WinFsp file-system driver is not on this PC yet, the first click
installs the copy bundled with the Processor (Windows asks once for
permission), then mounts.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

from PySide6.QtCore import QTimer, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import QComboBox, QPushButton, QScrollArea, QVBoxLayout, QWidget

from ..core.mount import bundled_winfsp_msi, free_drive_letters, install_winfsp, winfsp_dll
from . import theme
from .widgets import Card, PageHeader, StatusLabel, hbox, label
from .workers import Task


def mount_command(evidence: str, drive: str, label_text: str, status: str) -> list[str]:
    base = [sys.executable] if getattr(sys, "frozen", False) else [sys.executable, "-m", "dfir_processor"]
    return base + ["--mount", evidence, drive, "--label", label_text, "--status", status]


class MountPage(QWidget):
    def __init__(self, state, parent=None):
        super().__init__(parent)
        self.state = state
        self.proc: subprocess.Popen | None = None
        self.status_file = Path(tempfile.gettempdir()) / "dfir-processor-mount.json"
        self.drive = ""
        self._task: Task | None = None

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        inner = QWidget()
        lay = QVBoxLayout(inner)
        lay.setContentsMargins(36, 30, 36, 30)
        lay.setSpacing(16)
        lay.addWidget(PageHeader("Mount", "Browse the evidence as a drive in Explorer or any tool, with the "
                                          "original folder structure."))

        card = Card()
        self.drive_box = QComboBox()
        self.drive_box.setMinimumWidth(90)
        self.mount_btn = QPushButton("Mount Read-Only")
        self.mount_btn.setObjectName("primary")
        self.open_btn = QPushButton("Open in Explorer")
        self.unmount_btn = QPushButton("Unmount")
        self.status = StatusLabel()
        card.add(hbox(label("Drive letter", "secondary"), self.drive_box, None, self.status, self.open_btn,
                      self.unmount_btn, self.mount_btn, spacing=10))
        self.driver_note = label("", "tertiary", wrap=True)
        card.add(self.driver_note)
        lay.addWidget(card)

        info = Card("Protections")
        for title, text in (
            ("Read-only", "Every write, rename, delete or attribute change is refused by the file system. The "
                          "evidence image itself is opened read-only."),
            ("No execute", "Files carry no execute permission, so Windows refuses to start programs or load DLLs "
                           "from the drive. Folders can still be opened."),
            ("Scripts", "Script files (.ps1, .bat, .js, ...) can be read like any document. An interpreter that is "
                        "deliberately pointed at one could still run it - review scripts as text."),
        ):
            info.add(label(f"<b>{title}</b><br><span style='color:{theme.SECONDARY}'>{text}</span>", wrap=True))
        lay.addWidget(info)
        lay.addStretch()
        scroll.setWidget(inner)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(scroll)

        self.timer = QTimer(self, interval=400)
        self.timer.timeout.connect(self._poll)
        self.mount_btn.clicked.connect(self.mount)
        self.unmount_btn.clicked.connect(self.unmount)
        self.open_btn.clicked.connect(lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(self.drive + "\\")))
        state.caseChanged.connect(self._case_changed)
        self.refresh()

    # -----------------------------------------------------------------------
    def _mounted(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def refresh(self):
        driver = winfsp_dll() is not None
        bundled = bundled_winfsp_msi() is not None
        if driver:
            self.driver_note.setText("")
        elif bundled:
            self.driver_note.setText("The first mount installs the WinFsp file-system driver that comes with the "
                                     "Processor. Windows asks for permission once on this PC.")
        else:
            self.driver_note.setText("The WinFsp file-system driver is not installed and this copy of the Processor "
                                     "does not include it.")
        self.driver_note.setVisible(bool(self.driver_note.text()))

        mounted = self._mounted()
        if not mounted:
            current = self.drive_box.currentText()
            self.drive_box.clear()
            self.drive_box.addItems(free_drive_letters())
            pick = current if self.drive_box.findText(current) >= 0 else "M:"
            if self.drive_box.findText(pick) >= 0:
                self.drive_box.setCurrentIndex(self.drive_box.findText(pick))
        case = self.state.case
        busy = self._task is not None
        can = (driver or bundled) and case is not None and Path(case.info.image_path).exists() and not busy
        self.mount_btn.setVisible(not mounted)
        self.mount_btn.setEnabled(bool(can))
        self.drive_box.setEnabled(not mounted and not busy)
        self.open_btn.setVisible(mounted)
        self.unmount_btn.setVisible(mounted)

    def mount(self):
        if not (self.state.case and self.drive_box.currentText()):
            return
        if winfsp_dll() is None:
            self.status.set("running", "Installing file-system driver (one time)…")
            self._task = Task(lambda _t: install_winfsp(), self)
            self._task.succeeded.connect(self._installed)
            self._task.failed.connect(lambda e: self._installed((False, e)))
            self._task.start()
            self.refresh()
            return
        self._start_mount()

    def _installed(self, result):
        self._task = None
        ok, message = result
        if self.state.case:
            self.state.case.log(f"WinFsp install: {'OK' if ok else 'FAILED'} {message}")
        if not ok:
            self.status.set("failed", message[:90])
            self.status.setToolTip(message)
            self.refresh()
            return
        self._start_mount()

    def _start_mount(self):
        case = self.state.case
        drive = self.drive_box.currentText()
        self.status_file.unlink(missing_ok=True)
        label_text = case.info.evidence_number or case.info.case_number or "Evidence"
        cmd = mount_command(case.info.image_path, drive, label_text, str(self.status_file))
        flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
        log = open(case.logs / "mount.log", "a", encoding="utf-8")
        self.proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                     creationflags=flags)
        case.log(f"MOUNT {drive} (read-only, no-execute) pid {self.proc.pid}")
        self.drive = drive
        self.status.set("running", f"Mounting at {drive}…")
        self.timer.start()
        self.refresh()

    def _poll(self):
        if self.proc is None:
            self.timer.stop()
            return
        state = {}
        try:
            state = json.loads(self.status_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            pass
        if self.proc.poll() is not None:
            self.timer.stop()
            err = state.get("error") or f"mount process exited ({self.proc.returncode}) - see logs/mount.log"
            self.proc = None
            self.status.set("failed", f"Failed: {err}"[:90])
            self.status.setToolTip(err)
            self.refresh()
        elif state.get("state") == "mounted":
            self.status.set("done", f"Mounted read-only at {self.drive}")
            self.timer.stop()
            self.refresh()

    def unmount(self):
        if self._mounted():
            self.proc.terminate()               # WinFsp removes the drive when the process ends
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
            if self.state.case:
                self.state.case.log(f"UNMOUNT {self.drive}")
        self.proc = None
        self.status.set("", "")
        self.refresh()

    def _case_changed(self):
        self.unmount()
        self.refresh()
