"""Main window: sidebar + pages."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QSize, Qt
from PySide6.QtWidgets import (QFileDialog, QHBoxLayout, QListWidget, QListWidgetItem, QMainWindow, QMessageBox,
                               QPushButton, QStackedWidget, QVBoxLayout, QWidget)

from .. import APP_NAME
from ..core.case import Case
from ..core.evidence import open_evidence
from . import theme
from .page_artifacts import ArtifactsPage
from .page_mount import MountPage
from .page_overview import OverviewPage
from .page_process import ProcessPage
from .page_settings import SettingsPage
from .page_vm import VmPage
from .page_welcome import NewCaseDialog, WelcomePage
from .page_yara import YaraPage
from .state import AppState
from .widgets import glyph_icon, label
from .workers import Task

def show_error(parent, title: str, text: str, reason: str, trace: str = "") -> None:
    """Error message with the reason, and the full traceback + log location under "Show Details"."""
    from ..core import applog
    box = QMessageBox(QMessageBox.Critical, title, text, QMessageBox.Ok, parent)
    box.setInformativeText(reason)
    where = applog.log_file() or applog.log_dir()
    box.setDetailedText(((trace.strip() + "\n\n") if trace else "") + f"Log file: {where}")
    box.exec()


NAV = [("overview", "Overview"), ("process", "Process"), ("artifacts", "Artifacts"), ("yara", "YARA"),
       ("mount", "Mount"), ("vm", "Virtual Machine"), ("settings", "Settings")]


class MainWindow(QMainWindow):
    def __init__(self, state: AppState | None = None):
        super().__init__()
        self.state = state or AppState()
        self.setWindowTitle(APP_NAME)
        self.resize(1320, 840)
        self.setMinimumSize(1000, 640)

        root = QWidget()
        h = QHBoxLayout(root)
        h.setContentsMargins(0, 0, 0, 0)
        h.setSpacing(0)

        # -- sidebar -----------------------------------------------------------
        side = QWidget()
        side.setObjectName("sidebar")
        side.setFixedWidth(232)
        sl = QVBoxLayout(side)
        sl.setContentsMargins(10, 22, 10, 14)
        sl.setSpacing(2)
        name = label(APP_NAME, "appName")
        self.case_caption = label("No case open", "appCaption")
        self.case_caption.setWordWrap(True)
        head = QVBoxLayout()
        head.setContentsMargins(12, 0, 12, 14)
        head.setSpacing(1)
        head.addWidget(name)
        head.addWidget(self.case_caption)
        sl.addLayout(head)
        self.nav = QListWidget()
        self.nav.setIconSize(QSize(18, 18))
        self.nav.setFocusPolicy(Qt.NoFocus)
        for key, text in NAV:
            it = QListWidgetItem(glyph_icon(key, theme.ACCENT if key != "settings" else theme.SECONDARY), f"  {text}")
            it.setData(Qt.UserRole, key)
            it.setSizeHint(QSize(0, 34))
            self.nav.addItem(it)
        sl.addWidget(self.nav, 1)
        self.close_btn = QPushButton("Close Case")
        self.close_btn.setObjectName("link")
        sl.addWidget(self.close_btn, 0, Qt.AlignLeft)
        h.addWidget(side)

        # -- pages ---------------------------------------------------------------
        self.stack = QStackedWidget()
        self.stack.setObjectName("content")
        self.welcome = WelcomePage(self.state)
        self.pages = {
            "overview": OverviewPage(self.state),
            "process": ProcessPage(self.state),
            "artifacts": ArtifactsPage(self.state),
            "yara": YaraPage(self.state),
            "mount": MountPage(self.state),
            "vm": VmPage(self.state),
            "settings": SettingsPage(self.state),
        }
        self.stack.addWidget(self.welcome)
        for p in self.pages.values():
            self.stack.addWidget(p)
        h.addWidget(self.stack, 1)
        self.setCentralWidget(root)

        self.nav.currentItemChanged.connect(self._nav_changed)
        self.welcome.newCase.connect(self.new_case)
        self.welcome.openCase.connect(self.open_case)
        self.pages["process"].openSettings.connect(lambda: self.go("settings"))
        self.close_btn.clicked.connect(self.close_case)
        self.state.caseChanged.connect(self._case_changed)
        self.state.busyChanged.connect(lambda b: self.close_btn.setEnabled(not b))
        self._case_changed()

    # -- navigation ----------------------------------------------------------
    def go(self, key: str):
        for i in range(self.nav.count()):
            if self.nav.item(i).data(Qt.UserRole) == key:
                self.nav.setCurrentRow(i)
                return

    def _nav_changed(self, item, _prev):
        if not item:
            return
        key = item.data(Qt.UserRole)
        if key != "settings" and not self.state.case:
            self.stack.setCurrentWidget(self.welcome)
        else:
            self.stack.setCurrentWidget(self.pages[key])

    def _case_changed(self):
        case = self.state.case
        for i in range(self.nav.count()):
            it = self.nav.item(i)
            if it.data(Qt.UserRole) != "settings":
                it.setFlags(Qt.ItemIsEnabled | Qt.ItemIsSelectable if case else Qt.NoItemFlags)
        self.close_btn.setVisible(bool(case))
        if case:
            i = case.info
            self.case_caption.setText(" · ".join(x for x in (i.case_number, i.evidence_number) if x) or case.root.name)
            self.setWindowTitle(f"{i.case_number or case.root.name} — {APP_NAME}")
            self.go("overview")
            self.stack.setCurrentWidget(self.pages["overview"])
        else:
            self.case_caption.setText("No case open")
            self.setWindowTitle(APP_NAME)
            self.nav.clearSelection()
            self.welcome.refresh()
            self.stack.setCurrentWidget(self.welcome)

    # -- case lifecycle -----------------------------------------------------
    def new_case(self):
        dlg = NewCaseDialog(self)
        if dlg.exec() != NewCaseDialog.Accepted:
            return
        try:
            case = Case.create(dlg.case_folder, dlg.info)
        except Exception as e:
            QMessageBox.critical(self, "New Case", str(e))
            return
        self._attach_evidence(case)

    def open_case(self, folder: str = ""):
        if not folder:
            folder = QFileDialog.getExistingDirectory(self, "Open case folder")
            if not folder:
                return
        if not (Path(folder) / "case.json").exists():
            QMessageBox.information(self, "Open Case", "That folder does not contain a case (case.json).")
            return
        try:
            case = Case.open(Path(folder))
        except Exception as e:
            QMessageBox.critical(self, "Open Case", str(e))
            return
        self._attach_evidence(case)

    def _attach_evidence(self, case: Case):
        image = Path(case.info.image_path)
        if not image.exists():
            QMessageBox.warning(self, "Evidence not found",
                                f"The evidence is not available at\n{image}\n\nThe case opens read-only for review.")
            self.state.set_case(case, None)
            return
        self.case_caption.setText("Opening evidence…")
        self.setCursor(Qt.BusyCursor)
        self._open_task = Task(lambda _t: open_evidence(image), self)

        def ok(src):
            self.unsetCursor()
            case.log(f"Opened evidence {image} ({src.info.kind}, {src.info.os} {src.info.hostname})")
            self.state.set_case(case, src)

        def fail(err):
            self.unsetCursor()
            case.log(f"Could not open evidence {image}: {err}")
            show_error(self, "Could not open evidence", f"The evidence could not be opened:\n{image}", err,
                       self._open_task.trace)
            self.state.set_case(case, None)

        self._open_task.succeeded.connect(ok)
        self._open_task.failed.connect(fail)
        self._open_task.start()

    def close_case(self):
        if self.state.busy:
            return
        self.state.set_case(None, None)

    def closeEvent(self, e):
        if self.state.busy and QMessageBox.question(self, APP_NAME, "A task is still running. Quit anyway?") \
                != QMessageBox.Yes:
            e.ignore()
            return
        self.state.set_case(None, None)
        e.accept()
