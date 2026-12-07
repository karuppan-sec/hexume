"""Main window: sidebar + pages."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QSize, Qt
from PySide6.QtWidgets import (QApplication, QFileDialog, QHBoxLayout, QLabel, QListWidget, QListWidgetItem, QMainWindow,
                               QMessageBox, QPushButton, QStackedWidget, QVBoxLayout, QWidget)

from .. import APP_NAME
from ..core import timeindex
from ..core.case import Case
from ..core.evidence import open_evidence
from . import theme
from .page_artifacts import ArtifactsPage
from .page_intake import IntakePage
from .page_mimir import MimirPage
from .page_mount import MountPage
from .page_overview import OverviewPage
from .page_process import ProcessPage
from .page_settings import SettingsPage
from .page_timeline import TimelinePage
from .page_vm import VmPage
from .page_welcome import WelcomePage
from .page_yara import YaraPage
from .state import AppState
from .verify_ui import integrity, tone_color, tone_mark
from .widgets import ThemeSwitch, glyph_icon, label
from .workers import Task

def show_error(parent, title: str, text: str, reason: str, trace: str = "") -> None:
    """Error message with the reason, and the full traceback + log location under "Show Details"."""
    from ..core import applog
    box = QMessageBox(QMessageBox.Critical, title, text, QMessageBox.Ok, parent)
    box.setInformativeText(reason)
    where = applog.log_file() or applog.log_dir()
    box.setDetailedText(((trace.strip() + "\n\n") if trace else "") + f"Log file: {where}")
    box.exec()


NAV = [("overview", "Overview"), ("process", "Process"), ("artifacts", "Artifacts"), ("timeline", "Timeline"),
       ("mimir", "Mimir"),
       ("yara", "YARA"),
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
        logo = QLabel()
        logo.setPixmap(theme.app_icon().pixmap(QSize(32, 32), self.devicePixelRatioF()))
        title = QHBoxLayout()
        title.setSpacing(9)
        title.addWidget(logo)
        title.addWidget(name, 1)
        head.addLayout(title)
        head.addWidget(self.case_caption)
        self.integrity_lbl = label("", "appCaption")       # evidence integrity: verified / not verified / mismatch
        self.integrity_lbl.setTextFormat(Qt.RichText)
        head.addWidget(self.integrity_lbl)
        sl.addLayout(head)
        self.nav = QListWidget()
        self.nav.setIconSize(QSize(18, 18))
        self.nav.setFocusPolicy(Qt.NoFocus)
        for key, text in NAV:
            it = QListWidgetItem(f"  {text}")
            it.setData(Qt.UserRole, key)
            it.setSizeHint(QSize(0, 34))
            self.nav.addItem(it)
        self._nav_icons()
        sl.addWidget(self.nav, 1)
        self.close_btn = QPushButton("Close Case")
        self.close_btn.setObjectName("link")
        self.theme_switch = ThemeSwitch(theme.DARK_MODE)
        self.theme_switch.toggled.connect(self.set_dark)
        bottom = QHBoxLayout()
        bottom.setContentsMargins(0, 0, 4, 0)
        bottom.addWidget(self.close_btn, 0, Qt.AlignLeft | Qt.AlignVCenter)
        bottom.addStretch()
        bottom.addWidget(self.theme_switch, 0, Qt.AlignVCenter)
        sl.addLayout(bottom)
        h.addWidget(side)

        # -- pages ---------------------------------------------------------------
        self.stack = QStackedWidget()
        self.stack.setObjectName("content")
        self.welcome = WelcomePage(self.state)
        self.pages = {
            "overview": OverviewPage(self.state),
            "process": ProcessPage(self.state),
            "artifacts": ArtifactsPage(self.state),
            "timeline": TimelinePage(self.state),
            "mimir": MimirPage(self.state),
            "yara": YaraPage(self.state),
            "mount": MountPage(self.state),
            "vm": VmPage(self.state),
            "settings": SettingsPage(self.state),
        }
        self.intake = IntakePage(self.state, self.pages["process"])
        self.intake.create_case = self._create_case
        self.stack.addWidget(self.welcome)
        self.stack.addWidget(self.intake)
        for p in self.pages.values():
            self.stack.addWidget(p)
        h.addWidget(self.stack, 1)
        self.setCentralWidget(root)

        self.nav.currentItemChanged.connect(self._nav_changed)
        self.welcome.newCase.connect(self.new_case)
        self.welcome.openCase.connect(self.open_case)
        self.pages["process"].openSettings.connect(lambda: self.go("settings"))
        self.pages["overview"].navigate.connect(self.go)
        self.pages["overview"].retryEvidence.connect(
            lambda: self.state.case and not self.state.busy and self._attach_evidence(self.state.case))
        self.pages["artifacts"].navigate.connect(self.go)
        self.pages["mimir"].navigate.connect(self.go)
        self.pages["mimir"].openSource.connect(self.open_source)
        self.pages["timeline"].navigate.connect(self.go)
        self.pages["timeline"].openSource.connect(self.open_source)
        self.close_btn.clicked.connect(self.close_case)
        self.intake.leave.connect(self._leave_intake)
        self.intake.cancelled.connect(lambda: self.stack.setCurrentWidget(self.welcome))
        self.state.verificationChanged.connect(self._show_integrity)
        self.state.caseChanged.connect(self._case_changed)
        self.state.themeChanged.connect(self._retheme_pages)
        self.state.busyChanged.connect(lambda b: self.close_btn.setEnabled(not b))
        self._case_changed()

    # -- appearance -------------------------------------------------------------
    def _nav_icons(self):
        for i in range(self.nav.count()):
            it = self.nav.item(i)
            key = it.data(Qt.UserRole)
            it.setIcon(glyph_icon(key, theme.ACCENT if key != "settings" else theme.SECONDARY))

    def set_dark(self, dark: bool):
        """Switch light / dark live; the choice is remembered for the next start."""
        theme.apply(QApplication.instance(), dark)
        self.state.settings.setValue(theme.SETTING, bool(dark))
        if self.theme_switch.isChecked() != bool(dark):
            self.theme_switch.setChecked(bool(dark))
        self._nav_icons()
        self.state.themeChanged.emit()

    def _retheme_pages(self):
        p = self.pages
        self.welcome.refresh()
        self.intake.retheme()
        self._show_integrity()
        if self.state.case:
            p["overview"].refresh()
            p["process"].refresh()
            p["artifacts"].retheme()
            p["timeline"].retheme()
            p["mimir"].retheme()
            p["yara"].reload()
        p["settings"].retheme()
        self.update()

    def open_source(self, table: str, rowid: int):
        """Mimir / Timeline -> the record behind a fact or a time: its artifact table row, or the YARA match."""
        if table == "yara_hits":
            self.go("yara")
            return
        self.go("artifacts")
        if not self.pages["artifacts"].open_source(table, rowid):
            QMessageBox.information(self, "Open source record", "That record is not in an artifact table.")

    # -- navigation ----------------------------------------------------------
    def go(self, key: str):
        for i in range(self.nav.count()):
            if self.nav.item(i).data(Qt.UserRole) == key:
                self.nav.setCurrentRow(i)
                return

    def _show_integrity(self):
        tone, text, tip = integrity(self.state.case)
        self.integrity_lbl.setText(f"<span style='color:{tone_color(tone)}'>{tone_mark(tone)} {text}</span>"
                                   if text else "")
        self.integrity_lbl.setToolTip(tip)
        self.integrity_lbl.setVisible(bool(text))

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
            # Settings works without a case; Overview then leads back to the start page (new / open case)
            if it.data(Qt.UserRole) not in ("settings", "overview"):
                it.setFlags(Qt.ItemIsEnabled | Qt.ItemIsSelectable if case else Qt.NoItemFlags)
        self.close_btn.setVisible(bool(case))
        self._show_integrity()
        self._ensure_time_index()
        if case:
            i = case.info
            self.case_caption.setText(" · ".join(x for x in (i.case_number, i.evidence_number) if x) or case.root.name)
            self.setWindowTitle(f"{i.case_number or case.root.name} — {APP_NAME}")
            if self.stack.currentWidget() is self.intake:        # the guided intake carries on
                return
            self.go("overview")
            self.stack.setCurrentWidget(self.pages["overview"])
        else:
            self.case_caption.setText("No case open")
            self.setWindowTitle(APP_NAME)
            self.nav.clearSelection()
            self.welcome.refresh()
            self.stack.setCurrentWidget(self.welcome)

    # -- time index -----------------------------------------------------------
    def _ensure_time_index(self):
        """Build the time index in the background when an opened case has none or an outdated one (cases from
        before 0.4, or an index file that was deleted). Processing rebuilds it itself at the end of a run."""
        cancel = getattr(self, "_index_cancel", None)
        if cancel:
            cancel.set()                              # the previous case's build, if any
        case = self.state.case
        if not case or self.state.processing is not None:
            return
        root = case.root
        if not (root / "case.db").exists() or not timeindex.needs_build(root):
            return
        import threading
        self._index_cancel = threading.Event()
        cancel = self._index_cancel
        task = Task(lambda _t: timeindex.build(root, cancel=cancel, wait=False), self)

        def done(stats):
            if stats and self.state.case is case:
                case.log(f"Time index built: {stats['times']:,} times from {stats['sources']} columns, "
                         f"{stats['seconds']} s")
                self.state.timeIndexChanged.emit()

        task.succeeded.connect(done)
        task.failed.connect(lambda err: case.log(f"Time index could not be built: {err}"))
        self._index_task = task
        task.start()

    # -- case lifecycle -----------------------------------------------------
    def new_case(self):
        """The guided intake: evidence, case details, verify, process, review."""
        if self.state.busy:
            return
        if self.state.case:
            self.state.set_case(None, None)
        self.intake.begin()
        self.nav.clearSelection()
        self.stack.setCurrentWidget(self.intake)

    def _create_case(self, folder: Path, info) -> Case:
        """Called by the intake on "Create case": create it, then open the evidence in the background."""
        case = Case.create(folder, info)
        case.log(f"Case created with the guided intake; evidence {info.image_path}")
        self._attach_evidence(case)
        return case

    def _leave_intake(self, key: str):
        if not self.state.case:
            self.stack.setCurrentWidget(self.welcome)
            return
        self.stack.setCurrentWidget(self.pages.get(key, self.pages["overview"]))
        self.go(key if key in self.pages else "overview")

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
            case.log(f"Evidence not found at {image}")
            self.state.set_case(case, None, "missing")      # the Overview says so and offers Retry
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
            self.state.set_case(case, None, err)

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
