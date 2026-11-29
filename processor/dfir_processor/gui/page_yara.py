"""User-files bucket: YARA-X scan with the investigator's own rules."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QAbstractItemView, QButtonGroup, QComboBox, QFileDialog, QLineEdit, QMessageBox,
                               QProgressBar, QPushButton, QRadioButton, QSplitter, QTableView, QTextBrowser,
                               QVBoxLayout, QWidget)

from ..core.yarascan import YaraScanner, compile_rules, default_scope
from . import theme
from .page_artifacts import row_html
from .sql_model import SqliteTableModel
from .widgets import Card, PageHeader, hbox, label
from .workers import Task

HIT_COLUMNS = ["rule", "namespace", "tags", "image_path", "size", "mtime", "sha256", "matched_strings", "meta", "scanned"]


class YaraPage(QWidget):
    def __init__(self, state, parent=None):
        super().__init__(parent)
        self.state = state
        self.task: Task | None = None
        self.model: SqliteTableModel | None = None

        lay = QVBoxLayout(self)
        lay.setContentsMargins(36, 30, 36, 24)
        lay.setSpacing(14)
        lay.addWidget(PageHeader("YARA", "Scan user files with your own rules. Files are read from the evidence "
                                         "in memory - nothing is extracted or executed."))

        card = Card()
        self.rules = QLineEdit(state.rules_folder)
        self.rules.setPlaceholderText("Folder with .yar / .yara files (e.g. YARA Forge, signature-base)")
        pick = QPushButton("Choose…")
        card.add(hbox(label("Rules", "secondary"), self.rules, pick, spacing=12))
        self.rules_status = label("", "tertiary", wrap=True)
        card.add(self.rules_status)

        self.scope_group = QButtonGroup(self)
        self.r_users = QRadioButton("User files")
        self.r_users.setToolTip("Desktop, Documents, Downloads, Pictures, Videos, Music, OneDrive, AppData\\Roaming and Temp of every profile")
        self.r_system = QRadioButton("Entire system drive")
        self.r_custom = QRadioButton("Folder in evidence:")
        self.r_users.setChecked(True)
        for i, r in enumerate((self.r_users, self.r_system, self.r_custom)):
            self.scope_group.addButton(r, i)
        self.custom = QLineEdit()
        self.custom.setPlaceholderText("C:/Users/alice/Downloads")
        self.custom.setEnabled(False)
        self.max_size = QComboBox()
        for mb in (16, 64, 256, 1024):
            self.max_size.addItem(f"Files up to {mb} MB", mb)
        self.max_size.setCurrentIndex(1)
        card.add(hbox(label("Scope", "secondary"), self.r_users, self.r_system, self.r_custom, self.custom, None,
                      spacing=14))

        self.scan_btn = QPushButton("Scan")
        self.scan_btn.setObjectName("primary")
        self.stop_btn = QPushButton("Stop")
        self.stop_btn.setVisible(False)
        self.progress_text = label("", "tertiary")
        card.add(hbox(self.progress_text, None, self.max_size, self.stop_btn, self.scan_btn, spacing=10))
        self.bar = QProgressBar()
        self.bar.setRange(0, 1000)
        self.bar.setVisible(False)
        card.add(self.bar)
        lay.addWidget(card)

        self.summary = label("", "sectionTitle")
        lay.addWidget(self.summary)
        self.table = QTableView()
        self.table.setAlternatingRowColors(True)
        self.table.setShowGrid(False)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.setSortingEnabled(True)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(28)
        self.table.horizontalHeader().setDefaultSectionSize(170)
        self.table.horizontalHeader().setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        self.detail = QTextBrowser()
        self.detail.setMinimumWidth(260)
        split = QSplitter(Qt.Horizontal)
        split.addWidget(self.table)
        split.addWidget(self.detail)
        split.setStretchFactor(0, 3)
        split.setStretchFactor(1, 1)
        lay.addWidget(split, 1)

        pick.clicked.connect(self._pick_rules)
        self.rules.editingFinished.connect(lambda: setattr(self.state, "rules_folder", self.rules.text().strip()))
        self.r_custom.toggled.connect(self.custom.setEnabled)
        self.scan_btn.clicked.connect(self.start)
        self.stop_btn.clicked.connect(self.stop)
        state.caseChanged.connect(self.reload)
        state.busyChanged.connect(lambda b: self.scan_btn.setEnabled(not b and bool(self.state.source)))
        self.reload()

    def _pick_rules(self):
        d = QFileDialog.getExistingDirectory(self, "Select YARA rules folder", self.rules.text())
        if d:
            self.rules.setText(str(Path(d)))
            self.state.rules_folder = self.rules.text()

    def reload(self):
        case = self.state.case
        self.scan_btn.setEnabled(bool(case and self.state.source) and not self.state.busy)
        if not case:
            return
        self.model = SqliteTableModel(case.db_path, self)    # fresh read-only view of case.db
        self.table.setModel(self.model)
        self.table.selectionModel().currentRowChanged.connect(self._row_selected)
        self.model.set_table("yara_hits", HIT_COLUMNS)
        n = self.model.total
        rules = case.execute("SELECT COUNT(DISTINCT rule) FROM yara_hits").fetchone()[0]
        self.summary.setText(f"{n:,} matches · {rules} rules" if n else "No matches")
        self.detail.setHtml(f"<p style='color:{theme.TERTIARY}'>Select a match to inspect it.</p>")

    def _row_selected(self, cur, _prev):
        if self.model and cur.isValid():
            self.detail.setHtml(row_html(self.model.columns, self.model.row_values(cur.row())))

    def start(self):
        src, case = self.state.source, self.state.case
        folder = self.rules.text().strip()
        if not (src and case):
            return
        if not folder or not Path(folder).is_dir():
            QMessageBox.information(self, "YARA", "Choose a folder containing YARA rules.")
            return
        self.state.rules_folder = folder
        scope = self.scope_group.checkedId()
        custom = self.custom.text().strip().replace("\\", "/")
        max_mb = self.max_size.currentData()

        def work(task: Task):
            task.report("Compiling rules…", 0, 0)
            rs = compile_rules(Path(folder))
            task.event.emit(rs)
            if not rs.rules:
                raise RuntimeError("No rule file compiled successfully")
            if scope == 0:
                roots = default_scope(src)
            elif scope == 1:
                roots = [src.info.system_drive]
            else:
                roots = [custom]
            scanner = YaraScanner(case, src, rs, max_size=max_mb * 1024 * 1024)
            task.stopper = scanner.cancel.set
            case.log(f"YARA scan of {len(roots)} folder(s) with {rs.count} rule files")
            scanner.scan(roots, task.report)
            return scanner

        self.task = Task(work, self)
        self.task.event.connect(self._rules_compiled)
        self.task.progress.connect(self._progress)
        self.task.succeeded.connect(self._done)
        self.task.failed.connect(lambda e: self._done(None, e))
        self.bar.setVisible(True)
        self.bar.setValue(0)
        self.scan_btn.setVisible(False)
        self.stop_btn.setVisible(True)
        self.state.set_busy(True)
        self.task.start()

    def stop(self):
        if self.task:
            self.stop_btn.setEnabled(False)
            self.task.stop()

    def _rules_compiled(self, rs):
        msg = f"{rs.count} rule file(s) compiled"
        if rs.errors:
            msg += f" · {len(rs.errors)} skipped with errors"
            self.rules_status.setToolTip("\n".join(f"{Path(f).name}: {e}" for f, e in rs.errors[:40]))
        self.rules_status.setText(msg)

    def _progress(self, message: str, done: int, total: int):
        self.progress_text.setText(message if len(message) < 110 else "…" + message[-108:])
        if total:
            self.bar.setValue(int(done * 1000 / total))

    def _done(self, scanner, error: str = ""):
        self.bar.setVisible(False)
        self.scan_btn.setVisible(True)
        self.stop_btn.setVisible(False)
        self.stop_btn.setEnabled(True)
        if error:
            self.progress_text.setText(f"Failed: {error}")
        elif scanner:
            self.progress_text.setText(f"Scanned {scanner.scanned:,} files · {scanner.skipped:,} skipped "
                                       f"(empty, too large or unreadable) · {scanner.hits:,} matches")
        self.task = None
        self.state.set_busy(False)
        self.state.dataChanged.emit()
        self.reload()
