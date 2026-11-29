"""Artifact viewer: tables grouped by category, searchable, with a row inspector."""

from __future__ import annotations

import csv
from itertools import groupby
from pathlib import Path

from PySide6.QtCore import QModelIndex, Qt, QTimer
from PySide6.QtWidgets import (QAbstractItemView, QFileDialog, QHeaderView, QLineEdit, QPushButton, QSplitter,
                               QTableView, QTextBrowser, QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget)

from . import theme
from .sql_model import SqliteTableModel
from .widgets import PageHeader, glyph_icon, hbox, label
from .workers import Task


def row_html(columns: list[str], values: tuple) -> str:
    """Inspector: small grey field name above its value (empty fields hidden)."""
    parts = []
    for c, v in zip(columns, values):
        v = "" if v is None else str(v)
        if not v:
            continue
        parts.append(f"<div style='color:{theme.TERTIARY};font-size:8.5pt;margin-top:9px'>{_esc(c)}</div>"
                     f"<div style='margin-top:1px'>{_esc(v)}</div>")
    return "".join(parts) or f"<p style='color:{theme.TERTIARY}'>All fields are empty.</p>"


def _esc(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class ArtifactsPage(QWidget):
    def __init__(self, state, parent=None):
        super().__init__(parent)
        self.state = state
        self.model: SqliteTableModel | None = None
        self.current: dict | None = None

        lay = QVBoxLayout(self)
        lay.setContentsMargins(36, 30, 36, 24)
        lay.setSpacing(14)
        self.header = PageHeader("Artifacts", "Parsed results from every processing module.")
        lay.addWidget(self.header)

        self.tree = QTreeWidget()
        self.tree.setHeaderHidden(True)
        self.tree.setColumnCount(2)
        self.tree.setIndentation(14)
        self.tree.setMinimumWidth(220)
        self.tree.setMaximumWidth(340)
        self.tree.header().setStretchLastSection(False)
        self.tree.header().setSectionResizeMode(0, QHeaderView.Stretch)
        self.tree.header().setSectionResizeMode(1, QHeaderView.ResizeToContents)

        right = QWidget()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(0, 0, 0, 0)
        rl.setSpacing(10)
        self.title = label("Select a table", "sectionTitle")
        self.count = label("", "tertiary")
        self.search = QLineEdit()
        self.search.setObjectName("search")
        self.search.setPlaceholderText("Search")
        self.search.addAction(glyph_icon("search", theme.TERTIARY, 14), QLineEdit.LeadingPosition)
        self.search.setFixedWidth(260)
        self.search.setClearButtonEnabled(True)
        self.export = QPushButton("Export CSV…")
        rl.addLayout(hbox(self.title, self.count, None, self.search, self.export, spacing=10))

        self.table = QTableView()
        self.table.setAlternatingRowColors(True)
        self.table.setShowGrid(False)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.setSortingEnabled(True)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(28)
        self.table.horizontalHeader().setHighlightSections(False)
        self.table.horizontalHeader().setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        self.table.horizontalHeader().setDefaultSectionSize(160)
        self.table.setWordWrap(False)
        self.table.setHorizontalScrollMode(QAbstractItemView.ScrollPerPixel)

        self.detail = QTextBrowser()
        self.detail.setOpenLinks(False)
        self.detail.setMinimumWidth(260)

        inner = QSplitter(Qt.Horizontal)
        inner.addWidget(self.table)
        inner.addWidget(self.detail)
        inner.setStretchFactor(0, 3)
        inner.setStretchFactor(1, 1)
        rl.addWidget(inner, 1)

        split = QSplitter(Qt.Horizontal)
        split.addWidget(self.tree)
        split.addWidget(right)
        split.setStretchFactor(0, 0)
        split.setStretchFactor(1, 1)
        split.setSizes([260, 1100])
        lay.addWidget(split, 1)

        self._search_timer = QTimer(self, singleShot=True, interval=300)
        self._search_timer.timeout.connect(self._apply_search)
        self.search.textChanged.connect(lambda: self._search_timer.start())
        self.tree.currentItemChanged.connect(self._table_selected)
        self.export.clicked.connect(self._export)
        state.caseChanged.connect(self.reload)
        state.dataChanged.connect(self.reload)
        self._show_empty()

    def _show_empty(self):
        self.detail.setHtml(f"<p style='color:{theme.TERTIARY}'>Select a row to inspect it.</p>")
        self.export.setEnabled(False)
        self.search.setEnabled(False)

    def reload(self):
        case = self.state.case
        keep = self.current["table_name"] if self.current else None
        self.tree.clear()
        if self.model:
            self.model.clear()
        self.model = None
        self.current = None
        self.title.setText("Select a table")
        self.count.setText("")
        self._show_empty()
        if not case:
            return
        self.model = SqliteTableModel(case.db_path, self)
        self.table.setModel(self.model)
        self.table.selectionModel().currentRowChanged.connect(self._row_selected)
        tables = case.artifact_tables()
        select = None
        for category, items in groupby(tables, key=lambda t: t["category"]):
            items = list(items)
            cat = QTreeWidgetItem([category, f"{sum(t['row_count'] or 0 for t in items):,}"])
            f = cat.font(0)
            f.setWeight(f.Weight.DemiBold)
            cat.setFont(0, f)
            cat.setFlags(Qt.ItemIsEnabled)
            cat.setForeground(1, Qt.gray)
            self.tree.addTopLevelItem(cat)
            for t in items:
                it = QTreeWidgetItem([t["title"], f"{t['row_count'] or 0:,}"])
                it.setData(0, Qt.UserRole, t)
                it.setForeground(1, Qt.gray)
                it.setToolTip(0, f"{t['module']} · {t['source_csv']}")
                cat.addChild(it)
                if t["table_name"] == keep:
                    select = it
            cat.setExpanded(True)
        if not tables:
            self.title.setText("No artifacts yet")
            self.count.setText("Run processing to populate this view.")
        if select:
            self.tree.setCurrentItem(select)

    def _table_selected(self, item: QTreeWidgetItem | None, _prev=None):
        t = item.data(0, Qt.UserRole) if item else None
        if not t or not self.model:
            return
        self.current = t
        self.search.blockSignals(True)
        self.search.clear()
        self.search.blockSignals(False)
        self.model.set_table(t["table_name"], t["columns"])
        self.title.setText(t["title"])
        self._update_count()
        self.export.setEnabled(True)
        self.search.setEnabled(True)
        self.table.horizontalHeader().setSortIndicatorShown(False)
        self.detail.setHtml(f"<p style='color:{theme.TERTIARY}'>Select a row to inspect it.</p>")

    def _update_count(self):
        if self.model and self.current:
            total = self.current["row_count"] or 0
            n = self.model.total
            self.count.setText(f"{n:,} of {total:,} rows" if self.model.filter_text else f"{total:,} rows")

    def _apply_search(self):
        if self.model and self.current:
            self.model.set_filter(self.search.text())
            self._update_count()

    def _row_selected(self, cur: QModelIndex, _prev):
        if not (self.model and cur.isValid()):
            return
        self.detail.setHtml(row_html(self.model.columns, self.model.row_values(cur.row())))

    def _export(self):
        if not (self.model and self.current):
            return
        default = str(Path(self.state.case.root) / f"{self.current['table_name']}.csv")
        path, _ = QFileDialog.getSaveFileName(self, "Export CSV", default, "CSV (*.csv)")
        if not path:
            return
        sql, params = self.model.select_sql()
        cols = list(self.model.columns)
        db = self.state.case.db_path

        def work(task):
            import sqlite3
            conn = sqlite3.connect(f"file:{Path(db).as_posix()}?mode=ro", uri=True)
            n = 0
            with open(path, "w", newline="", encoding="utf-8-sig") as f:
                w = csv.writer(f)
                w.writerow(cols)
                for row in conn.execute(sql, params):
                    w.writerow(row)
                    n += 1
            conn.close()
            return n

        self.export.setEnabled(False)
        self._task = Task(work, self)
        self._task.succeeded.connect(lambda n: (self.export.setEnabled(True),
                                                self.count.setText(f"Exported {n:,} rows")))
        self._task.failed.connect(lambda e: (self.export.setEnabled(True), self.count.setText(e)))
        self._task.start()
