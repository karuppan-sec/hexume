"""Artifact viewer: tables grouped by category, searchable, with a row inspector.

Event logs are split into one entry per log (Security, System, PowerShell, ...),
each a view of the EvtxECmd table filtered on its Channel, plus "All event logs".
Search filters the rows; the cells that contain the search text are highlighted
(the matched characters strongest), and the inspector highlights the text in
every field of the selected record.
"""

from __future__ import annotations

import csv
import re
from itertools import groupby
from pathlib import Path

from PySide6.QtCore import QModelIndex, QRect, Qt, QTimer
from PySide6.QtGui import QColor, QFontMetrics, QPainter
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QFileDialog, QHeaderView, QLineEdit, QPushButton,
                               QSplitter, QStackedWidget, QStyle, QStyledItemDelegate, QStyleOptionViewItem, QTableView,
                               QTextBrowser, QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget)

from ..core.eventlogs import ensure_groups, is_event_log_table
from . import theme
from .mimir_view import MimirView
from .sql_model import SqliteTableModel
from .widgets import PageHeader, glyph_icon, hbox, label
from .workers import Task


def _esc(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def mark(text: str, term: str) -> tuple[str, int]:
    """HTML of `text` with every case-insensitive occurrence of `term` highlighted; returns (html, matches)."""
    if not term:
        return _esc(text), 0
    low, t = text.lower(), term.lower()
    out, pos, n = [], 0, 0
    while True:
        i = low.find(t, pos)
        if i < 0:
            out.append(_esc(text[pos:]))
            break
        out.append(_esc(text[pos:i]))
        out.append(f"<span style='background-color:{theme.FIND_MATCH}'>{_esc(text[i:i + len(t)])}</span>")
        pos, n = i + len(t), n + 1
    return "".join(out), n


def row_html(columns: list[str], values: tuple, term: str = "") -> str:
    """Inspector: small grey field name above its value (empty fields hidden). With a search term, matches are
    highlighted, the matching fields' names are marked, and an anchor 'match' sits at the first one."""
    parts, fields, anchor = [], 0, False
    for c, v in zip(columns, values):
        v = "" if v is None else str(v)
        if not v:
            continue
        html, n = mark(v, term)
        name, name_hits = mark(c, term)
        hit = n or name_hits
        if hit:
            fields += 1
        a = ""
        if hit and not anchor:
            a, anchor = "<a name='match'></a>", True
        name_style = f"color:{theme.ACCENT};font-weight:600" if hit else f"color:{theme.TERTIARY}"
        parts.append(f"{a}<div style='{name_style};font-size:8.5pt;margin-top:9px'>{name}</div>"
                     f"<div style='margin-top:1px'>{html}</div>")
    if not parts:
        return f"<p style='color:{theme.TERTIARY}'>All fields are empty.</p>"
    head = ""
    if term:
        head = (f"<div style='color:{theme.SECONDARY};font-size:8.5pt'>"
                + (f"“{_esc(term)}” found in {fields} field{'s' if fields != 1 else ''}" if fields else
                   f"“{_esc(term)}” is not in this record's visible fields") + "</div>")
    return head + "".join(parts)


class FindDelegate(QStyledItemDelegate):
    """Paints cells that contain the search text: soft yellow cell, matched characters in find-yellow."""

    def __init__(self, page: "ArtifactsPage"):
        super().__init__(page.table)
        self.page = page
        self.term = ""

    def paint(self, painter: QPainter, option, index):
        model = self.page.model
        if not self.term or model is None:
            return super().paint(painter, option, index)
        vals = model.row_values(index.row())
        full = vals[index.column()] if index.column() < len(vals) else None
        if not model.matches(full):
            return super().paint(painter, option, index)

        opt = QStyleOptionViewItem(option)
        self.initStyleOption(opt, index)
        text = opt.text
        opt.text = ""
        style = opt.widget.style() if opt.widget else QApplication.style()
        style.drawControl(QStyle.CE_ItemViewItem, opt, painter, opt.widget)    # selection / alternate row
        painter.save()
        painter.setClipRect(option.rect)
        if not opt.state & QStyle.State_Selected:
            painter.fillRect(option.rect, QColor(theme.FIND_CELL))
        painter.setRenderHint(QPainter.Antialiasing)
        painter.setFont(opt.font)
        fm = QFontMetrics(opt.font)
        r = option.rect.adjusted(8, 0, -8, 0)
        t = self.term.lower()
        start = text.lower().find(t)
        if start >= 0 and fm.horizontalAdvance(text[:start + len(t)]) > r.width():
            # the match would be cut off: start shortly before it, so it is visible in the cell
            text = "…" + text[max(0, start - 12):]
        low = text.lower()
        x, pos = r.left(), 0
        painter.setPen(QColor(theme.TEXT))
        while x < r.right():
            i = low.find(t, pos) if t else -1
            end = i if i >= 0 else len(text)
            if end > pos:
                seg = text[pos:end]
                w = fm.horizontalAdvance(seg)
                if x + w > r.right():                 # end the cell with "…" like unhighlighted cells
                    seg = fm.elidedText(seg, Qt.ElideRight, r.right() - x)
                    w = fm.horizontalAdvance(seg)
                painter.drawText(QRect(x, r.top(), w + 2, r.height()), Qt.AlignVCenter | Qt.AlignLeft, seg)
                x += w
            if i < 0:
                break
            seg = text[i:i + len(t)]
            w = fm.horizontalAdvance(seg)
            painter.setPen(Qt.NoPen)
            painter.setBrush(QColor(theme.FIND_MATCH))
            painter.drawRoundedRect(QRect(x - 1, r.top() + 5, w + 2, r.height() - 10), 3, 3)
            painter.setPen(QColor(theme.TEXT))
            painter.drawText(QRect(x, r.top(), w + 2, r.height()), Qt.AlignVCenter | Qt.AlignLeft, seg)
            x += w
            pos = i + len(t)
        painter.restore()


class ArtifactsPage(QWidget):
    def __init__(self, state, parent=None):
        super().__init__(parent)
        self.state = state
        self.model: SqliteTableModel | None = None
        self.current: dict | None = None
        self._groups_task: Task | None = None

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
        self.tree.setMaximumWidth(360)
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
        self.finder = FindDelegate(self)
        self.table.setItemDelegate(self.finder)

        self.detail = QTextBrowser()
        self.detail.setOpenLinks(False)
        self.detail.setMinimumWidth(260)

        inner = QSplitter(Qt.Horizontal)
        inner.addWidget(self.table)
        inner.addWidget(self.detail)
        inner.setStretchFactor(0, 3)
        inner.setStretchFactor(1, 1)
        rl.addWidget(inner, 1)

        self.mimir = MimirView(state)                       # per-user stories (top entry of the tree)
        self.mimir.openSource.connect(self.open_source)
        self.right_stack = QStackedWidget()
        self.right_stack.addWidget(right)
        self.right_stack.addWidget(self.mimir)

        split = QSplitter(Qt.Horizontal)
        split.addWidget(self.tree)
        split.addWidget(self.right_stack)
        split.setStretchFactor(0, 0)
        split.setStretchFactor(1, 1)
        split.setSizes([280, 1100])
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

    @staticmethod
    def _key(entry: dict | None):
        if not entry:
            return None
        if entry.get("mimir"):
            return ("__mimir__", None)
        view = entry.get("view")
        return entry["table_name"], (view["value"] if view else None)

    # -- tree ------------------------------------------------------------------
    def reload(self):
        case = self.state.case
        keep = self._key(self.current)
        self.tree.clear()
        if self.model:
            self.model.clear()
        self.model = None
        self.current = None
        self.finder.term = ""
        self.title.setText("Select a table")
        self.count.setText("")
        self._show_empty()
        self.mimir.reset()
        self.right_stack.setCurrentIndex(0)
        if not case:
            return
        tables = case.artifact_tables()
        groups = case.artifact_groups()
        if any(is_event_log_table(t["module"], t["columns"]) and t["table_name"] not in groups for t in tables) \
                and self._groups_task is None:
            # case processed before event logs were split: build the per-log views once, then show them
            self.title.setText("Preparing event logs…")
            self._groups_task = Task(lambda _t: ensure_groups(case), self)
            self._groups_task.succeeded.connect(lambda _n: (setattr(self, "_groups_task", None), self.reload()))
            self._groups_task.failed.connect(lambda e: (case.log(f"Event log views: {e}"),
                                                        setattr(self, "_groups_task", None)))
            self._groups_task.start()

        self.model = SqliteTableModel(case.db_path, self)
        self.table.setModel(self.model)
        self.table.selectionModel().currentRowChanged.connect(self._row_selected)
        select = None
        if tables:
            mi = QTreeWidgetItem(["Mimir", ""])
            mi.setData(0, Qt.UserRole, {"mimir": True})
            fm = mi.font(0)
            fm.setWeight(fm.Weight.DemiBold)
            mi.setFont(0, fm)
            mi.setForeground(0, QColor(theme.ACCENT))
            mi.setIcon(0, glyph_icon("search", theme.ACCENT, 14))
            mi.setToolTip(0, "Per-user stories stitched together from every artifact")
            self.tree.addTopLevelItem(mi)
            if keep == ("__mimir__", None):
                select = mi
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
                views = groups.get(t["table_name"], [])
                entries = [dict(t, view=None, title=("All event logs" if views else t["title"]))]
                entries += [dict(t, view=v) for v in views]
                for e in entries:
                    v = e["view"]
                    n = v["row_count"] if v else (e["row_count"] or 0)
                    it = QTreeWidgetItem([v["title"] if v else e["title"], f"{n or 0:,}"])
                    it.setData(0, Qt.UserRole, e)
                    it.setForeground(1, Qt.gray)
                    it.setToolTip(0, (f"{v['value'] or '(no channel)'}\n{e['module']} · {e['source_csv']}" if v else
                                      f"{e['module']} · {e['source_csv']}"))
                    if views and not v:
                        fa = it.font(0)
                        fa.setItalic(True)
                        it.setFont(0, fa)
                    cat.addChild(it)
                    if self._key(e) == keep:
                        select = it
            cat.setExpanded(True)
        if not tables:
            self.title.setText("No artifacts yet")
            self.count.setText("Run processing to populate this view.")
        if select:
            self.tree.setCurrentItem(select)

    def _table_selected(self, item: QTreeWidgetItem | None, _prev=None):
        e = item.data(0, Qt.UserRole) if item else None
        if not e or not self.model:
            return
        self.current = e
        if e.get("mimir"):
            self.right_stack.setCurrentWidget(self.mimir)
            self.mimir.prepare()
            return
        self.right_stack.setCurrentIndex(0)
        v = e.get("view")
        self.search.blockSignals(True)
        self.search.clear()
        self.search.blockSignals(False)
        self.finder.term = ""
        self.model.set_table(e["table_name"], e["columns"], (v["column"], v["value"]) if v else None)
        self.title.setText(v["title"] if v else e["title"])
        self._update_count()
        self.export.setEnabled(True)
        self.search.setEnabled(True)
        self.table.horizontalHeader().setSortIndicatorShown(False)
        self.detail.setHtml(f"<p style='color:{theme.TERTIARY}'>Select a row to inspect it.</p>")

    def _total(self) -> int:
        if self.current and self.current.get("mimir"):
            return 0
        v = self.current.get("view") if self.current else None
        return (v["row_count"] if v else self.current["row_count"]) or 0 if self.current else 0

    def _update_count(self):
        if self.model and self.current:
            total = self._total()
            n = self.model.total
            self.count.setText(f"{n:,} of {total:,} rows" if self.model.filter_text else f"{total:,} rows")

    # -- Mimir: open the evidence behind a story step -----------------------------
    def open_source(self, table: str, rowid: int):
        target = None
        for i in range(self.tree.topLevelItemCount()):
            cat = self.tree.topLevelItem(i)
            for j in range(cat.childCount()):
                e = cat.child(j).data(0, Qt.UserRole) or {}
                if e.get("table_name") == table and not e.get("view"):
                    target = cat.child(j)
        if target is None:
            self.mimir.status.setText("That record is not in an artifact table (see the YARA page).")
            return
        self.tree.setCurrentItem(target)
        row = self.state.case.execute(f'SELECT COUNT(*) FROM "{table}" WHERE rowid < ?', (rowid,)).fetchone()[0]
        idx = self.model.index(row, 0)
        self.table.setCurrentIndex(idx)
        self.table.scrollTo(idx, QAbstractItemView.PositionAtCenter)

    # -- search ----------------------------------------------------------------
    def _apply_search(self):
        if not (self.model and self.current):
            return
        self.model.set_filter(self.search.text())
        self.finder.term = self.model.filter_text
        self._update_count()
        self.table.viewport().update()
        if self.model.filter_text and self.model.total:
            # select the first result and bring its matching cell to the middle of the table
            vals = self.model.row_values(0)
            col = next((i for i, val in enumerate(vals) if self.model.matches(val)), 0)
            idx = self.model.index(0, col)
            self.table.setCurrentIndex(idx)
            self.table.scrollTo(idx, QAbstractItemView.PositionAtCenter)
        else:
            self.detail.setHtml(f"<p style='color:{theme.TERTIARY}'>"
                                + ("No matching rows." if self.model.filter_text else "Select a row to inspect it.")
                                + "</p>")

    def _row_selected(self, cur: QModelIndex, _prev):
        if not (self.model and cur.isValid()):
            return
        term = self.model.filter_text
        self.detail.setHtml(row_html(self.model.columns, self.model.row_values(cur.row()), term))
        if term:
            self.detail.scrollToAnchor("match")

    # -- export ----------------------------------------------------------------
    def _export(self):
        if not (self.model and self.current):
            return
        v = self.current.get("view")
        name = self.current["table_name"] + ("__" + re.sub(r"[^A-Za-z0-9]+", "_", v["title"]).strip("_") if v else "")
        default = str(Path(self.state.case.root) / f"{name}.csv")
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
