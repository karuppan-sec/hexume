"""Artifact viewer: tables grouped by category, searchable, with a row inspector.

Event logs are split into one entry per log (Security, System, PowerShell, ...),
each a view of the EvtxECmd table filtered on its Channel, plus "All event logs".
The logs are grouped into sections (Key logs first, then by theme); every group
in the tree folds open and closed, and the choice is remembered.
Search filters the rows; the cells that contain the search text are highlighted
(the matched characters strongest), and the inspector highlights the text in
every field of the selected record.
The time range in the header (shared with Timeline and Mimir) keeps only rows with
a time inside it. Searching, sorting and the time range run in the background on
big tables, with Stop.
"""

from __future__ import annotations

import csv
import json
import re
from itertools import groupby
from pathlib import Path

from PySide6.QtCore import QModelIndex, QPointF, QRect, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QFontMetrics, QPainter, QPen
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QFileDialog, QHBoxLayout, QHeaderView, QLineEdit,
                               QMenu,
                               QPushButton, QSplitter, QStackedWidget, QStyle, QStyledItemDelegate,
                               QStyleOptionViewItem, QTableView, QTextBrowser, QTreeWidget, QTreeWidgetItem,
                               QVBoxLayout, QWidget)

from ..core import timeindex
from ..core.eventlogs import (KEY, SECTIONS, channel_title, display_order, ensure_groups, is_event_log_table,
                              section_of)
from . import theme
from .sql_model import SqliteTableModel
from .timefilter import TimeFilterChip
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


class ArtifactTree(QTreeWidget):
    """Tree with a thin chevron on every item that has children (▸ closed, ▾ open)."""

    def drawBranches(self, painter: QPainter, rect: QRect, index: QModelIndex):
        super().drawBranches(painter, rect, index)          # selection background; arrows are off in the QSS
        if not self.model().hasChildren(index):
            return
        painter.save()
        painter.setRenderHint(QPainter.Antialiasing)
        painter.setPen(QPen(QColor(theme.SECONDARY), 1.5, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
        cx = rect.right() - self.indentation() / 2 + 1
        cy = rect.center().y() + 0.5
        s = 3.2
        if self.isExpanded(index):
            pts = [QPointF(cx - s, cy - s / 2), QPointF(cx, cy + s / 2), QPointF(cx + s, cy - s / 2)]
        else:
            pts = [QPointF(cx - s / 2, cy - s), QPointF(cx + s / 2, cy), QPointF(cx - s / 2, cy + s)]
        painter.drawPolyline(pts)
        painter.restore()


def _bold(item: QTreeWidgetItem, weight=None) -> None:
    f = item.font(0)
    f.setWeight(weight or f.Weight.DemiBold)
    item.setFont(0, f)


class ArtifactsPage(QWidget):
    navigate = Signal(str)          # page key, e.g. "process"
    TREE_STATE = "artifacts/expanded"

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
        self.time_chip = TimeFilterChip(state, self.selected_time)
        top = QHBoxLayout()
        top.addWidget(self.header, 1)
        top.addWidget(self.time_chip, 0, Qt.AlignBottom)
        lay.addLayout(top)
        self._pending_row: int | None = None         # "Open source record" while the view is still being built
        self._first_hit = False                       # select the first search result once the rows are there

        self.tree = ArtifactTree()
        self.tree.setHeaderHidden(True)
        self.tree.setColumnCount(2)
        self.tree.setIndentation(16)
        self.tree.header().setStretchLastSection(False)
        self.tree.header().setSectionResizeMode(0, QHeaderView.Stretch)
        self.tree.header().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.tree.setContextMenuPolicy(Qt.CustomContextMenu)
        self.tree_filter = QLineEdit()
        self.tree_filter.setObjectName("search")
        self.tree_filter.setPlaceholderText("Filter tables and logs")
        self.tree_filter.addAction(glyph_icon("search", theme.TERTIARY, 14), QLineEdit.LeadingPosition)
        self.tree_filter.setClearButtonEnabled(True)
        left = QWidget()
        left.setMinimumWidth(270)
        left.setMaximumWidth(380)
        ll = QVBoxLayout(left)
        ll.setContentsMargins(0, 0, 0, 0)
        ll.setSpacing(8)
        ll.addWidget(self.tree_filter)
        ll.addWidget(self.tree, 1)
        self._expanded: dict[str, bool] = self._load_tree_state()
        self._filtering = False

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
        self.busy = label("", "tertiary")
        self.stop_btn = QPushButton("Stop")
        self.stop_btn.setObjectName("link")
        self.stop_btn.clicked.connect(self._stop)
        self.busy.setVisible(False)
        self.stop_btn.setVisible(False)
        self.time_note = label("", "tertiary")
        self.time_note.setVisible(False)
        rl.addLayout(hbox(self.title, self.count, self.busy, self.stop_btn, self.time_note, None, self.search,
                          self.export, spacing=10))
        self._busy_timer = QTimer(self, singleShot=True, interval=200)   # no flash for quick ones
        self._busy_timer.timeout.connect(self._show_busy)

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

        split = QSplitter(Qt.Horizontal)
        split.addWidget(left)
        split.addWidget(right)
        split.setStretchFactor(0, 0)
        split.setStretchFactor(1, 1)
        split.setSizes([290, 1100])

        # shown instead of the tree and table until something has been processed
        self.empty = QWidget()
        el = QVBoxLayout(self.empty)
        el.setContentsMargins(0, 70, 0, 0)
        el.setSpacing(8)
        self.empty_title = label("", "emptyTitle")
        self.empty_body = label("", "emptyBody", wrap=True)
        self.empty_body.setFixedWidth(520)
        self.empty_body.setAlignment(Qt.AlignHCenter)
        self.empty_btn = QPushButton("Go to Process")
        self.empty_btn.setObjectName("primary")
        self.empty_btn.clicked.connect(lambda: self.navigate.emit("process"))
        el.addWidget(self.empty_title, 0, Qt.AlignHCenter)
        el.addLayout(hbox(None, self.empty_body, None))       # no alignment flag: lets the text wrap to 2 lines
        el.addSpacing(8)
        el.addWidget(self.empty_btn, 0, Qt.AlignHCenter)
        el.addStretch()
        self.body = QStackedWidget()
        self.body.addWidget(split)
        self.body.addWidget(self.empty)
        lay.addWidget(self.body, 1)

        self._search_timer = QTimer(self, singleShot=True, interval=300)
        self._search_timer.timeout.connect(self._apply_search)
        self.search.textChanged.connect(lambda: self._search_timer.start())
        self.tree.currentItemChanged.connect(self._table_selected)
        self.tree.itemClicked.connect(self._item_clicked)
        self.tree.itemExpanded.connect(lambda it: self._remember(it, True))
        self.tree.itemCollapsed.connect(lambda it: self._remember(it, False))
        self.tree.customContextMenuRequested.connect(self._tree_menu)
        self.tree_filter.textChanged.connect(self._filter_tree)
        self.export.clicked.connect(self._export)
        state.caseChanged.connect(self.reload)
        state.dataChanged.connect(self.reload)
        state.processingChanged.connect(self._update_empty)
        state.timeRangeChanged.connect(self._apply_time_range)
        state.timeIndexChanged.connect(self._index_rebuilt)
        self._show_empty()

    def _show_empty(self):
        self.detail.setHtml(f"<p style='color:{theme.TERTIARY}'>Select a row to inspect it.</p>")
        self.export.setEnabled(False)
        self.search.setEnabled(False)

    @staticmethod
    def _key(entry: dict | None):
        if not entry:
            return None
        view = entry.get("view")
        return entry["table_name"], (view["value"] if view else None)

    # -- tree ------------------------------------------------------------------
    def reload(self):
        case = self.state.case
        keep = self._key(self.current)
        self.tree.clear()
        if self.model:
            self.model.close()
            self.model.deleteLater()
        self.model = None
        self.current = None
        self.finder.term = ""
        self.title.setText("Select a table")
        self.count.setText("")
        self._show_empty()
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
        self.model.run_async = True
        self.model.loadingChanged.connect(self._loading)
        self.model.ready.connect(self._view_ready)
        self.model.failed.connect(lambda e: self.count.setText(f"Could not show the rows: {e}"[:140]))
        self.table.setModel(self.model)
        self.table.selectionModel().currentRowChanged.connect(self._row_selected)
        select = None
        self.tree.blockSignals(True)            # building: don't record expand/collapse as the user's choice
        for category, items in groupby(tables, key=lambda t: t["category"]):
            items = list(items)
            cat = self._group_item(None, category, sum(t["row_count"] or 0 for t in items))
            for t in items:
                views = groups.get(t["table_name"], [])
                classic = "(.evt)" in (t["title"] or "")          # XP / 2003 logs: a table of their own
                whole = dict(t, view=None, title=("All event logs" if views and not classic else t["title"]))
                it = self._leaf(cat, whole, whole["title"], whole["row_count"] or 0)
                if views:
                    fa = it.font(0)
                    fa.setItalic(True)
                    it.setFont(0, fa)
                if self._key(whole) == keep:
                    select = it
                # event logs: Key logs first, then one section per theme
                by_section: dict[str, list[dict]] = {}
                for v in views:
                    by_section.setdefault(section_of(v["value"]), []).append(v)
                for section in SECTIONS:
                    vs = by_section.get(section)
                    if not vs:
                        continue
                    vs.sort(key=lambda v: (display_order(v["value"]), -(v["row_count"] or 0), v["title"]))
                    sec = self._group_item(cat, section, sum(v["row_count"] or 0 for v in vs),
                                           tip=f"{len(vs)} log{'s' if len(vs) != 1 else ''}")
                    for v in vs:
                        e = dict(t, view=v)
                        leaf = self._leaf(sec, e, channel_title(v["value"]), v["row_count"] or 0,
                                          tip=f"{v['value'] or '(no channel)'}\n{t['module']} · {t['source_csv']}")
                        if self._key(e) == keep:
                            select = leaf
        self._apply_tree_state()
        self.tree.blockSignals(False)
        self._update_empty()
        if self.tree_filter.text():
            self._filter_tree(self.tree_filter.text())
        if select:
            self.tree.setCurrentItem(select)

    def retheme(self):
        """Light / dark switched: recolour the tree and the inspector without reloading."""
        stack = [self.tree.topLevelItem(i) for i in range(self.tree.topLevelItemCount())]
        while stack:
            it = stack.pop()
            it.setForeground(1, QColor(theme.TERTIARY))
            if it.childCount() and it.parent() is not None:
                it.setForeground(0, QColor(theme.SECONDARY))
            stack.extend(it.child(i) for i in range(it.childCount()))
        for box in (self.search, self.tree_filter):          # the magnifier icon is a coloured pixmap
            for action in box.actions():
                box.removeAction(action)
            box.addAction(glyph_icon("search", theme.TERTIARY, 14), QLineEdit.LeadingPosition)
        cur = self.table.currentIndex()
        if self.model and cur.isValid():
            self._row_selected(cur, None)
        else:
            self.detail.setHtml(f"<p style='color:{theme.TERTIARY}'>Select a row to inspect it.</p>")
        self.tree.viewport().update()
        self.table.viewport().update()

    # -- tree building blocks ------------------------------------------------------
    def _group_item(self, parent: QTreeWidgetItem | None, title: str, rows: int, tip: str = "") -> QTreeWidgetItem:
        it = QTreeWidgetItem([title, f"{rows:,}"])
        it.setFlags(Qt.ItemIsEnabled)                     # a heading: click folds it, it is never "selected"
        it.setForeground(1, QColor(theme.TERTIARY))
        if tip:
            it.setToolTip(0, tip)
        if parent is None:
            _bold(it)
            self.tree.addTopLevelItem(it)
        else:
            _bold(it, it.font(0).Weight.Medium)
            it.setForeground(0, QColor(theme.SECONDARY))
            parent.addChild(it)
        return it

    def _leaf(self, parent: QTreeWidgetItem, entry: dict, title: str, rows: int, tip: str = "") -> QTreeWidgetItem:
        it = QTreeWidgetItem([title, f"{rows:,}"])
        it.setData(0, Qt.UserRole, entry)
        it.setForeground(1, QColor(theme.TERTIARY))
        it.setToolTip(0, tip or f"{entry['module']} · {entry['source_csv']}")
        parent.addChild(it)
        return it

    # -- expand / collapse, remembered ----------------------------------------------
    @staticmethod
    def _path(item: QTreeWidgetItem) -> str:
        parts = []
        while item is not None:
            parts.append(item.text(0))
            item = item.parent()
        return "/".join(reversed(parts))

    @staticmethod
    def _default_open(item: QTreeWidgetItem) -> bool:
        """Categories open; inside Event logs only Key logs, the rest fold away until wanted."""
        return item.parent() is None or item.text(0) == KEY

    def _load_tree_state(self) -> dict[str, bool]:
        try:
            v = json.loads(self.state.settings.value(self.TREE_STATE, "{}") or "{}")
            return {str(k): bool(x) for k, x in v.items()} if isinstance(v, dict) else {}
        except (TypeError, ValueError):
            return {}

    def _remember(self, item: QTreeWidgetItem, opened: bool):
        if self._filtering or not item.childCount():
            return
        path = self._path(item)
        if opened == self._default_open(item):
            self._expanded.pop(path, None)
        else:
            self._expanded[path] = opened
        self.state.settings.setValue(self.TREE_STATE, json.dumps(self._expanded))

    def _groups(self):
        stack = [self.tree.topLevelItem(i) for i in range(self.tree.topLevelItemCount())]
        while stack:
            it = stack.pop()
            if it.childCount():
                yield it
                stack.extend(it.child(i) for i in range(it.childCount()))

    def _apply_tree_state(self):
        for it in self._groups():
            it.setExpanded(self._expanded.get(self._path(it), self._default_open(it)))

    def _item_clicked(self, item: QTreeWidgetItem, _col: int):
        if item.childCount() and not (item.flags() & Qt.ItemIsSelectable):
            item.setExpanded(not item.isExpanded())

    def _tree_menu(self, pos):
        menu = QMenu(self)
        menu.addAction("Expand all", lambda: self._set_all(True))
        menu.addAction("Collapse all", lambda: self._set_all(False))
        menu.exec(self.tree.viewport().mapToGlobal(pos))

    def _set_all(self, opened: bool):
        for it in self._groups():
            it.setExpanded(opened)

    def _filter_tree(self, text: str):
        """Show only tables and logs whose name (or channel) contains the text, with their headings."""
        t = text.strip().lower()

        def walk(it: QTreeWidgetItem) -> bool:
            if not it.childCount():
                hit = not t or t in it.text(0).lower() or t in (it.toolTip(0) or "").split("\n")[0].lower()
                it.setHidden(not hit)
                return hit
            shown = [walk(it.child(i)) for i in range(it.childCount())]
            heading_hit = bool(t) and t in it.text(0).lower()
            if heading_hit:                       # "remote" shows the whole Remote access section
                for i in range(it.childCount()):
                    self._unhide(it.child(i))
            visible = heading_hit or any(shown)
            it.setHidden(not visible)
            return visible

        self._filtering = True
        try:
            for i in range(self.tree.topLevelItemCount()):
                walk(self.tree.topLevelItem(i))
            if t:
                for it in self._groups():
                    if not it.isHidden():
                        it.setExpanded(True)
            else:
                self._apply_tree_state()
        finally:
            self._filtering = False

    def _unhide(self, it: QTreeWidgetItem):
        it.setHidden(False)
        for i in range(it.childCount()):
            self._unhide(it.child(i))

    # -- empty state -----------------------------------------------------------------
    def _update_empty(self):
        case = self.state.case
        has_tables = bool(case) and self.tree.topLevelItemCount() > 0
        if has_tables or not case:
            self.body.setCurrentIndex(0)
            return
        if self.state.processing is not None:
            self.empty_title.setText("Processing is running")
            self.empty_body.setText("Results appear here when it finishes.")
            self.empty_btn.setText("View progress")
        elif case.processing_summary()["processed"]:
            self.empty_title.setText("Processing found no artifacts")
            self.empty_body.setText("The modules ran but nothing was imported. The Overview links to the log, "
                                    "which says what each module found.")
            self.empty_btn.setText("Go to Process")
        else:
            self.empty_title.setText("Nothing here yet")
            self.empty_body.setText("Process the evidence first. Event logs, the registry, browser history and "
                                    "more appear here, and Mimir builds per-user stories from them.")
            self.empty_btn.setText("Go to Process")
        self.body.setCurrentIndex(1)

    def _table_selected(self, item: QTreeWidgetItem | None, _prev=None):
        e = item.data(0, Qt.UserRole) if item else None
        if not e or not self.model:
            return
        self.current = e
        v = e.get("view")
        self.search.blockSignals(True)
        self.search.clear()
        self.search.blockSignals(False)
        self.finder.term = ""
        self._first_hit = False
        self.model.set_time_range(self.state.time_range, reload=False)
        self.model.set_table(e["table_name"], e["columns"], (v["column"], v["value"]) if v else None,
                             rows=None if v else e.get("row_count"))
        self.title.setText(v["title"] if v else e["title"])
        self._update_count()
        self.export.setEnabled(True)
        self.search.setEnabled(True)
        self.table.horizontalHeader().setSortIndicatorShown(False)
        self.detail.setHtml(f"<p style='color:{theme.TERTIARY}'>Select a row to inspect it.</p>")

    def _total(self) -> int:
        v = self.current.get("view") if self.current else None
        return (v["row_count"] if v else self.current["row_count"]) or 0 if self.current else 0

    def _update_count(self):
        if self.model and self.current:
            total = self._total()
            n = self.model.total
            narrowed = self.model.filter_text or self.model.time_applies
            if self.model.loading:
                self.count.setText(f"{total:,} rows")
            else:
                self.count.setText(f"{n:,} of {total:,} rows" if narrowed else f"{total:,} rows")
            no_times = bool(self.state.time_range) and not self.model.time_applies
            self.time_note.setText("No times in this table, so the time range does not apply")
            self.time_note.setVisible(no_times)

    # -- background work: search, sort, time range ------------------------------------
    def _loading(self, on: bool):
        if on:
            m = self.model
            self.busy.setText("Searching…" if m.filter_text else "Sorting…" if m.sort_col >= 0
                              else "Applying the time range…")
            self._busy_timer.start()
        else:
            self._busy_timer.stop()
            self.busy.setVisible(False)
            self.stop_btn.setVisible(False)

    def _show_busy(self):
        if self.model and self.model.loading:
            self.busy.setVisible(True)
            self.stop_btn.setVisible(True)
            self.time_note.setVisible(False)

    def _stop(self):
        if self.model and self.model.loading:
            self.model.cancel()
            self._pending_row = None
            self._first_hit = False
            self.count.setText("Stopped. Change the search, sort or time range to try again.")

    def _view_ready(self):
        """The current view's rows are known: counts, the first search result, a pending "Open source record"."""
        if not (self.model and self.current):
            return
        self._update_count()
        self.table.viewport().update()
        if self._pending_row is not None:
            rowid, self._pending_row = self._pending_row, None
            self._first_hit = False
            self._select_rowid(rowid)
            return
        if self._first_hit:
            self._first_hit = False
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

    def _apply_time_range(self):
        if not (self.model and self.current):
            return
        if not self.model.set_time_range(self.state.time_range) and self.state.time_range:
            self.time_note.setText("The time index is still being built")
            self.time_note.setVisible(True)
        self._update_count()

    def _index_rebuilt(self):
        if self.model and self.current and self.state.time_range:
            self.model.set_time_range(self.state.time_range, reload=False)
            self.model.refresh()
            self._update_count()

    def selected_time(self) -> int | None:
        """The time of the selected row (its first time column in the index), for "1 hour either side"."""
        cur = self.table.currentIndex()
        idx = self.state.time_index()
        if not (self.model and self.current and cur.isValid() and idx is not None):
            return None
        cols = [s["column_name"] for s in idx.sources() if s["table_name"] == self.model.table]
        vals = dict(zip(self.model.columns, self.model.row_values(cur.row())))
        for c in cols:
            us = timeindex.parse_us(vals.get(c))
            if us is not None:
                return us
        return None

    # -- open the evidence behind a Mimir fact ------------------------------------
    def open_source(self, table: str, rowid: int) -> bool:
        """Select the artifact table and scroll to the row. False if it is not an artifact table."""
        target = None
        for group in self._groups():
            for j in range(group.childCount()):
                e = group.child(j).data(0, Qt.UserRole) or {}
                if e.get("table_name") == table and not e.get("view"):
                    target = group.child(j)
        if target is None:
            return False
        if self.tree_filter.text():
            self.tree_filter.clear()                 # the row's table must be visible in the tree
        self.tree.setCurrentItem(target)
        if self.model.filter_text:                   # same table already open with a search: show every row again
            self.search.blockSignals(True)
            self.search.clear()
            self.search.blockSignals(False)
            self._apply_search()
        if self.model.loading:                       # the view is being built: select the row when it is ready
            self._pending_row = rowid
        else:
            self._select_rowid(rowid)
        return True

    def _select_rowid(self, rowid: int):
        row = self.model.row_of(rowid)
        if row is None:
            return
        idx = self.model.index(row, 0)
        self.table.setCurrentIndex(idx)
        self.table.scrollTo(idx, QAbstractItemView.PositionAtCenter)

    # -- search ----------------------------------------------------------------
    def _apply_search(self):
        if not (self.model and self.current):
            return
        self._first_hit = True                       # handled in _view_ready, now or when the search finishes
        self.finder.term = self.search.text().strip()
        self.model.set_filter(self.search.text())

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
        conn = self.model.open_reader()

        def work(task):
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
