"""Timeline: every recorded time from every artifact, in one list, in time order.

Layout (top to bottom):
  header        title, the shared time range (chip)
  activity map  activity over time (drag to set the range) and the week grid; UTC or the evidence's time zone
  layers        one switch per kind of artifact (File system starts off: it would bury everything else);
                "Times shown" picks single kinds of time, e.g. turns off "Artifact file accessed"
  list | record the times, and the full record behind the selected one, with Open source record

Rows come from the time index (index/timeline.db): any row of the list is read directly, so it scrolls
through millions of times without loading them. Only the rows on screen are looked up in case.db.
"""

from __future__ import annotations

import json
import sqlite3
import time

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QSize, Qt, Signal
from PySide6.QtGui import QColor, QIcon, QPainter, QPixmap
from PySide6.QtWidgets import (QAbstractItemView, QComboBox, QHBoxLayout, QHeaderView, QMenu, QPushButton,
                               QSplitter, QStackedWidget, QTableView, QTextBrowser, QToolButton, QVBoxLayout,
                               QWidget, QWidgetAction, QCheckBox)

from ..core import timeindex
from ..core.eventlogs import channel_title
from . import theme
from .activity_map import ActivityStrip, WeekGrid, aggregate, busiest, zone
from .page_artifacts import _esc, row_html
from .timefilter import US, TimeFilterChip, fmt_us, newest_activity, range_text
from .widgets import Card, PageHeader, hbox, label

LAYER_COLORS = {"Event logs": "#0071e3", "Execution": "#af52de", "Registry": "#ff9f0a", "User activity": "#34c759",
                "Browsers": "#30b0c7", "File system": "#8e8e93"}
OFF_BY_DEFAULT = {"File system"}


def _dot(color: str) -> QIcon:
    pm = QPixmap(20, 20)
    pm.fill(Qt.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.Antialiasing)
    p.setPen(Qt.NoPen)
    p.setBrush(QColor(color))
    p.drawEllipse(5, 5, 10, 10)
    p.end()
    pm.setDevicePixelRatio(2.0)
    return QIcon(pm)


# =============================================================================== model
class TimelineModel(QAbstractTableModel):
    """The rows of a TimelineView, with what each time means and the record it comes from (looked up per page)."""
    HEADERS = ("Time (UTC)", "What happened", "Artifact", "Details")
    PAGE = 300
    MAX_PAGES = 30

    def __init__(self, case_db: str, parent=None):
        super().__init__(parent)
        self.conn = sqlite3.connect(f"file:{case_db}?mode=ro", uri=True, check_same_thread=False)
        self.tables: dict[str, tuple[str, list[str]]] = {
            t: (m or "", json.loads(c or "[]"))
            for t, m, c in self.conn.execute("SELECT table_name, module, columns FROM artifact_tables")}
        self.view: timeindex.TimelineView | None = None
        self.sources: dict[int, dict] = {}
        self.total = 0
        self._pages: dict[int, list[tuple]] = {}
        self._icons: dict[str, QIcon] = {}

    def close(self):
        self.conn.close()

    def set_view(self, view: timeindex.TimelineView | None, sources: dict[int, dict]):
        self.beginResetModel()
        self.view, self.sources = view, sources
        self.total = view.total if view else 0
        self._pages.clear()
        self.endResetModel()

    def retheme(self):
        self._icons.clear()

    # -- rows ---------------------------------------------------------------------------
    def _page(self, n: int) -> list[tuple]:
        if n not in self._pages:
            keys = self.view.rows(n * self.PAGE, self.PAGE) if self.view else []
            wanted: dict[str, set[int]] = {}
            for _ts, src, rid in keys:
                s = self.sources.get(src)
                if s:
                    wanted.setdefault(s["table_name"], set()).add(rid)
            records: dict[tuple[str, int], tuple] = {}
            for table, rids in wanted.items():
                cols = self.tables.get(table, ("", []))[1]
                if not cols:
                    continue
                sel = ", ".join(timeindex.q(c) for c in cols)
                ids = ",".join(str(int(r)) for r in rids)
                try:
                    for row in self.conn.execute(f"SELECT rowid, {sel} FROM {timeindex.q(table)} "
                                                 f"WHERE rowid IN ({ids})"):
                        records[(table, row[0])] = row[1:]
                except sqlite3.Error:
                    pass
            out = []
            for ts, src, rid in keys:
                s = self.sources.get(src, {})
                table = s.get("table_name", "")
                tool, cols = self.tables.get(table, ("", []))
                vals = records.get((table, rid), ())
                artifact = s.get("title", "")
                if tool == "EvtxECmd" and vals:
                    artifact = channel_title(dict(zip(cols, vals)).get("Channel") or "")
                details = timeindex.summary(tool, cols, vals) if vals else "(record not found)"
                out.append((ts, src, rid, fmt_us(ts), s.get("label", ""), artifact, details, s.get("layer", "")))
            self._pages[n] = out
            if len(self._pages) > self.MAX_PAGES:
                self._pages.pop(next(iter(self._pages)))
        return self._pages[n]

    def row(self, r: int) -> tuple | None:
        if r < 0 or r >= self.total:
            return None
        page = self._page(r // self.PAGE)
        i = r % self.PAGE
        return page[i] if i < len(page) else None

    def record(self, r: int) -> tuple[str, list[str], tuple] | None:
        """(table, columns, values) of the record behind row r."""
        row = self.row(r)
        if not row:
            return None
        table = self.sources.get(row[1], {}).get("table_name", "")
        _tool, cols = self.tables.get(table, ("", []))
        if not cols:
            return None
        sel = ", ".join(timeindex.q(c) for c in cols)
        vals = self.conn.execute(f"SELECT {sel} FROM {timeindex.q(table)} WHERE rowid = ?", (row[2],)).fetchone()
        return (table, cols, vals) if vals else None

    # -- Qt -----------------------------------------------------------------------------------
    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else self.total

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else 4

    def data(self, index, role=Qt.DisplayRole):
        if not index.isValid():
            return None
        if role in (Qt.DisplayRole, Qt.ToolTipRole):
            row = self.row(index.row())
            if not row:
                return ""
            v = row[3 + index.column()]
            return v
        if role == Qt.DecorationRole and index.column() == 0:
            row = self.row(index.row())
            if row:
                layer = row[7]
                if layer not in self._icons:
                    self._icons[layer] = _dot(LAYER_COLORS.get(layer, theme.TERTIARY))
                return self._icons[layer]
        return None

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if role == Qt.DisplayRole and orientation == Qt.Horizontal and section < 4:
            return self.HEADERS[section]
        return None


# =============================================================================== page
class TimelinePage(QWidget):
    navigate = Signal(str)
    openSource = Signal(str, int)            # table, rowid
    LAYERS_OFF = "timeline/layers_off"
    LABELS_OFF = "timeline/labels_off"
    MAP_OPEN = "timeline/map_open"
    ZONE = "timeline/zone"

    def __init__(self, state, parent=None):
        super().__init__(parent)
        self.state = state
        self.model: TimelineModel | None = None
        self.sources: list[dict] = []
        self._stale = True
        self._buckets: list[tuple[int, int]] | None = None
        self.layers_off = set(self._load(self.LAYERS_OFF, sorted(OFF_BY_DEFAULT)))
        self.labels_off = set(self._load(self.LABELS_OFF, []))

        lay = QVBoxLayout(self)
        lay.setContentsMargins(36, 30, 36, 24)
        lay.setSpacing(12)
        self.header = PageHeader("Timeline", "Every recorded time from every artifact, in one list.")
        self.time_chip = TimeFilterChip(state, self.selected_time)
        top = QHBoxLayout()
        top.addWidget(self.header, 1)
        top.addWidget(self.time_chip, 0, Qt.AlignBottom)
        lay.addLayout(top)

        # -- activity map ------------------------------------------------------------------
        self.map_card = Card(margins=(16, 12, 16, 14), spacing=8)
        self.map_title = label("Activity map", "sectionTitle")
        self.map_hint = label("drag across the days to set the time range", "tertiary")
        self.zone_box = QComboBox()
        self.zone_box.setToolTip("Draw the map in UTC or in the evidence's own time zone")
        self.map_fold = QPushButton("Hide")
        self.map_fold.setObjectName("link")
        self.map_card.add(hbox(self.map_title, self.map_hint, None, self.zone_box, self.map_fold, spacing=10))
        self.strip = ActivityStrip()
        self.week = WeekGrid()
        self.week.setFixedWidth(560)
        self.busy_day = label("", "secondary", wrap=True)
        self.busy_hour = label("", "secondary", wrap=True)
        self.shown = label("", "tertiary", wrap=True)
        facts = QVBoxLayout()
        facts.setSpacing(6)
        facts.addWidget(label("When in the week", "paneTitle"))
        facts.addWidget(self.busy_hour)
        facts.addSpacing(4)
        facts.addWidget(label("Busiest day", "paneTitle"))
        facts.addWidget(self.busy_day)
        facts.addSpacing(4)
        facts.addWidget(self.shown)
        facts.addStretch()
        self.map_body = QWidget()
        mb = QVBoxLayout(self.map_body)
        mb.setContentsMargins(0, 0, 0, 0)
        mb.setSpacing(10)
        mb.addWidget(self.strip)
        low = QHBoxLayout()
        low.setSpacing(18)
        low.addWidget(self.week)
        low.addLayout(facts, 1)
        mb.addLayout(low)
        self.map_card.add(self.map_body)

        # -- layers --------------------------------------------------------------------------
        self.layer_row = QHBoxLayout()
        self.layer_row.setSpacing(6)
        self.kinds = QToolButton()
        self.kinds.setObjectName("chipMenu")
        self.kinds.setText("Times shown…")
        self.kinds.setPopupMode(QToolButton.InstantPopup)
        self.count = label("", "tertiary")
        row = QHBoxLayout()
        row.setSpacing(8)
        row.addWidget(label("Show", "secondary"))
        row.addLayout(self.layer_row)
        row.addWidget(self.kinds)
        row.addStretch()
        row.addWidget(self.count)

        # -- list and record --------------------------------------------------------------------
        self.table = QTableView()
        self.table.setAlternatingRowColors(True)
        self.table.setShowGrid(False)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(28)
        self.table.setWordWrap(False)
        self.table.setIconSize(QSize(10, 10))
        hh = self.table.horizontalHeader()
        hh.setHighlightSections(False)
        hh.setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        hh.setStretchLastSection(True)
        self.detail = QTextBrowser()
        self.detail.setOpenLinks(False)
        self.open_btn = QPushButton("Open source record")
        self.open_btn.setObjectName("primary")
        self.open_btn.setEnabled(False)
        rec = QWidget()
        rl = QVBoxLayout(rec)
        rl.setContentsMargins(0, 0, 0, 0)
        rl.setSpacing(6)
        rl.addWidget(label("Record", "paneTitle"))
        rl.addWidget(self.detail, 1)
        rl.addWidget(self.open_btn)
        rec.setMinimumWidth(280)
        split = QSplitter(Qt.Horizontal)
        split.addWidget(self.table)
        split.addWidget(rec)
        split.setStretchFactor(0, 3)
        split.setStretchFactor(1, 1)
        split.setSizes([900, 340])

        # -- empty states ----------------------------------------------------------------------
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
        el.addLayout(hbox(None, self.empty_body, None))
        el.addSpacing(8)
        el.addWidget(self.empty_btn, 0, Qt.AlignHCenter)
        el.addStretch()
        self.list_stack = QStackedWidget()
        self.list_stack.addWidget(split)
        self.nothing = QWidget()
        nl = QVBoxLayout(self.nothing)
        nl.setContentsMargins(0, 40, 0, 0)
        self.nothing_text = label("", "emptyBody", wrap=True)
        self.nothing_text.setAlignment(Qt.AlignHCenter)
        self.nothing_btn = QPushButton("Show all times")
        self.nothing_btn.clicked.connect(lambda: self.state.set_time_range(None))
        nl.addWidget(self.nothing_text)
        nl.addSpacing(8)
        nl.addWidget(self.nothing_btn, 0, Qt.AlignHCenter)
        nl.addStretch()
        self.list_stack.addWidget(self.nothing)

        self.content = QWidget()
        cl = QVBoxLayout(self.content)
        cl.setContentsMargins(0, 0, 0, 0)
        cl.setSpacing(12)
        cl.addWidget(self.map_card)
        cl.addLayout(row)
        cl.addWidget(self.list_stack, 1)
        self.body = QStackedWidget()
        self.body.addWidget(self.content)
        self.body.addWidget(self.empty)
        lay.addWidget(self.body, 1)

        # -- wiring ------------------------------------------------------------------------------
        self.map_fold.clicked.connect(lambda: self._fold(not self.map_body.isVisible()))
        self.zone_box.currentIndexChanged.connect(self._zone_changed)
        self.strip.rangeSelected.connect(lambda a, b: self.state.set_time_range((a, b)))
        self.open_btn.clicked.connect(self._open_source)
        self.table.doubleClicked.connect(lambda _i: self._open_source())
        state.caseChanged.connect(self._case_changed)
        state.timeIndexChanged.connect(self._index_changed)
        state.timeRangeChanged.connect(self._range_changed)
        state.processingChanged.connect(lambda: self._update_empty() if self.isVisible() else None)
        self._fold(self.state.settings.value(self.MAP_OPEN, True) not in (False, "false", "0", 0))
        self._case_changed()

    # -- settings ----------------------------------------------------------------------------
    def _load(self, key: str, default: list[str]) -> list[str]:
        try:
            v = json.loads(self.state.settings.value(key, "") or "null")
            return [str(x) for x in v] if isinstance(v, list) else default
        except (TypeError, ValueError):
            return default

    def _save(self):
        self.state.settings.setValue(self.LAYERS_OFF, json.dumps(sorted(self.layers_off)))
        self.state.settings.setValue(self.LABELS_OFF, json.dumps(sorted(self.labels_off)))

    def _fold(self, open_: bool):
        self.map_body.setVisible(open_)
        self.map_hint.setVisible(open_)
        self.zone_box.setVisible(open_ and self.zone_box.count() > 1)
        self.map_fold.setText("Hide" if open_ else "Show")
        self.state.settings.setValue(self.MAP_OPEN, bool(open_))

    def retheme(self):
        if self.model:
            self.model.retheme()
        self._fill_layers()
        self.strip.update()
        self.week.update()
        self._show_record()
        self.table.viewport().update()

    # -- loading ----------------------------------------------------------------------------
    def showEvent(self, e):
        super().showEvent(e)
        if self._stale:
            self.reload()

    def _case_changed(self):
        if self.model:
            self.model.close()
            self.model.deleteLater()
        self.model = None
        self.table.setModel(None)
        self.sources, self._buckets = [], None
        self._stale = True
        self.zone_box.blockSignals(True)
        self.zone_box.clear()
        self.zone_box.addItem("UTC", "")
        tz_name = self.state.time_zone
        if tz_name and zone(tz_name) is not None:
            self.zone_box.addItem(f"Evidence time ({tz_name})", tz_name)
            if self.state.settings.value(self.ZONE, "") == "evidence":
                self.zone_box.setCurrentIndex(1)
        self.zone_box.blockSignals(False)
        self.zone_box.setVisible(self.map_body.isVisible() and self.zone_box.count() > 1)
        if self.isVisible():
            self.reload()

    def _index_changed(self):
        self._stale = True
        if self.isVisible():
            self.reload()

    def _update_empty(self) -> bool:
        """Show the empty state when there is nothing to list; True when the list can be shown."""
        case = self.state.case
        idx = self.state.time_index()
        if case and idx is not None and self.sources:
            self.body.setCurrentIndex(0)
            return True
        self.empty_btn.setVisible(True)
        if not case:
            self.empty_title.setText("No case open")
            self.empty_body.setText("")
            self.empty_btn.setVisible(False)
        elif self.state.processing is not None:
            self.empty_title.setText("Processing is running")
            self.empty_body.setText("The timeline is built when it finishes.")
            self.empty_btn.setText("View progress")
        elif case.artifact_tables() and (idx is None or not self.sources):
            if idx is None:
                self.empty_title.setText("Building the timeline…")
                self.empty_body.setText("Every time in the artifact tables is being put in order. This takes "
                                        "seconds for most cases, and only happens once.")
                self.empty_btn.setVisible(False)
            else:
                self.empty_title.setText("No times found")
                self.empty_body.setText("The artifact tables hold no dates and times Hexume can read.")
                self.empty_btn.setVisible(False)
        else:
            self.empty_title.setText("Nothing here yet")
            self.empty_body.setText("Process the evidence first. Event logs, Prefetch, the registry, browser history "
                                    "and more are then put on one timeline.")
            self.empty_btn.setText("Go to Process")
        self.body.setCurrentIndex(1)
        return False

    def reload(self):
        self._stale = False
        case = self.state.case
        idx = self.state.time_index()
        self.sources = idx.sources() if idx is not None else []
        self._buckets = None
        if not self._update_empty():
            return
        if self.model is None:
            self.model = TimelineModel(case.db_path.as_posix(), self)
            self.table.setModel(self.model)
            self.table.selectionModel().currentRowChanged.connect(lambda *_: self._show_record())
            hh = self.table.horizontalHeader()
            for i, w in ((0, 200), (1, 220), (2, 200)):
                self.table.setColumnWidth(i, w)
                hh.setSectionResizeMode(i, QHeaderView.Interactive)
        self._fill_layers()
        self._apply()

    # -- layers and kinds of time ---------------------------------------------------------------
    def _layers(self) -> list[tuple[str, int]]:
        counts: dict[str, int] = {}
        for s in self.sources:
            counts[s["layer"]] = counts.get(s["layer"], 0) + s["rows"]
        order = list(LAYER_COLORS)
        return sorted(counts.items(), key=lambda kv: (order.index(kv[0]) if kv[0] in order else 99, kv[0]))

    def _fill_layers(self):
        while self.layer_row.count():
            w = self.layer_row.takeAt(0).widget()
            if w:
                w.hide()
                w.deleteLater()
        for layer, n in self._layers():
            b = QPushButton(f"  {layer}  {n:,}")
            b.setObjectName("layer")
            b.setCheckable(True)
            b.setChecked(layer not in self.layers_off)
            b.setIcon(_dot(LAYER_COLORS.get(layer, theme.TERTIARY)))
            b.setIconSize(QSize(10, 10))
            if layer in OFF_BY_DEFAULT:
                b.setToolTip(f"{layer}: off at first, because it has far more times than everything else")
            b.toggled.connect(lambda on, layer=layer: self._toggle_layer(layer, on))
            self.layer_row.addWidget(b)
        self._fill_kinds()

    def _fill_kinds(self):
        menu = QMenu(self.kinds)
        by_layer: dict[str, dict[str, int]] = {}
        for s in self.sources:
            by_layer.setdefault(s["layer"], {})
            by_layer[s["layer"]][s["label"]] = by_layer[s["layer"]].get(s["label"], 0) + s["rows"]
        for layer, _n in self._layers():
            menu.addSection(layer)
            for lab, n in sorted(by_layer.get(layer, {}).items(), key=lambda kv: -kv[1]):
                box = QCheckBox(f"{lab}  ·  {n:,}")
                box.setChecked(lab not in self.labels_off)
                box.setEnabled(layer not in self.layers_off)
                box.setStyleSheet("QCheckBox { padding: 4px 12px; }")
                box.toggled.connect(lambda on, lab=lab: self._toggle_label(lab, on))
                act = QWidgetAction(menu)
                act.setDefaultWidget(box)
                menu.addAction(act)
        self.kinds.setMenu(menu)
        hidden = len({s["label"] for s in self.sources if s["label"] in self.labels_off})
        self.kinds.setText(f"Times shown ({hidden} hidden)…" if hidden else "Times shown…")

    def _toggle_layer(self, layer: str, on: bool):
        (self.layers_off.discard if on else self.layers_off.add)(layer)
        self._save()
        self._fill_kinds()
        self._apply()

    def _toggle_label(self, lab: str, on: bool):
        (self.labels_off.discard if on else self.labels_off.add)(lab)
        self._save()
        hidden = len({s["label"] for s in self.sources if s["label"] in self.labels_off})
        self.kinds.setText(f"Times shown ({hidden} hidden)…" if hidden else "Times shown…")
        self._apply()

    def _enabled(self) -> list[int]:
        return [s["id"] for s in self.sources if s["layer"] not in self.layers_off and s["label"] not in self.labels_off]

    # -- the list -----------------------------------------------------------------------------
    def _range_changed(self):
        if self.isVisible() and not self._stale and self.model:
            self._apply()
        else:
            self._stale = True

    def _apply(self):
        """Show the times of the enabled sources inside the shared range; keep the selected time in view."""
        idx = self.state.time_index()
        if idx is None or self.model is None:
            return
        keep = self.selected_time()
        rng = self.state.time_range
        srcs = self._enabled()
        t0 = time.perf_counter()
        view = idx.view(rng[0] if rng else None, rng[1] if rng else None, srcs)
        self.model.set_view(view, {s["id"]: s for s in self.sources})
        all_times = sum(s["rows"] for s in self.sources)
        if view.total == all_times:
            self.count.setText(f"{view.total:,} times")
        else:
            self.count.setText(f"{view.total:,} of {all_times:,} times")
        self.count.setToolTip(f"Listed in {(time.perf_counter() - t0) * 1000:.0f} ms")
        if not view.total:
            self.nothing_text.setText("No times in " + (range_text(rng) if rng else "the chosen layers") + "."
                                      + (" Turn on more layers above, or clear the time range." if rng
                                         else " Turn on a layer above."))
            self.nothing_btn.setVisible(bool(rng))
            self.list_stack.setCurrentIndex(1)
        else:
            self.list_stack.setCurrentIndex(0)
            row = view.position(keep) if keep is not None else 0
            row = min(row, view.total - 1)
            ix = self.model.index(row, 0)
            self.table.setCurrentIndex(ix)
            self.table.scrollTo(ix, QAbstractItemView.PositionAtCenter if keep is not None
                                else QAbstractItemView.PositionAtTop)
        self._draw_map(srcs)
        self._show_record()

    def selected_time(self) -> int | None:
        if not self.model:
            return None
        ix = self.table.currentIndex()
        row = self.model.row(ix.row()) if ix.isValid() else None
        return row[0] if row else None

    # -- activity map ------------------------------------------------------------------------------
    def _tz(self):
        name = self.zone_box.currentData()
        return zone(name) if name else None

    def _zone_name(self) -> str:
        return self.zone_box.currentData() or "UTC"

    def _zone_changed(self, *_):
        self.state.settings.setValue(self.ZONE, "evidence" if self.zone_box.currentData() else "utc")
        self._draw_map(self._enabled())

    def _draw_map(self, srcs: list[int]):
        idx = self.state.time_index()
        if idx is None:
            return
        buckets = idx.buckets(srcs)
        tz = self._tz()
        rng = self.state.time_range
        days, week = aggregate(buckets, tz, rng)
        self.strip.set_data(days, tz, newest_activity(self.state), rng)
        self.week.set_data(week, self._zone_name())
        day, hour = busiest(days, week)
        self.busy_hour.setText(f"Busiest hour: {hour} {self._zone_name()}" if hour else "—")
        self.busy_day.setText(day or "—")
        self.shown.setText(("For " + range_text(rng) + ". " if rng else "For all times. ")
                           + ("Days and hours in " + self._zone_name() + "." if tz else "Days and hours in UTC."))

    # -- the record ---------------------------------------------------------------------------------
    def _show_record(self):
        ix = self.table.currentIndex() if self.model else QModelIndex()
        row = self.model.row(ix.row()) if self.model and ix.isValid() else None
        self.open_btn.setEnabled(bool(row))
        if not row:
            self.detail.setHtml(f"<p style='color:{theme.TERTIARY}'>Select a time to see the record it comes "
                                f"from.</p>")
            return
        ts, src, rid, when, what, artifact, _details, layer = row
        tz = self._tz()
        local = f"<div style='color:{theme.SECONDARY}'>{fmt_us(ts, tz=tz)} {_esc(self._zone_name())}</div>" \
            if tz else ""
        s = next((x for x in self.sources if x["id"] == src), {})
        head = (f"<div style='font-size:12pt;font-weight:600'>{_esc(what)}</div>"
                f"<div style='margin-top:4px'>{_esc(when)}.{ts % US:06d} UTC</div>{local}"
                f"<div style='color:{theme.SECONDARY};margin-top:4px'>{_esc(artifact)} · {_esc(layer)}</div>"
                f"<div style='color:{theme.TERTIARY};font-size:8.5pt;margin-top:2px'>"
                f"{_esc(s.get('title', ''))} · column {_esc(s.get('column_name', ''))} · row {rid}</div>"
                f"<hr style='border:none;border-top:1px solid {theme.SEPARATOR}'>")
        rec = self.model.record(ix.row())
        body = row_html(rec[1], rec[2]) if rec else f"<p style='color:{theme.TERTIARY}'>The record was not found.</p>"
        self.detail.setHtml(head + body)

    def _open_source(self):
        if not self.model:
            return
        ix = self.table.currentIndex()
        row = self.model.row(ix.row()) if ix.isValid() else None
        if row:
            table = self.sources and next((x["table_name"] for x in self.sources if x["id"] == row[1]), "")
            if table:
                self.openSource.emit(table, int(row[2]))
