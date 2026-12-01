"""Mimir page: one user's activity, stitched together from the artifacts.

Layout (top to bottom):
  header         title, index status, "..." menu (Rebuild index)
  filter card    user, time range (chip), sessions (chips); what this evidence can / cannot answer
  timeline strip lanes x time; sessions as bands, facts as dots (bars when the time is approximate);
                 drag to zoom, click a session to select it; folds away
  three panes    groups ("What happened": Stories, Logons & accounts, Execution, ...)  |
                 stories or the group's facts (Hide routine)  |  the evidence for the selection,
                 with what it shows and does not show, and Open source record
"""

from __future__ import annotations

import html

from PySide6.QtCore import QDateTime, QPointF, QRectF, QSize, Qt, QTimeZone, Signal
from PySide6.QtGui import QColor, QFont, QLinearGradient, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import (QAbstractItemView, QComboBox, QDateTimeEdit, QHBoxLayout, QHeaderView, QLabel,
                               QListWidget, QListWidgetItem, QMenu, QPushButton, QSplitter, QStackedWidget,
                               QStyledItemDelegate, QTextBrowser, QToolButton, QToolTip, QTreeWidget,
                               QTreeWidgetItem, QVBoxLayout, QWidget, QWidgetAction)

from ..core import mimir
from ..core.mimir import kb
from ..core.mimir.util import fmt_ts
from . import theme
from .widgets import Card, PageHeader, Toggle, glyph_icon, hbox, label

UTC = QTimeZone.utc()
LANE_COLORS = {"Logons": "#0071e3", "Execution": "#af52de", "Files & web": "#30b0c7", "Persistence": "#ff9f0a",
               "Devices": "#34c759", "Alerts & accounts": "#ff3b30"}
WHO = {"direct": "named in the record", "path": "the file is in this user's profile folder",
       "session": "inferred: the only user logged on at that time"}
WHO_SHORT = {"direct": "named", "path": "path", "session": "inferred"}
SESSION_KIND = {"Interactive": "Console", "Cached interactive": "Console (cached)"}


def _esc(s) -> str:
    return html.escape(str(s or ""))


def _qdt(ts: float) -> QDateTime:
    return QDateTime.fromSecsSinceEpoch(int(ts), UTC)


def severity_color(sev: str) -> str:              # read per call: follows the light / dark switch
    return {"high": theme.DANGER, "medium": theme.WARNING}.get(sev, theme.TERTIARY)


def _range_text(a: float, b: float) -> str:
    s, e = fmt_ts(a), fmt_ts(b)
    return f"{s[:16]} – {e[11:16] if s[:10] == e[:10] else e[:16]} UTC"


def session_text(s: dict, with_date: bool = True) -> str:
    kind = SESSION_KIND.get(s["kind"], s["kind"])
    when = f"{fmt_ts(s['start'])[5:16] if with_date else fmt_ts(s['start'])[11:16]}–{fmt_ts(s['end'])[11:16]}"
    return f"{kind}" + (f" {s['ip']}" if s.get("ip") else "") + f" · {when}"


# =============================================================================== timeline strip
class TimelineStrip(QWidget):
    """Lanes x time. Sessions are bands on the Logons lane. A fact is a dot at its recorded time; approximate
    times get a bar over their interval, "at or before" times a fading tail to the left, file times a ring."""
    factClicked = Signal(int)
    sessionClicked = Signal(int)
    rangeSelected = Signal(float, float)

    LABEL_W, LANE_H, TOP, AXIS_H = 128, 22, 6, 22

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMouseTracking(True)
        self.facts: list[dict] = []
        self.sessions: list[dict] = []
        self.chain_ids: set[int] = set()
        self.focus_group = ""                # facts of other groups are drawn muted
        self.selected: int | None = None
        self.start = self.end = 0.0
        self._drag: tuple[float, float] | None = None
        h = self.TOP + self.LANE_H * len(kb.LANES) + self.AXIS_H + 2
        self.setFixedHeight(h)

    def set_data(self, facts, sessions, chain_ids, start, end):
        self.facts, self.sessions, self.chain_ids = facts, sessions, chain_ids
        self.start, self.end = start, max(end, start + 60)
        self.update()

    def _x(self, ts: float) -> float:
        w = self.width() - self.LABEL_W - 14
        return self.LABEL_W + (ts - self.start) / (self.end - self.start) * w

    def _t(self, x: float) -> float:
        w = self.width() - self.LABEL_W - 14
        return self.start + (x - self.LABEL_W) / w * (self.end - self.start)

    def _lane_y(self, lane: str) -> float:
        i = kb.LANES.index(lane) if lane in kb.LANES else 0
        return self.TOP + i * self.LANE_H + self.LANE_H / 2

    def paintEvent(self, _e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        path = QPainterPath()
        path.addRoundedRect(QRectF(0.5, 0.5, self.width() - 1, self.height() - 1), 10, 10)
        p.fillPath(path, QColor(theme.VIEW))
        p.setPen(QPen(QColor(theme.SEPARATOR), 1))
        p.drawPath(path)
        p.setClipPath(path)
        f = QFont(self.font())
        f.setPointSizeF(8.5)
        p.setFont(f)
        right = self.width() - 14
        for i, lane in enumerate(kb.LANES):
            y = self.TOP + i * self.LANE_H
            if i % 2:
                p.fillRect(QRectF(0, y, self.width(), self.LANE_H), QColor(theme.ALT_ROW))
            p.setPen(QColor(theme.SECONDARY))
            p.drawText(QRectF(12, y, self.LABEL_W - 16, self.LANE_H), Qt.AlignVCenter | Qt.AlignLeft, lane)
        if self.end <= self.start:
            return
        axis_y = self.TOP + self.LANE_H * len(kb.LANES)
        p.setPen(QPen(QColor(theme.SEPARATOR), 1))
        p.drawLine(QPointF(self.LABEL_W, axis_y), QPointF(right, axis_y))
        span = self.end - self.start
        step = next((s for s in (60, 300, 900, 1800, 3600, 3 * 3600, 6 * 3600, 86400, 7 * 86400, 30 * 86400)
                     if span / s <= 10), 90 * 86400)
        t = (int(self.start) // step + 1) * step
        while t < self.end:
            x = self._x(t)
            p.setPen(QPen(QColor(theme.GRID), 1))
            p.drawLine(QPointF(x, self.TOP), QPointF(x, axis_y))
            p.setPen(QColor(theme.TERTIARY))
            p.drawText(QRectF(x - 60, axis_y + 3, 120, 16), Qt.AlignHCenter,
                       fmt_ts(t)[11:16] if step < 86400 else fmt_ts(t)[:10])
            t += step
        # sessions
        y = self._lane_y(kb.LANES[0])
        for s in self.sessions:
            x0, x1 = self._x(max(s["start"], self.start)), self._x(min(s["end"] or s["start"], self.end))
            if x1 < self.LABEL_W or x0 > right:
                continue
            band = QPainterPath()
            band.addRoundedRect(QRectF(x0, y - 7, max(x1 - x0, 4), 14), 6, 6)
            c = QColor(theme.ACCENT)
            c.setAlpha(70 if s["kind"] == "RDP" else 40)
            p.fillPath(band, c)
            if x1 - x0 > 90:
                p.setPen(QColor(theme.ACCENT))
                p.drawText(QRectF(x0 + 6, y - 7, x1 - x0 - 8, 14), Qt.AlignVCenter | Qt.AlignLeft,
                           SESSION_KIND.get(s["kind"], s["kind"]) + (f" · {s['ip']}" if s["ip"] else ""))
        # facts
        for e in self.facts:
            if not (self.start <= e["ts"] <= self.end):
                continue
            x, y = self._x(e["ts"]), self._lane_y(e["lane"])
            muted = e["noise"] or (self.focus_group and e["group"] != self.focus_group)
            c = QColor(theme.MUTED) if muted else QColor(LANE_COLORS.get(e["lane"], theme.ACCENT))
            r = 2.4 if muted else 3.2 + min(e["score"], 100) / 34
            kind = kb.artifact(e["kb"]).time_kind
            if kind == "about" and e["t0"] is not None and e["t1"] > e["t0"]:
                bar = QColor(c)
                bar.setAlpha(90)
                x0, x1 = self._x(e["t0"]), self._x(e["t1"])
                p.fillRect(QRectF(x0, y - 1.5, max(x1 - x0, 3), 3), bar)
            elif kind == "at_or_before":
                g = QLinearGradient(x - 18, y, x, y)
                fade = QColor(c)
                fade.setAlpha(0)
                tail = QColor(c)
                tail.setAlpha(120)
                g.setColorAt(0, fade)
                g.setColorAt(1, tail)
                p.fillRect(QRectF(x - 18, y - 1.5, 18, 3), g)
            if kind == "file_time":
                p.setBrush(Qt.NoBrush)
                p.setPen(QPen(c, 1.6))
            else:
                p.setPen(Qt.NoPen)
                p.setBrush(c)
            p.drawEllipse(QPointF(x, y), r, r)
            if (e["id"] in self.chain_ids and not muted) or e["id"] == self.selected:
                p.setBrush(Qt.NoBrush)
                p.setPen(QPen(QColor(theme.TEXT if e["id"] == self.selected else theme.DANGER),
                              2 if e["id"] == self.selected else 1.2))
                p.drawEllipse(QPointF(x, y), r + 3, r + 3)
        if self._drag:
            a, b = sorted(self._drag)
            sel = QColor(theme.ACCENT)
            sel.setAlpha(40)
            p.fillRect(QRectF(a, self.TOP, b - a, axis_y - self.TOP), sel)

    def _hit(self, pos) -> dict | None:
        best, dist = None, 9.0
        for e in self.facts:
            if not (self.start <= e["ts"] <= self.end):
                continue
            d = ((self._x(e["ts"]) - pos.x()) ** 2 + (self._lane_y(e["lane"]) - pos.y()) ** 2) ** 0.5
            if d < dist:
                best, dist = e, d
        return best

    def _hit_session(self, pos) -> dict | None:
        y = self._lane_y(kb.LANES[0])
        if abs(pos.y() - y) > 8:
            return None
        t = self._t(pos.x())
        return next((s for s in self.sessions if s["start"] <= t <= (s["end"] or s["start"])), None)

    def mousePressEvent(self, ev):
        if ev.position().x() > self.LABEL_W and self.end > self.start:
            self._drag = (ev.position().x(), ev.position().x())

    def mouseMoveEvent(self, ev):
        if self._drag:
            self._drag = (self._drag[0], min(max(ev.position().x(), self.LABEL_W), self.width() - 14))
            self.update()
            return
        e = self._hit(ev.position())
        if e:
            QToolTip.showText(ev.globalPosition().toPoint(),
                              f"{kb.time_label(e['kb'], e['ts'])} UTC\n{e['summary']}", self)
            return
        s = self._hit_session(ev.position())
        if s:
            QToolTip.showText(ev.globalPosition().toPoint(), session_text(s) + "\nClick to show this session", self)
        else:
            QToolTip.hideText()

    def mouseReleaseEvent(self, ev):
        drag, self._drag = self._drag, None
        self.update()
        if drag and abs(drag[1] - drag[0]) > 8:
            a, b = sorted(drag)
            self.rangeSelected.emit(self._t(a), self._t(b))
            return
        e = self._hit(ev.position())
        if e:
            self.factClicked.emit(e["id"])
            return
        s = self._hit_session(ev.position())
        if s:
            self.sessionClicked.emit(s["id"])


# =============================================================================== page
class MimirPage(QWidget):
    openSource = Signal(str, int)          # artifact table, rowid
    navigate = Signal(str)

    GROUP_ICONS = {"stories": "stories", "logons": "person", "execution": "bolt", "files": "openfile",
                   "deleted": "delete", "browser": "globe", "usb": "usb", "network": "wifi", "persistence": "power",
                   "defences": "sliders", "alerts": "warning", "credentials": "key"}

    def __init__(self, state, parent=None):
        super().__init__(parent)
        self.state = state
        self.facts: list[dict] = []           # all facts of the user in the range (incl. routine)
        self.chains: list[dict] = []
        self.sessions: list[dict] = []
        self._by_id: dict[int, dict] = {}
        self._task = None
        self._loading = False
        self._stale = True
        self.range: tuple[float, float] | None = None
        self.full_range: tuple[float, float] | None = None
        self.session_id: int | None = None
        self.group = "stories"
        self.current_fact: dict | None = None

        lay = QVBoxLayout(self)
        lay.setContentsMargins(36, 30, 36, 24)
        lay.setSpacing(12)

        # -- header: title, status, ... menu ------------------------------------------
        self.header = PageHeader("Mimir", "Each user's activity, stitched together from the artifacts.")
        self.status = label("", "tertiary")
        self.more = QToolButton()
        self.more.setObjectName("more")
        self.more.setPopupMode(QToolButton.InstantPopup)
        self.more.setToolTip("More")
        self.more.setIconSize(QSize(18, 18))
        menu = QMenu(self.more)
        self.rebuild_action = menu.addAction("Rebuild index", lambda: self.prepare(force=True))
        self.more.setMenu(menu)
        top = QHBoxLayout()
        top.addWidget(self.header, 1)
        top.addWidget(self.status, 0, Qt.AlignBottom)
        top.addSpacing(6)
        top.addWidget(self.more, 0, Qt.AlignBottom)
        lay.addLayout(top)

        # -- filter card: user, time, sessions; coverage ----------------------------------
        card = Card(margins=(16, 12, 16, 12), spacing=8)
        self.user_icon = GlyphLabel()
        self.user = QComboBox()
        self.user.setMinimumWidth(200)
        self.user.setToolTip("User")
        self.time_chip = QPushButton()
        self.time_chip.setObjectName("chip")
        self.time_chip.setToolTip("Time range (UTC). You can also drag on the timeline.")
        self.time_chip.clicked.connect(self._edit_range)
        self.chips = QHBoxLayout()
        self.chips.setSpacing(6)
        self.all_sessions = QToolButton()
        self.all_sessions.setObjectName("chipMenu")
        self.all_sessions.setText("All sessions")
        self.all_sessions.setPopupMode(QToolButton.InstantPopup)
        row = QHBoxLayout()
        row.setSpacing(10)
        row.addWidget(self.user_icon)
        row.addWidget(self.user)
        row.addSpacing(6)
        row.addWidget(self.time_chip)
        row.addSpacing(10)
        self.sessions_label = label("Sessions", "secondary")
        row.addWidget(self.sessions_label)
        row.addLayout(self.chips)
        row.addWidget(self.all_sessions)
        row.addStretch()
        card.add(row)
        self.coverage = label("", "secondary", wrap=True)
        self.coverage.setTextFormat(Qt.RichText)
        card.add(self.coverage)
        lay.addWidget(card)

        # -- timeline strip ---------------------------------------------------------------
        self.fold = QPushButton("Timeline")
        self.fold.setObjectName("link")
        self.fold.setCheckable(True)
        self.fold.setChecked(True)
        self.reset_zoom = QPushButton("Reset zoom")
        self.reset_zoom.setObjectName("link")
        self.reset_zoom.setVisible(False)
        self.strip_hint = label("drag to zoom · click a session to select it", "tertiary")
        lay.addLayout(hbox(self.fold, self.strip_hint, None, self.reset_zoom, spacing=8))
        self.strip = TimelineStrip()
        lay.addWidget(self.strip)

        # -- three panes ------------------------------------------------------------------
        self.groups = QListWidget()
        self.groups.setObjectName("groups")
        self.groups.setIconSize(QSize(18, 18))
        self.groups.setMinimumWidth(200)
        self.groups.setMaximumWidth(260)
        self.groups.setItemDelegate(CountDelegate(self.groups))
        groups_box = QWidget()
        gl = QVBoxLayout(groups_box)
        gl.setContentsMargins(0, 0, 0, 0)
        gl.setSpacing(6)
        gl.addWidget(label("What happened", "paneTitle"))
        gl.addWidget(self.groups, 1)

        self.list_title = label("", "sectionTitle")
        self.hide_routine = Toggle(True)
        self.hide_routine.setToolTip("Hide routine system activity unless it is part of a story")
        self.stories = QTextBrowser()
        self.stories.setOpenLinks(False)
        self.fact_list = QTreeWidget()
        self.fact_list.setRootIsDecorated(False)
        self.fact_list.setColumnCount(4)
        self.fact_list.setHeaderLabels(["Time (UTC)", "What", "Who", "Source"])
        self.fact_list.setAlternatingRowColors(True)
        self.fact_list.setSelectionMode(QAbstractItemView.SingleSelection)
        self.fact_list.setUniformRowHeights(True)
        hh = self.fact_list.header()
        hh.setStretchLastSection(False)
        hh.setSectionResizeMode(1, QHeaderView.Stretch)
        for i, w in ((0, 190), (2, 70), (3, 130)):
            self.fact_list.setColumnWidth(i, w)
            hh.setSectionResizeMode(i, QHeaderView.Interactive)
        self.center_stack = QStackedWidget()
        self.center_stack.addWidget(self.stories)
        self.center_stack.addWidget(self.fact_list)
        center = QWidget()
        cl = QVBoxLayout(center)
        cl.setContentsMargins(0, 0, 0, 0)
        cl.setSpacing(6)
        cl.addLayout(hbox(self.list_title, None, label("Hide routine", "secondary"), self.hide_routine, spacing=8))
        cl.addWidget(self.center_stack, 1)

        self.evidence = QTextBrowser()
        self.evidence.setOpenLinks(False)
        self.open_btn = QPushButton("Open source record")
        self.open_btn.setObjectName("primary")
        self.open_btn.setEnabled(False)
        ev_box = QWidget()
        el = QVBoxLayout(ev_box)
        el.setContentsMargins(0, 0, 0, 0)
        el.setSpacing(6)
        el.addWidget(label("Evidence", "paneTitle"))
        el.addWidget(self.evidence, 1)
        el.addWidget(self.open_btn)
        ev_box.setMinimumWidth(280)

        split = QSplitter(Qt.Horizontal)
        split.addWidget(groups_box)
        split.addWidget(center)
        split.addWidget(ev_box)
        split.setStretchFactor(0, 0)
        split.setStretchFactor(1, 3)
        split.setStretchFactor(2, 1)
        split.setSizes([220, 760, 330])
        lay.addWidget(split, 1)

        # -- wiring -------------------------------------------------------------------------
        self.user.currentIndexChanged.connect(self._user_changed)
        self.fold.toggled.connect(self._fold)
        self.reset_zoom.clicked.connect(lambda: self._set_range(*self.full_range, session=None)
                                        if self.full_range else None)
        self.strip.factClicked.connect(self.show_fact)
        self.strip.sessionClicked.connect(self._pick_session)
        self.strip.rangeSelected.connect(lambda a, b: self._set_range(a, b, session=None))
        self.groups.currentItemChanged.connect(self._group_changed)
        self.hide_routine.toggled.connect(lambda _on: self.refresh())
        self.stories.anchorClicked.connect(self._link)
        self.evidence.anchorClicked.connect(self._link)
        self.fact_list.currentItemChanged.connect(
            lambda it, _p: self.show_fact(it.data(0, Qt.UserRole)) if it else None)
        self.open_btn.clicked.connect(self._open_source)
        state.caseChanged.connect(self.reset)
        state.dataChanged.connect(self._data_changed)
        self.retheme()
        self.reset()

    # -- appearance ------------------------------------------------------------------------
    def retheme(self):
        self.more.setIcon(glyph_icon("more", theme.TEXT, 18))
        self.user_icon.set_glyph("person", theme.SECONDARY)
        self._fill_groups()
        if self.facts:
            self.refresh(keep_selection=True)
        self.strip.update()

    def _fold(self, open_: bool):
        self.strip.setVisible(open_)
        self.strip_hint.setVisible(open_)
        self.fold.setText("Timeline" if open_ else "Timeline (hidden)")

    # -- index ----------------------------------------------------------------------------
    def showEvent(self, e):
        super().showEvent(e)
        if self._stale:
            self.prepare()

    def _data_changed(self):
        self._stale = True
        if self.isVisible():
            self.prepare()

    def prepare(self, force: bool = False):
        from .workers import Task
        case = self.state.case
        if not case:
            return
        self._stale = False
        if not case.artifact_tables():
            self._placeholder("Nothing to stitch yet. Process the evidence first; Mimir then builds each user's "
                              "activity from the event logs, Prefetch, Amcache, registry, LNK files and browsers.")
            self.status.setText("")
            return
        if not force and not mimir.needs_build(case):
            self._load_users()
            return
        if self._task:
            return
        self.status.setText("Building the index…")
        self._placeholder("Reading the artifact tables and matching users and sessions…")
        self._task = Task(lambda t: mimir.build(case, t.report), self)
        self._task.progress.connect(lambda m, d, n: self.status.setText(f"{m}…"))
        self._task.succeeded.connect(lambda _s: (setattr(self, "_task", None), self._load_users()))
        self._task.failed.connect(lambda err: (setattr(self, "_task", None),
                                               self.status.setText(f"Index failed: {err}"[:120])))
        self._task.start()

    def _load_users(self):
        case = self.state.case
        st = mimir.stats(case)
        self.status.setText(f"{st.get('events', 0):,} facts · {st.get('sessions', 0)} sessions")
        self._fill_coverage()
        users = mimir.users(case)
        keep = self.user.currentData()
        self._loading = True
        self.user.clear()
        for u in users:
            text = u["user"] + (" (system)" if u["system"] else "") + \
                (f" · {u['sessions']} session{'s' if u['sessions'] != 1 else ''}" if u["sessions"] else "")
            self.user.addItem(text, u["user"])
        self._loading = False
        if not users:
            self._placeholder("No user activity was found in the artifact tables.")
            return
        i = self.user.findData(keep)
        self.user.setCurrentIndex(i if i >= 0 else 0)
        self._user_changed()

    def _fill_coverage(self):
        rows = mimir.coverage(self.state.case)
        tools = self.state.tools
        if tools.exe("SQLECmd") is None:                         # the reason the user can act on
            for r in rows:
                if r["label"] == "Browser" and not r["ok"]:
                    r["detail"] = "SQLECmd missing (Settings)"
        ok = [r for r in rows if r["ok"]]
        no = [r for r in rows if not r["ok"]]
        dot = lambda c, t: f"<span style='color:{c}'>{t}</span>"  # noqa: E731
        parts = []
        if ok:
            parts.append(f"<span style='color:{theme.SECONDARY}'>Can answer:</span> " + " &nbsp;".join(
                f"{dot(theme.SUCCESS, '●')} {_esc(r['label'])}"
                + (f" <span style='color:{theme.SECONDARY}'>({_esc(r['short'])})</span>" if r.get("short") else "")
                for r in ok))
        if no:
            parts.append(f"<span style='color:{theme.SECONDARY}'>Can't:</span> " + " &nbsp;".join(
                f"{dot(theme.TERTIARY, '○')} <span style='color:{theme.TERTIARY}'>{_esc(r['label'])} "
                f"({_esc(r['detail'])})</span>" for r in no))
        self.coverage.setText("&nbsp;&nbsp;&nbsp;&nbsp;".join(parts))
        self.coverage.setToolTip("\n".join(f"{'✓' if r['ok'] else '✗'} {r['label']}: {r['detail']}" for r in rows))

    # -- user, range, sessions --------------------------------------------------------------
    def _user_changed(self, *_):
        if self._loading or not self.state.case or self.user.currentData() is None:
            return
        user = self.user.currentData()
        self.sessions = mimir.sessions(self.state.case, user)
        info = next((u for u in mimir.users(self.state.case) if u["user"] == user), None)
        self.full_range = (info["first"] - 60, info["last"] + 60) if info else None
        self._fill_sessions()
        if self.full_range:
            self._set_range(*self.full_range, session=None)

    def _fill_sessions(self):
        while self.chips.count():
            w = self.chips.takeAt(0).widget()
            if w:
                w.hide()
                w.deleteLater()
        whole = self._chip("Whole period", None)
        self.chips.addWidget(whole)
        # the most telling sessions first: remote ones, then the most recent
        ranked = sorted(self.sessions, key=lambda s: (s["kind"] != "RDP", not s["ip"], -s["start"]))[:3]
        for s in sorted(ranked, key=lambda s: s["start"]):
            self.chips.addWidget(self._chip(session_text(s), s["id"]))
        menu = QMenu(self.all_sessions)
        for s in sorted(self.sessions, key=lambda s: -s["start"])[:300]:
            menu.addAction(session_text(s), lambda sid=s["id"]: self._pick_session(sid))
        self.all_sessions.setMenu(menu)
        self.all_sessions.setVisible(len(self.sessions) > len(ranked))
        self.all_sessions.setText(f"All sessions ({len(self.sessions)})")
        self.sessions_label.setVisible(bool(self.sessions))

    def _chip(self, text: str, sid: int | None) -> QPushButton:
        b = QPushButton(text)
        b.setObjectName("chip")
        b.setCheckable(True)
        b.setProperty("sid", sid)
        b.clicked.connect(lambda _c=False, sid=sid: self._pick_session(sid))
        return b

    def _pick_session(self, sid: int | None):
        if sid is None:
            if self.full_range:
                self._set_range(*self.full_range, session=None)
            return
        s = next((x for x in self.sessions if x["id"] == sid), None)
        if s:
            self._set_range(s["start"] - 300, s["end"] + 300, session=sid)

    def _set_range(self, a: float, b: float, session: int | None):
        self.range = (a, b)
        self.session_id = session
        self.time_chip.setText(f"  {_range_text(a, b)}  ✎")
        self.time_chip.setIcon(glyph_icon("calendar", theme.SECONDARY, 14))
        for i in range(self.chips.count()):
            w = self.chips.itemAt(i).widget()
            if w:
                w.setChecked(w.property("sid") == session and (session is not None or self._is_full()))
        self.reset_zoom.setVisible(not self._is_full())
        self.refresh()

    def _is_full(self) -> bool:
        return bool(self.full_range and self.range and abs(self.range[0] - self.full_range[0]) < 1
                    and abs(self.range[1] - self.full_range[1]) < 1)

    def _edit_range(self):
        if not self.range:
            return
        menu = QMenu(self)
        box = QWidget()
        bl = QVBoxLayout(box)
        bl.setContentsMargins(12, 10, 12, 10)
        bl.setSpacing(8)
        t_from, t_to = QDateTimeEdit(_qdt(self.range[0])), QDateTimeEdit(_qdt(self.range[1]))
        for w in (t_from, t_to):
            w.setDisplayFormat("yyyy-MM-dd HH:mm")
            w.setTimeZone(UTC)
            w.setCalendarPopup(True)
            w.setMinimumWidth(170)
        apply_ = QPushButton("Apply")
        apply_.setObjectName("primary")
        whole = QPushButton("Whole period")
        bl.addLayout(hbox(label("From", "secondary"), t_from, spacing=8))
        bl.addLayout(hbox(label("To", "secondary"), t_to, spacing=8))
        bl.addLayout(hbox(whole, None, apply_, spacing=8))
        act = QWidgetAction(menu)
        act.setDefaultWidget(box)
        menu.addAction(act)

        def done(full: bool):
            menu.close()
            if full and self.full_range:
                self._set_range(*self.full_range, session=None)
            else:
                a, b = t_from.dateTime().toSecsSinceEpoch(), t_to.dateTime().toSecsSinceEpoch()
                if b > a:
                    self._set_range(a, b, session=None)

        apply_.clicked.connect(lambda: done(False))
        whole.clicked.connect(lambda: done(True))
        menu.exec(self.time_chip.mapToGlobal(self.time_chip.rect().bottomLeft()))

    # -- data -------------------------------------------------------------------------------
    def refresh(self, keep_selection: bool = False):
        case, user = self.state.case, self.user.currentData()
        if not case or user is None or not self.range:
            return
        start, end = self.range
        self.facts = mimir.events(case, user, start, end)
        sessions = [s for s in self.sessions if s["end"] >= start and s["start"] <= end]
        self.chains = mimir.chains(self.facts, sessions)
        self.chain_ids = {i for c in self.chains for s in c["steps"] for i in s["ids"]}
        self._by_id = {e["id"]: e for e in self.facts}
        self.strip.set_data(self._visible(self.facts), sessions, self.chain_ids, start, end)
        self._fill_groups()
        self._show_center()
        if not (keep_selection and self.current_fact and self.current_fact["id"] in self._by_id):
            self._evidence_hint()
        elif self.current_fact:
            self.show_fact(self.current_fact["id"])

    def _visible(self, facts: list[dict]) -> list[dict]:
        if not self.hide_routine.isChecked():
            return facts
        return [e for e in facts if not e["noise"] or e["id"] in getattr(self, "chain_ids", set())]

    def _fill_groups(self):
        counts: dict[str, int] = {}
        for e in self._visible(self.facts):
            counts[e["group"]] = counts.get(e["group"], 0) + 1
        keep = self.group
        self.groups.blockSignals(True)
        self.groups.clear()
        entries = [("stories", "Stories", len(self.chains))] + [(g, t, counts.get(g, 0))
                                                               for g, t in kb.groups().items()]
        select = None
        for gid, title, n in entries:
            it = QListWidgetItem(f"{title}")
            it.setData(Qt.UserRole, gid)
            it.setData(Qt.UserRole + 1, n)
            empty = n == 0 and gid != "stories"
            it.setIcon(glyph_icon(self.GROUP_ICONS.get(gid, "document"), theme.TERTIARY if empty else theme.ACCENT, 18))
            it.setForeground(QColor(theme.TERTIARY if empty else theme.TEXT))
            it.setSizeHint(QSize(0, 34))
            if empty:
                it.setToolTip("Nothing found in this range")
            self.groups.addItem(it)
            if gid == keep:
                select = it
        self.groups.setCurrentItem(select or self.groups.item(0))
        self.groups.blockSignals(False)

    def _group_changed(self, item, _prev=None):
        if not item:
            return
        self.group = item.data(Qt.UserRole)
        self.strip.focus_group = "" if self.group == "stories" else self.group
        self.strip.update()
        self._show_center()

    def _show_center(self):
        user = self.user.currentData() or ""
        if self.group == "stories":
            self.list_title.setText(f"Stories ({len(self.chains)})")
            self.center_stack.setCurrentWidget(self.stories)
            self._fill_stories(user)
            return
        title = kb.groups().get(self.group, self.group)
        facts = [e for e in self._visible(self.facts) if e["group"] == self.group]
        hidden = sum(1 for e in self.facts if e["group"] == self.group) - len(facts)
        self.list_title.setText(f"{title} · {len(facts)}" + (f" ({hidden} routine hidden)" if hidden else ""))
        self.center_stack.setCurrentWidget(self.fact_list)
        self.fact_list.clear()
        for e in facts:
            a = kb.artifact(e["kb"])
            it = QTreeWidgetItem([kb.time_label(e["kb"], e["ts"]),
                                  e["summary"] + (f"  ×{e['count']}" if e["count"] > 1 else ""),
                                  WHO_SHORT.get(e["attribution"], ""), a.name])
            it.setData(0, Qt.UserRole, e["id"])
            it.setToolTip(1, f"{e['summary']}\n\nDoes not show: {a.not_proves}")
            it.setToolTip(0, a.time)
            if e["noise"]:
                for c in range(4):
                    it.setForeground(c, QColor(theme.TERTIARY))
            else:
                it.setForeground(2, QColor(theme.SECONDARY))
                it.setForeground(3, QColor(theme.SECONDARY))
            self.fact_list.addTopLevelItem(it)
        if not facts:
            it = QTreeWidgetItem(["", "Nothing found for this user in this range.", "", ""])
            it.setFlags(Qt.NoItemFlags)
            self.fact_list.addTopLevelItem(it)

    def _fill_stories(self, user: str):
        if not self.chains:
            self.stories.setHtml(
                f"<p style='color:{theme.SECONDARY}'>No stories for <b>{_esc(user)}</b> in this range. Mimir links "
                "remote access, downloads, programs that ran, persistence, suspicious PowerShell, detections, "
                "account changes, removable media and cleared logs. The groups on the left list everything it "
                "kept.</p>")
            return
        parts = []
        for c in self.chains:
            sev = severity_color(c["severity"])
            rows = []
            for s in c["steps"]:
                a = kb.artifact(s["kb"]) if s.get("kb") in kb.artifacts() else None
                when = kb.time_label(s["kb"], s["ts"], date=False) if a else fmt_ts(s["ts"])[11:]
                inferred = " · <i>attributed by session</i>" if s["attribution"] == "session" else ""
                caveat = (f"<br><span style='color:{theme.TERTIARY};font-size:8.5pt'><i>Does not show: "
                          f"{_esc(a.not_proves)}</i></span>") if a else ""
                rows.append(
                    f"<tr><td style='color:{theme.TERTIARY};padding:5px 12px 5px 0;white-space:nowrap' valign='top'>"
                    f"{_esc(when)}</td>"
                    f"<td style='padding:5px 0'><a href='ev:{s['ids'][0]}' style='color:{theme.TEXT};"
                    f"text-decoration:none'><b>{_esc(s['label'])}</b></a>"
                    + (f"<br><span style='color:{theme.ACCENT}'>↳ {_esc(s['reason'])}</span>" if s["reason"] else "")
                    + f"<br><span style='color:{theme.TERTIARY};font-size:8.5pt'>{_esc(s['sources'])}{inferred}</span>"
                    + caveat + "</td></tr>")
            parts.append(
                f"<table width='100%' cellspacing='0' cellpadding='0' style='margin:0 0 14px 0'>"
                f"<tr><td width='4' style='background:{sev}'></td>"
                f"<td style='padding:10px 14px;background:{theme.STORY_BG}'>"
                f"<span style='font-size:11pt;font-weight:600'>{_esc(c['title'])}</span>"
                f"&nbsp;&nbsp;<span style='color:{sev}'>{c['severity']}</span>"
                f"<span style='color:{theme.TERTIARY}'> · confidence {c['confidence']} · {fmt_ts(c['start'])[:16]} UTC"
                f"</span><table cellspacing='0' cellpadding='0' style='margin-top:6px'>{''.join(rows)}</table>"
                f"</td></tr></table>")
        self.stories.setHtml(f"<div style='color:{theme.SECONDARY};margin-bottom:10px'>Every step links to its "
                             f"evidence; times say how exact they are.</div>" + "".join(parts))

    # -- evidence ----------------------------------------------------------------------------
    def _evidence_hint(self):
        self.current_fact = None
        self.open_btn.setEnabled(False)
        self.strip.selected = None
        self.evidence.setHtml(f"<p style='color:{theme.TERTIARY}'>Select a step, a fact or a dot on the timeline to "
                              "see its evidence: what it shows, what it does not show, and how exact its time is."
                              "</p>")

    def _corroboration(self, e: dict) -> list[str]:
        """Other sources in range that show the same program ran / the same file (by path or name)."""
        if e["group"] != "execution" or not (e.get("path_key") or e.get("name_key")):
            return []
        names = {kb.artifact(o["kb"]).name for o in self.facts if o["group"] == "execution"
                 and ((e.get("path_key") and o.get("path_key") == e["path_key"])
                      or (not e.get("path_key") and o.get("name_key") == e["name_key"]))}
        return sorted(names)

    def show_fact(self, fid):
        e = self._by_id.get(fid)
        if not e:
            return
        self.current_fact = e
        self.strip.selected = fid
        self.strip.update()
        self.open_btn.setEnabled(True)
        a = kb.artifact(e["kb"])
        d = e["details"]
        sess = next((s for s in self.sessions if s["id"] == e.get("session_id")), None) if e.get("session_id") else None
        who = WHO.get(e["attribution"], "not known")
        if e["attribution"] == "session" and sess:
            who += f" ({session_text(sess)})"
        sec = lambda t: f"<div style='color:{theme.TERTIARY};font-size:8.5pt;margin-top:10px'>{t}</div>"  # noqa: E731
        body = [f"<div style='font-size:10.5pt;font-weight:600'>{_esc(e['summary'])}"
                + (f" <span style='color:{theme.TERTIARY}'>×{e['count']}</span>" if e["count"] > 1 else "") + "</div>",
                f"<div style='color:{theme.SECONDARY};margin-top:2px'>"
                f"{_esc(e['src_title'] if a.name.lower() in e['src_title'].lower() else a.name + ' · ' + e['src_title'])}"
                "</div>",
                sec("When"), f"<div>{_esc(kb.time_label(e['kb'], e['ts']))} UTC</div>",
                f"<div style='color:{theme.TERTIARY}'>{_esc(a.time)}</div>",
                sec("User"), f"<div>{_esc(e['user'])} <span style='color:{theme.TERTIARY}'>· {_esc(who)}</span></div>",
                f"<table width='100%' cellspacing='0' cellpadding='8' style='margin-top:12px;"
                f"background:{theme.STORY_BG}'><tr><td>"
                f"<div><span style='color:{theme.SUCCESS_TEXT}'>Shows</span> &nbsp;{_esc(a.proves)}</div>"
                f"<div style='margin-top:6px'><span style='color:{theme.WARNING_TEXT}'>Does not show</span> "
                f"&nbsp;{_esc(a.not_proves)}</div>"
                + (f"<div style='margin-top:6px;color:{theme.TERTIARY}'>Needs: {_esc(a.needs)}</div>" if a.needs else "")
                + "</td></tr></table>"]
        corr = self._corroboration(e)
        if len(corr) > 1:
            body += [sec(f"Same program recorded by {len(corr)} sources"), f"<div>{_esc(' · '.join(corr))}</div>"]
        rows = []
        if e.get("account") and e["account"].lower().rsplit("\\", 1)[-1] != e["user"]:
            rows.append(("Recorded account", e["account"]))
        if d.get("recorded_account"):
            rows.append(("Recorded account", d["recorded_account"]))
        for k, title in (("path", "Path"), ("sha1", "SHA-1"), ("ip", "IP address"), ("logon_id", "Logon ID")):
            if e.get(k):
                rows.append((title, e[k]))
        for k, title in (("command_line", "Command line"), ("command", "Command"), ("script", "Script"),
                         ("url", "URL"), ("parent", "Parent process"), ("threat", "Threat"), ("service", "Service"),
                         ("task", "Task"), ("logon_type", "Logon type"), ("workstation", "Workstation"),
                         ("serial", "Serial number"), ("volume", "Volume label"), ("channel", "Log"),
                         ("event_id", "Event ID")):
            if d.get(k) not in (None, "", False):
                rows.append((title, str(d[k])[:1500]))
        body += [sec(_esc(k)) + f"<div>{_esc(v)}</div>" for k, v in rows]
        body.append(f"<div style='color:{theme.TERTIARY};font-size:8.5pt;margin-top:12px'>Source: "
                    f"{_esc(e['src_title'])}, row {e['src_rowid']}</div>")
        self.evidence.setHtml("".join(body))

    def _open_source(self):
        if self.current_fact:
            self.openSource.emit(self.current_fact["src_table"], int(self.current_fact["src_rowid"]))

    def _link(self, url):
        s = url.toString()
        if s.startswith("ev:"):
            self.show_fact(int(s[3:]))

    # -- states -------------------------------------------------------------------------------
    def _placeholder(self, text: str):
        self.facts, self.chains = [], []
        self._by_id = {}
        self.strip.set_data([], [], set(), 0, 0)
        self.fact_list.clear()
        self.group = "stories"
        self._fill_groups()
        self.list_title.setText("Stories")
        self.center_stack.setCurrentWidget(self.stories)
        self.stories.setHtml(f"<p style='color:{theme.TERTIARY}'>{_esc(text)}</p>")
        self._evidence_hint()

    def reset(self):
        self.user.clear()
        self.sessions = []
        self.range = self.full_range = None
        self.time_chip.setText("  Time range")
        self.time_chip.setIcon(glyph_icon("calendar", theme.SECONDARY, 14))
        self._fill_sessions()
        self.coverage.setText("")
        self.status.setText("")
        self._stale = True
        self._placeholder("Open a case to see each user's activity.")
        if self.isVisible() and self.state.case:
            self.prepare()


class GlyphLabel(QLabel):
    """A small icon shown before a control (e.g. the person before the user picker)."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedSize(20, 20)

    def set_glyph(self, name: str, color: str):
        self.setPixmap(glyph_icon(name, color, 18).pixmap(18, 18))


class CountDelegate(QStyledItemDelegate):
    """Group list: the count right-aligned in grey."""

    def paint(self, painter, option, index):
        super().paint(painter, option, index)
        n = index.data(Qt.UserRole + 1)
        if n is None:
            return
        painter.save()
        painter.setPen(QColor(theme.TERTIARY))
        painter.drawText(option.rect.adjusted(0, 0, -12, 0), Qt.AlignVCenter | Qt.AlignRight, f"{n:,}")
        painter.restore()
