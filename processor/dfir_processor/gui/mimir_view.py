"""Mimir view (inside Artifacts): pick a user and a time window; see their sessions and activity on a swimlane
timeline, the stitched stories, and the evidence behind every step."""

from __future__ import annotations

import html
from datetime import datetime, timezone

from PySide6.QtCore import QDateTime, QPointF, QRectF, Qt, QTimeZone, Signal
from PySide6.QtGui import QColor, QFont, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import (QAbstractItemView, QComboBox, QDateTimeEdit, QHeaderView, QPushButton, QSplitter,
                               QTableWidget, QTableWidgetItem, QTabWidget, QTextBrowser, QToolTip, QVBoxLayout, QWidget)

from ..core import mimir
from ..core.mimir.util import fmt_ts
from . import theme
from .widgets import Toggle, hbox, label
from .workers import Task

LANE_COLORS = {"Logons": "#0071e3", "Execution": "#af52de", "Files & web": "#30b0c7", "Persistence": "#ff9f0a",
               "Devices": "#34c759", "Alerts & accounts": "#ff3b30"}
def severity_color(sev: str) -> str:          # read per call: follows the light / dark switch
    return {"high": theme.DANGER, "medium": theme.WARNING}.get(sev, theme.TERTIARY)
ATTRIBUTION = {"direct": "named in the record", "path": "in the user's profile folder",
               "session": "inferred: the only user logged on at that time"}
UTC = QTimeZone.utc()


def _qdt(ts: float) -> QDateTime:
    return QDateTime.fromSecsSinceEpoch(int(ts), UTC)


def _esc(s) -> str:
    return html.escape(str(s or ""))


class Swimlanes(QWidget):
    """Lanes x time. Sessions are bars on the Logons lane; events are dots (size = importance); chain members ringed."""
    eventClicked = Signal(int)

    LABEL_W, LANE_H, TOP, AXIS_H = 132, 28, 8, 26

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMouseTracking(True)
        self.events: list[dict] = []
        self.sessions: list[dict] = []
        self.chain_ids: set[int] = set()
        self.selected: int | None = None
        self.start = self.end = 0.0
        self.setMinimumHeight(self.TOP + self.LANE_H * len(mimir.LANES) + self.AXIS_H + 4)
        self.setMaximumHeight(self.minimumHeight())

    def set_data(self, events, sessions, chain_ids, start, end):
        self.events, self.sessions, self.chain_ids = events, sessions, chain_ids
        self.start, self.end = start, max(end, start + 60)
        self.update()

    def _x(self, ts: float) -> float:
        w = self.width() - self.LABEL_W - 16
        return self.LABEL_W + (ts - self.start) / (self.end - self.start) * w

    def _lane_y(self, lane: str) -> float:
        i = mimir.LANES.index(lane) if lane in mimir.LANES else 0
        return self.TOP + i * self.LANE_H + self.LANE_H / 2

    def paintEvent(self, _e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.fillRect(self.rect(), QColor(theme.VIEW))
        f = QFont(self.font())
        f.setPointSizeF(8.5)
        p.setFont(f)
        right = self.width() - 16
        for i, lane in enumerate(mimir.LANES):
            y = self.TOP + i * self.LANE_H
            if i % 2:
                p.fillRect(QRectF(0, y, self.width(), self.LANE_H), QColor(theme.ALT_ROW))
            p.setPen(QColor(theme.SECONDARY))
            p.drawText(QRectF(12, y, self.LABEL_W - 16, self.LANE_H), Qt.AlignVCenter | Qt.AlignLeft, lane)
        if self.end <= self.start:
            return
        # time axis
        axis_y = self.TOP + self.LANE_H * len(mimir.LANES)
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
            fmt = "%H:%M" if step < 86400 else "%Y-%m-%d"
            p.drawText(QRectF(x - 60, axis_y + 3, 120, 18), Qt.AlignHCenter,
                       datetime.fromtimestamp(t, timezone.utc).strftime(fmt))
            t += step
        # sessions
        y = self._lane_y("Logons")
        for s in self.sessions:
            x0, x1 = self._x(max(s["start"], self.start)), self._x(min(s["end"] or s["start"], self.end))
            if x1 < self.LABEL_W or x0 > right:
                continue
            path = QPainterPath()
            path.addRoundedRect(QRectF(x0, y - 8, max(x1 - x0, 4), 16), 6, 6)
            p.fillPath(path, QColor(0, 113, 227, 38 if s["kind"] != "RDP" else 60))
            p.setPen(QColor(theme.ACCENT))
            if x1 - x0 > 90:
                p.drawText(QRectF(x0 + 6, y - 8, x1 - x0 - 8, 16), Qt.AlignVCenter | Qt.AlignLeft,
                           f"{s['kind']}" + (f" · {s['ip']}" if s["ip"] else ""))
        # events
        for e in self.events:
            if not (self.start <= e["ts"] <= self.end):
                continue
            x, y = self._x(e["ts"]), self._lane_y(e["lane"])
            r = 2.5 if e["noise"] else 3.5 + min(e["score"], 100) / 30
            c = QColor(theme.MUTED) if e["noise"] else QColor(LANE_COLORS.get(e["lane"], theme.ACCENT))
            p.setPen(Qt.NoPen)
            p.setBrush(c)
            p.drawEllipse(QPointF(x, y), r, r)
            if e["id"] in self.chain_ids or e["id"] == self.selected:
                p.setBrush(Qt.NoBrush)
                p.setPen(QPen(QColor(theme.TEXT if e["id"] == self.selected else theme.DANGER),
                              2 if e["id"] == self.selected else 1.2))
                p.drawEllipse(QPointF(x, y), r + 3, r + 3)

    def _hit(self, pos) -> dict | None:
        best, dist = None, 9.0
        for e in self.events:
            if not (self.start <= e["ts"] <= self.end):
                continue
            d = ((self._x(e["ts"]) - pos.x()) ** 2 + (self._lane_y(e["lane"]) - pos.y()) ** 2) ** 0.5
            if d < dist:
                best, dist = e, d
        return best

    def mouseMoveEvent(self, ev):
        e = self._hit(ev.position())
        if e:
            QToolTip.showText(ev.globalPosition().toPoint(), f"{fmt_ts(e['ts'])} UTC\n{e['summary']}", self)
        else:
            QToolTip.hideText()

    def mousePressEvent(self, ev):
        e = self._hit(ev.position())
        if e:
            self.eventClicked.emit(e["id"])


class MimirView(QWidget):
    openSource = Signal(str, int)          # artifact table, rowid

    def __init__(self, state, parent=None):
        super().__init__(parent)
        self.state = state
        self.events: list[dict] = []
        self.chains: list[dict] = []
        self.sessions: list[dict] = []
        self._task: Task | None = None
        self._loading = False

        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(10)
        self.title = label("Mimir", "sectionTitle")
        self.status = label("", "tertiary")
        self.user = QComboBox()
        self.user.setMinimumWidth(170)
        self.window = QComboBox()
        self.window.setMinimumWidth(250)
        self.t_from, self.t_to = QDateTimeEdit(), QDateTimeEdit()
        for w in (self.t_from, self.t_to):
            w.setDisplayFormat("yyyy-MM-dd HH:mm")
            w.setTimeZone(UTC)
            w.setCalendarPopup(True)
        self.all = Toggle(False)
        self.rebuild = QPushButton("Rebuild")
        for w in (self.t_from, self.t_to):
            w.setMinimumWidth(150)
        lay.addLayout(hbox(self.title, self.status, None, self.rebuild, spacing=8))
        lay.addLayout(hbox(label("User", "secondary"), self.user, label("Window", "secondary"), self.window,
                           self.t_from, label("–", "tertiary"), self.t_to, None, label("All activity", "secondary"),
                           self.all, spacing=8))

        self.lanes = Swimlanes()
        lay.addWidget(self.lanes)

        self.stories = QTextBrowser()
        self.stories.setOpenLinks(False)
        self.timeline = QTableWidget(0, 5)
        self.timeline.setHorizontalHeaderLabels(["Time (UTC)", "Lane", "Event", "Who", "Source"])
        self.timeline.verticalHeader().setVisible(False)
        self.timeline.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.timeline.setSelectionMode(QAbstractItemView.SingleSelection)
        self.timeline.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.timeline.setShowGrid(False)
        self.timeline.setAlternatingRowColors(True)
        self.timeline.verticalHeader().setDefaultSectionSize(26)
        hh = self.timeline.horizontalHeader()
        hh.setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        hh.setSectionResizeMode(2, QHeaderView.Stretch)
        for i, w in ((0, 152), (1, 108), (3, 70), (4, 150)):
            self.timeline.setColumnWidth(i, w)
            hh.setSectionResizeMode(i, QHeaderView.Interactive)
        self.timeline.setWordWrap(False)
        self.timeline.setTextElideMode(Qt.ElideRight)
        self.tabs = QTabWidget()
        self.tabs.addTab(self.stories, "Stories")
        self.tabs.addTab(self.timeline, "Timeline")
        self.detail = QTextBrowser()
        self.detail.setOpenLinks(False)
        self.detail.setMinimumWidth(270)
        split = QSplitter(Qt.Horizontal)
        split.addWidget(self.tabs)
        split.addWidget(self.detail)
        split.setStretchFactor(0, 3)
        split.setStretchFactor(1, 1)
        lay.addWidget(split, 1)

        self.user.currentIndexChanged.connect(self._user_changed)
        self.window.currentIndexChanged.connect(self._window_changed)
        self.t_from.editingFinished.connect(self.refresh)
        self.t_to.editingFinished.connect(self.refresh)
        self.all.toggled.connect(lambda _on: self.refresh())
        self.rebuild.clicked.connect(lambda: self.prepare(force=True))
        self.lanes.eventClicked.connect(self.show_event)
        self.stories.anchorClicked.connect(self._link)
        self.detail.anchorClicked.connect(self._link)
        self.timeline.currentCellChanged.connect(
            lambda r, _c, _pr, _pc: self.show_event(self.timeline.item(r, 0).data(Qt.UserRole))
            if r >= 0 and self.timeline.item(r, 0) else None)
        self._placeholder("Open Mimir to build the index of this case.")

    # -- index -------------------------------------------------------------------
    def prepare(self, force: bool = False):
        case = self.state.case
        if not case:
            return
        if not force and not mimir.needs_build(case):
            self._load_users()
            return
        if self._task:
            return
        self.status.setText("Building the Mimir index…")
        self._placeholder("Reading the artifact tables and matching users and sessions…")
        self._task = Task(lambda t: mimir.build(case, t.report), self)
        self._task.progress.connect(lambda m, d, n: self.status.setText(f"{m}…"))
        self._task.succeeded.connect(self._built)
        self._task.failed.connect(lambda e: (setattr(self, "_task", None), self.status.setText(f"Failed: {e}"[:120])))
        self._task.start()

    def _built(self, stats):
        self._task = None
        self._load_users()

    def _load_users(self):
        case = self.state.case
        st = mimir.stats(case)
        self.status.setText(f"{st.get('events', 0):,} events · {st.get('sessions', 0)} sessions")
        users = mimir.users(case)
        keep = self.user.currentData()
        self._loading = True
        self.user.clear()
        for u in users:
            label_ = f"{u['user']}" + (" (system)" if u["system"] else "") + \
                     (f" · {u['sessions']} session{'s' if u['sessions'] != 1 else ''}" if u["sessions"] else "")
            self.user.addItem(label_, u["user"])
        self._loading = False
        if not users:
            self._placeholder("No user activity found in the artifact tables. Run processing first "
                              "(event logs, Prefetch, Amcache, registry, LNK files, browsers).")
            return
        i = self.user.findData(keep)
        self.user.setCurrentIndex(i if i >= 0 else 0)
        self._user_changed()

    def _user_changed(self, *_):
        if self._loading or not self.state.case or self.user.currentData() is None:
            return
        user = self.user.currentData()
        self.sessions = mimir.sessions(self.state.case, user)
        info = next((u for u in mimir.users(self.state.case) if u["user"] == user), None)
        self._loading = True
        self.window.clear()
        if info:
            self.window.addItem("Whole period", (info["first"], info["last"]))
        for s in reversed(self.sessions):
            text = f"{s['kind']}" + (f" from {s['ip']}" if s["ip"] else "") + \
                   f" · {fmt_ts(s['start'])[:16]} – {fmt_ts(s['end'])[11:16]}"
            self.window.addItem(text, (s["start"] - 300, s["end"] + 300))
        self._loading = False
        self.window.setCurrentIndex(0)
        self._window_changed()

    def _window_changed(self, *_):
        if self._loading or self.window.currentData() is None:
            return
        a, b = self.window.currentData()
        self.t_from.setDateTime(_qdt(a))
        self.t_to.setDateTime(_qdt(b + 60))
        self.refresh()

    # -- data ---------------------------------------------------------------------
    def refresh(self):
        case, user = self.state.case, self.user.currentData()
        if not case or user is None:
            return
        start, end = self.t_from.dateTime().toSecsSinceEpoch(), self.t_to.dateTime().toSecsSinceEpoch()
        everything = mimir.events(case, user, start, end)
        sessions = [s for s in self.sessions if s["end"] >= start and s["start"] <= end]
        self.chains = mimir.chains(everything, sessions)
        chain_ids = {i for c in self.chains for s in c["steps"] for i in s["ids"]}
        self.events = [e for e in everything if self.all.isChecked() or not e["noise"] or e["id"] in chain_ids]
        self._by_id = {e["id"]: e for e in everything}
        self.lanes.set_data(self.events, sessions, chain_ids, start, end)
        self._fill_timeline()
        self._fill_stories(user, len(everything))
        hidden = len(everything) - len(self.events)
        self.tabs.setTabText(0, f"Stories ({len(self.chains)})")
        self.tabs.setTabText(1, f"Timeline ({len(self.events)}" + (f", {hidden} hidden" if hidden else "") + ")")
        self.detail.setHtml(f"<p style='color:{theme.TERTIARY}'>Select an event on the timeline or in a story "
                            "to see its evidence.</p>")

    def _fill_timeline(self):
        self.timeline.setRowCount(len(self.events))
        for r, e in enumerate(self.events):
            cells = [fmt_ts(e["ts"]), e["lane"], e["summary"] + (f"  ×{e['count']}" if e["count"] > 1 else ""),
                     {"direct": "named", "path": "profile", "session": "inferred"}.get(e["attribution"], ""),
                     e["src_title"]]
            for c, text in enumerate(cells):
                it = QTableWidgetItem(text)
                if c == 0:
                    it.setData(Qt.UserRole, e["id"])
                if c == 1:
                    it.setForeground(QColor(LANE_COLORS.get(e["lane"], theme.TEXT)))
                if e["noise"]:
                    it.setForeground(QColor(theme.TERTIARY))
                self.timeline.setItem(r, c, it)

    def _fill_stories(self, user: str, n_events: int):
        if not self.chains:
            self.stories.setHtml(f"<p style='color:{theme.SECONDARY}'>No stories for <b>{_esc(user)}</b> in this window "
                                 f"({n_events} events). Mimir links remote access, downloads, executions, persistence, "
                                 "suspicious PowerShell, detections, account changes, removable media and log "
                                 "clearing; the Timeline tab lists everything it kept.</p>")
            return
        parts = []
        for n, c in enumerate(self.chains):
            sev = severity_color(c["severity"])
            rows = []
            for s in c["steps"]:
                kind = mimir.TS_KINDS.get(s["ts_kind"], "")
                inferred = " · <i>attributed by session</i>" if s["attribution"] == "session" else ""
                rows.append(
                    f"<tr><td style='color:{theme.TERTIARY};padding:5px 10px 5px 0;white-space:nowrap' valign='top'>"
                    f"{fmt_ts(s['ts'])[11:]}</td>"
                    f"<td style='padding:5px 0'><a href='ev:{s['ids'][0]}' style='color:{theme.TEXT};"
                    f"text-decoration:none'><b>{_esc(s['label'])}</b></a>"
                    + (f"<br><span style='color:{theme.ACCENT}'>↳ {_esc(s['reason'])}</span>" if s["reason"] else "")
                    + f"<br><span style='color:{theme.TERTIARY};font-size:8.5pt'>{_esc(s['sources'])}"
                      f"{' · ' + _esc(kind) if kind and s['ts_kind'] != 'exact' else ''}{inferred}</span></td></tr>")
            parts.append(
                f"<table width='100%' cellspacing='0' cellpadding='0' style='margin:0 0 14px 0'>"
                f"<tr><td width='4' style='background:{sev}'></td><td style='padding:10px 14px;background:{theme.STORY_BG}'>"
                f"<span style='font-size:11pt;font-weight:600'>{_esc(c['title'])}</span>"
                f"&nbsp;&nbsp;<span style='color:{sev}'>{c['severity']}</span>"
                f"<span style='color:{theme.TERTIARY}'> · confidence {c['confidence']} · "
                f"{fmt_ts(c['start'])[:16]} UTC</span>"
                f"<table cellspacing='0' cellpadding='0' style='margin-top:6px'>{''.join(rows)}</table>"
                f"</td></tr></table>")
        self.stories.setHtml(f"<div style='color:{theme.SECONDARY};margin-bottom:10px'>{len(self.chains)} "
                             f"stor{'ies' if len(self.chains) != 1 else 'y'} for <b>{_esc(user)}</b> · every step links "
                             "to its evidence</div>" + "".join(parts))

    # -- evidence -----------------------------------------------------------------
    def show_event(self, eid):
        e = getattr(self, "_by_id", {}).get(eid)
        if not e:
            return
        self.lanes.selected = eid
        self.lanes.update()
        d = e["details"]
        sess = next((s for s in self.sessions if s["id"] == e.get("session_id")), None) if e.get("session_id") else None
        why = ATTRIBUTION.get(e["attribution"], "")
        if e["attribution"] == "session" and sess:
            why += f" ({sess['kind']} session" + (f" from {sess['ip']}" if sess["ip"] else "") + ")"
        rows = [("Time", f"{fmt_ts(e['ts'])} UTC"), ("Time means", mimir.TS_KINDS.get(e["ts_kind"], e["ts_kind"])),
                ("User", f"{e['user']} — {why}")]
        if e.get("account") and e["account"].lower().rsplit("\\", 1)[-1] != e["user"]:
            rows.append(("Recorded account", e["account"]))
        if d.get("recorded_account"):
            rows.append(("Recorded account", d["recorded_account"]))
        rows += [("Lane", e["lane"]), ("Event", e["summary"] + (f" (×{e['count']})" if e["count"] > 1 else ""))]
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
        body = "".join(f"<div style='color:{theme.TERTIARY};font-size:8.5pt;margin-top:9px'>{_esc(k)}</div>"
                       f"<div style='margin-top:1px'>{_esc(v)}</div>" for k, v in rows)
        src = (f"<p style='margin-top:14px'><a href='src:{e['src_table']}:{e['src_rowid']}'>Open source row</a>"
               f"<br><span style='color:{theme.TERTIARY};font-size:8.5pt'>{_esc(e['src_title'])} · row "
               f"{e['src_rowid']}</span></p>")
        self.detail.setHtml(body + src)

    def _link(self, url):
        s = url.toString()
        if s.startswith("ev:"):
            self.show_event(int(s[3:]))
        elif s.startswith("src:"):
            _, table, rowid = s.split(":", 2)
            self.openSource.emit(table, int(rowid))

    def _placeholder(self, text: str):
        self.lanes.set_data([], [], set(), 0, 0)
        self.timeline.setRowCount(0)
        self.stories.setHtml(f"<p style='color:{theme.TERTIARY}'>{_esc(text)}</p>")
        self.detail.setHtml("")

    def reset(self):
        self.user.clear()
        self.window.clear()
        self.events, self.chains, self.sessions = [], [], []
        self.status.setText("")
        self._placeholder("Open Mimir to build the index of this case.")
