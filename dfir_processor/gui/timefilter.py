"""The time range shared by Artifacts, Timeline and Mimir, and the chip that sets it.

The chip sits in each page's header: "All times" until a range is chosen, then the range, with ✕ to clear it.
Clicking it offers quick picks (counted back from the newest activity in the evidence, not from today, because
evidence is usually older than the day it is examined) and a From / To editor. Times are UTC throughout.
"""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from typing import Callable

from PySide6.QtCore import QDateTime, Qt, QTimeZone
from PySide6.QtWidgets import (QDateTimeEdit, QHBoxLayout, QMenu, QPushButton, QToolButton, QVBoxLayout, QWidget,
                               QWidgetAction)

from . import theme
from .widgets import glyph_icon, hbox, label

US = 1_000_000
HOUR = 3600 * US
DAY = 24 * HOUR
UTC = QTimeZone.utc()


def fmt_us(us: int | None, seconds: bool = True, tz: timezone | None = None) -> str:
    """'2026-12-01 07:19:49' (UTC unless tz is given)."""
    if us is None:
        return ""
    d = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=int(us))
    if tz is not None:
        d = d.astimezone(tz)
    return d.strftime("%Y-%m-%d %H:%M:%S" if seconds else "%Y-%m-%d %H:%M")


def _day(us: int) -> str:
    d = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=int(us))
    return f"{d.day} {d.strftime('%b %Y')}"


def range_text(rng: tuple[int | None, int | None] | None) -> str:
    """'1 Dec 2026, 07:00 – 09:00 UTC', '1 Dec 2026 07:00 – 3 Dec 2026 18:30 UTC', 'From 1 Dec 2026 07:00 UTC'."""
    if not rng:
        return "All times"
    a, b = rng
    if a is not None and b is not None:
        if _day(a) == _day(b):
            return f"{_day(a)}, {fmt_us(a, False)[11:]} – {fmt_us(b, False)[11:]} UTC"
        return f"{_day(a)} {fmt_us(a, False)[11:]} – {_day(b)} {fmt_us(b, False)[11:]} UTC"
    if a is not None:
        return f"From {_day(a)} {fmt_us(a, False)[11:]} UTC"
    return f"Until {_day(b)} {fmt_us(b, False)[11:]} UTC"


def _qdt(us: int) -> QDateTime:
    return QDateTime.fromMSecsSinceEpoch(int(us // 1000), UTC)


def newest_activity(state) -> int | None:
    """The newest time in the evidence that is not in the future (expiry dates are not activity)."""
    idx = state.time_index()
    if idx is None:
        return None
    try:
        return idx.latest(int(time.time() * US))
    except Exception:
        return None


class TimeFilterChip(QWidget):
    """"All times" / the chosen range, ✕ to clear; a click opens quick picks and a From / To editor.
    selected_time: returns the time of the page's selected row (microseconds UTC) or None, for "around this row"."""

    def __init__(self, state, selected_time: Callable[[], int | None] | None = None, parent=None):
        super().__init__(parent)
        self.state = state
        self.selected_time = selected_time or (lambda: None)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(2)
        self.chip = QPushButton()
        self.chip.setObjectName("chip")
        self.chip.setToolTip("Time range shared by Artifacts, Timeline and Mimir (UTC)")
        self.chip.clicked.connect(self._open)
        self.clear = QToolButton()
        self.clear.setObjectName("chipClear")
        self.clear.setText("✕")
        self.clear.setToolTip("Show all times")
        self.clear.clicked.connect(lambda: self.state.set_time_range(None))
        lay.addWidget(self.chip)
        lay.addWidget(self.clear)
        state.timeRangeChanged.connect(self.refresh)
        state.caseChanged.connect(self.refresh)
        state.themeChanged.connect(self.refresh)
        self.refresh()

    def refresh(self):
        rng = self.state.time_range
        self.chip.setText(f"  {range_text(rng)}")
        self.chip.setIcon(glyph_icon("calendar", theme.ACCENT if rng else theme.SECONDARY, 14))
        self.chip.setProperty("active", bool(rng))
        self.chip.style().unpolish(self.chip)
        self.chip.style().polish(self.chip)
        self.clear.setVisible(bool(rng))

    # -- the popup --------------------------------------------------------------------
    def _open(self):
        menu = QMenu(self)
        newest = newest_activity(self.state)
        idx = self.state.time_index()
        span = idx.span() if idx is not None else (None, None)
        sel = self.selected_time()

        def pick(rng):
            menu.close()
            self.state.set_time_range(rng)

        box = QWidget()
        box.setObjectName("timePopup")
        bl = QVBoxLayout(box)
        bl.setContentsMargins(14, 12, 14, 12)
        bl.setSpacing(6)
        bl.addWidget(label("Quick picks", "paneTitle"))
        picks = [("Whole evidence", None, True)]
        if newest is not None:
            picks += [("Last 24 hours of activity", (newest - DAY, newest), True),
                      ("Last 7 days of activity", (newest - 7 * DAY, newest), True),
                      ("Last 30 days of activity", (newest - 30 * DAY, newest), True)]
        picks.append(("1 hour either side of the selected row",
                      (sel - HOUR, sel + HOUR) if sel is not None else None, sel is not None))
        for text, rng, ok in picks:
            b = QPushButton(text)
            b.setObjectName("menuItem")
            b.setEnabled(ok)
            b.clicked.connect(lambda _c=False, r=rng: pick(r))
            bl.addWidget(b)
        if newest is not None:
            bl.addWidget(label(f"“Last …” counts back from the newest activity, {fmt_us(newest, False)} UTC.",
                               "tertiary", wrap=True))
        elif idx is None:
            bl.addWidget(label("The time index is still being built; quick picks appear when it is ready.",
                               "tertiary", wrap=True))
        bl.addSpacing(6)
        bl.addWidget(label("Custom range (UTC)", "paneTitle"))
        cur = self.state.time_range or (None, None)
        lo = cur[0] if cur[0] is not None else (span[0] if span[0] is not None else (newest or 0) - DAY)
        hi = cur[1] if cur[1] is not None else (newest if newest is not None else (span[1] or lo + DAY))
        t_from, t_to = QDateTimeEdit(_qdt(lo)), QDateTimeEdit(_qdt(hi))
        for w in (t_from, t_to):
            w.setDisplayFormat("yyyy-MM-dd HH:mm:ss")
            w.setTimeZone(UTC)
            w.setCalendarPopup(True)
            w.setMinimumWidth(190)
        bl.addLayout(hbox(label("From", "secondary"), None, t_from, spacing=8))
        bl.addLayout(hbox(label("To", "secondary"), None, t_to, spacing=8))
        err = label("", "danger")
        err.setVisible(False)
        bl.addWidget(err)
        apply_ = QPushButton("Apply")
        apply_.setObjectName("primary")
        bl.addLayout(hbox(None, apply_, spacing=8))

        def custom():
            a = t_from.dateTime().toMSecsSinceEpoch() * 1000
            b = t_to.dateTime().toMSecsSinceEpoch() * 1000 + 999_999        # the whole last second
            if b <= a:
                err.setText("“To” must be after “From”.")
                err.setVisible(True)
                return
            pick((a, b))

        apply_.clicked.connect(custom)
        act = QWidgetAction(menu)
        act.setDefaultWidget(box)
        menu.addAction(act)
        menu.exec(self.chip.mapToGlobal(self.chip.rect().bottomLeft()))
