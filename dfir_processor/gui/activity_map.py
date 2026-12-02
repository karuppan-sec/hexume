"""Activity map: how busy the evidence was, over time and through the week.

* ActivityStrip  one bar per day (or per few days when they do not fit) over the period where the activity is,
                 drawn from the per-15-minute counts of the time index (never from the times themselves).
                 Drag across it, or click a bar, to set the shared time range; the chosen range is shaded.
                 A handful of far-off times (placeholder dates, expiry dates) would squash the real activity
                 into a sliver, so the strip shows the period that holds 99.8% of the times and says how many
                 lie before and after it.
* WeekGrid       days of the week x hours of the day, for the chosen time range: shows routines and odd hours.

Both can be drawn in UTC or in the evidence's own time zone (daylight saving included).
"""

from __future__ import annotations

import math
from datetime import datetime, timedelta, timezone, tzinfo

from PySide6.QtCore import QPointF, QRectF, Qt, Signal
from PySide6.QtGui import QColor, QFont, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import QToolTip, QWidget

from ..core.timeindex import BUCKET_US
from . import theme

US = 1_000_000
DAY_S = 86400
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
WEEKDAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
WEEKDAYS_LONG = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")


def zone(windows_name: str) -> tzinfo | None:
    """A tzinfo for a Windows time zone name ("W. Europe Standard Time"), None if it is not known."""
    if not windows_name:
        return None
    try:
        from PySide6.QtCore import QByteArray, QTimeZone
        iana = bytes(QTimeZone.windowsIdToDefaultIanaId(QByteArray(windows_name.encode()))).decode()
        if not iana:
            return None
        from zoneinfo import ZoneInfo
        return ZoneInfo(iana)
    except Exception:
        return None


class Offsets:
    """UTC offset in seconds per 15-minute slot, for a time zone (cached per hour: offsets change on the hour)."""

    def __init__(self, tz: tzinfo | None):
        self.tz = tz
        self._cache: dict[int, int] = {}

    def __call__(self, slot: int) -> int:
        if self.tz is None:
            return 0
        h = slot // 4
        v = self._cache.get(h)
        if v is None:
            d = EPOCH + timedelta(seconds=h * 3600)
            v = int(d.astimezone(self.tz).utcoffset().total_seconds())
            self._cache[h] = v
        return v


def aggregate(buckets: list[tuple[int, int]], tz: tzinfo | None, rng: tuple[int | None, int | None] | None):
    """From [(slot, count)]: per local day {day: count}, and the 7 x 24 week grid for the slots inside rng."""
    off = Offsets(tz)
    slot_s = BUCKET_US // US
    days: dict[int, int] = {}
    week = [[0] * 24 for _ in range(7)]
    lo = rng[0] // BUCKET_US if rng and rng[0] is not None else None
    hi = rng[1] // BUCKET_US if rng and rng[1] is not None else None
    for b, n in buckets:
        local = b * slot_s + off(b)
        day = local // DAY_S
        days[day] = days.get(day, 0) + n
        if (lo is None or b >= lo) and (hi is None or b <= hi):
            # 1970-01-01 was a Thursday (index 3 with Monday = 0)
            week[(day + 3) % 7][(local % DAY_S) // 3600] += n
    return days, week


def day_start_us(day: int, tz: tzinfo | None) -> int:
    """UTC microseconds of local midnight starting `day` (days since 1970 in local time)."""
    if tz is None:
        return day * DAY_S * US
    naive = datetime(1970, 1, 1) + timedelta(days=day)
    aware = naive.replace(tzinfo=tz)
    return int((aware - EPOCH).total_seconds()) * US


def day_label(day: int) -> str:
    d = datetime(1970, 1, 1) + timedelta(days=day)
    return f"{WEEKDAYS[d.weekday()]} {d.day} {d.strftime('%b %Y')}"


def _rounded(p: QPainter, w: int, h: int) -> QPainterPath:
    path = QPainterPath()
    path.addRoundedRect(QRectF(0.5, 0.5, w - 1, h - 1), 10, 10)
    p.fillPath(path, QColor(theme.VIEW))
    p.setPen(QPen(QColor(theme.SEPARATOR), 1))
    p.drawPath(path)
    return path


# =============================================================================== strip
class ActivityStrip(QWidget):
    rangeSelected = Signal(int, int)        # UTC microseconds, start and end (inclusive)

    PAD_L, PAD_R, TOP, AXIS_H = 14, 14, 10, 20

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMouseTracking(True)
        self.setMinimumHeight(92)
        self.days: dict[int, int] = {}
        self.first = self.last = 0           # days shown (local days since 1970)
        self.before = self.after = 0         # times outside the shown period
        self.tz: tzinfo | None = None
        self.sel: tuple[int, int] | None = None   # selected days (inclusive), from the shared range
        self._drag: tuple[int, int] | None = None

    def set_data(self, days: dict[int, int], tz: tzinfo | None, newest_us: int | None,
                 rng: tuple[int | None, int | None] | None):
        self.days, self.tz = days, tz
        newest_day = self._day_of(newest_us) if newest_us is not None else None
        if not days:
            self.first = self.last = 0
            self.before = self.after = 0
        else:
            keys = sorted(days)
            total = sum(days.values())
            cut = total * 0.001
            acc, first = 0, keys[0]
            for k in keys:
                acc += days[k]
                if acc > cut:
                    first = k
                    break
            acc, last = 0, keys[-1]
            for k in reversed(keys):
                acc += days[k]
                if acc > cut:
                    last = k
                    break
            if newest_day is not None:
                last = min(last, newest_day) if newest_day >= first else last
            if last - first < 6:                       # at least a week, so a single day is not one huge bar
                last = first + 6
            self.first, self.last = first, last
            self.before = sum(n for k, n in days.items() if k < first)
            self.after = sum(n for k, n in days.items() if k > last)
        self.set_range(rng)

    def set_range(self, rng):
        if not rng or not self.days:
            self.sel = None
        else:
            a = self._day_of(rng[0]) if rng[0] is not None else self.first
            b = self._day_of(rng[1]) if rng[1] is not None else self.last
            self.sel = (a, b)
        self.update()

    def _day_of(self, us: int) -> int:
        off = Offsets(self.tz)(us // BUCKET_US)
        return (us // US + off) // DAY_S

    # -- geometry --------------------------------------------------------------------------
    def _plot(self) -> QRectF:
        return QRectF(self.PAD_L, self.TOP, self.width() - self.PAD_L - self.PAD_R,
                      self.height() - self.TOP - self.AXIS_H)

    def _per_bar(self) -> int:
        n = self.last - self.first + 1
        return max(1, math.ceil(n * 4 / max(self._plot().width(), 1)))   # bars at least ~4 px wide

    def _x(self, day: float) -> float:
        r = self._plot()
        n = self.last - self.first + 1
        return r.left() + (day - self.first) / n * r.width()

    def _day_at(self, x: float) -> int:
        r = self._plot()
        n = self.last - self.first + 1
        d = self.first + int((x - r.left()) / max(r.width(), 1) * n)
        return max(self.first, min(self.last, d))

    def _bin(self, day: int) -> tuple[int, int]:
        k = self._per_bar()
        a = self.first + (day - self.first) // k * k
        return a, min(a + k - 1, self.last)

    # -- painting -------------------------------------------------------------------------------
    def paintEvent(self, _e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.setClipPath(_rounded(p, self.width(), self.height()))
        f = QFont(self.font())
        f.setPointSizeF(8.5)
        p.setFont(f)
        r = self._plot()
        if not self.days:
            p.setPen(QColor(theme.TERTIARY))
            p.drawText(self.rect(), Qt.AlignCenter, "No times to show")
            return
        k = self._per_bar()
        bins = []
        d = self.first
        while d <= self.last:
            e = min(d + k - 1, self.last)
            bins.append((d, e, sum(self.days.get(x, 0) for x in range(d, e + 1))))
            d = e + 1
        top = max((n for _a, _b, n in bins), default=1) or 1
        accent = QColor(theme.ACCENT)
        muted = QColor(theme.ACCENT)
        muted.setAlphaF(0.28)
        if self.sel:
            a, b = self.sel
            x0, x1 = self._x(max(a, self.first)), self._x(min(b, self.last) + 1)
            if x1 > x0:
                band = QColor(theme.ACCENT)
                band.setAlphaF(0.10)
                p.fillRect(QRectF(x0, r.top() - 4, x1 - x0, r.height() + 4), band)
        if self._drag:
            a, b = sorted(self._drag)
            band = QColor(theme.ACCENT)
            band.setAlphaF(0.18)
            p.fillRect(QRectF(self._x(a), r.top() - 4, self._x(b + 1) - self._x(a), r.height() + 4), band)
        p.setPen(Qt.NoPen)
        for a, b, n in bins:
            if not n:
                continue
            h = max(2.0, math.sqrt(n / top) * r.height())       # square root: quiet days stay visible
            x0, x1 = self._x(a), self._x(b + 1)
            inside = not self.sel or (b >= self.sel[0] and a <= self.sel[1])
            p.setBrush(accent if inside else muted)
            p.drawRoundedRect(QRectF(x0 + 0.5, r.bottom() - h, max(1.0, x1 - x0 - 1.5), h), 1.5, 1.5)
        # axis: month (or year) marks
        p.setPen(QPen(QColor(theme.SEPARATOR), 1))
        p.drawLine(QPointF(r.left(), r.bottom() + 0.5), QPointF(r.right(), r.bottom() + 0.5))
        span = self.last - self.first + 1
        start = datetime(1970, 1, 1) + timedelta(days=self.first)
        marks = []
        if span <= 21:
            for d in range(self.first, self.last + 1):
                dd = datetime(1970, 1, 1) + timedelta(days=d)
                marks.append((d, f"{dd.day} {dd.strftime('%b')}" if d == self.first or dd.day == 1 or span <= 10
                              else str(dd.day)))
        else:
            step = 1 if span <= 400 else 3 if span <= 1200 else 12
            m = datetime(start.year, start.month, 1)
            while True:
                d = (m - datetime(1970, 1, 1)).days
                if d > self.last:
                    break
                if d >= self.first and (m.month - 1) % step == 0:
                    marks.append((d, m.strftime("%b %Y") if m.month == 1 or step > 1 or not marks
                                  else m.strftime("%b")))
                m = datetime(m.year + (m.month // 12), m.month % 12 + 1, 1)
        last_x = -1e9
        for d, text in marks:
            x = self._x(d)
            w = p.fontMetrics().horizontalAdvance(text)
            if x - last_x < w + 12:
                continue
            p.setPen(QPen(QColor(theme.GRID), 1))
            p.drawLine(QPointF(x, r.top()), QPointF(x, r.bottom()))
            p.setPen(QColor(theme.TERTIARY))
            p.drawText(QRectF(x + 3, r.bottom() + 3, w + 4, 14), Qt.AlignLeft, text)
            last_x = x
        if self.before or self.after:
            p.setPen(QColor(theme.TERTIARY))
            notes = []
            if self.before:
                notes.append(f"{self.before:,} earlier")
            if self.after:
                notes.append(f"{self.after:,} later")
            text = " · ".join(notes) + " not shown"
            w = p.fontMetrics().horizontalAdvance(text)
            p.drawText(QRectF(r.right() - w - 2, 0, w + 4, self.TOP + 4), Qt.AlignRight | Qt.AlignBottom, text)

    # -- mouse ----------------------------------------------------------------------------------
    def mousePressEvent(self, ev):
        if self.days and ev.button() == Qt.LeftButton:
            d = self._day_at(ev.position().x())
            self._drag = (d, d)
            self.update()

    def mouseMoveEvent(self, ev):
        if not self.days:
            return
        d = self._day_at(ev.position().x())
        if self._drag:
            self._drag = (self._drag[0], d)
            self.update()
        a, b = self._bin(d)
        n = sum(self.days.get(x, 0) for x in range(a, b + 1))
        when = day_label(a) if a == b else f"{day_label(a)} – {day_label(b)}"
        QToolTip.showText(ev.globalPosition().toPoint(), f"{when}\n{n:,} time{'s' if n != 1 else ''}", self)

    def mouseReleaseEvent(self, ev):
        if not self._drag:
            return
        a, b = sorted(self._drag)
        self._drag = None
        if a == b:                                     # a click: the whole bar
            a, b = self._bin(a)
        else:
            a, b = self._bin(a)[0], self._bin(b)[1]
        self.update()
        self.rangeSelected.emit(day_start_us(a, self.tz), day_start_us(b + 1, self.tz) - 1)

    def leaveEvent(self, _e):
        QToolTip.hideText()


# =============================================================================== week grid
class WeekGrid(QWidget):
    LABEL_W, TOP, CELL_H, AXIS_H, PAD_R = 40, 10, 15, 18, 12

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMouseTracking(True)
        self.week = [[0] * 24 for _ in range(7)]
        self.zone_name = "UTC"
        self.setFixedHeight(self.TOP + 7 * self.CELL_H + self.AXIS_H + 6)
        self.setMinimumWidth(self.LABEL_W + 24 * 12 + self.PAD_R)

    def set_data(self, week, zone_name: str):
        self.week, self.zone_name = week, zone_name
        self.update()

    def _cell(self) -> float:
        return (self.width() - self.LABEL_W - self.PAD_R) / 24

    def paintEvent(self, _e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.setClipPath(_rounded(p, self.width(), self.height()))
        f = QFont(self.font())
        f.setPointSizeF(8.5)
        p.setFont(f)
        cw = self._cell()
        top = max(max(row) for row in self.week) or 1
        base = QColor(theme.ACCENT)
        empty = QColor(theme.ALT_ROW)
        for d in range(7):
            y = self.TOP + d * self.CELL_H
            p.setPen(QColor(theme.SECONDARY))
            p.drawText(QRectF(10, y, self.LABEL_W - 14, self.CELL_H), Qt.AlignVCenter | Qt.AlignLeft, WEEKDAYS[d])
            p.setPen(Qt.NoPen)
            for h in range(24):
                n = self.week[d][h]
                c = QColor(base) if n else QColor(empty)
                if n:
                    c.setAlphaF(0.12 + 0.88 * math.sqrt(n / top))
                p.setBrush(c)
                p.drawRoundedRect(QRectF(self.LABEL_W + h * cw + 1, y + 1, cw - 2, self.CELL_H - 2), 2.5, 2.5)
        p.setPen(QColor(theme.TERTIARY))
        ay = self.TOP + 7 * self.CELL_H + 2
        for h in (0, 6, 12, 18):
            p.drawText(QRectF(self.LABEL_W + h * cw, ay, 40, 14), Qt.AlignLeft, f"{h:02d}:00")
        p.drawText(QRectF(self.LABEL_W + 23 * cw - 20, ay, cw + 20, 14), Qt.AlignRight, "24:00")

    def mouseMoveEvent(self, ev):
        x, y = ev.position().x(), ev.position().y()
        h = int((x - self.LABEL_W) // self._cell())
        d = int((y - self.TOP) // self.CELL_H)
        if 0 <= h < 24 and 0 <= d < 7:
            n = self.week[d][h]
            QToolTip.showText(ev.globalPosition().toPoint(),
                              f"{WEEKDAYS_LONG[d]}s, {h:02d}:00–{h + 1:02d}:00 {self.zone_name}\n"
                              f"{n:,} time{'s' if n != 1 else ''}", self)
        else:
            QToolTip.hideText()

    def leaveEvent(self, _e):
        QToolTip.hideText()


def busiest(days: dict[int, int], week) -> tuple[str, str]:
    """('Tue 1 Dec 2026 (12,345 times)', 'Tuesdays 14:00–15:00') for the summary next to the map."""
    day = ""
    if days:
        k = max(days, key=days.get)
        day = f"{day_label(k)} ({days[k]:,} times)"
    best = max(((week[d][h], d, h) for d in range(7) for h in range(24)), default=(0, 0, 0))
    hour = f"{WEEKDAYS_LONG[best[1]]}s, {best[2]:02d}:00–{best[2] + 1:02d}:00" if best[0] else ""
    return day, hour
