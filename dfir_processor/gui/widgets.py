"""Small building blocks: cards, toggle switch, icons, page header, stat tile."""

from __future__ import annotations

import math

from PySide6.QtCore import Property, QEasingCurve, QPointF, QPropertyAnimation, QRectF, QSize, Qt, Signal
from PySide6.QtGui import QColor, QFont, QIcon, QPainter, QPainterPath, QPen, QPixmap
from PySide6.QtWidgets import (QAbstractButton, QFrame, QHBoxLayout, QLabel, QSizePolicy, QVBoxLayout,
                               QWidget)

from . import theme

# Segoe Fluent Icons code points (Windows 10/11); SF-Symbol-like line icons.
GLYPHS = {
    "overview": "",   # home
    "process": "",    # play
    "artifacts": "",  # library
    "yara": "",       # shield
    "settings": "",
    "mount": "",     # hard drive
    "vm": "",        # monitor
    "folder": "",
    "document": "",
    "search": "",
    "check": "",
    "error": "",
    "disk": "",
    "export": "",
}


GLYPHS.update({                 # written as escapes so the code points are visible in the source
    "mimir": "\ue81c",          # history
    "timeline": "\ue917",       # clock
    "stories": "", "person": "", "bolt": "", "openfile": "", "delete": "",
    "globe": "", "usb": "", "wifi": "", "power": "", "sliders": "",
    "warning": "", "key": "", "more": "", "calendar": "",
})


def glyph_icon(name: str, color: str | None = None, size: int = 18) -> QIcon:
    color = color or theme.TEXT
    fam = theme.icon_font_family()
    pm = QPixmap(size * 2, size * 2)
    pm.fill(Qt.transparent)
    if fam and name in GLYPHS:
        p = QPainter(pm)
        p.setRenderHint(QPainter.TextAntialiasing)
        f = QFont(fam)
        f.setPixelSize(int(size * 1.5))
        p.setFont(f)
        p.setPen(QColor(color))
        p.drawText(pm.rect(), Qt.AlignCenter, GLYPHS[name])
        p.end()
    pm.setDevicePixelRatio(2.0)
    return QIcon(pm)


class Card(QFrame):
    """White rounded container with optional title."""

    def __init__(self, title: str = "", parent=None, margins=(18, 16, 18, 16), spacing=10):
        super().__init__(parent)
        self.setObjectName("card")
        self.lay = QVBoxLayout(self)
        self.lay.setContentsMargins(*margins)
        self.lay.setSpacing(spacing)
        if title:
            t = QLabel(title)
            t.setObjectName("sectionTitle")
            self.lay.addWidget(t)

    def add(self, w, stretch=0):
        if isinstance(w, QWidget):
            self.lay.addWidget(w, stretch)
        else:
            self.lay.addLayout(w, stretch)
        return w


def separator() -> QFrame:
    f = QFrame()
    f.setObjectName("rowSeparator")
    return f


def label(text: str, obj: str = "", wrap: bool = False, selectable: bool = False) -> QLabel:
    l = QLabel(text)
    if obj:
        l.setObjectName(obj)
    l.setWordWrap(wrap)
    if selectable:
        l.setTextInteractionFlags(Qt.TextSelectableByMouse)
    return l


class PageHeader(QWidget):
    def __init__(self, title: str, subtitle: str = "", parent=None):
        super().__init__(parent)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 6)
        lay.setSpacing(2)
        self.title = label(title, "pageTitle")
        self.subtitle = label(subtitle, "pageSubtitle", wrap=True)
        lay.addWidget(self.title)
        lay.addWidget(self.subtitle)
        self.subtitle.setVisible(bool(subtitle))

    def set(self, title: str, subtitle: str = ""):
        self.title.setText(title)
        self.subtitle.setText(subtitle)
        self.subtitle.setVisible(bool(subtitle))


class StatTile(QFrame):
    def __init__(self, caption: str, parent=None):
        super().__init__(parent)
        self.setObjectName("card")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(18, 14, 18, 14)
        lay.setSpacing(2)
        self.value = label("–", "statValue")
        lay.addWidget(self.value)
        lay.addWidget(label(caption, "statLabel"))

    def set(self, v):
        self.value.setText(f"{v:,}" if isinstance(v, int) else str(v))


class Toggle(QAbstractButton):
    """iOS-style switch."""

    def __init__(self, checked: bool = True, parent=None):
        super().__init__(parent)
        self.setCheckable(True)
        self.setChecked(checked)
        self.setCursor(Qt.PointingHandCursor)
        self.setSizePolicy(QSizePolicy.Fixed, QSizePolicy.Fixed)
        self._pos = 1.0 if checked else 0.0
        self._anim = QPropertyAnimation(self, b"knob", self)   # not "pos": that is QWidget::pos
        self._anim.setDuration(140)
        self._anim.setEasingCurve(QEasingCurve.OutCubic)
        self.toggled.connect(self._animate)

    def sizeHint(self) -> QSize:
        return QSize(40, 24)

    def _animate(self, on: bool):
        self._anim.stop()
        self._anim.setStartValue(self._pos)
        self._anim.setEndValue(1.0 if on else 0.0)
        self._anim.start()

    def _get_pos(self):
        return self._pos

    def _set_pos(self, v):
        self._pos = v
        self.update()

    knob = Property(float, _get_pos, _set_pos)

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        r = QRectF(1, 1, self.width() - 2, self.height() - 2)
        off, on = QColor(theme.TOGGLE_OFF), QColor(theme.SUCCESS)
        t = self._pos
        track = QColor(int(off.red() + (on.red() - off.red()) * t), int(off.green() + (on.green() - off.green()) * t),
                       int(off.blue() + (on.blue() - off.blue()) * t))
        if not self.isEnabled():
            track.setAlpha(110)
        p.setPen(Qt.NoPen)
        p.setBrush(track)
        p.drawRoundedRect(r, r.height() / 2, r.height() / 2)
        d = r.height() - 4
        x = r.left() + 2 + (r.width() - d - 4) * t
        p.setBrush(QColor(0, 0, 0, 28))
        p.drawEllipse(QRectF(x, r.top() + 2.6, d, d))
        p.setBrush(QColor("white"))
        p.drawEllipse(QRectF(x, r.top() + 2, d, d))


def _mix(a: QColor, b: QColor, t: float) -> QColor:
    return QColor(int(a.red() + (b.red() - a.red()) * t), int(a.green() + (b.green() - a.green()) * t),
                  int(a.blue() + (b.blue() - a.blue()) * t), int(a.alpha() + (b.alpha() - a.alpha()) * t))


def draw_moon(p: QPainter, c: QPointF, r: float, color: QColor) -> None:
    disc = QPainterPath()
    disc.addEllipse(c, r, r)
    bite = QPainterPath()
    bite.addEllipse(QPointF(c.x() + r * 0.55, c.y() - r * 0.45), r * 0.82, r * 0.82)
    p.fillPath(disc.subtracted(bite), color)


def draw_sun(p: QPainter, c: QPointF, r: float, color: QColor) -> None:
    p.setPen(Qt.NoPen)
    p.setBrush(color)
    p.drawEllipse(c, r * 0.42, r * 0.42)
    p.setPen(QPen(color, max(1.4, r * 0.16), Qt.SolidLine, Qt.RoundCap))
    for i in range(8):
        a = math.pi / 4 * i
        d = QPointF(math.cos(a), math.sin(a))
        p.drawLine(c + d * r * 0.66, c + d * r * 0.98)


class ThemeSwitch(QAbstractButton):
    """Dark / light switch with the moon and sun inside the track. Checked = dark.

    Knob on the left over the moon in dark mode, on the right over the sun in light mode;
    the active icon is drawn on the knob, the other one faintly on the track.
    """

    TRACK_DARK, KNOB_DARK, ICON_ON_KNOB_DARK = QColor("#0b4a66"), QColor("#22c3d6"), QColor("#06212e")
    TRACK_LIGHT, KNOB_LIGHT, ICON_ON_KNOB_LIGHT = QColor("#d6e2ee"), QColor("#ffffff"), QColor("#f5a300")

    def __init__(self, dark: bool = False, parent=None):
        super().__init__(parent)
        self.setCheckable(True)
        self.setChecked(dark)
        self.setCursor(Qt.PointingHandCursor)
        self.setSizePolicy(QSizePolicy.Fixed, QSizePolicy.Fixed)
        self.setFocusPolicy(Qt.TabFocus)
        self.setAccessibleName("Dark mode")
        self._pos = 0.0 if dark else 1.0
        self._anim = QPropertyAnimation(self, b"knob", self)
        self._anim.setDuration(180)
        self._anim.setEasingCurve(QEasingCurve.OutCubic)
        self.toggled.connect(self._animate)
        self._tip()

    def sizeHint(self) -> QSize:
        return QSize(60, 30)

    def _tip(self):
        self.setToolTip("Switch to light appearance" if self.isChecked() else "Switch to dark appearance")

    def _animate(self, dark: bool):
        self._tip()
        self._anim.stop()
        self._anim.setStartValue(self._pos)
        self._anim.setEndValue(0.0 if dark else 1.0)
        self._anim.start()

    def _get_pos(self):
        return self._pos

    def _set_pos(self, v):
        self._pos = v
        self.update()

    knob = Property(float, _get_pos, _set_pos)

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        t = self._pos                                   # 0 dark .. 1 light
        r = QRectF(1, 1, self.width() - 2, self.height() - 2)
        p.setPen(QPen(QColor(0, 0, 0, 30), 1) if t > 0.5 else Qt.NoPen)
        p.setBrush(_mix(self.TRACK_DARK, self.TRACK_LIGHT, t))
        p.drawRoundedRect(r, r.height() / 2, r.height() / 2)

        d = r.height() - 6                              # knob diameter
        left_c = QPointF(r.left() + 3 + d / 2, r.center().y())
        right_c = QPointF(r.right() - 3 - d / 2, r.center().y())
        icon_r = d * 0.36
        # the resting icons on the track (faint); the one under the knob is covered by it
        p.setOpacity(0.55 * t)
        draw_moon(p, left_c, icon_r, QColor("#5b6b7d"))
        p.setOpacity(0.7 * (1 - t))
        draw_sun(p, right_c, icon_r, QColor("#9fd8e6"))
        p.setOpacity(1.0)

        kc = left_c + (right_c - left_c) * t
        p.setPen(Qt.NoPen)
        p.setBrush(QColor(0, 0, 0, 40))
        p.drawEllipse(kc + QPointF(0, 0.8), d / 2, d / 2)
        p.setBrush(_mix(self.KNOB_DARK, self.KNOB_LIGHT, t))
        p.drawEllipse(kc, d / 2, d / 2)
        if t < 0.5:
            p.setOpacity(1 - t * 2)
            draw_moon(p, kc, icon_r, self.ICON_ON_KNOB_DARK)
        else:
            p.setOpacity(t * 2 - 1)
            draw_sun(p, kc, icon_r, self.ICON_ON_KNOB_LIGHT)
        p.setOpacity(1.0)
        if self.hasFocus():
            p.setPen(QPen(QColor(theme.FOCUS), 2))
            p.setBrush(Qt.NoBrush)
            p.drawRoundedRect(r.adjusted(-0.5, -0.5, 0.5, 0.5), r.height() / 2, r.height() / 2)


class StatusLabel(QLabel):
    """Right-aligned status text with a coloured dot."""

    @property
    def COLORS(self):            # read per call: follows the light / dark switch
        return {"pending": theme.TERTIARY, "running": theme.ACCENT, "done": theme.SUCCESS,
                "failed": theme.DANGER, "skipped": theme.TERTIARY, "warn": theme.WARNING}

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        self.setTextFormat(Qt.RichText)
        self.set("", "")

    def set(self, status: str, text: str):
        if not status:
            self.setText("")
            return
        c = self.COLORS.get(status, theme.TERTIARY)
        self.setText(f"<span style='color:{c}'>●</span>&nbsp;<span style='color:{theme.SECONDARY}'>{text}</span>")

    def set_html(self, dot: str, color: str, html: str, tooltip: str = ""):
        """Dot and text in their own colours; html may hold <a href> links (see linkActivated)."""
        self.setText(f"<span style='color:{dot}'>●</span>&nbsp;<span style='color:{color}'>{html}</span>"
                     if html else "")
        self.setToolTip(tooltip)


def link(text: str, href: str) -> str:
    """Rich-text link in the accent colour, for QLabel.linkActivated."""
    return f"<a href='{href}' style='color:{theme.ACCENT}; text-decoration:none'>{text}</a>"


def hbox(*widgets, spacing=8, margins=(0, 0, 0, 0), stretch_at: int | None = None) -> QHBoxLayout:
    lay = QHBoxLayout()
    lay.setContentsMargins(*margins)
    lay.setSpacing(spacing)
    for i, w in enumerate(widgets):
        if i == stretch_at:
            lay.addStretch()
        if w is None:
            lay.addStretch()
        elif isinstance(w, QWidget):
            lay.addWidget(w)
        else:
            lay.addLayout(w)
    return lay


class ClickableRow(QWidget):
    clicked = Signal()

    def mouseReleaseEvent(self, e):
        self.clicked.emit()
        super().mouseReleaseEvent(e)
