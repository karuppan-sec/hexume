"""Small building blocks: cards, toggle switch, icons, page header, stat tile."""

from __future__ import annotations

from PySide6.QtCore import Property, QEasingCurve, QPropertyAnimation, QRectF, QSize, Qt, Signal
from PySide6.QtGui import QColor, QFont, QIcon, QPainter, QPixmap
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


def glyph_icon(name: str, color: str = theme.TEXT, size: int = 18) -> QIcon:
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
        off, on = QColor("#e3e3e8"), QColor(theme.SUCCESS)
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


class StatusLabel(QLabel):
    """Right-aligned status text with a coloured dot."""

    COLORS = {"pending": theme.TERTIARY, "running": theme.ACCENT, "done": theme.SUCCESS,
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
