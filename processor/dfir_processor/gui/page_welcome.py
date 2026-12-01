"""Start screen: New case (the guided intake), Open case, recent cases."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QListWidget, QListWidgetItem, QVBoxLayout, QWidget

from .. import APP_NAME, __version__
from . import theme
from .widgets import glyph_icon, hbox, label


class WelcomePage(QWidget):
    newCase = Signal()
    openCase = Signal(str)        # folder ("" = ask)

    def __init__(self, state, parent=None):
        super().__init__(parent)
        self.state = state
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addStretch(2)

        col = QVBoxLayout()
        col.setSpacing(6)
        col.addWidget(label(APP_NAME, "heroTitle"), 0, Qt.AlignHCenter)
        col.addWidget(label("Evidence verification, artifact processing, YARA scanning and review.", "pageSubtitle"),
                      0, Qt.AlignHCenter)
        col.addSpacing(26)
        from .page_intake import Tile
        new = Tile("document", "New case", "Step by step: evidence, case details, verification and processing",
                   checkable=False)
        opn = Tile("folder", "Open case", "Continue an existing case from its folder", checkable=False)
        for t in (new, opn):
            t.setFixedSize(300, 132)
        col.addLayout(hbox(None, new, opn, None, spacing=16))
        col.addSpacing(30)

        self.recent = QListWidget()
        self.recent.setObjectName("plain")
        self.recent.setFixedWidth(520)
        self.recent.setMaximumHeight(200)
        self.recent_title = label("Recent cases", "tertiary")
        col.addWidget(self.recent_title, 0, Qt.AlignHCenter)
        col.addWidget(self.recent, 0, Qt.AlignHCenter)
        outer.addLayout(col)
        outer.addStretch(3)
        outer.addWidget(label(f"Version {__version__}", "tertiary"), 0, Qt.AlignHCenter)
        outer.addSpacing(14)

        new.clicked.connect(self.newCase)
        opn.clicked.connect(lambda: self.openCase.emit(""))
        self.recent.itemActivated.connect(lambda it: self.openCase.emit(it.data(Qt.UserRole)))
        self.refresh()

    def refresh(self):
        self.recent.clear()
        items = self.state.recent_cases()
        for p in items:
            it = QListWidgetItem(glyph_icon("folder", theme.SECONDARY), f"  {Path(p).name}     {p}")
            it.setData(Qt.UserRole, p)
            self.recent.addItem(it)
        self.recent.setVisible(bool(items))
        self.recent_title.setVisible(bool(items))
