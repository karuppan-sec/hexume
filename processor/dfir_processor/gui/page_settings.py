"""Settings: EZ tools location."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import QFileDialog, QGridLayout, QLineEdit, QPushButton, QScrollArea, QVBoxLayout, QWidget

from ..core.eztools import TOOLS
from . import theme
from .widgets import Card, PageHeader, hbox, label


class SettingsPage(QWidget):
    def __init__(self, state, parent=None):
        super().__init__(parent)
        self.state = state
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        inner = QWidget()
        lay = QVBoxLayout(inner)
        lay.setContentsMargins(36, 30, 36, 30)
        lay.setSpacing(16)
        lay.addWidget(PageHeader("Settings"))

        card = Card("Eric Zimmerman's tools")
        card.add(label("The Processor runs EZ tools but does not ship them. Download them with "
                       "Get-ZimmermanTools.ps1 from Eric Zimmerman's site, then choose the folder here. "
                       ".NET 4 builds run on the .NET Framework built into Windows; .NET 10 builds need the "
                       ".NET 10 runtime.", "secondary", wrap=True))
        self.folder = QLineEdit(state.ez_folder)
        self.folder.setPlaceholderText("Folder containing PECmd.exe, MFTECmd.exe, …")
        pick = QPushButton("Choose…")
        site = QPushButton("Open download page")
        site.setObjectName("link")
        card.add(hbox(self.folder, pick))
        card.add(hbox(site, None))
        self.grid = QGridLayout()
        self.grid.setHorizontalSpacing(24)
        self.grid.setVerticalSpacing(6)
        card.add(self.grid)
        lay.addWidget(card)
        lay.addStretch()
        scroll.setWidget(inner)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(scroll)

        pick.clicked.connect(self._pick)
        self.folder.editingFinished.connect(self._apply)
        site.clicked.connect(lambda: QDesktopServices.openUrl(QUrl("https://ericzimmerman.github.io/")))
        self._refresh()

    def _pick(self):
        d = QFileDialog.getExistingDirectory(self, "Select EZ tools folder", self.folder.text())
        if d:
            self.folder.setText(str(Path(d)))
            self._apply()

    def _apply(self):
        self.state.ez_folder = self.folder.text().strip()
        self._refresh()
        self.state.caseChanged.emit()      # pages re-check tool availability

    def _refresh(self):
        while self.grid.count():
            w = self.grid.takeAt(0).widget()
            if w:
                w.deleteLater()
        for i, tool in enumerate(TOOLS):
            exe = self.state.tools.exe(tool)
            mark = f"<span style='color:{theme.SUCCESS if exe else theme.TERTIARY}'>{'●' if exe else '○'}</span>"
            self.grid.addWidget(label(f"{mark}&nbsp; {tool}"), i // 3, (i % 3) * 2)
            if exe:
                self.grid.itemAtPosition(i // 3, (i % 3) * 2).widget().setToolTip(str(exe))
