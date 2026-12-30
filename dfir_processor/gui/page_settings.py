"""Settings: EZ tools and Arsenal Image Mounter locations."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (QFileDialog, QGridLayout, QLineEdit, QPushButton, QScrollArea, QSizePolicy, QVBoxLayout,
                               QWidget)

from ..core import applog
from ..core.eztools import TOOLS
from ..core.vm import AimSetup, aim_driver_installed, ewf_dll
from . import theme
from .widgets import Card, PageHeader, Toggle, hbox, label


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
        card.add(label("Hexume runs EZ tools but does not ship them. Download them with "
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

        aim = Card("Arsenal Image Mounter")
        aim.add(label("Used by Virtual Machine to boot disk images in Hyper-V. Download the free command-line "
                      "tools (aim_cli) from Arsenal Recon, unpack them, and choose the folder that contains "
                      "aim_cli.exe. AIM 3.13 and newer include libewf for E01 images.", "secondary",
                      wrap=True))
        self.aim_folder = QLineEdit(state.aim_folder)
        self.aim_folder.setPlaceholderText("Folder containing aim_cli.exe (leave empty to use the built-in search)")
        aim_pick = QPushButton("Choose…")
        aim_site = QPushButton("Open download page")
        aim_site.setObjectName("link")
        aim.add(hbox(self.aim_folder, aim_pick))
        self.aim_status = label("", "tertiary", wrap=True)
        aim.add(hbox(aim_site, None))
        aim.add(self.aim_status)
        lay.addWidget(aim)

        ver = Card("Evidence verification")
        ver.add(label("Verifying re-reads the whole evidence once and compares its hashes with those recorded at "
                      "acquisition (stored in the image, the Imager record, or files next to the image).", "secondary",
                      wrap=True))
        self.sha256_toggle = Toggle(state.verify_sha256)
        ver.add(hbox(label("Also compute SHA-256"), None, self.sha256_toggle))
        self.blake3_toggle = Toggle(state.verify_blake3)
        ver.add(hbox(label("Also compute BLAKE3"), None, self.blake3_toggle))
        ver.add(label("MD5 and SHA-1 are always computed, and so is any hash recorded at acquisition. All are computed "
                      "in the same pass, in parallel. With a BLAKE3 hash saved in the case, the evidence can be "
                      "checked again later with the much faster quick check.", "tertiary", wrap=True))
        self.require_toggle = Toggle(state.verify_required)
        ver.add(hbox(label("Require verification in a new case"), None, self.require_toggle))
        ver.add(label("The guided intake then has no \"Skip for now\" on its Verify step.", "tertiary", wrap=True))
        self.sha256_toggle.toggled.connect(lambda on: setattr(self.state, "verify_sha256", on))
        self.blake3_toggle.toggled.connect(lambda on: setattr(self.state, "verify_blake3", on))
        self.require_toggle.toggled.connect(lambda on: setattr(self.state, "verify_required", on))
        lay.addWidget(ver)

        logs = Card("Logging")
        logs.add(label("Hexume keeps a log of what it does and of every error, with full details, for "
                       "troubleshooting. Each case also has its own log in its logs folder.", "secondary", wrap=True))
        self.debug_toggle = Toggle(state.debug_logging)
        logs.add(hbox(label("Detailed logging"), None, self.debug_toggle))
        logs.add(label("Adds debug messages from Hexume and from dissect (image and file-system access). "
                       "Turn it on to diagnose a problem; the log grows quickly.", "tertiary", wrap=True))
        open_logs = QPushButton("Open Log Folder")
        open_logs.setObjectName("link")
        self.log_path = label(str(applog.log_file() or applog.log_dir()), "tertiary", selectable=True)
        self.log_path.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)   # long path must not widen the page
        self.log_path.setToolTip(self.log_path.text())
        logs.add(self.log_path)
        logs.add(hbox(open_logs, None))
        lay.addWidget(logs)
        lay.addStretch()
        scroll.setWidget(inner)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(scroll)

        self.debug_toggle.toggled.connect(lambda on: setattr(self.state, "debug_logging", on))
        open_logs.clicked.connect(self._open_logs)
        pick.clicked.connect(self._pick)
        self.folder.editingFinished.connect(self._apply)
        site.clicked.connect(lambda: QDesktopServices.openUrl(QUrl("https://ericzimmerman.github.io/")))
        aim_pick.clicked.connect(self._pick_aim)
        self.aim_folder.editingFinished.connect(self._apply_aim)
        aim_site.clicked.connect(lambda: QDesktopServices.openUrl(
            QUrl("https://arsenalrecon.com/products/arsenal-image-mounter")))
        self._refresh()
        self._refresh_aim()

    def _pick_aim(self):
        d = QFileDialog.getExistingDirectory(self, "Select Arsenal Image Mounter folder", self.aim_folder.text())
        if d:
            self.aim_folder.setText(str(Path(d)))
            self._apply_aim()

    def _apply_aim(self):
        self.state.aim_folder = self.aim_folder.text().strip()
        self._refresh_aim()
        self.state.caseChanged.emit()

    def retheme(self):
        """Light / dark switched: redraw the coloured status dots."""
        self._refresh()
        self._refresh_aim()

    def _refresh_aim(self):
        a = AimSetup.discover(self.state.aim_folder)
        if a.cli:
            ewf = ewf_dll(a.cli)
            driver = "installed" if aim_driver_installed() else (f"setup files in {a.driver_dir}" if a.driver_dir
                                                                  else "not installed, no setup files found")
            parts = [f"<span style='color:{theme.SUCCESS}'>●</span>&nbsp; aim_cli: {a.cli}",
                     f"driver: {driver}", f"libewf (E01): {ewf or 'missing'}"]
            self.aim_status.setText("<br>".join(parts))
        else:
            self.aim_status.setText(f"<span style='color:{theme.TERTIARY}'>○</span>&nbsp; aim_cli.exe not found")

    def _open_logs(self):
        d = applog.log_dir()
        d.mkdir(parents=True, exist_ok=True)
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(d)))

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
                w.hide()              # deleteLater runs on a later loop pass: don't paint it until then
                w.deleteLater()
        for i, tool in enumerate(TOOLS):
            exe = self.state.tools.exe(tool)
            mark = f"<span style='color:{theme.SUCCESS if exe else theme.TERTIARY}'>{'●' if exe else '○'}</span>"
            self.grid.addWidget(label(f"{mark}&nbsp; {tool}"), i // 3, (i % 3) * 2)
            if exe:
                self.grid.itemAtPosition(i // 3, (i % 3) * 2).widget().setToolTip(str(exe))
