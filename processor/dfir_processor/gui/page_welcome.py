"""Start screen and the New Case sheet."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (QDialog, QFileDialog, QFormLayout, QHBoxLayout, QLabel, QLineEdit, QListWidget,
                               QListWidgetItem, QMessageBox, QPlainTextEdit, QPushButton, QVBoxLayout, QWidget)

from .. import APP_NAME, __version__
from ..core.case import CaseInfo, find_imager_record
from . import theme
from .widgets import Card, glyph_icon, hbox, label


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
        col.addWidget(label("Artifact processing, YARA scanning and review for forensic images.", "pageSubtitle"),
                      0, Qt.AlignHCenter)
        col.addSpacing(22)
        new = QPushButton("New Case…")
        new.setObjectName("primary")
        new.setMinimumWidth(150)
        opn = QPushButton("Open Case…")
        opn.setMinimumWidth(150)
        col.addLayout(hbox(None, new, opn, None, spacing=12))
        col.addSpacing(28)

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


class NewCaseDialog(QDialog):
    """Pick the evidence and a case folder; case details are pre-filled from the
    DFIR Imager record (<image>.case.json) when it sits next to the image."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("New Case")
        self.setMinimumWidth(640)
        self.info = CaseInfo()
        lay = QVBoxLayout(self)
        lay.setContentsMargins(24, 22, 24, 18)
        lay.setSpacing(14)
        lay.addWidget(label("New Case", "pageTitle"))
        lay.addWidget(label("Choose the evidence and where the case should be stored. "
                            "The evidence is opened read-only.", "pageSubtitle", wrap=True))

        ev = Card()
        f = QFormLayout()
        f.setLabelAlignment(Qt.AlignRight)
        f.setHorizontalSpacing(14)
        f.setVerticalSpacing(10)
        self.evidence = QLineEdit()
        self.evidence.setPlaceholderText("E01 / raw image, DFIR Imager collection (.zip), or a triage folder")
        b_img = QPushButton("Image…")
        b_dir = QPushButton("Folder…")
        f.addRow("Evidence", hbox(self.evidence, b_img, b_dir))
        self.folder = QLineEdit()
        self.folder.setPlaceholderText("Empty folder for the case workspace")
        b_case = QPushButton("Choose…")
        f.addRow("Case folder", hbox(self.folder, b_case))
        self.record = label("", "tertiary", wrap=True)
        f.addRow("", self.record)
        ev.add(f)
        lay.addWidget(ev)

        cd = Card()
        g = QFormLayout()
        g.setLabelAlignment(Qt.AlignRight)
        g.setHorizontalSpacing(14)
        g.setVerticalSpacing(10)
        self.case_no, self.evidence_no, self.investigator, self.entity, self.description = (QLineEdit() for _ in range(5))
        self.notes = QPlainTextEdit()
        self.notes.setFixedHeight(70)
        g.addRow("Case number", self.case_no)
        g.addRow("Evidence number", self.evidence_no)
        g.addRow("Investigator", self.investigator)
        g.addRow("Entity / person", self.entity)
        g.addRow("Description", self.description)
        g.addRow("Notes", self.notes)
        cd.add(g)
        lay.addWidget(cd)

        cancel = QPushButton("Cancel")
        self.create = QPushButton("Create Case")
        self.create.setObjectName("primary")
        self.create.setDefault(True)
        lay.addLayout(hbox(None, cancel, self.create))

        b_img.clicked.connect(self._pick_image)
        b_dir.clicked.connect(self._pick_dir)
        b_case.clicked.connect(self._pick_case)
        cancel.clicked.connect(self.reject)
        self.create.clicked.connect(self._accept)
        self.evidence.editingFinished.connect(self._evidence_changed)

    def _pick_image(self):
        f, _ = QFileDialog.getOpenFileName(self, "Select image", "", "Evidence (*.E01 *.Ex01 *.dd *.raw *.img *.001 *.vmdk *.vhd *.vhdx *.zip);;DFIR Imager collections (*.zip);;All files (*)")
        if f:
            self.evidence.setText(str(Path(f)))
            self._evidence_changed()

    def _pick_dir(self):
        d = QFileDialog.getExistingDirectory(self, "Select triage folder")
        if d:
            self.evidence.setText(str(Path(d)))
            self._evidence_changed()

    def _pick_case(self):
        d = QFileDialog.getExistingDirectory(self, "Select case folder")
        if d:
            self.folder.setText(str(Path(d)))

    def _evidence_changed(self):
        p = Path(self.evidence.text().strip())
        if not p.exists():
            return
        if not self.folder.text().strip():
            base = p.parent if p.is_file() else p.parent
            self.folder.setText(str(base / f"{p.stem}_case"))
        rec = find_imager_record(p) if p.is_file() else None
        if rec:
            try:
                info = CaseInfo.from_imager_record(rec, p)
            except Exception as e:
                self.record.setText(f"Could not read {rec.name}: {e}")
                return
            self.case_no.setText(info.case_number)
            self.evidence_no.setText(info.evidence_number)
            self.investigator.setText(info.investigator)
            self.entity.setText(info.entity)
            self.description.setText(info.description)
            self.notes.setPlainText(info.notes)
            self.info = info
            self.record.setText(f"✓ Details loaded from {rec.name} (DFIR Imager). Image MD5 {info.image_md5 or '—'}")
        else:
            self.info = CaseInfo(image_path=str(p))
            self.record.setText("")

    def _accept(self):
        ev = Path(self.evidence.text().strip())
        folder = Path(self.folder.text().strip())
        if not ev.exists():
            QMessageBox.information(self, "New Case", "Choose the evidence image or folder.")
            return
        if not self.folder.text().strip():
            QMessageBox.information(self, "New Case", "Choose a folder for the case.")
            return
        if folder.exists() and any(folder.iterdir()):
            QMessageBox.information(self, "New Case", "The case folder must be new or empty.")
            return
        try:
            folder.resolve().relative_to(ev.resolve() if ev.is_dir() else ev.parent.resolve() / "__none__")
            QMessageBox.information(self, "New Case", "The case folder cannot be inside the evidence folder.")
            return
        except ValueError:
            pass
        i = self.info
        i.image_path = str(ev)
        i.case_number = self.case_no.text().strip()
        i.evidence_number = self.evidence_no.text().strip()
        i.investigator = self.investigator.text().strip()
        i.entity = self.entity.text().strip()
        i.description = self.description.text().strip()
        i.notes = self.notes.toPlainText().strip()
        self.case_folder = folder
        self.accept()
