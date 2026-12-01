"""Guided intake: a new case in five steps, one screen each, with big choices and Back / Next.

    1 Evidence      what is being examined; segments, size, the notes stored in the image
    2 Case details  filled in from the Imager record or the E01's own notes; creates the case
    3 Verify        re-read the evidence and compare its hashes (or skip, verify later)
    4 Process       Quick triage / Full / Custom / Not now
    5 Review        progress, then where to go next

Finished steps stay clickable in the step bar. "Open workspace" leaves the flow at any point once the
case exists; the workspace (sidebar pages) is where the analysis happens.
"""

from __future__ import annotations

from html import escape
from pathlib import Path
from typing import Callable

from PySide6.QtCore import QPointF, QRectF, QSize, Qt, Signal
from PySide6.QtGui import QColor, QFont, QPainter, QPen
from PySide6.QtWidgets import (QCheckBox, QFileDialog, QFormLayout, QGridLayout, QHBoxLayout, QLabel, QLineEdit,
                               QPlainTextEdit, QProgressBar, QPushButton, QScrollArea, QSizePolicy, QStackedWidget,
                               QVBoxLayout, QWidget)

from ..core import verify
from ..core.case import Case, CaseInfo
from ..core.eztools import MODULES
from . import theme
from .verify_ui import VerifyPanel, estimate, fmt_size, integrity, tone_color, tone_mark
from .widgets import GLYPHS, Card, label, link
from .workers import Task

STEPS = ["Evidence", "Case details", "Verify", "Process", "Review"]
QUICK = ("prefetch", "amcache", "appcompat", "registry", "shellbags", "lnk", "jumplists", "recyclebin", "evtx",
         "sqlite")
MAX_WIDTH = 980


# ============================================================================ widgets
class StepBar(QWidget):
    """1 Evidence — 2 Case details — ... Done steps show a check and can be clicked."""

    clicked = Signal(int)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.current, self.reached = 0, 0
        self.setMinimumHeight(44)
        self.setMouseTracking(True)

    def set_state(self, current: int, reached: int):
        self.current, self.reached = current, max(reached, current)
        self.update()

    def sizeHint(self) -> QSize:
        return QSize(720, 44)

    def _slots(self):
        w = self.width() / len(STEPS)
        return [QRectF(i * w, 0, w, self.height()) for i in range(len(STEPS))]

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        f = QFont(self.font())
        f.setPointSizeF(9.5)
        slots = self._slots()
        r = 12
        for i, rect in enumerate(slots):
            cx = rect.left() + 18
            cy = rect.center().y()
            if i < len(STEPS) - 1:                                  # connector to the next step
                p.setPen(QPen(QColor(theme.SUCCESS if i < self.current else theme.SEPARATOR), 2))
                p.drawLine(QPointF(cx + r + 4 + self._text_w(i, f) + 10, cy), QPointF(slots[i + 1].left() + 2, cy))
            done, cur = i < self.current, i == self.current
            if cur:
                p.setPen(Qt.NoPen)
                p.setBrush(QColor(theme.ACCENT))
            elif done:
                p.setPen(Qt.NoPen)
                p.setBrush(QColor(theme.SUCCESS))
            else:
                p.setPen(QPen(QColor(theme.MUTED), 1.5))
                p.setBrush(Qt.NoBrush)
            p.drawEllipse(QPointF(cx, cy), r, r)
            nf = QFont(f)
            nf.setBold(True)
            p.setFont(nf)
            p.setPen(QColor(theme.ON_ACCENT if (cur or done) else theme.TERTIARY))
            if done:
                p.setPen(QPen(QColor("#ffffff"), 2.2, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
                p.drawPolyline([QPointF(cx - 5, cy), QPointF(cx - 1.5, cy + 3.5), QPointF(cx + 5, cy - 4)])
            else:
                p.drawText(QRectF(cx - r, cy - r, 2 * r, 2 * r), Qt.AlignCenter, str(i + 1))
            tf = QFont(f)
            tf.setBold(cur)
            p.setFont(tf)
            p.setPen(QColor(theme.TEXT if (cur or done or i <= self.reached) else theme.TERTIARY))
            p.drawText(QRectF(cx + r + 8, cy - 10, rect.width(), 20), Qt.AlignLeft | Qt.AlignVCenter, STEPS[i])
        p.end()

    def _text_w(self, i, f):
        from PySide6.QtGui import QFontMetrics
        tf = QFont(f)
        tf.setBold(i == self.current)
        return QFontMetrics(tf).horizontalAdvance(STEPS[i])

    def _hit(self, x) -> int:
        for i, rect in enumerate(self._slots()):
            if rect.left() <= x < rect.right():
                return i
        return -1

    def mouseMoveEvent(self, e):
        i = self._hit(e.position().x())
        self.setCursor(Qt.PointingHandCursor if 0 <= i <= self.reached and i != self.current else Qt.ArrowCursor)

    def mouseReleaseEvent(self, e):
        i = self._hit(e.position().x())
        if 0 <= i <= self.reached and i != self.current:
            self.clicked.emit(i)


class Tile(QPushButton):
    """A big choice: icon, title, one line. Checkable tiles in a row act as one choice."""

    def __init__(self, glyph: str, title: str, body: str = "", checkable: bool = True, parent=None):
        super().__init__(parent)
        self.setObjectName("tile")
        self.setCheckable(checkable)
        self.setCursor(Qt.PointingHandCursor)
        self._min_h, self._fit_h = 118, 0
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.setMinimumHeight(118)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(18, 16, 18, 14)
        lay.setSpacing(4)
        self.glyph_name = glyph
        self.icon_lbl = QLabel()
        self.icon_lbl.setObjectName("tileIcon")
        fam = theme.icon_font_family()
        if fam:
            f = QFont(fam)
            f.setPixelSize(24)
            self.icon_lbl.setFont(f)
            self.icon_lbl.setText(GLYPHS.get(glyph, ""))
        self.title_lbl = label(title, "tileTitle")
        self.body_lbl = label(body, "tileBody", wrap=True)
        for w in (self.icon_lbl, self.title_lbl, self.body_lbl):
            w.setAttribute(Qt.WA_TransparentForMouseEvents)
            lay.addWidget(w)
        lay.addStretch()
        self.toggled.connect(lambda _c: self.recolor())
        self.recolor()

    def sizeHint(self) -> QSize:
        return QSize(160, max(self._min_h, self._fit_h))

    def resizeEvent(self, e):
        """Grow to fit wrapped text at this width (tiles in a row share the width equally)."""
        super().resizeEvent(e)
        need = self.layout().totalHeightForWidth(self.width())
        if need > 0 and need != self._fit_h:
            self._fit_h = need
            self.updateGeometry()

    def minimumSizeHint(self) -> QSize:
        return QSize(140, self._min_h)

    def setMinimumHeight(self, h: int):
        self._min_h = h
        super().setMinimumHeight(h)
        self.updateGeometry()

    def set_body(self, text: str):
        self.body_lbl.setText(text)
        self.updateGeometry()

    def recolor(self):
        on = self.isChecked() and self.isEnabled()
        self.icon_lbl.setStyleSheet(f"color: {theme.ACCENT if on or not self.isCheckable() else theme.SECONDARY};"
                                    " background: transparent;")

    def changeEvent(self, e):
        super().changeEvent(e)
        self.recolor()


def tile_row(*tiles, exclusive=True) -> QHBoxLayout:
    row = QHBoxLayout()
    row.setSpacing(12)
    for t in tiles:
        row.addWidget(t, 1)
    if exclusive:
        for t in tiles:
            t.clicked.connect(lambda _c=False, t=t: [o.setChecked(o is t) for o in tiles])
    return row


# ============================================================================== page
class IntakePage(QWidget):
    """The five steps. MainWindow gives it `create_case(folder, info) -> Case` (creates the case and starts
    opening the evidence) and listens for `leave(page_key)` / `cancelled`."""

    leave = Signal(str)           # go to the workspace, on this page ("overview", "artifacts", ...)
    cancelled = Signal()          # before a case exists

    def __init__(self, state, process_page, parent=None):
        super().__init__(parent)
        self.state = state
        self.process_page = process_page
        self.create_case: Callable[[Path, CaseInfo], Case] | None = None
        self.step = 0
        self.reached = 0
        self.case: Case | None = None
        self.evidence: Path | None = None
        self.ins: verify.Inspection | None = None
        self.prefill_from = ""
        self.verify_choice = ""          # "now" / "skip"
        self.process_choice = ""         # "quick" / "full" / "custom" / "none"
        self.started_processing = False
        self._inspect_task: Task | None = None
        self.setAcceptDrops(True)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        inner = QWidget()
        page = QHBoxLayout(inner)
        page.setContentsMargins(36, 28, 36, 20)
        page.addStretch(1)
        column = QWidget()
        column.setMaximumWidth(MAX_WIDTH)
        page.addWidget(column, 30)
        page.addStretch(1)
        col = QVBoxLayout(column)
        col.setContentsMargins(0, 0, 0, 0)
        col.setSpacing(18)

        self.bar = StepBar()
        col.addWidget(self.bar)
        self.title = label("", "pageTitle")
        self.subtitle = label("", "pageSubtitle", wrap=True)
        head = QVBoxLayout()
        head.setSpacing(2)
        head.addWidget(self.title)
        head.addWidget(self.subtitle)
        col.addLayout(head)
        self.stack = QStackedWidget()
        self.stack.currentChanged.connect(self._fit_stack)
        col.addWidget(self.stack)
        col.addStretch()
        scroll.setWidget(inner)

        # footer: always visible, outside the scroll area
        foot = QWidget()
        foot.setObjectName("intakeFooter")
        fl = QHBoxLayout(foot)
        fl.setContentsMargins(36, 12, 36, 14)
        self.left_btn = QPushButton("Cancel")
        self.left_btn.setObjectName("link")
        self.back_btn = QPushButton("Back")
        self.back_btn.setMinimumWidth(110)
        self.next_btn = QPushButton("Next")
        self.next_btn.setObjectName("primary")
        self.next_btn.setMinimumWidth(170)
        self.next_btn.setMinimumHeight(38)
        self.back_btn.setMinimumHeight(38)
        fl.addWidget(self.left_btn)
        fl.addStretch()
        fl.addWidget(self.back_btn)
        fl.addSpacing(6)
        fl.addWidget(self.next_btn)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        outer.addWidget(scroll, 1)
        outer.addWidget(foot)

        self._build_evidence()
        self._build_details()
        self._build_verify()
        self._build_process()
        self._build_review()

        self.bar.clicked.connect(self.goto)
        self.back_btn.clicked.connect(lambda: self.goto(self.step - 1))
        self.next_btn.clicked.connect(self._next)
        self.left_btn.clicked.connect(self._left)
        state.processingChanged.connect(self._processing_changed)
        state.caseChanged.connect(self._source_changed)
        state.busyChanged.connect(lambda _b: self._update_nav())

    # ======================================================================= step 1
    def _build_evidence(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(14)
        self.t_image = Tile("disk", "Disk image", "E01 (all segments), dd / raw, VMDK, VHDX")
        self.t_zip = Tile("export", "Imager collection", "The .zip from the Hexume Imager, with its manifest")
        self.t_folder = Tile("folder", "Folder", "A triage collection or exported files")
        lay.addLayout(tile_row(self.t_image, self.t_zip, self.t_folder))
        self.t_image.clicked.connect(lambda: self._pick("image"))
        self.t_zip.clicked.connect(lambda: self._pick("zip"))
        self.t_folder.clicked.connect(lambda: self._pick("folder"))

        self.found = Card(spacing=6)
        self.found_title = label("", "sectionTitle")
        self.found_title.setTextFormat(Qt.RichText)
        self.change_btn = QPushButton("Change…")
        self.change_btn.setObjectName("link")
        top = QHBoxLayout()
        top.addWidget(self.found_title, 1)
        top.addWidget(self.change_btn, 0, Qt.AlignTop)
        self.found.add(top)
        self.found_body = label("", "secondary", wrap=True)
        self.found_body.setTextFormat(Qt.RichText)
        self.found.add(self.found_body)
        self.found.setVisible(False)
        self.change_btn.clicked.connect(lambda: self._pick(self._kind_tile()))
        lay.addWidget(self.found)
        self.drop_hint = label("Or drop the first segment (.E01), an image, a .zip or a folder onto this window.",
                               "tertiary")
        lay.addWidget(self.drop_hint)
        lay.addStretch()
        self.stack.addWidget(w)

    def _kind_tile(self) -> str:
        return "folder" if self.t_folder.isChecked() else "zip" if self.t_zip.isChecked() else "image"

    def _pick(self, kind: str):
        start = str(self.evidence.parent) if self.evidence else ""
        if kind == "folder":
            path = QFileDialog.getExistingDirectory(self, "Select the evidence folder", start)
        elif kind == "zip":
            path, _ = QFileDialog.getOpenFileName(self, "Select the Imager collection", start,
                                                  "Hexume Imager collections (*.zip);;All files (*)")
        else:
            path, _ = QFileDialog.getOpenFileName(
                self, "Select the image (first segment)", start,
                "Disk images (*.E01 *.e01 *.Ex01 *.dd *.raw *.img *.bin *.001 *.vmdk *.vhd *.vhdx);;All files (*)")
        if path:
            self.set_evidence(Path(path))
        else:
            self._sync_tiles()

    def _sync_tiles(self):
        k = "" if not self.ins else ("folder" if self.ins.kind == "folder" else
                                     "zip" if self.ins.kind == "zip" else "image")
        for t, key in ((self.t_image, "image"), (self.t_zip, "zip"), (self.t_folder, "folder")):
            t.setChecked(k == key)

    def set_evidence(self, path: Path):
        """Inspect the evidence (segments, stored hashes, notes) in the background."""
        if self.case:                     # the case is created with this evidence; it cannot change any more
            return
        self.evidence = path
        self.ins = None
        self.found.setVisible(True)
        self.found_title.setText(escape(path.name))
        self.found_body.setText("Looking at the evidence…")
        self._update_nav()
        task = Task(lambda _t: verify.inspect(path), self)
        self._inspect_task = task

        def ok(ins):
            if self._inspect_task is task:
                self._inspect_task = None
                self.ins = ins
                self._show_found()

        def fail(err):
            if self._inspect_task is task:
                self._inspect_task = None
                self.ins = None
                self.found_title.setText(f"<span style='color:{theme.DANGER_TEXT}'>✕</span>&nbsp; "
                                         f"{escape(path.name)}")
                self.found_body.setText(f"<span style='color:{theme.DANGER_TEXT}'>{escape(err)}</span>")
                self._update_nav()

        task.succeeded.connect(ok)
        task.failed.connect(fail)
        task.start()

    def _show_found(self):
        ins, path = self.ins, self.evidence
        self._sync_tiles()
        ok = not ins.problems
        mark = (f"<span style='color:{theme.SUCCESS_TEXT}'>✓</span>" if ok
                else f"<span style='color:{theme.DANGER_TEXT}'>✕</span>")
        self.found_title.setText(f"{mark}&nbsp; {escape(path.name)}"
                                 f"<span style='color:{theme.SECONDARY}; font-weight:400'> · {escape(ins.format)}</span>")
        lines = []
        n = ins.notes
        if n:
            bits = [f"case {escape(n['case_number'])}" if n.get("case_number") else "",
                    f"evidence {escape(n['evidence_number'])}" if n.get("evidence_number") else "",
                    f"examiner {escape(n['examiner'])}" if n.get("examiner") else "",
                    f"acquired {escape(n['acquired'])}" if n.get("acquired") else ""]
            lines.append("Inside the image: " + ", ".join(b for b in bits if b))
        stored = sorted({verify.LABEL[r.algo] for r in ins.references if r.source == "Stored in the E01"},
                        key=lambda a: verify.ALGOS.index(a.lower().replace("-", "")))
        if stored:
            lines.append(" and ".join(stored) + " stored in the image")
        if ins.record:
            intact = {True: " (unchanged since acquisition)", False: " (changed since acquisition!)"}.get(
                ins.record_intact, "")
            lines.append(f"Hexume Imager record found: {escape(Path(ins.record).name)}{intact}")
        if ins.manifest_entries:
            lines.append(f"Collection manifest: {ins.manifest_entries:,} files with hashes")
        if ins.kind == "ewf" and len(ins.files) > 1:
            lines.append("Segments: " + ", ".join(escape(Path(f).suffix.lstrip('.')) for f in ins.files))
        if not ins.verifiable and ins.kind != "folder":
            lines.append("No acquisition hash found: verifying will record a baseline.")
        for p in ins.problems:
            lines.append(f"<span style='color:{theme.DANGER_TEXT}'>{escape(p)}</span>")
        self.found_body.setText("<br>".join(lines))
        self._prefill()
        self._update_nav()

    # drag and drop -------------------------------------------------------------------
    def dragEnterEvent(self, e):
        if self.step == 0 and not self.case and e.mimeData().hasUrls():
            e.acceptProposedAction()

    def dropEvent(self, e):
        urls = [u.toLocalFile() for u in e.mimeData().urls() if u.isLocalFile()]
        if urls and self.step == 0 and not self.case:
            self.set_evidence(Path(urls[0]))

    # ======================================================================= step 2
    def _build_details(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(14)
        self.prefill_note = label("", "tertiary", wrap=True)
        lay.addWidget(self.prefill_note)
        card = Card(spacing=10)
        form = QFormLayout()
        form.setLabelAlignment(Qt.AlignRight)
        form.setHorizontalSpacing(16)
        form.setVerticalSpacing(10)
        self.case_no, self.evidence_no, self.investigator, self.entity, self.description = \
            (QLineEdit() for _ in range(5))
        for e in (self.case_no, self.evidence_no, self.investigator, self.entity, self.description):
            e.setMinimumHeight(34)
        self.notes = QPlainTextEdit()
        self.notes.setFixedHeight(76)
        form.addRow("Case number", self.case_no)
        form.addRow("Evidence number", self.evidence_no)
        form.addRow("Investigator", self.investigator)
        form.addRow("Entity / person", self.entity)
        form.addRow("Description", self.description)
        form.addRow("Notes", self.notes)
        card.add(form)
        lay.addWidget(card)

        where = Card("Where to keep the case", spacing=8)
        self.folder = QLineEdit()
        self.folder.setMinimumHeight(34)
        self.folder.setPlaceholderText("A new, empty folder for the case workspace")
        choose = QPushButton("Choose…")
        row = QHBoxLayout()
        row.addWidget(self.folder, 1)
        row.addWidget(choose)
        where.add(row)
        where.add(label("Extracted artifacts, tool output, logs and reports go here. The evidence itself is only "
                        "ever opened read-only.", "tertiary", wrap=True))
        self.folder_err = label("", wrap=True)
        self.folder_err.setStyleSheet(f"color: {theme.DANGER_TEXT};")
        self.folder_err.setVisible(False)
        where.add(self.folder_err)
        lay.addWidget(where)
        choose.clicked.connect(self._pick_folder)
        self.folder.textChanged.connect(lambda _t: self.folder_err.setVisible(False))
        self.case_no.textChanged.connect(lambda _t: self._update_nav())
        lay.addStretch()
        self.stack.addWidget(w)

    def _pick_folder(self):
        d = QFileDialog.getExistingDirectory(self, "Folder for the case", self.folder.text() or "")
        if d:
            self.folder.setText(str(Path(d)))

    def _prefill(self):
        """Case details from the Imager record, else from the notes stored in the E01."""
        p, ins = self.evidence, self.ins
        info, src = None, ""
        if ins and ins.record:
            try:
                info = CaseInfo.from_imager_record(Path(ins.record), p)
                src = f"Filled in from the Hexume Imager record ({Path(ins.record).name})."
            except Exception:
                info = None
        if info is None and ins and ins.notes:
            n = ins.notes
            info = CaseInfo(case_number=n.get("case_number", ""), evidence_number=n.get("evidence_number", ""),
                            investigator=n.get("examiner", ""), description=n.get("description", ""),
                            notes=n.get("notes", ""), image_path=str(p))
            src = "Filled in from the notes stored in the E01. Check and complete them."
        self.info = info or CaseInfo(image_path=str(p))
        for w, v in ((self.case_no, self.info.case_number), (self.evidence_no, self.info.evidence_number),
                     (self.investigator, self.info.investigator), (self.entity, self.info.entity),
                     (self.description, self.info.description)):
            w.setText(v)
        self.notes.setPlainText(self.info.notes)
        self.prefill_note.setText(src)
        self.prefill_note.setVisible(bool(src))
        base = p.parent if p.is_file() else p.parent
        stem = p.stem if p.is_file() else p.name
        self.folder.setText(str(base / f"{stem}_case"))

    def _collect_info(self) -> CaseInfo:
        i = self.info
        i.image_path = str(self.evidence)
        i.case_number = self.case_no.text().strip()
        i.evidence_number = self.evidence_no.text().strip()
        i.investigator = self.investigator.text().strip()
        i.entity = self.entity.text().strip()
        i.description = self.description.text().strip()
        i.notes = self.notes.toPlainText().strip()
        return i

    def _folder_problem(self, folder: Path) -> str:
        if not self.folder.text().strip():
            return "Choose a folder for the case."
        if folder.exists() and any(folder.iterdir()):
            return "That folder is not empty. Choose a new or empty folder."
        ev = self.evidence
        inside = ev.resolve() if ev.is_dir() else None
        if inside:
            try:
                folder.resolve().relative_to(inside)
                return "The case folder cannot be inside the evidence folder."
            except ValueError:
                pass
        return ""

    def _create(self) -> bool:
        info = self._collect_info()
        if self.case:                                   # back from a later step: just save the edits
            self.case.info.case_number, self.case.info.evidence_number = info.case_number, info.evidence_number
            self.case.info.investigator, self.case.info.entity = info.investigator, info.entity
            self.case.info.description, self.case.info.notes = info.description, info.notes
            self.case.save_info()
            self.state.caseChanged.emit()
            return True
        folder = Path(self.folder.text().strip())
        err = self._folder_problem(folder)
        if err:
            self.folder_err.setText(err)
            self.folder_err.setVisible(True)
            return False
        try:
            self.case = self.create_case(folder, info)
        except Exception as e:
            self.folder_err.setText(f"The case could not be created: {e}")
            self.folder_err.setVisible(True)
            return False
        for w in (self.folder,):
            w.setReadOnly(True)
        return True

    # ======================================================================= step 3
    def _build_verify(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(14)
        self.t_verify = Tile("check", "Verify now", "")
        self.t_skip = Tile("calendar", "Skip for now", "Verify later from the Overview. Processing can start "
                                                       "straight away.")
        lay.addLayout(tile_row(self.t_verify, self.t_skip))
        self.vpanel = VerifyPanel(self.state)
        lay.addWidget(self.vpanel)
        self.t_verify.clicked.connect(self._verify_now)
        self.t_skip.clicked.connect(self._verify_skip)
        self.vpanel.started.connect(self._update_nav)
        self.vpanel.finished.connect(lambda _r: self._update_nav())
        lay.addStretch()
        self.stack.addWidget(w)

    def _verify_now(self):
        self.verify_choice = "now"
        self.t_verify.setChecked(True)
        self.t_skip.setChecked(False)
        self.vpanel.start()
        self._update_nav()

    def _verify_skip(self):
        self.verify_choice = "skip"
        self.t_skip.setChecked(True)
        self.t_verify.setChecked(False)
        self._update_nav()

    # ======================================================================= step 4
    def _build_process(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(14)
        self.proc_note = label("", wrap=True)
        self.proc_note.setTextFormat(Qt.RichText)
        self.proc_note.linkActivated.connect(lambda h: self.leave.emit(h))
        lay.addWidget(self.proc_note)
        self.t_quick = Tile("bolt", "Quick triage", "")
        self.t_full = Tile("artifacts", "Full", "")
        self.t_custom = Tile("sliders", "Custom", "Choose the modules yourself")
        self.t_none = Tile("calendar", "Not now", "Open the case now, process later")
        self.proc_tiles = (self.t_quick, self.t_full, self.t_custom, self.t_none)
        lay.addLayout(tile_row(*self.proc_tiles))
        for t, key in zip(self.proc_tiles, ("quick", "full", "custom", "none")):
            t.clicked.connect(lambda _c=False, key=key: self._process_choice(key))
        self.custom = Card("Modules", spacing=6)
        grid = QGridLayout()
        grid.setHorizontalSpacing(24)
        grid.setVerticalSpacing(6)
        self.mod_checks: dict[str, QCheckBox] = {}
        for i, m in enumerate(MODULES):
            cb = QCheckBox(m.title.replace("&", "&&"))
            cb.setToolTip(f"{m.description} · {m.tool}")
            cb.toggled.connect(lambda _on: self._update_nav())
            self.mod_checks[m.key] = cb
            grid.addWidget(cb, i // 3, i % 3)
        self.custom.add(grid)
        self.custom.setVisible(False)
        lay.addWidget(self.custom)
        lay.addStretch()
        self.stack.addWidget(w)

    def _available(self) -> list[str]:
        tools = self.state.tools
        return [m.key for m in MODULES if tools.exe(m.tool) is not None]

    def _preset(self, key: str) -> list[str]:
        avail = self._available()
        if key == "quick":
            return [k for k in QUICK if k in avail]
        if key == "full":
            return avail
        if key == "custom":
            return [k for k, cb in self.mod_checks.items() if cb.isChecked() and cb.isEnabled()]
        return []

    def _process_choice(self, key: str):
        self.process_choice = key
        self.custom.setVisible(key == "custom")
        if key == "custom" and not any(cb.isChecked() for cb in self.mod_checks.values()):
            for k in self._preset("quick"):
                self.mod_checks[k].setChecked(True)
        self._update_nav()

    def _fill_process(self):
        avail = set(self._available())
        quick = [k for k in QUICK if k in avail]
        self.t_quick.set_body(f"{len(quick)} modules: execution, registry, event logs, user activity, browsers")
        self.t_full.set_body(f"All {len(avail)} available modules, with $MFT and the USN journal. Slower.")
        for m in MODULES:
            cb = self.mod_checks[m.key]
            cb.setEnabled(m.key in avail)
            if m.key not in avail:
                cb.setChecked(False)
                cb.setToolTip(f"{m.tool}.exe is missing from the EZ tools folder")
        notes = []
        src = self.state.source
        if not self.state.source and self.state.evidence_error:
            notes.append(f"<span style='color:{theme.DANGER_TEXT}'>The evidence could not be opened: "
                         f"{escape(self.state.evidence_error)}</span>")
        elif not src:
            notes.append(f"<span style='color:{theme.SECONDARY}'>Opening the evidence…</span>")
        else:
            from .page_overview import evidence_sentence, windows_found
            color = theme.SECONDARY if windows_found(src) else theme.WARNING_TEXT
            notes.append(f"<span style='color:{color}'>{escape(evidence_sentence(src))}</span>")
        missing = len(MODULES) - len(avail)
        if not self.state.tools.folder or not avail:
            notes.append(f"<span style='color:{theme.WARNING_TEXT}'>The EZ tools folder is not set, so nothing can "
                         f"be processed yet.</span> {link('Set up tools', 'settings')}")
        elif missing:
            notes.append(f"<span style='color:{theme.WARNING_TEXT}'>{missing} module(s) are off because their tool "
                         f"is missing.</span> {link('Set up tools', 'settings')}")
        self.proc_note.setText("<br>".join(notes))

    # ======================================================================= step 5
    def _build_review(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(14)
        self.run_card = Card(spacing=8)
        self.run_title = label("", "sectionTitle")
        self.run_bar = QProgressBar()
        self.run_bar.setRange(0, 1000)
        self.run_text = label("", "secondary", wrap=True)
        self.run_text.setTextFormat(Qt.RichText)
        for x in (self.run_title, self.run_bar, self.run_text):
            self.run_card.add(x)
        lay.addWidget(self.run_card)
        self.next_title = label("Where to next", "sectionTitle")
        lay.addWidget(self.next_title)
        grid = QGridLayout()
        grid.setSpacing(12)
        self.go_tiles = []
        for i, (key, glyph, title, body) in enumerate((
                ("overview", "overview", "Overview", "Where the case stands"),
                ("artifacts", "artifacts", "Artifacts", "Browse the parsed tables and event logs"),
                ("mimir", "mimir", "Mimir", "Each user's activity as a timeline and stories"),
                ("yara", "yara", "YARA", "Scan user files with your rules"),
                ("mount", "mount", "Mount", "Browse the evidence as a read-only drive"),
                ("vm", "vm", "Virtual machine", "Boot the image in an isolated VM"))):
            t = Tile(glyph, title, body, checkable=False)
            t.setMinimumHeight(100)
            t.clicked.connect(lambda _c=False, key=key: self.leave.emit(key))
            grid.addWidget(t, i // 3, i % 3)
            self.go_tiles.append(t)
        lay.addLayout(grid)
        lay.addStretch()
        self.stack.addWidget(w)

    def _fill_review(self):
        case = self.case
        running = self.state.processing is not None and self.started_processing
        if running:
            p = self.state.processing
            self.run_title.setText(f"Processing · {p.get('done', 0)} of {p.get('total', 0)} modules done")
            self.run_bar.setVisible(True)
            self.run_bar.setValue(int(p.get("fraction", 0.0) * 1000))
            self.run_text.setText(escape(p.get("message", "")) + "<br>"
                                  + f"<span style='color:{theme.TERTIARY}'>You can open the workspace now; "
                                    "processing carries on in the background.</span>")
        elif case:
            self.run_bar.setVisible(False)
            tables = case.artifact_tables()
            rows = sum(t["row_count"] or 0 for t in tables)
            summary = case.processing_summary()
            tone, text, _tip = integrity(case)
            ver = f"<span style='color:{tone_color(tone)}'>{tone_mark(tone)} {escape(text)}</span>" if text else ""
            if summary["processed"]:
                self.run_title.setText("The case is ready")
                bits = [f"{rows:,} records in {len(tables)} artifact tables"]
                if summary["failed"]:
                    bits.append(f"<span style='color:{theme.DANGER_TEXT}'>{len(summary['failed'])} module(s) "
                                f"failed</span>")
                if summary["stopped"]:
                    bits.append(f"<span style='color:{theme.WARNING_TEXT}'>processing was stopped</span>")
            else:
                self.run_title.setText("The case is open")
                bits = ["Not processed yet: run it from Process when you are ready"]
            if ver:
                bits.append("evidence " + ver)
            self.run_text.setText(" · ".join(bits))

    def _processing_changed(self):
        if self.step == 4:
            self._fill_review()
            self._update_nav()

    def _source_changed(self):
        if self.step == 3:
            self._fill_process()
            self._update_nav()

    def _fit_stack(self, index: int):
        """A QStackedWidget is as tall as its tallest page; size it to the page on show instead."""
        from PySide6.QtWidgets import QSizePolicy
        for i in range(self.stack.count()):
            self.stack.widget(i).setSizePolicy(QSizePolicy.Preferred,
                                               QSizePolicy.Preferred if i == index else QSizePolicy.Ignored)
        self.stack.adjustSize()

    # ===================================================================== navigation
    def begin(self):
        """A fresh intake."""
        self.step = self.reached = 0
        self.case = None
        self.evidence = self.ins = None
        self.verify_choice = self.process_choice = ""
        self.started_processing = False
        for t in (self.t_image, self.t_zip, self.t_folder, self.t_verify, self.t_skip) + self.proc_tiles:
            t.setChecked(False)
        self.found.setVisible(False)
        self.custom.setVisible(False)
        self.folder.setReadOnly(False)
        self.folder.clear()
        self.goto(0)

    def goto(self, step: int):
        if step < 0 or step >= len(STEPS) or step > self.reached or self.vpanel.running:
            return
        self.step = step
        self.stack.setCurrentIndex(step)
        titles = {
            0: ("What are you examining?", "Choose the evidence. It is only ever opened read-only."),
            1: ("Case details", "Check what was filled in and complete the rest. This creates the case."),
            2: ("Verify the evidence", "Re-read every byte and compare the hashes with those recorded at "
                                       "acquisition, before anything is processed."),
            3: ("Process", "Extract the Windows artifacts and parse them with Eric Zimmerman's tools."),
            4: ("Review", ""),
        }
        t, s = titles[step]
        self.title.setText(t)
        self.subtitle.setText(s)
        self.subtitle.setVisible(bool(s))
        if step == 2:
            if self.vpanel.evidence != self.evidence:
                self.vpanel.load(self.evidence, self.ins, self.case)
            self.t_verify.set_body(f"Reads {self.vpanel.size_text()}." if self.ins and self.ins.size else
                                   "Reads the whole evidence once.")
            self.t_skip.setVisible(not self.state.verify_required)
        if step == 3:
            self._fill_process()
        if step == 4:
            self._fill_review()
        self._update_nav()

    def _ready(self) -> bool:
        """Can Next be pressed on this step?"""
        if self.step == 0:
            return bool(self.ins and not self.ins.problems and self._inspect_task is None)
        if self.step == 1:
            return True
        if self.step == 2:
            return not self.vpanel.running and (self.verify_choice == "skip" or self.vpanel.result is not None)
        if self.step == 3:
            if self.process_choice == "none":
                return True
            return bool(self.process_choice and self.state.source and self._preset(self.process_choice)
                        and not self.state.busy)
        return self.state.processing is None or not self.started_processing

    def _update_nav(self):
        self.bar.set_state(self.step, self.reached)
        running = self.vpanel.running
        self.back_btn.setVisible(self.step > 0)
        self.back_btn.setEnabled(not running and not (self.step == 4 and self.started_processing
                                                      and self.state.processing is not None))
        self.left_btn.setText("Open workspace" if self.case else "Cancel")
        self.left_btn.setEnabled(not running)
        self.next_btn.setText({0: "Next", 1: "Create case" if not self.case else "Next", 2: "Next",
                               3: "Start processing" if self.process_choice not in ("", "none") else "Next",
                               4: "Finish"}[self.step])
        self.next_btn.setEnabled(self._ready())

    def _next(self):
        if not self._ready():
            return
        if self.step == 1 and not self._create():
            return
        if self.step == 3 and self.process_choice not in ("", "none") and not self.started_processing:
            keys = self._preset(self.process_choice)
            if keys:
                self.started_processing = True
                self.process_page.start_keys(keys)
        if self.step == 4:
            self.leave.emit("overview")
            return
        self.reached = max(self.reached, self.step + 1)
        self.goto(self.step + 1)

    def _left(self):
        if self.vpanel.running:
            return
        if self.case:
            self.leave.emit("overview")
        else:
            self.cancelled.emit()

    def retheme(self):
        for t in self.findChildren(Tile):
            t.recolor()
        self.bar.update()
        if self.step == 0 and self.ins:
            self._show_found()
        if self.step == 3:
            self._fill_process()
        if self.step == 4:
            self._fill_review()
