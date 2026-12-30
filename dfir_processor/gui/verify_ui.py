"""Evidence verification UI: the panel (guided intake step 3 and "Verify again"), the history, and the
one-line integrity status shown in the sidebar and on the Overview."""

from __future__ import annotations

import threading
import time
from datetime import datetime
from html import escape
from pathlib import Path

from PySide6.QtCore import QTimer, QUrl, Qt, Signal
from PySide6.QtGui import QDesktopServices, QFont
from PySide6.QtWidgets import (QDialog, QFrame, QGridLayout, QHBoxLayout, QLabel, QLineEdit, QProgressBar,
                               QPushButton, QSplitter, QTextBrowser, QTreeWidget, QTreeWidgetItem, QVBoxLayout,
                               QWidget)

from ..core import verify
from ..core.verify import LABEL, Inspection, VerifyResult
from . import theme
from .widgets import Card, hbox, label
from .workers import Task

ASSUMED_SPEED = 300 * 1024 * 1024          # bytes/s, for the estimate before a run (measured ~410 MiB/s on SSD)


def fmt_size(n: int) -> str:
    for unit, div in (("TB", 1000 ** 4), ("GB", 1000 ** 3), ("MB", 1000 ** 2), ("KB", 1000)):
        if n >= div:
            return f"{n / div:.1f} {unit}"
    return f"{n} B"


def fmt_duration(s: float) -> str:
    s = int(round(s))
    if s < 60:
        return f"{s} s"
    if s < 3600:
        return f"{s // 60} min {s % 60:02d} s" if s < 600 else f"{round(s / 60)} min"
    return f"{s // 3600} h {(s % 3600) // 60:02d} min"


def fmt_when(iso: str) -> str:
    try:
        return datetime.fromisoformat(iso.replace("Z", "+00:00")).strftime("%d %b %Y, %H:%M UTC").lstrip("0")
    except (TypeError, ValueError):
        return iso or ""


def estimate(size: int) -> str:
    return "under a minute" if size < ASSUMED_SPEED * 50 else "about " + fmt_duration(size / ASSUMED_SPEED)


# ===================================================================== integrity status
def integrity(case) -> tuple[str, str, str]:
    """(tone, short text, tooltip) of the case's evidence. tone: ok / bad / warn / info / none."""
    if not case:
        return "none", "", ""
    try:
        res = verify.latest(case)
    except Exception:
        return "none", "", ""
    if not res:
        return "none", "Not verified", "The evidence has not been verified in this case yet."
    when = fmt_when(res.finished)
    if res.status == "unchanged":            # a quick check confirms the full verification: that one is shown
        full = verify.quick_basis(case)
        if full:
            res, when = full, f"{fmt_when(full.finished)} · quick check {when}: unchanged"
    tip = f"{res.headline()} · {res.summary()}\n{when}"
    if res.status == "verified":
        algos = ", ".join(LABEL[a] for a in verify.ALGOS if a in {c["algo"] for c in res.checks})
        return "ok", "Verified" + (f" · {algos}" if algos else ""), tip
    if res.status == "mismatch":
        return "bad", "Hash mismatch", tip
    if res.status == "read_errors":
        return "warn", "Read errors", tip
    if res.status == "baseline":
        return "info", "Hashes recorded", tip + "\nNo acquisition hash was found to compare against."
    if res.status == "unchanged":
        return "info", "Unchanged", tip
    return "warn", "Verification did not finish", tip


def tone_color(tone: str) -> str:
    return {"ok": theme.SUCCESS_TEXT, "bad": theme.DANGER_TEXT, "warn": theme.WARNING_TEXT,
            "info": theme.ACCENT}.get(tone, theme.SECONDARY)


def tone_mark(tone: str) -> str:
    return {"ok": "✓", "bad": "✕", "warn": "!", "info": "•"}.get(tone, "○")


def save_report(case, res: VerifyResult) -> Path:
    folder = case.root / "reports"
    folder.mkdir(exist_ok=True)
    stamp = (res.finished or "").replace(":", "").replace("-", "")[:15] or time.strftime("%Y%m%dT%H%M%S")
    path = folder / f"verification_{stamp}.txt"
    path.write_text(verify.report_text(case.info, res), encoding="utf-8")
    return path


# ============================================================================= banner
class ResultBanner(QFrame):
    """Big coloured result: green verified, red mismatch, amber read errors / stopped, blue baseline."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("banner")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(4)
        self.title = label("", "bannerTitle", wrap=True)
        self.title.setTextFormat(Qt.RichText)
        self.body = label("", "bannerBody", wrap=True)
        self.body.setTextFormat(Qt.RichText)
        lay.addWidget(self.title)
        lay.addWidget(self.body)

    def show_result(self, res: VerifyResult):
        tone = {"verified": "verified", "unchanged": "verified", "mismatch": "error", "read_errors": "warn",
                "cancelled": "warn", "failed": "error", "baseline": "info"}.get(res.status, "info")
        self.setProperty("tone", tone)
        self.style().unpolish(self)
        self.style().polish(self)
        color = {"verified": theme.SUCCESS_TEXT, "error": theme.DANGER_TEXT, "warn": theme.WARNING_TEXT}.get(
            tone, theme.ACCENT)
        mark = {"verified": "✓", "error": "✕", "warn": "!"}.get(tone, "•")
        self.title.setText(f"<span style='color:{color}'>{mark}&nbsp; {escape(res.headline())}</span>")
        body = {
            "verified": "Every byte read back matches the hashes recorded at acquisition.",
            "mismatch": "The evidence is not the same as when it was acquired, or the recorded hash is wrong. "
                        "Do not rely on it until this is explained: check the copy, re-verify the original, "
                        "and record what you find.",
            "read_errors": "Some parts of the image are damaged (their checksums fail). The rest can be examined; "
                           "the damaged ranges are listed in the report.",
            "baseline": "There was nothing to compare against, so the hashes below are now the baseline for this "
                        "case. Compare them with the acquisition paperwork if you have it.",
            "cancelled": "Nothing was recorded as verified. You can verify later from the Overview.",
            "failed": escape(res.error or "The evidence could not be read to the end."),
        }.get(res.status, "")
        if res.status == "unchanged":
            body = (f"Every byte read back is the same as at the full verification of {escape(fmt_when(res.since))}."
                    + (" That one had no acquisition hash to compare against." if res.basis == "baseline" else ""))
        elif res.status == "baseline" and res.checks:
            body = ("The evidence is the same as when its hashes were first recorded in this case. There is still no "
                    "acquisition hash to compare against.")
        elif res.status == "mismatch" and res.quick:
            body = (f"The evidence has changed since the full verification of {escape(fmt_when(res.since))}. Do not "
                    "rely on it until this is explained: run a full verification for the details, check the copy, "
                    "and record what you find.")
        extra = []
        if res.bad_chunks:
            extra.append(f"{len(res.bad_chunks)} damaged chunk(s), first at byte {res.bad_chunks[0]['offset']:,}.")
        if res.files_mismatched:
            extra.append(f"{len(res.files_mismatched)} file(s) differ from the manifest.")
        if res.files_missing:
            extra.append(f"{len(res.files_missing)} file(s) listed in the manifest are missing.")
        if res.record_intact is False:
            extra.append("The Imager record (.case.json) has changed since acquisition.")
        self.body.setText(" ".join([body] + extra))


# ============================================================================== panel
class VerifyPanel(QWidget):
    """What the evidence is checked against, Verify / Stop, live progress, and the result."""

    started = Signal()
    finished = Signal(object)            # VerifyResult (also for a stopped run)

    def __init__(self, state, parent=None):
        super().__init__(parent)
        self.state = state
        self.evidence: Path | None = None
        self.ins: Inspection | None = None
        self.case = None                  # where the result is recorded (default: the open case)
        self.task: Task | None = None
        self.result: VerifyResult | None = None
        self._cancel = threading.Event()
        self._t0 = 0.0

        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(12)

        # references
        self.ref_card = Card("Checked against", spacing=6)
        self.ref_grid = QGridLayout()
        self.ref_grid.setHorizontalSpacing(18)
        self.ref_grid.setVerticalSpacing(6)
        self.ref_card.add(self.ref_grid)
        self.no_ref = label("", "secondary", wrap=True)
        self.ref_card.add(self.no_ref)
        self.typed = QLineEdit()
        self.typed.setPlaceholderText("Hash from the acquisition paperwork (MD5, SHA-1, SHA-256 or BLAKE3), optional")
        self.typed_note = label("", "tertiary")
        self.typed_note.setVisible(False)
        self.ref_card.add(self.typed)
        self.ref_card.add(self.typed_note)
        lay.addWidget(self.ref_card)

        # progress
        self.prog_card = Card(spacing=8)
        self.prog_title = label("", "sectionTitle")
        self.stop_btn = QPushButton("Stop")
        self.prog_card.add(hbox(self.prog_title, None, self.stop_btn))
        self.bar = QProgressBar()
        self.bar.setRange(0, 1000)
        self.prog_text = label("", "secondary")
        self.prog_card.add(self.bar)
        self.prog_card.add(self.prog_text)
        self.prog_card.setVisible(False)
        lay.addWidget(self.prog_card)

        # result
        self.banner = ResultBanner()
        self.banner.setVisible(False)
        lay.addWidget(self.banner)
        self.res_card = Card(spacing=6)
        self.res_grid = QGridLayout()
        self.res_grid.setHorizontalSpacing(18)
        self.res_grid.setVerticalSpacing(6)
        self.res_card.add(self.res_grid)
        self.report_link = QPushButton("Open report")
        self.report_link.setObjectName("link")
        self.res_card.add(hbox(self.report_link, None))
        self.res_card.setVisible(False)
        lay.addWidget(self.res_card)

        self.stop_btn.clicked.connect(self.stop)
        self.typed.textChanged.connect(self._typed_changed)
        self.report_link.clicked.connect(self._open_report)
        self._report: Path | None = None

    # -- set up ------------------------------------------------------------------------
    def load(self, evidence: Path, ins: Inspection | None = None, case=None):
        self.case = case
        self.evidence = Path(evidence)
        self.ins = ins
        self.result = None
        self.banner.setVisible(False)
        self.res_card.setVisible(False)
        self.prog_card.setVisible(False)
        self.ref_card.setVisible(True)
        if ins is None:
            try:
                self.ins = verify.inspect(self.evidence)
            except Exception as e:
                self.ins = Inspection(path=str(evidence), kind="file", problems=[str(e)])
        self._fill_refs()

    @property
    def running(self) -> bool:
        return self.task is not None

    def _clear(self, grid):
        while grid.count():
            w = grid.takeAt(0).widget()
            if w:
                w.hide()
                w.deleteLater()

    def _mono(self, text: str) -> QLabel:
        l = label(text, selectable=True)
        f = QFont("Consolas")
        f.setStyleHint(QFont.Monospace)
        l.setFont(f)
        return l

    def _fill_refs(self):
        self._clear(self.ref_grid)
        ins = self.ins
        for i, r in enumerate(ins.references):
            self.ref_grid.addWidget(label(r.source, "secondary"), i, 0)
            self.ref_grid.addWidget(label(LABEL[r.algo], "secondary"), i, 1)
            self.ref_grid.addWidget(self._mono(r.value), i, 2)
        self.ref_grid.setColumnStretch(2, 1)
        notes = []
        if ins.manifest_entries:
            notes.append(f"Every file is also checked against the collection manifest "
                         f"({ins.manifest_entries:,} files with hashes).")
        if ins.record_intact is True:
            notes.append("The Imager record (.case.json) matches its .sha256 file.")
        elif ins.record_intact is False:
            notes.append("Warning: the Imager record (.case.json) does not match its .sha256 file.")
        if not ins.verifiable:
            notes.append("Nothing to compare against: no hash is stored in the evidence and no acquisition record "
                         "was found next to it. Verifying records the hashes as this case's baseline, so any later "
                         "change is detected. Paste a hash from the paperwork below to compare now.")
        if ins.kind == "ewf":
            notes.append("Each chunk's own checksum is checked as it is read, so damage is located too.")
        self.no_ref.setText(" ".join(notes))
        self.no_ref.setVisible(bool(notes))

    def _typed_changed(self, text: str):
        self.typed_note.setVisible(bool(text.strip()))
        if not text.strip():
            return
        r = verify.typed_reference(text)
        if r and r.alt:
            note = f"{LABEL[r.algo]} or {LABEL[r.alt]}: both are tried. Write \"BLAKE3:\" in front to check only that."
        else:
            note = f"{LABEL[r.algo]} recognised" if r else "Not a valid MD5, SHA-1, SHA-256 or BLAKE3"
        self.typed_note.setText(note)

    def size_text(self) -> str:
        n = self.ins.size if self.ins else 0
        return f"{fmt_size(n)}, {estimate(n)}" if n else ""

    # -- run ----------------------------------------------------------------------------
    def algos(self) -> tuple[str, ...]:
        return ("md5", "sha1") + (("sha256",) if self.state.verify_sha256 else ()) \
            + (("blake3",) if self.state.verify_blake3 else ())

    def quick_basis(self) -> VerifyResult | None:
        """The saved verification a quick check compares with, if there is one."""
        case = self.case or self.state.case
        return verify.quick_basis(case) if case else None

    def start(self, quick: bool = False):
        case = self.case or self.state.case
        if self.task or not self.evidence or not case:
            return
        saved = self.quick_basis() if quick else None
        if quick and not saved:
            return
        self._cancel = threading.Event()
        typed = verify.typed_reference(self.typed.text())
        extra = ([typed] if typed else []) + ([] if self.ins.verifiable else verify.saved_baseline(case))
        ev, ins, algos, cancel = self.evidence, self.ins, self.algos(), self._cancel

        def work(task: Task):
            return verify.verify(ev, algos, extra, progress=lambda m, d, t: task.event.emit((m, d, t)),
                                 cancel=cancel, inspection=ins, quick=saved)

        self.task = Task(work, self)
        self.task.event.connect(self._progress)
        self.task.succeeded.connect(self._done)
        self.task.failed.connect(lambda msg: self._done(VerifyResult(status="failed", error=msg,
                                                                     evidence=str(ev), kind=ins.kind)))
        self._t0 = time.time()
        self.ref_card.setVisible(saved is None)            # a quick check does not use these
        self.prog_title.setText("Quick check…" if saved else "Verifying…")
        self.bar.setValue(0)
        self.prog_text.setText("Starting")
        self.stop_btn.setEnabled(True)
        self.prog_card.setVisible(True)
        self.banner.setVisible(False)
        self.res_card.setVisible(False)
        self.typed.setEnabled(False)
        self.state.set_busy(True)
        self.started.emit()
        self.task.start()

    def stop(self):
        if self.task:
            self._cancel.set()
            self.stop_btn.setEnabled(False)
            self.prog_text.setText("Stopping…")

    def _progress(self, ev):
        msg, done, total = ev
        if total:
            self.bar.setValue(int(done * 1000 / total))
        el = max(0.001, time.time() - self._t0)
        speed = done / el
        left = (total - done) / speed if speed > 0 and total else 0
        self.prog_text.setText(f"{msg} · {fmt_size(done)} of {fmt_size(total)} · {fmt_size(int(speed))}/s"
                               + (f" · about {fmt_duration(left)} left" if done and left > 1 else ""))

    def _done(self, res: VerifyResult):
        self.task = None
        self.state.set_busy(False)
        self.typed.setEnabled(True)
        self.prog_card.setVisible(False)
        self.result = res
        case = self.case or self.state.case
        self._report = None
        if case:
            try:
                verify.record(case, res)
                if res.status != "cancelled":
                    self._report = save_report(case, res)
            except Exception as e:                      # a full disk must not hide the result
                case.log(f"Could not save the verification record: {e}")
            self.state.verificationChanged.emit()
        self.show_result(res)
        self.finished.emit(res)

    def show_result(self, res: VerifyResult):
        self.banner.show_result(res)
        self.banner.setVisible(True)
        self._clear(self.res_grid)
        row = 0
        checked = {}
        for c in res.checks:
            checked.setdefault(c["algo"], []).append(c)
        for algo, value in res.computed.items():
            cs = checked.get(algo, [])
            ok = all(c["expected"].lower() == c["computed"].lower() for c in cs)
            mark = ("✓" if ok else "✕") if cs else ""
            color = (theme.SUCCESS_TEXT if ok else theme.DANGER_TEXT) if cs else theme.SECONDARY
            self.res_grid.addWidget(label(LABEL[algo] + (" (computed)" if not cs else ""), "secondary"), row, 0)
            v = self._mono(value)
            self.res_grid.addWidget(v, row, 1)
            m = QLabel(f"<span style='color:{color}'>{mark}</span>")
            self.res_grid.addWidget(m, row, 2)
            row += 1
            for c in cs:
                if c["expected"].lower() != c["computed"].lower():
                    self.res_grid.addWidget(label(f"  expected ({c['source']})", "tertiary"), row, 0)
                    self.res_grid.addWidget(self._mono(c["expected"]), row, 1)
                    row += 1
        srcs = sorted({c["source"] for c in res.checks})
        if srcs:
            self.res_grid.addWidget(label("Compared with", "secondary"), row, 0)
            self.res_grid.addWidget(label(", ".join(srcs), wrap=True), row, 1)
            row += 1
        if res.files_checked or res.files_mismatched or res.files_missing:
            self.res_grid.addWidget(label("Files", "secondary"), row, 0)
            self.res_grid.addWidget(label(f"{res.files_checked:,} checked · {len(res.files_mismatched)} differ · "
                                          f"{len(res.files_missing)} missing"), row, 1)
            row += 1
        if res.bytes_read:
            self.res_grid.addWidget(label("Read", "secondary"), row, 0)
            self.res_grid.addWidget(label(f"{fmt_size(res.bytes_read)} in {fmt_duration(res.seconds)} · "
                                          f"{fmt_when(res.finished)}"), row, 1)
        self.res_grid.setColumnStretch(1, 1)
        self.report_link.setVisible(self._report is not None)
        self.res_card.setVisible(res.status not in ("cancelled",) and (bool(res.computed) or res.files_checked > 0))

    def _open_report(self):
        if self._report:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(self._report)))


# ============================================================================= dialogs
class VerifyDialog(QDialog):
    """Verify again (Overview): the same panel, in a sheet. quick: start the quick check at once."""

    def __init__(self, state, parent=None, quick: bool = False):
        super().__init__(parent)
        self.setWindowTitle("Verify evidence")
        self.setMinimumWidth(720)
        self.state = state
        lay = QVBoxLayout(self)
        lay.setContentsMargins(24, 22, 24, 18)
        lay.setSpacing(12)
        lay.addWidget(label("Verify evidence", "pageTitle"))
        self.sub = label("", "pageSubtitle", wrap=True)
        lay.addWidget(self.sub)
        self.panel = VerifyPanel(state)
        lay.addWidget(self.panel)
        self.quick_note = label("", "tertiary", wrap=True)
        lay.addWidget(self.quick_note)
        lay.addStretch()
        self.close_btn = QPushButton("Close")
        self.quick_btn = QPushButton("Quick check")
        self.go_btn = QPushButton("Verify now")
        self.go_btn.setObjectName("primary")
        lay.addLayout(hbox(None, self.close_btn, self.quick_btn, self.go_btn))
        self.close_btn.clicked.connect(self.reject)
        self.quick_btn.clicked.connect(lambda: self.panel.start(quick=True))
        self.go_btn.clicked.connect(lambda: self.panel.start())
        self.panel.started.connect(self._update_buttons)
        self.panel.finished.connect(lambda _r: (self.go_btn.setText("Verify again"), self._update_buttons()))
        self.panel.typed.textChanged.connect(self._update_buttons)
        path = Path(state.case.info.image_path)
        self.panel.load(path)
        self.sub.setText(f"{path.name} · {self.panel.ins.format} · reads {self.panel.size_text()}. "
                         "Nothing is written to the evidence.")
        self._update_buttons()
        if quick:
            QTimer.singleShot(0, lambda: self.panel.start(quick=True))

    def _update_buttons(self, *_):
        saved, running = self.panel.quick_basis(), self.panel.running
        typed = bool(self.panel.typed.text().strip())            # a typed hash needs the full verification
        self.go_btn.setEnabled(not running)
        self.quick_btn.setVisible(saved is not None)
        self.quick_btn.setEnabled(not running and not typed)
        self.quick_note.setVisible(saved is not None and not running and self.panel.result is None)
        if saved:
            self.quick_note.setText(
                f"Quick check computes only BLAKE3 and compares it with the one saved at the full verification of "
                f"{fmt_when(saved.finished)}. It shows whether the evidence changed since then."
                + (" To compare with the hash typed above, use the full verification." if typed else ""))

    def reject(self):
        if self.panel.running:
            self.panel.stop()
            return
        super().reject()


class HistoryDialog(QDialog):
    """Every verification of the case's evidence: when, result, against what."""

    def __init__(self, case, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Verification history")
        self.resize(860, 560)
        self.case = case
        lay = QVBoxLayout(self)
        lay.setContentsMargins(24, 22, 24, 18)
        lay.setSpacing(12)
        lay.addWidget(label("Verification history", "pageTitle"))
        lay.addWidget(label("Each check of this case's evidence, newest first. The same records are in the case "
                            "log; reports are saved in the case's reports folder.", "pageSubtitle", wrap=True))
        split = QSplitter(Qt.Vertical)
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["When", "Result", "Detail", "Read"])
        self.tree.setRootIsDecorated(False)
        self.text = QTextBrowser()
        f = QFont("Consolas")
        f.setStyleHint(QFont.Monospace)
        self.text.setFont(f)
        split.addWidget(self.tree)
        split.addWidget(self.text)
        split.setSizes([220, 300])
        lay.addWidget(split, 1)
        close = QPushButton("Close")
        lay.addLayout(hbox(None, close))
        close.clicked.connect(self.accept)
        self.items = verify.history(case)
        for res in self.items:
            color = {"verified": theme.SUCCESS_TEXT, "unchanged": theme.SUCCESS_TEXT, "mismatch": theme.DANGER_TEXT,
                     "read_errors": theme.WARNING_TEXT, "failed": theme.DANGER_TEXT}.get(res.status, theme.SECONDARY)
            it = QTreeWidgetItem([fmt_when(res.finished), res.headline(), res.summary(),
                                  f"{fmt_size(res.bytes_read)} · {fmt_duration(res.seconds)}" if res.bytes_read else ""])
            from PySide6.QtGui import QColor
            it.setForeground(1, QColor(color))
            self.tree.addTopLevelItem(it)
        for i, w in enumerate((170, 230, 300)):
            self.tree.setColumnWidth(i, w)
        self.tree.currentItemChanged.connect(self._show)
        if self.items:
            self.tree.setCurrentItem(self.tree.topLevelItem(0))
        else:
            self.text.setPlainText("No verification has been run for this case yet.")

    def _show(self, item, _prev):
        if item:
            self.text.setPlainText(verify.report_text(self.case.info, self.items[self.tree.indexOfTopLevelItem(item)]))
