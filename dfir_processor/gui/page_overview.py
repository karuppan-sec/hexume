"""Case overview: where the case stands (banner), summary numbers, evidence and case details."""

from __future__ import annotations

from datetime import datetime
from html import escape

from PySide6.QtCore import QUrl, Qt, Signal
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (QFrame, QGridLayout, QHBoxLayout, QLabel, QProgressBar, QPushButton, QScrollArea,
                               QVBoxLayout, QWidget)

from ..core.eztools import MODULES_BY_KEY
from . import theme
from .widgets import Card, PageHeader, StatTile, label

NO_OS = ("", "unknown", "none detected", "default")


def _fmt_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1000 or unit == "TB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{n} B"
        n /= 1000
    return str(n)


def _fmt_when(iso: str) -> str:
    """2026-11-30T04:10:12+00:00 -> 30 Nov 2026, 04:10 UTC"""
    try:
        return datetime.fromisoformat(iso).strftime("%d %b %Y, %H:%M UTC").lstrip("0")
    except (TypeError, ValueError):
        return ""


def _plural(n: int, word: str) -> str:
    return f"{n:,} {word}" + ("" if n == 1 else "s")


def _module_names(keys: list[str]) -> str:
    return ", ".join(MODULES_BY_KEY[k].title if k in MODULES_BY_KEY else k for k in keys)


def windows_found(src) -> bool:
    return (src.info.os or "").lower() not in NO_OS


NO_WINDOWS = ("No Windows installation was found in this evidence, so most modules will find nothing. "
              "Check that this is the right image.")


def evidence_sentence(src) -> str:
    """One line on what the evidence holds, so the wrong image is spotted before processing it."""
    e = src.info
    drives = list(e.drives)
    n_users = len(src.users())
    on = f"on drive{'s' if len(drives) > 1 else ''} {', '.join(drives)}" if drives else ""
    users = f" with {_plural(n_users, 'user profile')}" if n_users else ""
    if (e.os or "").lower() not in NO_OS:
        name = e.os[:1].upper() + e.os[1:]
        return f"Found {name} {on}{users}.".replace("  ", " ").replace(" .", ".")
    if drives:
        return f"Found {_plural(len(drives), 'drive')} ({', '.join(drives)}){users}; no operating system was detected."
    return "The evidence is open, but no drives or operating system were recognised."


class KeyValueGrid(QGridLayout):
    def __init__(self):
        super().__init__()
        self.setHorizontalSpacing(18)
        self.setVerticalSpacing(7)
        self.setColumnStretch(1, 1)

    def set_rows(self, rows: list[tuple[str, str]]):
        while self.count():
            w = self.takeAt(0).widget()
            if w:
                w.hide()              # deleteLater runs on a later loop pass: don't paint it until then
                w.deleteLater()
        for i, (k, v) in enumerate(rows):
            kl = label(k, "secondary")
            kl.setAlignment(Qt.AlignRight | Qt.AlignTop)
            # zero-width spaces after separators let long paths wrap inside the card
            zwsp = "​"
            shown = (v or "—").replace("\\", "\\" + zwsp).replace("/", "/" + zwsp)
            vl = label(shown, wrap=True, selectable=True)
            vl.setMinimumWidth(1)
            self.addWidget(kl, i, 0)
            self.addWidget(vl, i, 1)


class Banner(QFrame):
    """Where the case stands: a headline, one or two lines, and the next action.

    tone: "info" (blue, next step), "warn" (amber), "error" (red), "ok" (slim white line once processed).
    """

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("banner")
        self.lay = QVBoxLayout(self)
        self.lay.setSpacing(6)
        self.headline = QLabel()
        self.headline.setObjectName("bannerTitle")
        self.headline.setTextFormat(Qt.RichText)
        self.headline.setWordWrap(True)
        self.body = label("", "bannerBody", wrap=True)
        self.body.setTextFormat(Qt.RichText)
        self.bar = QProgressBar()
        self.bar.setRange(0, 1000)
        self.primary = QPushButton()
        self.primary.setObjectName("primary")
        self.secondary = QPushButton()
        self.link = QPushButton()
        self.link.setObjectName("link")
        self.hint = label("", "tertiary")
        self.buttons = QWidget()
        bl = QHBoxLayout(self.buttons)
        bl.setContentsMargins(0, 6, 0, 0)
        bl.setSpacing(12)
        for w in (self.primary, self.secondary, self.hint):
            bl.addWidget(w)
        bl.addStretch()
        # slim layout: headline and link on one line
        self.top = QHBoxLayout()
        self.top.setSpacing(10)
        self.top.addWidget(self.headline, 1)
        self.top.addWidget(self.link)
        self.lay.addLayout(self.top)
        self.lay.addWidget(self.body)
        self.lay.addWidget(self.bar)
        self.lay.addWidget(self.buttons)
        self._actions: dict[QPushButton, callable] = {}
        for b in (self.primary, self.secondary, self.link):
            b.clicked.connect(lambda _=False, b=b: self._actions.get(b, lambda: None)())

    def show_state(self, tone: str, headline: str, body: str = "", primary=None, secondary=None, link=None,
                   hint: str = "", progress: float | None = None, slim: bool | None = None):
        """primary / secondary / link: (text, callback) or None. slim: one line, no body (default for "ok")."""
        self.setProperty("tone", tone)
        self.style().unpolish(self)
        self.style().polish(self)
        slim = tone == "ok" if slim is None else slim
        self.lay.setContentsMargins(*((18, 10, 14, 10) if slim else (20, 16, 20, 16)))
        dot = {"ok": theme.SUCCESS, "warn": theme.WARNING, "error": theme.DANGER}.get(tone)
        self.headline.setText((f"<span style='color:{dot}'>●</span>&nbsp; " if dot else "") + headline)
        self.headline.setProperty("slim", slim)
        self.headline.style().unpolish(self.headline)
        self.headline.style().polish(self.headline)
        self.body.setText(body)
        self.body.setVisible(bool(body))
        self.bar.setVisible(progress is not None)
        if progress is not None:
            self.bar.setValue(int(max(0.0, min(1.0, progress)) * 1000))
        self._actions.clear()
        for btn, spec in ((self.primary, primary), (self.secondary, secondary), (self.link, link)):
            btn.setVisible(spec is not None)
            if spec:
                btn.setText(spec[0])
                self._actions[btn] = spec[1]
        self.hint.setText(hint)
        self.hint.setVisible(bool(hint))
        self.buttons.setVisible(primary is not None or secondary is not None or bool(hint))
        self.setVisible(True)


class OverviewPage(QWidget):
    navigate = Signal(str)          # page key, e.g. "process"
    retryEvidence = Signal()

    def __init__(self, state, parent=None):
        super().__init__(parent)
        self.state = state
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        inner = QWidget()
        lay = QVBoxLayout(inner)
        lay.setContentsMargins(36, 30, 36, 30)
        lay.setSpacing(16)
        self.header = PageHeader("Overview")
        lay.addWidget(self.header)

        self.banner = Banner()
        lay.addWidget(self.banner)

        self.tiles = QWidget()
        tiles = QHBoxLayout(self.tiles)
        tiles.setContentsMargins(0, 0, 0, 0)
        tiles.setSpacing(14)
        self.t_tables = StatTile("Artifact tables")
        self.t_rows = StatTile("Records")
        self.t_files = StatTile("Files extracted")
        self.t_hits = StatTile("YARA matches")
        for t in (self.t_tables, self.t_rows, self.t_files, self.t_hits):
            tiles.addWidget(t)
        lay.addWidget(self.tiles)

        row = QHBoxLayout()
        row.setSpacing(14)
        self.ev_card = Card("Evidence")         # first: it is what the investigator checks before processing
        self.integrity = QLabel()               # verified / not verified / mismatch, with Verify and History
        self.integrity.setTextFormat(Qt.RichText)
        self.integrity.setWordWrap(True)
        self.integrity.linkActivated.connect(self._integrity_link)
        self.ev_card.add(self.integrity)
        self.ev_grid = KeyValueGrid()
        self.ev_card.add(self.ev_grid)
        self.case_card = Card("Case")
        self.case_grid = KeyValueGrid()
        self.case_card.add(self.case_grid)
        self.case_card.lay.addStretch()      # keep content at the top of equal-height cards
        self.ev_card.lay.addStretch()
        row.addWidget(self.ev_card, 1)
        row.addWidget(self.case_card, 1)
        lay.addLayout(row)
        lay.addStretch()

        scroll.setWidget(inner)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(scroll)
        state.caseChanged.connect(self.refresh)
        state.dataChanged.connect(self.refresh)
        state.processingChanged.connect(self._update_banner)
        state.verificationChanged.connect(self._show_integrity)
        state.verificationChanged.connect(self._update_banner)
        state.busyChanged.connect(lambda _b: self._update_banner())

    # -- actions ------------------------------------------------------------------
    def _go_process(self):
        self.navigate.emit("process")

    def _view_log(self):
        case = self.state.case
        if case:
            log = case.logs / "processor.log"
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(log if log.exists() else case.logs)))

    # -- integrity -------------------------------------------------------------------
    def _show_integrity(self):
        from ..core import verify
        from .verify_ui import integrity, tone_color, tone_mark
        from .widgets import link
        case = self.state.case
        if not case:
            return
        tone, text, tip = integrity(case)
        lines = tip.splitlines() if tone != "none" else []
        detail = lines[0].split(" · ", 1)[-1] if lines else ""
        when = lines[1] if len(lines) > 1 else ""
        head = (f"<span style='color:{tone_color(tone)}; font-weight:600'>{tone_mark(tone)} "
                f"{escape(text.split(' · ')[0])}</span>")
        sub = " · ".join(x for x in (escape(detail), escape(when)) if x)
        links = [link("Verify&nbsp;now" if tone == "none" else "Verify&nbsp;again", "verify")]
        if tone in ("ok", "info") and verify.quick_basis(case):
            links.insert(0, link("Quick&nbsp;check", "quick"))
        if tone != "none":
            links.append(link("History", "history"))
        self.integrity.setText(head + (f"<span style='color:{theme.SECONDARY}'>&nbsp;&nbsp;{sub}</span>" if sub else "")
                               + "&nbsp;&nbsp;&nbsp;" + "&nbsp;&nbsp;".join(links))
        self.integrity.setToolTip(tip)

    def _integrity_link(self, href: str):
        from .verify_ui import HistoryDialog, VerifyDialog
        case = self.state.case
        if not case:
            return
        if href in ("verify", "quick"):
            if self.state.busy:
                return
            from pathlib import Path
            if not Path(case.info.image_path).exists():
                return
            VerifyDialog(self.state, self, quick=href == "quick").exec()
        elif href == "history":
            HistoryDialog(case, self).exec()

    # -- banner -------------------------------------------------------------------
    def _update_banner(self):
        case, src = self.state.case, self.state.source
        if not case:
            return
        b = self.banner
        summary = case.processing_summary()
        tables = case.artifact_tables()
        records = sum(t["row_count"] or 0 for t in tables)
        p = self.state.processing
        self.tiles.setVisible(bool(tables) or (summary["processed"] and p is None))

        if not src:                                      # evidence missing or failed to open
            err = self.state.evidence_error
            missing = err == "missing"
            review = (" You can still review the processed artifacts." if summary["processed"]
                      else " It has to be open before it can be processed.")
            b.show_state(
                "error", "The evidence is not available" if missing else "The evidence could not be opened",
                (f"Nothing was found at <b>{escape(case.info.image_path)}</b>. Connect the drive that holds it, "
                 f"then retry." if missing else escape(err)) + review,
                primary=("Retry", self.retryEvidence.emit))
            return

        from ..core import verify
        from .verify_ui import integrity
        tone, _text, tip = integrity(case)
        if tone == "bad" and p is None:                  # the evidence does not match its acquisition hash
            own = all(c["source"] in (verify.SAVED, verify.BASELINE) for c in verify.latest(case).mismatches)
            files = verify.latest(case).files_mismatched or verify.latest(case).files_missing
            b.show_state(
                "error", "The evidence has changed since it was last checked" if own and not files else
                "The evidence does not match its acquisition hash",
                escape(tip.splitlines()[0].split(" · ", 1)[-1]) + ". Do not rely on it until this is explained: "
                "check the copy, verify the original, and record what you find. Processing is still possible.",
                primary=("Verify again", lambda: self._integrity_link("verify")),
                secondary=("History", lambda: self._integrity_link("history")),
                link=("Process anyway", self._go_process))
            return

        if p is not None:                                # processing right now
            b.show_state(
                "info", f"Processing · {p['done']} of {p['total']} modules done",
                escape(p.get("message") or ""), progress=p.get("fraction") or 0.0,
                secondary=("View progress", self._go_process))
            return

        if not summary["processed"]:
            no_windows = not windows_found(src)
            b.show_state(
                "warn" if no_windows else "info", "Evidence loaded · not processed yet",
                f"{escape(evidence_sentence(src))}<br>"
                + (NO_WINDOWS if no_windows else
                   "No artifacts have been parsed yet. Processing reads event logs, the registry, browser history "
                   "and more into Artifacts, and Mimir builds per-user stories from them."),
                primary=("Start processing", self._go_process), hint="Check the evidence below first.")
            return

        n_mod = len(summary["modules"])
        when = _fmt_when(summary["finished"])
        if summary["unfinished"]:
            b.show_state(
                "warn", "The last processing run did not finish",
                "Hexume closed while modules were still running, so some artifacts may be missing. "
                "Run processing again to complete them.",
                primary=("Process again", self._go_process), secondary=("View log", self._view_log))
            return
        if not records:
            b.show_state(
                "warn", "Processing finished but found no artifacts",
                (f"{_plural(n_mod, 'module')} ran" + (f" on {when}" if when else "") + ". " if n_mod else "")
                + ("No Windows installation was found in this evidence, which explains it. Check that this is "
                   "the right image." if not windows_found(src) else
                   "Check the log to see what each module found, or which inputs were missing."),
                primary=("View log", self._view_log), secondary=("Process again", self._go_process))
            return

        parts = ["Processed" + (f" {when}" if when else "")] + ([_plural(n_mod, "module")] if n_mod else [])
        if summary["stopped"]:
            parts.append(f"<span style='color:{theme.WARNING}'>stopped before the end</span>")
        if summary["failed"]:
            parts.append(f"<span style='color:{theme.DANGER}'>{len(summary['failed'])} failed: "
                         f"{escape(_module_names(summary['failed']))}</span>")
        b.show_state("warn" if summary["failed"] or summary["stopped"] else "ok", " · ".join(parts),
                     link=("View log", self._view_log), slim=True)

    # -- page -----------------------------------------------------------------------
    def refresh(self):
        case, src = self.state.case, self.state.source
        if not case:
            return
        i = case.info
        self.header.set(i.case_number or case.root.name,
                        " · ".join(x for x in (i.evidence_number, i.entity, i.description) if x))
        self.case_grid.set_rows([
            ("Case number", i.case_number), ("Evidence number", i.evidence_number),
            ("Investigator", i.investigator), ("Entity / person", i.entity), ("Description", i.description),
            ("Primary copy HDD", i.primary_copy_serial), ("Notes", i.notes), ("Case folder", str(case.root)),
            ("Created", i.created.replace("T", " ").replace("+00:00", " UTC")),
        ])
        ev = []
        if src:
            e = src.info
            os_name = " ".join(x for x in (e.os, e.os_version) if x)
            ev = [("Evidence", e.path), ("Type", "Forensic image" if e.kind == "image" else "Folder"),
                  ("Operating system", os_name[:1].upper() + os_name[1:]), ("Host name", e.hostname),
                  ("Drives", ", ".join(e.drives)),
                  ("Volumes", "\n".join(f"{v['name'] or 'volume'}  {_fmt_bytes(v['size'])}  {v['fs']}" for v in e.volumes)),
                  ("User profiles", ", ".join(u for u, _ in src.users()))]
        else:
            ev = [("Evidence", i.image_path)]
        if i.image_md5:
            ev.append(("Acquisition MD5", i.image_md5))
        if i.image_sha1:
            ev.append(("Acquisition SHA-1", i.image_sha1))
        if i.image_blake3:
            ev.append(("Acquisition BLAKE3", i.image_blake3))
        if src and src.info.warnings:
            ev.append(("Warnings", "\n".join(src.info.warnings[:5])))
        self.ev_grid.set_rows(ev)
        self._show_integrity()

        tables = case.artifact_tables()
        self.t_tables.set(len(tables))
        self.t_rows.set(sum(t["row_count"] or 0 for t in tables))
        self.t_files.set(case.execute("SELECT COUNT(*) FROM extracted_files").fetchone()[0])
        self.t_hits.set(case.execute("SELECT COUNT(*) FROM yara_hits").fetchone()[0])
        self._update_banner()
