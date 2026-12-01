"""Processing: choose modules (forensic-artifact bucket) and run them.

Every module row says what happened in one short, coloured line, coloured by what the
investigator has to do about it: green records found, grey nothing to do (not in this
evidence, ran with no records), amber something they can fix (tool missing), red broken.
"""

from __future__ import annotations

import re
from html import escape
from itertools import groupby
from pathlib import Path

from PySide6.QtCore import QUrl, Qt, Signal
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import QHBoxLayout, QProgressBar, QPushButton, QScrollArea, QVBoxLayout, QWidget

from ..core.eztools import MODULES, MODULES_BY_KEY
from ..core.pipeline import ModuleEvent, ProcessingRun
from ..core.targets import TARGETS_BY_KEY
from . import theme
from .page_overview import _fmt_when, _plural, windows_found
from .widgets import Card, PageHeader, StatusLabel, Toggle, hbox, label, link, separator
from .workers import Task

NO_INPUT = "No input artifacts found in this evidence"
MAX_WIDTH = 1100          # module name, status and toggle read as one line on wide screens

# kind -> (dot colour, text colour)
KINDS = {
    "records": (theme.SUCCESS, theme.SUCCESS_TEXT),
    "empty": (theme.TERTIARY, theme.SECONDARY),
    "absent": (theme.TERTIARY, theme.SECONDARY),
    "tool": (theme.WARNING, theme.WARNING_TEXT),
    "unfinished": (theme.WARNING, theme.WARNING_TEXT),
    "failed": (theme.DANGER, theme.DANGER_TEXT),
    "running": (theme.ACCENT, theme.ACCENT),
    "waiting": (theme.MUTED, theme.TERTIARY),
    "stopped": (theme.MUTED, theme.TERTIARY),
}


def looked_for(module, drive: str = "C:") -> str:
    """Where the module's inputs live, for the "Not in this evidence" tooltip."""
    lines = []
    for key in module.targets:
        t = TARGETS_BY_KEY.get(key)
        if not t:
            continue
        for p in t.patterns[:3]:
            p = p.replace("/", "\\")
            if t.scope == "system":
                lines.append(f"{drive}\\{p}")
            elif t.scope == "user":
                lines.append(f"<each user profile>\\{p}")
            else:
                lines.append(f"{p} (NTFS metadata)")
    return "Looked for:\n" + "\n".join(dict.fromkeys(lines))


def module_status(module, status: str, message: str, rows: int, tool_ok: bool,
                  drive: str = "C:") -> tuple[str, str, str]:
    """(kind, html, tooltip) for a module row. status/message are the last run's ("" = never run)."""
    message = message or ""
    if status == "running":
        return "running", "Running…", ""
    if status == "pending":
        return "waiting", "Waiting", ""
    if status == "failed" and message != "Cancelled" and "not found" not in message:
        m = re.search(r"exited with code (-?\d+)", message)
        short = f"exit code {m.group(1)}" if m else (message[:40] + ("…" if len(message) > 40 else ""))
        log = re.search(r"logs/([\w.-]+\.log)", message)
        kept = f"\nRecords from an earlier run are kept ({rows:,})." if rows else ""
        return ("failed", f"Failed: {escape(short)} · {link('Log', 'log:' + (log.group(1) if log else ''))}",
                message + kept)
    if rows:
        return "records", f"<b>{rows:,}</b> records", ""
    if not tool_ok or "not found" in message:
        return ("tool", f"{escape(module.tool)} missing · {link('Set up', 'settings')}",
                f"{module.tool}.exe is not in the EZ tools folder, so this module cannot run.")
    if message == "Cancelled":
        return "stopped", "Stopped", "Processing was stopped before this module finished."
    if status == "skipped" or message.startswith("No input"):
        return "absent", "Not in this evidence", looked_for(module, drive)
    if status == "done":
        return "empty", "Ran · no records", "The tool ran on this evidence but produced no records."
    if status == "unfinished":
        return "unfinished", "Did not finish", "Hexume closed while this module was running."
    return "", "", ""


def rows_by_module(case) -> dict[str, int]:
    """Records imported per module key (tables live under ez_output/<key>/)."""
    out: dict[str, int] = {}
    for t in case.artifact_tables():
        parts = Path(t["source_csv"] or "").parts
        if len(parts) > 1:
            out[parts[1]] = out.get(parts[1], 0) + (t["row_count"] or 0)
    return out


class ProcessPage(QWidget):
    openSettings = Signal()

    def __init__(self, state, parent=None):
        super().__init__(parent)
        self.state = state
        self.task: Task | None = None
        self.toggles: dict[str, Toggle] = {}
        self.status: dict[str, StatusLabel] = {}
        self._live: dict[str, ModuleEvent] = {}        # events of the run in progress

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        inner = QWidget()
        page = QHBoxLayout(inner)
        page.setContentsMargins(36, 30, 36, 30)
        column = QWidget()
        column.setMaximumWidth(MAX_WIDTH)
        page.addWidget(column, 1)
        page.addStretch(0)
        lay = QVBoxLayout(column)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(16)
        lay.addWidget(PageHeader("Process", "Extract Windows artifacts from the evidence and parse them with "
                                            "Eric Zimmerman's tools. Results appear under Artifacts."))

        # -- run card: what will run, what stops it, what the last run did ------------
        run = Card(spacing=8)
        self.headline = label("", "sectionTitle")
        self.run_btn = QPushButton("Run processing")
        self.run_btn.setObjectName("primary")
        self.stop_btn = QPushButton("Stop")
        self.stop_btn.setVisible(False)
        run.add(hbox(self.headline, None, self.stop_btn, self.run_btn))
        self.tools_line = StatusLabel()
        self.evidence_line = StatusLabel()
        for line in (self.tools_line, self.evidence_line):
            line.setAlignment(Qt.AlignLeft | Qt.AlignVCenter)
            line.setWordWrap(True)
            line.linkActivated.connect(self._link)
            run.add(line)
        self.run_sep = separator()
        run.add(self.run_sep)
        self.last_line = label("", "secondary", wrap=True)
        self.last_line.setTextFormat(Qt.RichText)
        self.last_line.linkActivated.connect(self._link)
        run.add(self.last_line)
        self.bar = QProgressBar()
        self.bar.setRange(0, 1000)
        self.bar.setVisible(False)
        self.progress_text = label("", "tertiary")
        self.progress_text.setVisible(False)
        run.add(self.bar)
        run.add(self.progress_text)
        lay.addWidget(run)

        # -- modules grouped by category ----------------------------------------
        for category, mods in groupby(MODULES, key=lambda m: m.category):
            card = Card(category, spacing=0)
            first = True
            for m in mods:
                if not first:
                    card.add(separator())
                first = False
                t = Toggle(m.default)
                st = StatusLabel()
                st.setMinimumWidth(220)
                st.linkActivated.connect(self._link)
                text = QVBoxLayout()
                text.setSpacing(1)
                text.addWidget(label(m.title))
                text.addWidget(label(f"{m.description}  ·  {m.tool}", "tertiary"))
                row = hbox(text, None, st, t, spacing=14, margins=(0, 9, 0, 9))
                card.add(row)
                t.toggled.connect(lambda _on: self._update_top())
                self.toggles[m.key] = t
                self.status[m.key] = st
            lay.addWidget(card)
        lay.addStretch()
        scroll.setWidget(inner)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(scroll)

        self.run_btn.clicked.connect(self.start)
        self.stop_btn.clicked.connect(self.stop)
        state.caseChanged.connect(self.refresh)
        state.dataChanged.connect(self.refresh)
        state.busyChanged.connect(lambda _b: self._update_top())
        self.refresh()

    # -- links in status text --------------------------------------------------------
    def _link(self, href: str):
        case = self.state.case
        if href == "settings":
            self.openSettings.emit()
        elif href.startswith("log") and case:
            name = href.partition(":")[2]
            path = case.logs / name if name else case.logs / "processor.log"
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(path if path.exists() else case.logs)))

    def _drive(self) -> str:
        src = self.state.source
        return getattr(src.info, "system_drive", "") or "C:" if src else "C:"

    # -- state -----------------------------------------------------------------------
    def refresh(self):
        tools = self.state.tools
        case = self.state.case
        summary = case.processing_summary() if case else None
        last = {}
        if case:
            for module, status, message in case.execute(
                    "SELECT module, status, message FROM jobs WHERE module != 'extract' ORDER BY id").fetchall():
                last[module] = ("unfinished" if status == "running" else status or "", message or "")
        rows = rows_by_module(case) if case else {}
        for m in MODULES:
            ok = tools.exe(m.tool) is not None
            self.toggles[m.key].setEnabled(ok)
            if not ok:
                self.toggles[m.key].setChecked(False)
            if self.task is None:
                status, message = last.get(m.key, ("", ""))
                self._show(m, status, message, rows.get(m.key, 0), ok)
        self._summary = summary
        self._last = last
        self._rows = rows
        self._update_top()

    def _show(self, m, status: str, message: str, rows: int, tool_ok: bool):
        kind, html, tip = module_status(m, status, message, rows, tool_ok, self._drive())
        dot, color = KINDS.get(kind, (theme.TERTIARY, theme.SECONDARY))
        self.status[m.key].set_html(dot, color, html, tip)

    def _update_top(self):
        tools, case, src = self.state.tools, self.state.case, self.state.source
        running = self.task is not None
        selected = [k for k, t in self.toggles.items() if t.isChecked() and t.isEnabled()]

        # 1. headline
        if running:
            done = sum(1 for e in self._live.values() if e.status in ("done", "failed", "skipped"))
            self.headline.setText(f"Processing · {done} of {len(self._live)} modules done")
        else:
            self.headline.setText(f"{len(selected)} of {len(MODULES)} modules will run")
        self.run_btn.setEnabled(bool(case and src and selected) and not self.state.busy)

        # 2. tools: say what is lost, not just which .exe is missing
        missing_tools = tools.missing() if tools.folder else []
        off = [m for m in MODULES if tools.exe(m.tool) is None]
        if not tools.folder or not tools.paths:
            self.tools_line.set_html(theme.WARNING, theme.WARNING_TEXT,
                                     "The EZ tools folder is not set, so no module can run. "
                                     + link("Set up tools…", "settings"))
        elif missing_tools:
            mods = ", ".join(f"{escape(m.title)} ({escape(m.tool)})" for m in off)
            self.tools_line.set_html(
                theme.WARNING, theme.WARNING_TEXT,
                f"{_plural(len(missing_tools), 'tool')} missing, so "
                f"{'this module is' if len(off) == 1 else 'these modules are'} off: {mods}. "
                + link("Set up tools…", "settings"),
                "Missing: " + ", ".join(missing_tools))
        else:
            self.tools_line.set_html("", "", "")
        self.tools_line.setVisible(bool(self.tools_line.text()))

        # 3. evidence: warn before running on something with no Windows on it
        if case and not src:
            self.evidence_line.set_html(theme.DANGER, theme.DANGER_TEXT,
                                        "The evidence is not open, so nothing can be processed. "
                                        "The Overview says why and can retry.")
        elif src and not windows_found(src):
            self.evidence_line.set_html(theme.WARNING, theme.WARNING_TEXT,
                                        "No Windows installation was found in this evidence, so most modules "
                                        "will find nothing. Check that this is the right image.")
        else:
            self.evidence_line.set_html("", "", "")
        self.evidence_line.setVisible(bool(self.evidence_line.text()))

        # 4. last run (or progress while running)
        self.bar.setVisible(running)
        self.progress_text.setVisible(running)
        summary = getattr(self, "_summary", None)
        text = ""
        if not running and summary and summary["processed"]:
            counts = {"records": 0, "absent": 0, "empty": 0, "failed": 0, "stopped": 0, "unfinished": 0}
            for key, (status, message) in self._last.items():
                m = MODULES_BY_KEY.get(key)
                if m:
                    kind = module_status(m, status, message, self._rows.get(key, 0), True)[0]
                    if kind in counts:
                        counts[kind] += 1
            when = _fmt_when(summary["finished"])
            parts = ["Last run" + (f" {when}" if when else ""), f"{counts['records']} with records"]
            for kind, words, color in (("empty", "ran with no records", None), ("absent", "not in evidence", None),
                                       ("failed", "failed", theme.DANGER_TEXT),
                                       ("stopped", "stopped", None), ("unfinished", "did not finish",
                                                                      theme.WARNING_TEXT)):
                if counts[kind]:
                    s = f"{counts[kind]} {words}"
                    parts.append(f"<span style='color:{color}'>{s}</span>" if color else s)
            if off:
                parts.append(f"{len(off)} off (tool missing)")
            text = " · ".join(parts) + "&nbsp;&nbsp;" + link("View log", "log")
        self.last_line.setText(text)
        self.last_line.setVisible(bool(text))
        self.run_sep.setVisible(bool(text) or running)

    # -- run -------------------------------------------------------------------
    def start(self):
        if not (self.state.case and self.state.source):
            return
        keys = [k for k, t in self.toggles.items() if t.isChecked() and t.isEnabled()]
        if not keys:
            return
        self._live = {k: ModuleEvent(k, "pending") for k in keys}
        for m in MODULES:
            if m.key in keys:
                self._show(m, "pending", "", 0, True)
        run = ProcessingRun(self.state.case, self.state.source, self.state.tools, keys)

        def work(task: Task):
            run.on_module = task.event.emit
            run.on_progress = task.report
            return run.run()

        self.task = Task(work, self)
        self.task.stopper = run.stop
        self.task.event.connect(self._module_event)
        self.task.progress.connect(self._progress)
        self.task.succeeded.connect(self._done)
        self.task.failed.connect(lambda msg: self._done(None, msg))
        self.bar.setValue(0)
        self.progress_text.setText("Extracting artifacts from the evidence…")
        self.run_btn.setVisible(False)
        self.stop_btn.setVisible(True)
        self.state.set_busy(True)
        self.state.set_processing({"message": "Extracting artifacts from the evidence", "done": 0,
                                   "total": len(keys), "fraction": 0.0})
        self.task.start()
        self._update_top()

    def start_keys(self, keys: list[str]):
        """Run exactly these modules (the guided intake's choice)."""
        for k, t in self.toggles.items():
            t.setChecked(k in keys and t.isEnabled())
        self.start()

    def stop(self):
        if self.task:
            self.stop_btn.setEnabled(False)
            self.progress_text.setText("Stopping…")
            self.task.stop()

    def _module_event(self, ev: ModuleEvent):
        m = MODULES_BY_KEY.get(ev.module)
        if not m:
            return
        self._live[ev.module] = ev
        self._show(m, ev.status, ev.message, ev.rows, True)
        p = self.state.processing
        if p is not None:
            done = sum(1 for e in self._live.values() if e.status in ("done", "failed", "skipped"))
            self.state.set_processing(dict(p, done=done))
        self._update_top()

    def _progress(self, message: str, done: int, total: int):
        self.progress_text.setText(message)
        if total:
            self.bar.setValue(int(done * 1000 / total))
        p = self.state.processing
        if p is not None:
            self.state.set_processing(dict(p, message=message, fraction=(done / total) if total else p["fraction"]))

    def _done(self, _result, error: str = ""):
        self.run_btn.setVisible(True)
        self.stop_btn.setVisible(False)
        self.stop_btn.setEnabled(True)
        if error:
            self.progress_text.setText(f"Failed: {error}")
        self.task = None
        self._live = {}
        self.state.set_busy(False)
        self.state.processing = None          # dataChanged below refreshes every page once
        self.state.dataChanged.emit()
        self.state.timeIndexChanged.emit()
        self.state.processingChanged.emit()
        self.refresh()
        if error:                              # keep the reason visible under the summary
            self.progress_text.setVisible(True)
