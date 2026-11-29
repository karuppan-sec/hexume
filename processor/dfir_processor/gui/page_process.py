"""Processing: choose modules (forensic-artifact bucket) and run them."""

from __future__ import annotations

from itertools import groupby

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QProgressBar, QPushButton, QScrollArea, QVBoxLayout, QWidget

from ..core.eztools import MODULES
from ..core.pipeline import ModuleEvent, ProcessingRun
from .widgets import Card, PageHeader, StatusLabel, Toggle, hbox, label, separator
from .workers import Task


class ProcessPage(QWidget):
    openSettings = Signal()

    def __init__(self, state, parent=None):
        super().__init__(parent)
        self.state = state
        self.task: Task | None = None
        self.toggles: dict[str, Toggle] = {}
        self.status: dict[str, StatusLabel] = {}

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        inner = QWidget()
        lay = QVBoxLayout(inner)
        lay.setContentsMargins(36, 30, 36, 30)
        lay.setSpacing(16)
        lay.addWidget(PageHeader("Process", "Extract Windows artifacts from the evidence and parse them with "
                                            "Eric Zimmerman's tools. Results appear under Artifacts."))

        # -- run card ----------------------------------------------------------
        run = Card()
        self.tools_line = label("", "secondary", wrap=True)
        self.settings_btn = QPushButton("Settings…")
        self.settings_btn.setObjectName("link")
        self.run_btn = QPushButton("Run Processing")
        self.run_btn.setObjectName("primary")
        self.stop_btn = QPushButton("Stop")
        self.stop_btn.setVisible(False)
        run.add(hbox(self.tools_line, self.settings_btn, None, self.stop_btn, self.run_btn))
        self.bar = QProgressBar()
        self.bar.setRange(0, 1000)
        self.bar.setVisible(False)
        self.progress_text = label("", "tertiary")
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
                st.setMinimumWidth(180)
                text = QVBoxLayout()
                text.setSpacing(1)
                text.addWidget(label(m.title))
                text.addWidget(label(f"{m.description}  ·  {m.tool}", "tertiary"))
                row = hbox(text, None, st, t, spacing=14, margins=(0, 9, 0, 9))
                card.add(row)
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
        self.settings_btn.clicked.connect(self.openSettings)
        state.caseChanged.connect(self.refresh)
        self.refresh()

    def refresh(self):
        tools = self.state.tools
        if not tools.folder:
            self.tools_line.setText("EZ tools folder not set.")
        elif tools.missing():
            self.tools_line.setText(f"EZ tools: {len(tools.paths)} found, missing {', '.join(tools.missing())}.")
        else:
            self.tools_line.setText(f"EZ tools: all {len(tools.paths)} tools found.")
        for m in MODULES:
            ok = tools.exe(m.tool) is not None
            self.toggles[m.key].setEnabled(ok)
            if not ok:
                self.toggles[m.key].setChecked(False)
                self.status[m.key].set("skipped", f"{m.tool} not found")
            elif self.status[m.key].text().endswith("not found</span>"):
                self.status[m.key].set("", "")
        self.run_btn.setEnabled(bool(self.state.case and self.state.source and tools.paths) and not self.state.busy)

    # -- run -------------------------------------------------------------------
    def start(self):
        if not (self.state.case and self.state.source):
            return
        keys = [k for k, t in self.toggles.items() if t.isChecked() and t.isEnabled()]
        if not keys:
            return
        for k in self.status:
            self.status[k].set("pending" if k in keys else "", "Waiting" if k in keys else "")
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
        self.bar.setVisible(True)
        self.bar.setValue(0)
        self.run_btn.setVisible(False)
        self.stop_btn.setVisible(True)
        self.state.set_busy(True)
        self.task.start()

    def stop(self):
        if self.task:
            self.stop_btn.setEnabled(False)
            self.progress_text.setText("Stopping…")
            self.task.stop()

    def _module_event(self, ev: ModuleEvent):
        st = self.status.get(ev.module)
        if not st:
            return
        text = {"pending": "Waiting", "running": "Running…", "skipped": ev.message or "Skipped"}.get(ev.status)
        if ev.status == "done":
            text = f"{ev.rows:,} records" if ev.rows else (ev.message or "Done")
        elif ev.status == "failed":
            text = ev.message or "Failed"
            st.setToolTip(ev.message)
        st.set(ev.status, text[:60])

    def _progress(self, message: str, done: int, total: int):
        self.progress_text.setText(message)
        if total:
            self.bar.setValue(int(done * 1000 / total))

    def _done(self, _result, error: str = ""):
        self.bar.setVisible(False)
        self.run_btn.setVisible(True)
        self.stop_btn.setVisible(False)
        self.stop_btn.setEnabled(True)
        self.progress_text.setText(f"Failed: {error}" if error else "Processing finished.")
        self.task = None
        self.state.set_busy(False)
        self.state.dataChanged.emit()
        self.refresh()
