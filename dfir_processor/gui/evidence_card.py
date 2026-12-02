"""The evidence summary on the first step of the guided intake.

    ✓ Evidence_20261201_1247.E01                                   Change…
      D:\\Cases\\Images

      16.0 GB (14.9 GiB)      5 segments          E01
      Media size              All present         Format

      [E01 · 3.2 GB] [E02 · 3.2 GB] [E03 · 3.2 GB] [E04 · 3.2 GB] [E05 · 2.9 GB]

      RECORDED AT ACQUISITION
      Case number        HEX-PHY-PEN-001
      Examiner           ...
      Acquired on        1 Dec 2026, 07:19:49 UTC
      ...
      CHECKS AVAILABLE
      Hashes in the image    MD5, SHA-1
      Hexume Imager record   Evidence_....case.json · unchanged since acquisition
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from html import escape
from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QFrame, QGridLayout, QHBoxLayout, QPushButton, QSizePolicy, QVBoxLayout, QWidget

from ..core import verify
from ..core.evidence import scan_ewf_segments
from . import theme
from .widgets import Card, label

MAX_CHIPS = 10           # more segments than this: the first few, "…", the last, and a count


def _short_size(n: int) -> str:
    for unit, d in (("TB", 1000 ** 4), ("GB", 1000 ** 3), ("MB", 1000 ** 2), ("KB", 1000)):
        if n >= d:
            return f"{n / d:.1f} {unit}"
    return f"{n} bytes"


def _split_size(n: int) -> tuple[str, str]:
    """"16.0 GB (14.9 GiB)" -> ("16.0 GB", "(14.9 GiB)")."""
    text = verify.size_text(n)
    head, _, tail = text.partition(" (")
    return head, f"({tail}" if tail else ""


def fmt_time(value: str) -> str:
    """'2026-12-01 07:19:49 UTC' / '2026-12-01T07:19:49Z' -> '1 Dec 2026, 07:19:49 UTC'. Other text unchanged."""
    v = (value or "").strip()
    if not v:
        return ""
    utc = v.endswith(("UTC", "Z")) or "+00:00" in v
    core = v.replace(" UTC", "").replace("Z", "").replace("+00:00", "").replace("T", " ")
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M"):
        try:
            dt = datetime.strptime(core, fmt)
        except ValueError:
            continue
        return f"{dt.day} {dt:%b %Y, %H:%M:%S}" + (" UTC" if utc else " (time zone not recorded)")
    return v


def _duration(seconds) -> str:
    try:
        s = int(float(seconds))
    except (TypeError, ValueError):
        return ""
    if s < 60:
        return f"{s} s"
    if s < 3600:
        return f"{s // 60} min {s % 60:02d} s"
    return f"{s // 3600} h {(s % 3600) // 60:02d} min"


FORMAT_NAMES = {"ewf": "E01", "zip": "Collection", "folder": "Folder"}
VM_NAMES = {".vmdk": "VMDK", ".vhd": "VHD", ".vhdx": "VHDX", ".vdi": "VDI", ".qcow2": "QCOW2"}


class EvidenceCard(Card):
    changeRequested = Signal()
    useInstead = Signal(str)             # the original .zip of an unzipped collection


    def __init__(self, parent=None):
        super().__init__(spacing=14, margins=(22, 18, 22, 20), parent=parent)
        self._last: tuple = ()

        # header: mark + name, folder, Change…
        head = QHBoxLayout()
        head.setSpacing(10)
        self.mark = label("")
        self.mark.setTextFormat(Qt.RichText)
        self.mark.setObjectName("evidenceName")
        self.name = label("", "evidenceName", selectable=True)
        self.change_btn = QPushButton("Change…")
        self.change_btn.setObjectName("link")
        self.change_btn.clicked.connect(self.changeRequested)
        head.addWidget(self.mark, 0, Qt.AlignTop)
        names = QVBoxLayout()
        names.setSpacing(2)
        names.addWidget(self.name)
        self.folder = label("", "tertiary", selectable=True)
        names.addWidget(self.folder)
        head.addLayout(names, 1)
        head.addWidget(self.change_btn, 0, Qt.AlignTop)
        self.add(head)

        # a note above the figures: "Using the whole collection folder", "The original .zip is next to it"
        self.notice = QFrame()
        self.notice.setObjectName("banner")
        nl = QHBoxLayout(self.notice)
        nl.setContentsMargins(14, 10, 14, 10)
        nl.setSpacing(12)
        self.notice_text = label("", "bannerBody", wrap=True)
        self.notice_text.setTextFormat(Qt.RichText)
        self.notice_btn = QPushButton("Use the .zip instead")
        self.notice_btn.setObjectName("primary")
        self.notice_btn.clicked.connect(lambda: self.useInstead.emit(self._instead))
        nl.addWidget(self.notice_text, 1)
        nl.addWidget(self.notice_btn, 0, Qt.AlignVCenter)
        self.notice.setVisible(False)
        self._instead = ""
        self.add(self.notice)

        # big figures
        self.stats_box = QWidget()
        self.stats = QHBoxLayout(self.stats_box)
        self.stats.setContentsMargins(0, 4, 0, 0)
        self.stats.setSpacing(64)
        self.add(self.stats_box)

        # segment chips
        self.chips_box = QWidget()
        self.chips = QHBoxLayout(self.chips_box)
        self.chips.setContentsMargins(0, 0, 0, 0)
        self.chips.setSpacing(6)
        self.add(self.chips_box)

        # label / value rows
        self.grid_box = QWidget()
        self.grid = QGridLayout(self.grid_box)
        self.grid.setContentsMargins(0, 4, 0, 0)
        self.grid.setHorizontalSpacing(24)
        self.grid.setVerticalSpacing(7)
        self.grid.setColumnMinimumWidth(0, 170)
        self.grid.setColumnStretch(1, 1)
        self.add(self.grid_box)

        self.message = label("", wrap=True)
        self.message.setTextFormat(Qt.RichText)
        self.add(self.message)

    # -- states -------------------------------------------------------------------------
    def show_loading(self, path: Path):
        self._last = ("loading", path)
        self._header(path, "")
        self._clear_all()
        self._msg(f"<span style='color:{theme.SECONDARY}'>Looking at the evidence…</span>")

    def show_error(self, path: Path, error: str):
        self._last = ("error", path, error)
        self._header(path, "bad")
        self._clear_all()
        if path.suffix.lower()[:2] in (".e", ".l", ".s") and path.suffix[2:].isdigit():
            self._segment_chips(path, None)          # which segments are there, which are missing
        self._msg(f"<span style='color:{theme.DANGER_TEXT}'>{escape(error)}</span>")

    def show_inspection(self, path: Path, ins: verify.Inspection, note: str = ""):
        """note: why this evidence is shown (e.g. the collection folder was used instead of its C folder)."""
        self._last = ("ok", path, ins, note)
        self._header(path, "bad" if ins.problems else "ok")
        self._clear_all()
        record = self._read_record(ins.record)
        self._instead = ins.original_zip
        if ins.original_zip:
            self._notice((note + "<br><br>" if note else "")
                         + f"<b>The original {escape(Path(ins.original_zip).name)} is next to this folder.</b> "
                         "Use it instead: it is checked against the hashes recorded when it was collected, and "
                         "Hexume reads it as it is, with no need to unzip it.", button=True)
        elif note:
            self._notice(note)

        # big figures
        kind = ins.kind
        if kind == "ewf":
            head, sub = _split_size(ins.size)
            self._stat(head, sub, "Media size")
            n = len(ins.files)
            self._stat(f"{n}", "", "Segment" if n == 1 else "Segments", note="All present" if n > 1 else "")
            self._stat("E01", "", "Format", note=self._compression(record))
        elif kind in ("zip", "folder"):
            head, sub = _split_size(ins.content_size or ins.size)
            self._stat(head, sub, "Total size" if kind == "folder" else "Collected data")
            if ins.manifest_entries:
                self._stat(f"{ins.manifest_entries:,}", "", "Files in the manifest")
            self._stat(FORMAT_NAMES[kind], "", "Format",
                       note="Hexume Imager" if (ins.manifest_entries or record) else "")
        else:
            head, sub = _split_size(ins.size)
            self._stat(head, sub, "Image size")
            if len(ins.files) > 1:
                self._stat(f"{len(ins.files)}", "", "Parts", note="All present")
            self._stat(VM_NAMES.get(path.suffix.lower(), "Raw" if kind == "raw" else "File"), "", "Format")
        self.stats.addStretch()

        if kind == "ewf" or len(ins.files) > 1:
            self._segment_chips(path, ins.files)

        # what was recorded when the evidence was acquired
        rows = self._acquisition_rows(ins, record)
        if rows:
            src = ("in the image and the Hexume Imager record" if ins.notes and record else
                   "in the image" if ins.notes else "in the Hexume Imager record")
            self._group("Recorded at acquisition", src)
            for k, v in rows:
                self._row(k, v)

        # what it can be checked against
        self._group("Integrity checks available", "")
        stored = sorted({verify.LABEL[r.algo] for r in ins.references if r.source == verify.STORED},
                        key=lambda a: verify.ALGOS.index(a.lower().replace("-", "")))
        if stored:
            self._row("Hashes stored in the image", ", ".join(stored))
        if ins.record:
            state = {True: f"<span style='color:{theme.SUCCESS_TEXT}'>✓ unchanged since acquisition</span>",
                     False: f"<span style='color:{theme.DANGER_TEXT}'>✕ changed since acquisition</span>"}.get(
                ins.record_intact, f"<span style='color:{theme.SECONDARY}'>no .sha256 file to check it</span>")
            self._row("Hexume Imager record", f"{escape(Path(ins.record).name)} &nbsp;·&nbsp; {state}", rich=True)
        if ins.manifest_entries:
            self._row("Collection manifest", f"{ins.manifest_entries:,} files with their hashes"
                      + (". Each file is checked against it; the manifest file itself is not covered by a "
                         "recorded hash (the .zip is)" if kind == "folder" else ""))
        if not ins.verifiable and kind != "folder":
            self._row("Reference hash", "None found. Verifying records a baseline, so any later change is detected.")
        elif kind == "folder" and not ins.manifest_entries:
            self._row("Reference hash", "None: a folder has no single hash. Files are hashed when processed.")

        if ins.problems:
            self._msg("<br>".join(f"<span style='color:{theme.DANGER_TEXT}'>{escape(p)}</span>" for p in ins.problems))

    def refresh(self):
        """Re-render after a light / dark switch."""
        if not self._last:
            return
        state, path, *rest = self._last
        if state == "loading":
            self.show_loading(path)
        elif state == "error":
            self.show_error(path, rest[0])
        else:
            self.show_inspection(path, rest[0], rest[1] if len(rest) > 1 else "")

    # -- pieces ---------------------------------------------------------------------------
    def _header(self, path: Path, tone: str):
        mark = {"ok": f"<span style='color:{theme.SUCCESS_TEXT}'>✓</span>",
                "bad": f"<span style='color:{theme.DANGER_TEXT}'>✕</span>"}.get(tone, "")
        self.mark.setText(mark)
        self.mark.setVisible(bool(mark))
        self.name.setText(path.name)
        self.folder.setText(str(path.parent if path.is_file() or path.suffix else path))
        self.folder.setToolTip(str(path))

    @staticmethod
    def _wipe(layout):
        while layout.count():
            item = layout.takeAt(0)
            w = item.widget()
            if w:
                w.hide()
                w.deleteLater()

    def _clear_all(self):
        for lay in (self.stats, self.chips, self.grid):
            self._wipe(lay)
        self._row_n = 0
        self.stats_box.setVisible(False)
        self.chips_box.setVisible(False)
        self.grid_box.setVisible(False)
        self.message.setVisible(False)
        self.notice.setVisible(False)

    def _notice(self, html: str, button: bool = False):
        self.notice_text.setText(html)
        self.notice_btn.setVisible(button)
        self.notice.setVisible(True)

    def _msg(self, html: str):
        self.message.setText(html)
        self.message.setVisible(True)

    def _stat(self, value: str, sub: str, caption: str, note: str = ""):
        box = QWidget()
        v = QVBoxLayout(box)
        v.setContentsMargins(0, 0, 0, 0)
        v.setSpacing(0)
        top = QHBoxLayout()
        top.setSpacing(6)
        top.addWidget(label(value, "statValue"), 0, Qt.AlignBottom)
        if sub:
            s = label(sub, "statSub")
            top.addWidget(s, 0, Qt.AlignBottom)
            s.setContentsMargins(0, 0, 0, 4)
        v.addLayout(top)
        cap = caption + (f" · {note}" if note else "")
        v.addWidget(label(cap, "statLabel"))
        box.setSizePolicy(QSizePolicy.Maximum, QSizePolicy.Preferred)
        self.stats.addWidget(box)
        self.stats_box.setVisible(True)

    def _segment_chips(self, path: Path, files: list[str] | None):
        """One chip per segment with its size; a missing segment in red. files=None: scan the folder."""
        try:
            found = {i + 1: Path(f) for i, f in enumerate(files)} if files is not None else scan_ewf_segments(path)
        except Exception:
            found = {}
        if not found:
            return
        last = max(found)
        numbers = list(range(1, last + 1))
        if len(numbers) > MAX_CHIPS:
            missing = [n for n in numbers if n not in found]
            shown = numbers[:MAX_CHIPS - 2] + [None] + [numbers[-1]]
            shown += [n for n in missing if n not in shown][:4]
        else:
            shown = numbers
        for n in shown:
            if n is None:
                hidden = len(numbers) - (MAX_CHIPS - 1)
                chip = label(f"… {hidden} more", "segChip")
                chip.setToolTip("\n".join(f"{found[k].name}  {_short_size(found[k].stat().st_size)}"
                                          for k in numbers[MAX_CHIPS - 2:-1] if k in found))
            elif n in found:
                p = found[n]
                try:
                    size = _short_size(p.stat().st_size)
                except OSError:
                    size = "?"
                chip = label(f"{p.suffix.lstrip('.')} · {size}", "segChip")
                chip.setToolTip(str(p))
            else:
                ext = path.suffix[:2].lstrip(".") + f"{n:02d}" if n < 100 else f"segment {n}"
                chip = label(f"{ext} · missing", "segChip")
                chip.setProperty("bad", True)
            self.chips.addWidget(chip)
        self.chips.addStretch()
        self.chips_box.setVisible(True)

    def _group(self, title: str, source: str):
        r = self._row_n
        g = label(title.upper(), "fieldGroup")
        self.grid.addWidget(g, r, 0, 1, 2)
        if source:
            g.setText(f"{title.upper()}  <span style='font-weight:400; letter-spacing:0'>· {escape(source)}</span>")
            g.setTextFormat(Qt.RichText)
        if r:
            g.setContentsMargins(0, 10, 0, 0)
        self._row_n += 1
        self.grid_box.setVisible(True)

    def _row(self, key: str, value: str, rich: bool = False):
        r = self._row_n
        k = label(key, "fieldLabel")
        k.setAlignment(Qt.AlignLeft | Qt.AlignTop)
        v = label(value if rich else escape(value).replace("\n", "<br>"), wrap=True, selectable=True)
        v.setTextFormat(Qt.RichText)
        v.setTextInteractionFlags(Qt.TextSelectableByMouse | Qt.LinksAccessibleByMouse)
        self.grid.addWidget(k, r, 0)
        self.grid.addWidget(v, r, 1)
        self._row_n += 1

    # -- content -------------------------------------------------------------------------
    @staticmethod
    def _read_record(path: str) -> dict:
        if not path:
            return {}
        try:
            return json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    @staticmethod
    def _compression(record: dict) -> str:
        c = str((record.get("image") or {}).get("compression") or "").strip()
        return f"{c} compression" if c and c.lower() not in ("none", "0") else ""

    @staticmethod
    def _acquisition_rows(ins: verify.Inspection, record: dict) -> list[tuple[str, str]]:
        n = ins.notes or {}
        case = record.get("case") or {}
        acq = record.get("acquisition") or {}
        tool = record.get("tool") or {}
        src = record.get("source") or {}
        rows: list[tuple[str, str]] = []

        def add(k, *vals):
            v = next((str(x).strip() for x in vals if x and str(x).strip()), "")
            if v:
                rows.append((k, v))

        add("Case number", n.get("case_number"), case.get("caseNumber"))
        add("Evidence number", n.get("evidence_number"), case.get("evidenceNumber"))
        add("Examiner", n.get("examiner"), case.get("investigator"))
        add("Entity / person", case.get("entity"))
        add("Description", n.get("description"), case.get("description"))
        started = fmt_time(acq.get("startedUtc") or "") or fmt_time(n.get("acquired") or "")
        took = _duration(acq.get("durationSeconds"))
        add("Acquired on", started + (f"  (took {took})" if started and took else ""))
        if tool.get("name"):
            add("Acquisition tool", f"{tool.get('name')} {tool.get('version') or ''}".strip()
                + (f" on {tool['os']}" if tool.get("os") else ""))
        else:
            sw = " ".join(x for x in (n.get("software"), f"on {n['os']}" if n.get("os") else "") if x)
            add("Acquisition tool", sw)
        disk = " · ".join(x for x in (src.get("vendor"), src.get("model") or n.get("model"),
                                      f"serial {src.get('serial') or n.get('serial')}"
                                      if (src.get("serial") or n.get("serial")) else "") if x)
        add("Source disk", disk)
        primary = (case.get("primaryCopyStorage") or {})
        if primary.get("serial") or primary.get("model"):
            add("Primary copy stored on", " · ".join(x for x in (primary.get("model"),
                                                                f"serial {primary['serial']}" if primary.get("serial") else "") if x))
        errs = acq.get("readErrors")
        if isinstance(errs, list):
            add("Read errors", "None" if not errs else f"{len(errs)} area(s) could not be read; "
                f"{acq.get('badSectors') or 'some'} sectors filled with zeros")
        add("Notes", n.get("notes"), case.get("notes"))
        return rows
