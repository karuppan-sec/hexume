"""Case overview: case details, evidence information, summary numbers."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QGridLayout, QHBoxLayout, QLabel, QScrollArea, QVBoxLayout, QWidget

from .widgets import Card, PageHeader, StatTile, label


def _fmt_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1000 or unit == "TB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{n} B"
        n /= 1000
    return str(n)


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


class OverviewPage(QWidget):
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

        tiles = QHBoxLayout()
        tiles.setSpacing(14)
        self.t_tables = StatTile("Artifact tables")
        self.t_rows = StatTile("Records")
        self.t_files = StatTile("Files extracted")
        self.t_hits = StatTile("YARA matches")
        for t in (self.t_tables, self.t_rows, self.t_files, self.t_hits):
            tiles.addWidget(t)
        lay.addLayout(tiles)

        row = QHBoxLayout()
        row.setSpacing(14)
        self.case_card = Card("Case")
        self.case_grid = KeyValueGrid()
        self.case_card.add(self.case_grid)
        self.ev_card = Card("Evidence")
        self.ev_grid = KeyValueGrid()
        self.ev_card.add(self.ev_grid)
        self.case_card.lay.addStretch()      # keep content at the top of equal-height cards
        self.ev_card.lay.addStretch()
        row.addWidget(self.case_card, 1)
        row.addWidget(self.ev_card, 1)
        lay.addLayout(row)
        lay.addStretch()

        scroll.setWidget(inner)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(scroll)
        state.caseChanged.connect(self.refresh)
        state.dataChanged.connect(self.refresh)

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
            ev = [("Evidence", e.path), ("Type", "Forensic image" if e.kind == "image" else "Folder"),
                  ("Operating system", " ".join(x for x in (e.os, e.os_version) if x)), ("Host name", e.hostname),
                  ("Drives", ", ".join(e.drives)),
                  ("Volumes", "\n".join(f"{v['name'] or 'volume'}  {_fmt_bytes(v['size'])}  {v['fs']}" for v in e.volumes)),
                  ("User profiles", ", ".join(u for u, _ in src.users()))]
        if i.image_md5:
            ev.append(("Acquisition MD5", i.image_md5))
        if i.image_sha1:
            ev.append(("Acquisition SHA-1", i.image_sha1))
        if src and src.info.warnings:
            ev.append(("Warnings", "\n".join(src.info.warnings[:5])))
        self.ev_grid.set_rows(ev)

        tables = case.artifact_tables()
        self.t_tables.set(len(tables))
        self.t_rows.set(sum(t["row_count"] or 0 for t in tables))
        self.t_files.set(case.execute("SELECT COUNT(*) FROM extracted_files").fetchone()[0])
        self.t_hits.set(case.execute("SELECT COUNT(*) FROM yara_hits").fetchone()[0])
