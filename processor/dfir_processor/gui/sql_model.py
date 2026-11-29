"""Lazy table model over a case.db table: pages rows in on demand, filters and
sorts in SQL, so million-row EvtxECmd / $MFT tables stay responsive."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt


def q(ident: str) -> str:
    return '"' + ident.replace('"', '""') + '"'


class SqliteTableModel(QAbstractTableModel):
    PAGE = 500

    def __init__(self, db_path: Path, parent=None):
        super().__init__(parent)
        self.conn = sqlite3.connect(f"file:{Path(db_path).as_posix()}?mode=ro", uri=True, check_same_thread=False)
        self.table = ""
        self.columns: list[str] = []
        self.filter_text = ""
        self.sort_col = -1
        self.sort_desc = False
        self.total = 0
        self._pages: dict[int, list[tuple]] = {}

    def set_table(self, table: str, columns: list[str]) -> None:
        self.beginResetModel()
        self.table, self.columns = table, columns
        self.sort_col, self.sort_desc = -1, False
        self._reload()
        self.endResetModel()

    def set_filter(self, text: str) -> None:
        self.beginResetModel()
        self.filter_text = text.strip()
        self._reload()
        self.endResetModel()

    def clear(self) -> None:
        self.beginResetModel()
        self.table, self.columns, self.total = "", [], 0
        self._pages.clear()
        self.endResetModel()

    # -- SQL ---------------------------------------------------------------
    def _where(self) -> tuple[str, list]:
        if not self.filter_text or not self.columns:
            return "", []
        cond = " OR ".join(f"{q(c)} LIKE ?1" for c in self.columns)
        return f" WHERE ({cond})", [f"%{self.filter_text}%"]

    def _reload(self) -> None:
        self._pages.clear()
        if not self.table:
            self.total = 0
            return
        where, params = self._where()
        self.total = self.conn.execute(f"SELECT COUNT(*) FROM {q(self.table)}{where}", params).fetchone()[0]

    def select_sql(self) -> tuple[str, list]:
        where, params = self._where()
        cols = ", ".join(q(c) for c in self.columns)
        order = ""
        if 0 <= self.sort_col < len(self.columns):
            order = f" ORDER BY {q(self.columns[self.sort_col])} {'DESC' if self.sort_desc else 'ASC'}"
        else:
            order = " ORDER BY rowid"
        return f"SELECT {cols} FROM {q(self.table)}{where}{order}", params

    def _page(self, n: int) -> list[tuple]:
        if n not in self._pages:
            sql, params = self.select_sql()
            self._pages[n] = self.conn.execute(f"{sql} LIMIT {self.PAGE} OFFSET {n * self.PAGE}", params).fetchall()
            if len(self._pages) > 40:                         # bounded cache
                self._pages.pop(next(iter(self._pages)))
        return self._pages[n]

    def row_values(self, row: int) -> tuple:
        page = self._page(row // self.PAGE)
        i = row % self.PAGE
        return page[i] if i < len(page) else ()

    # -- Qt model ----------------------------------------------------------
    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else self.total

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.columns)

    def data(self, index, role=Qt.DisplayRole):
        if not index.isValid():
            return None
        if role in (Qt.DisplayRole, Qt.ToolTipRole):
            vals = self.row_values(index.row())
            v = vals[index.column()] if index.column() < len(vals) else None
            if v is None:
                return ""
            s = str(v)
            return s if role == Qt.ToolTipRole or len(s) < 300 else s[:300] + "…"
        return None

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if role == Qt.DisplayRole and orientation == Qt.Horizontal and section < len(self.columns):
            return self.columns[section]
        return None

    def sort(self, column, order=Qt.AscendingOrder):
        self.beginResetModel()
        self.sort_col, self.sort_desc = column, order == Qt.DescendingOrder
        self._pages.clear()
        self.endResetModel()
