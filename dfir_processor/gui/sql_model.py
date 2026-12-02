"""Lazy table model over a case.db table: pages rows in on demand, filters and sorts in SQL, so tables with
millions of rows (event logs, $MFT, USN journal) stay responsive.

Any row can be reached in constant time, wherever the scrollbar is dragged:
* plain view (no search, no sort): row n is rowid n + 1, because imported tables are numbered 1..N without gaps;
* searched, sorted or filtered view: the matching row numbers are put in order once, into a numbered temporary
  list on this connection, and each page is read through it. Sorting costs one sort, not one per page, and
  ``OFFSET`` (which reads and throws away every row before the page) is never used.

With ``run_async`` on (the Artifacts page), that one-off ordering runs in a background thread: the table shows
as empty with ``loading`` set, ``loadingChanged`` fires, and ``ready`` fires when the rows are there. A new
search, sort or table interrupts a running one. The window never waits on a big table.
"""

from __future__ import annotations

import sqlite3
import threading
from pathlib import Path

from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt, Signal


def q(ident: str) -> str:
    return '"' + ident.replace('"', '""') + '"'


class SqliteTableModel(QAbstractTableModel):
    PAGE = 500
    MAX_PAGES = 40                       # page cache: 20,000 rows at most

    loadingChanged = Signal(bool)        # run_async: a search / sort / time range started or finished
    ready = Signal()                     # the current view's rows are known (after every reload)
    failed = Signal(str)                 # run_async: the view could not be built (not when interrupted)
    _built = Signal(int, int, str)       # from the worker thread: generation, total, error

    def __init__(self, db_path: Path, parent=None):
        super().__init__(parent)
        self.run_async = False
        self.loading = False
        self._gen = 0
        self._job: threading.Thread | None = None
        self._built.connect(self._job_done)
        self.db_path = Path(db_path)
        self.conn = sqlite3.connect(f"file:{self.db_path.as_posix()}?mode=ro", uri=True, check_same_thread=False)
        self.conn.execute("PRAGMA temp_store = FILE")
        self._abort = threading.Event()
        # checked every few thousand SQLite steps: stops a background ordering even between its statements
        self.conn.set_progress_handler(lambda: 1 if self._abort.is_set() else 0, 20000)
        self.table = ""
        self.columns: list[str] = []
        self.filter_text = ""
        self.base_filter: tuple[str, str] | None = None     # (column, value): one view, e.g. one event log
        self.time_range: tuple[int | None, int | None] | None = None   # microseconds UTC, from the time index
        self.time_applies = False        # the current table has times in the index (else the range is ignored)
        self.sort_col = -1
        self.sort_desc = False
        self.total = 0
        self.direct = False              # plain view: row n is rowid n + 1
        self._rows_hint: int | None = None
        self._pages: dict[int, list[tuple]] = {}
        self._tl = False                 # time index attached as "tl"

    # -- configuration ------------------------------------------------------------------
    def set_table(self, table: str, columns: list[str], base_filter: tuple[str, str] | None = None,
                  rows: int | None = None) -> None:
        """rows: the table's row count when known (artifact_tables.row_count) - saves counting a big table."""
        self.beginResetModel()
        self.table, self.columns = table, columns
        self.base_filter = base_filter if base_filter and base_filter[0] in columns else None
        self._rows_hint = rows
        self.filter_text = ""
        self.sort_col, self.sort_desc = -1, False
        self._reload()
        self.endResetModel()

    def set_filter(self, text: str) -> None:
        self.beginResetModel()
        self.filter_text = text.strip()
        self._reload()
        self.endResetModel()

    def set_time_range(self, rng: tuple[int | None, int | None] | None, reload: bool = True) -> bool:
        """Show only rows with a time inside rng (start, end in microseconds UTC; None = open end).
        False when the time index is not available (the range is then not applied).
        reload=False: only remember it, for the next set_table()."""
        ok = rng is None or self._attach_timeline()
        new = rng if ok and rng and (rng[0] is not None or rng[1] is not None) else None
        if reload and new != self.time_range:
            self.beginResetModel()
            self.time_range = new
            self._reload()
            self.endResetModel()
        self.time_range = new
        return ok

    def refresh(self) -> None:
        """Build the current view again (e.g. the time index was rebuilt)."""
        if self.table:
            self.beginResetModel()
            self._reload()
            self.endResetModel()

    def clear(self) -> None:
        self._stop_job()
        self.beginResetModel()
        self.table, self.columns, self.total = "", [], 0
        self._pages.clear()
        self.endResetModel()

    def close(self) -> None:
        self._stop_job()
        self.conn.close()

    # -- background ordering ---------------------------------------------------------
    def _stop_job(self) -> None:
        """Interrupt a running background ordering and wait for its thread (it ends within milliseconds)."""
        self._gen += 1
        job = self._job
        if job is not None and job.is_alive():
            self._abort.set()
            self.conn.interrupt()
            job.join()
            self._abort.clear()
        self._job = None
        if self.loading:
            self.loading = False
            self.loadingChanged.emit(False)

    def cancel(self) -> None:
        """Stop a running search / sort / time range; the table stays empty until the next change."""
        self._stop_job()

    def _run(self, gen: int, sql: str, params: list) -> None:
        try:
            self.conn.execute("CREATE TEMP TABLE _view (n INTEGER PRIMARY KEY, r INTEGER NOT NULL)")
            self.conn.execute(sql, params)
            total = self.conn.execute("SELECT COALESCE(MAX(n), 0) FROM temp._view").fetchone()[0]
            self._built.emit(gen, total, "")
        except sqlite3.Error as e:
            self._built.emit(gen, -1, "" if "interrupt" in str(e).lower() else str(e))

    def _job_done(self, gen: int, total: int, error: str) -> None:
        if gen != self._gen:                     # a newer reload replaced this one
            return
        self._job = None
        self.beginResetModel()
        self.total = max(total, 0)
        self._pages.clear()
        self.endResetModel()
        self.loading = False
        self.loadingChanged.emit(False)
        if error:
            self.failed.emit(error)
        self.ready.emit()

    def _attach_timeline(self) -> bool:
        if self._tl:
            return True
        p = self.db_path.parent / "index" / "timeline.db"
        if not p.exists():
            return False
        try:
            self.conn.execute("ATTACH DATABASE ? AS tl", (f"file:{p.as_posix()}?mode=ro",))
            self.conn.execute("SELECT 1 FROM tl.timeline LIMIT 1").fetchall()
        except sqlite3.Error:
            return False
        self._tl = True
        return True

    def open_reader(self) -> sqlite3.Connection:
        """A new read-only connection that can run select_sql() (for exports in a worker thread)."""
        conn = sqlite3.connect(f"file:{self.db_path.as_posix()}?mode=ro", uri=True, check_same_thread=False)
        if self._tl:
            p = self.db_path.parent / "index" / "timeline.db"
            conn.execute("ATTACH DATABASE ? AS tl", (f"file:{p.as_posix()}?mode=ro",))
        return conn

    # -- SQL ---------------------------------------------------------------
    def _src_ids(self) -> list[int]:
        if not self._tl:
            return []
        return [r[0] for r in self.conn.execute("SELECT id FROM tl.timeline_sources WHERE table_name = ?",
                                                (self.table,))]

    def _where(self) -> tuple[str, list]:
        conds, params = [], []
        if self.base_filter:
            col, val = self.base_filter
            if val:
                conds.append(f"{q(col)} = ?")
                params.append(val)
            else:
                conds.append(f"({q(col)} IS NULL OR {q(col)} = '')")
        self.time_applies = False
        if self.time_range and self._tl:
            srcs = self._src_ids()
            if srcs:
                self.time_applies = True
                start, end = self.time_range
                tc = [f"src IN ({','.join(str(int(s)) for s in srcs)})"]
                if start is not None:
                    tc.append("ts >= ?")
                    params.append(int(start))
                if end is not None:
                    tc.append("ts <= ?")
                    params.append(int(end))
                conds.append(f"rowid IN (SELECT rid FROM tl.timeline WHERE {' AND '.join(tc)})")
        if self.filter_text and self.columns:
            n = len(params) + 1
            conds.append("(" + " OR ".join(f"{q(c)} LIKE ?{n}" for c in self.columns) + ")")
            params.append(f"%{self.filter_text}%")
        return (" WHERE " + " AND ".join(conds), params) if conds else ("", [])

    def _order(self) -> str:
        if 0 <= self.sort_col < len(self.columns):
            return f" ORDER BY {q(self.columns[self.sort_col])} {'DESC' if self.sort_desc else 'ASC'}, rowid"
        return " ORDER BY rowid"

    def matches(self, value) -> bool:
        """True when a cell contains the search text (same rule as SQL LIKE: case-insensitive)."""
        return bool(self.filter_text) and value is not None and self.filter_text.lower() in str(value).lower()

    def _reload(self) -> None:
        self._stop_job()
        self._pages.clear()
        self.direct = False
        self.conn.execute("DROP TABLE IF EXISTS temp._view")
        if not self.table:
            self.total = 0
            self.ready.emit()
            return
        where, params = self._where()
        if not where and self.sort_col < 0:
            # two queries: SQLite answers MIN or MAX of rowid from the b-tree edge, but MIN and MAX together scan
            lo = self.conn.execute(f"SELECT MIN(rowid) FROM {q(self.table)}").fetchone()[0]
            hi = self.conn.execute(f"SELECT MAX(rowid) FROM {q(self.table)}").fetchone()[0]
            if lo is None:
                self.total = 0
                self.ready.emit()
                return
            n = self._rows_hint
            if n is None or n != hi:
                n = self.conn.execute(f"SELECT COUNT(*) FROM {q(self.table)}").fetchone()[0]
            if lo == 1 and hi == n:                            # numbered 1..N without gaps
                self.direct, self.total = True, n
                self.ready.emit()
                return
        sql = f"INSERT INTO temp._view(r) SELECT rowid FROM {q(self.table)}{where}{self._order()}"
        if self.run_async:
            self.total = 0
            self.loading = True
            self.loadingChanged.emit(True)
            gen = self._gen
            self._job = threading.Thread(target=self._run, args=(gen, sql, params), daemon=True,
                                         name="table-view")
            self._job.start()
            return
        self.conn.execute("CREATE TEMP TABLE _view (n INTEGER PRIMARY KEY, r INTEGER NOT NULL)")
        self.conn.execute(sql, params)
        self.total = self.conn.execute("SELECT COALESCE(MAX(n), 0) FROM temp._view").fetchone()[0]
        self.ready.emit()

    def select_sql(self) -> tuple[str, list]:
        """The whole current view as one query (column values only), e.g. for CSV export."""
        where, params = self._where()
        cols = ", ".join(q(c) for c in self.columns)
        return f"SELECT {cols} FROM {q(self.table)}{where}{self._order()}", params

    def _page(self, n: int) -> list[tuple]:
        if n not in self._pages:
            a, b = n * self.PAGE, (n + 1) * self.PAGE - 1          # 0-based rows a..b
            cols = ", ".join("t." + q(c) for c in self.columns)
            if self.direct:
                rows = self.conn.execute(f"SELECT t.rowid, {cols} FROM {q(self.table)} t "
                                         "WHERE t.rowid BETWEEN ? AND ? ORDER BY t.rowid", (a + 1, b + 1)).fetchall()
            else:
                rows = self.conn.execute(f"SELECT t.rowid, {cols} FROM temp._view v CROSS JOIN {q(self.table)} t "
                                         "ON t.rowid = v.r WHERE v.n BETWEEN ? AND ? ORDER BY v.n",
                                         (a + 1, b + 1)).fetchall()
            self._pages[n] = rows
            if len(self._pages) > self.MAX_PAGES:                   # bounded cache
                self._pages.pop(next(iter(self._pages)))
        return self._pages[n]

    def _row(self, row: int) -> tuple:
        if row < 0 or row >= self.total:
            return ()
        page = self._page(row // self.PAGE)
        i = row % self.PAGE
        return page[i] if i < len(page) else ()

    def row_values(self, row: int) -> tuple:
        r = self._row(row)
        return r[1:] if r else ()

    def rowid_at(self, row: int) -> int | None:
        """The row's rowid in its table (what tags and "Open source record" point at)."""
        r = self._row(row)
        return int(r[0]) if r else None

    def row_of(self, rowid: int) -> int | None:
        """Where a table row is in the current view, or None when the view does not show it."""
        if self.direct:
            return rowid - 1 if 1 <= rowid <= self.total else None
        if self.loading or not self.total:
            return None
        r = self.conn.execute("SELECT n FROM temp._view WHERE r = ?", (int(rowid),)).fetchone()
        return r[0] - 1 if r else None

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
        self._reload()
        self.endResetModel()
