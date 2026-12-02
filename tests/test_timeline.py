"""Step 3: the timeline list (numbered reads from the time index), the activity map's sums, time parsing, row
summaries and the table model's background ordering.

    python -m unittest tests.test_timeline
"""

import random
import sys
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

from dfir_processor.core import timeindex
from dfir_processor.core.importer import import_csv

sys.path.insert(0, str(Path(__file__).parent))
from test_foundation import make_case, write_csv  # noqa: E402

US = 1_000_000
BASE = int(datetime(2024, 3, 1, tzinfo=timezone.utc).timestamp())


def text(sec: int, frac: int = 0) -> str:
    return datetime.fromtimestamp(sec, timezone.utc).strftime("%Y-%m-%d %H:%M:%S") + (f".{frac:07d}" if frac else "")


class TimelineCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.case = make_case(Path(cls.tmp.name) / "case")
        rnd = random.Random(7)
        rows = []
        for i in range(3000):
            # clustered times (many share a 15-minute slot, some share the exact second) over four days
            sec = BASE + rnd.choice((0, 3600, 7200, 86400, 2 * 86400 + 900)) + rnd.randrange(0, 1800)
            rows.append([text(sec, rnd.randrange(0, 10_000_000)), text(sec + rnd.randrange(0, 5000)),
                         f"C:\\Users\\a\\file{i}.txt", "a"])
        write_csv(cls.case.ez_output / "lnk" / "20240101000000_LECmd_Output.csv",
                  ["SourceCreated", "TargetModified", "LocalPath", "Arguments"], rows)
        for p in (cls.case.ez_output / "lnk").glob("*.csv"):
            import_csv(cls.case, "lnk", p)
        cls.stats = timeindex.build(cls.case.root)
        cls.idx = timeindex.TimeIndex(cls.case.root)
        conn = cls.idx.conn
        cls.all = conn.execute("SELECT ts, src, rid FROM timeline ORDER BY ts, src, rid").fetchall()

    @classmethod
    def tearDownClass(cls):
        cls.idx.close()
        cls.case.close()
        cls.tmp.cleanup()

    def expected(self, start, end, srcs):
        return [r for r in self.all if (start is None or r[0] >= start) and (end is None or r[0] <= end)
                and (srcs is None or r[1] in srcs)]

    def check(self, start, end, srcs):
        view = self.idx.view(start, end, srcs)
        want = self.expected(start, end, set(srcs) if srcs is not None else None)
        self.assertEqual(view.total, len(want), (start, end, srcs))
        got = []
        for first in range(0, view.total, 97):              # pages that start anywhere, not on slot edges
            got += view.rows(first, 97)
        self.assertEqual(got, want)
        rnd = random.Random(1)
        for _ in range(25):                                   # random single rows
            if want:
                n = rnd.randrange(len(want))
                self.assertEqual(view.rows(n, 1), [want[n]])
        for probe in [want[i][0] for i in range(0, len(want), 211)] + ([want[-1][0] + 1] if want else []):
            self.assertEqual(view.position(probe), sum(1 for r in want if r[0] < probe))
        return view

    def test_whole_index_reads_like_a_sorted_list(self):
        self.assertGreater(len(self.all), 5000)
        self.check(None, None, None)

    def test_ranges_inside_slots_and_chosen_sources(self):
        srcs = [s["id"] for s in self.idx.sources()]
        lnk = [s["id"] for s in self.idx.sources() if s["table_name"].startswith("lnk")]
        self.assertTrue(lnk)
        mid = BASE * US + 3600 * US + 7 * 60 * US + 123            # not on a 15-minute edge
        self.check(mid, None, None)
        self.check(None, mid, None)
        self.check(mid, mid + 86400 * US + 1_234_567, lnk)
        self.check(mid, mid + 60 * US, srcs[:1])                   # start and end in the same slot
        self.check(BASE * US, BASE * US + 3 * 86400 * US, srcs)
        self.assertEqual(self.idx.view(None, None, []).total, 0)
        self.assertEqual(self.idx.view(mid, mid - 1, None).total, 0)

    def test_latest_ignores_the_future(self):
        newest = max(r[0] for r in self.all)
        self.assertEqual(self.idx.latest(), newest)
        self.assertLess(self.idx.latest(BASE * US + 3600 * US), BASE * US + 3600 * US + 1)

    def test_activity_map_sums(self):
        from zoneinfo import ZoneInfo

        from dfir_processor.gui.activity_map import aggregate, day_start_us
        buckets = self.idx.buckets(None)
        days, week = aggregate(buckets, None, None)
        self.assertEqual(sum(days.values()), len(self.all))
        self.assertEqual(sum(map(sum, week)), len(self.all))
        # 1 March 2024 was a Friday: every time on the first day lands on Fridays in UTC
        first_day = BASE // 86400
        on_first = sum(1 for r in self.all if r[0] // (86400 * US) == first_day)
        self.assertEqual(days[first_day], on_first)
        self.assertEqual(sum(week[4]) >= on_first, True)
        # a range keeps the week grid to its slots, the day sums stay whole
        _d, week2 = aggregate(buckets, None, (BASE * US, BASE * US + 86400 * US - 1))
        self.assertEqual(sum(map(sum, week2)), on_first)
        # a time zone moves times across midnight; nothing is lost
        tz = ZoneInfo("America/New_York")
        days_ny, week_ny = aggregate(buckets, tz, None)
        self.assertEqual(sum(days_ny.values()), len(self.all))
        self.assertEqual(day_start_us(first_day, tz), (BASE + 5 * 3600) * US)   # EST is UTC-5 in March


class Parsing(unittest.TestCase):
    def test_parse_us(self):
        self.assertEqual(timeindex.parse_us("2024-03-01 10:00:00.1234567"), (BASE + 36000) * US + 123456)
        self.assertEqual(timeindex.parse_us("2024-03-01T10:00:00"), (BASE + 36000) * US)
        for bad in ("", None, "1601-01-01 00:00:00", "not a time", "2024-13-01 00:00:00", "2024-02-31 00:00:00"):
            self.assertIsNone(timeindex.parse_us(bad), bad)

    def test_parse_matches_sql(self):
        import sqlite3
        conn = sqlite3.connect(":memory:")
        for v in ("2024-03-01 10:00:00.1234567", "2024-03-01 10:00:00", "2031-12-31 23:59:59.9",
                  "1989-12-31 23:59:59"):
            sql = conn.execute(f"SELECT {timeindex.ts_expr('x')} FROM (SELECT ? AS x)", (v,)).fetchone()[0]
            py = timeindex.parse_us(v)
            self.assertEqual(py, sql if sql is not None and timeindex.MIN_US <= sql <= timeindex.MAX_US else None, v)

    def test_summary(self):
        s = timeindex.summary("EvtxECmd", ["EventId", "MapDescription", "UserName", "Channel"],
                              ("4624", "Successful logon", "alice", "Security"))
        self.assertEqual(s, "Event 4624 · Successful logon · alice")
        s = timeindex.summary("MFTECmd", ["ParentPath", "FileName", "FileSize"], (".\\Users\\a", "x.txt", "12"))
        self.assertEqual(s, ".\\Users\\a\\x.txt · 12 bytes")
        s = timeindex.summary("PECmd", ["RunTime", "ExecutableName"], ("2024-03-01 10:00:00", "CMD.EXE"))
        self.assertEqual(s, "CMD.EXE")
        # unknown tool: first columns that are not times or artifact file names
        s = timeindex.summary("Other", ["SourceFile", "Created", "What", "Where"],
                              ("C:\\x.db", "2024-03-01 10:00:00", "thing", "place"))
        self.assertEqual(s, "thing · place")


class BackgroundModel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from PySide6.QtCore import QCoreApplication
        cls.app = QCoreApplication.instance() or QCoreApplication([])

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.case = make_case(Path(self.tmp.name) / "case")
        rows = [[text(BASE + i), f"C:\\p\\{i % 50}.exe"] for i in range(20000)]
        write_csv(self.case.ez_output / "prefetch2" / "20240101000000_PECmd_Output_Timeline.csv",
                  ["RunTime", "ExecutableName"], rows)
        self.table, _n = import_csv(self.case, "prefetch",
                                    next((self.case.ez_output / "prefetch2").glob("*.csv")))
        timeindex.build(self.case.root)

    def tearDown(self):
        self.model.close()
        self.case.close()
        self.tmp.cleanup()

    def wait(self, cond, limit=20):
        t = time.time()
        while not cond():
            self.app.processEvents()
            time.sleep(0.005)
            self.assertLess(time.time() - t, limit, "timed out")

    def test_search_sort_and_time_range_in_background(self):
        from PySide6.QtCore import Qt

        from dfir_processor.gui.sql_model import SqliteTableModel
        self.model = m = SqliteTableModel(self.case.db_path)
        m.run_async = True
        events = []
        m.loadingChanged.connect(lambda on: events.append(("loading", on)))
        m.ready.connect(lambda: events.append(("ready", m.total)))
        m.set_table(self.table, ["RunTime", "ExecutableName"])
        self.assertTrue(m.direct)
        self.assertEqual(events[-1], ("ready", 20000))           # plain view: ready at once, no thread
        m.set_filter("\\7.exe")
        self.assertTrue(m.loading)
        self.assertEqual(m.rowCount(), 0)                          # empty while it runs: the window never waits
        self.wait(lambda: not m.loading)
        self.assertEqual(m.total, 400)
        self.assertEqual(events[-1], ("ready", 400))
        m.sort(0, Qt.DescendingOrder)
        self.wait(lambda: not m.loading)
        self.assertEqual(m.row_values(0)[0], text(BASE + 19957))
        m.set_filter("")
        m.set_time_range((BASE * US, (BASE + 99) * US + 999_999))
        self.wait(lambda: not m.loading)
        self.assertEqual(m.total, 100)
        self.assertTrue(m.time_applies)
        row = m.row_of(1)
        self.assertEqual(m.rowid_at(row), 1)

    def test_a_new_change_replaces_a_running_one_and_stop_works(self):
        from dfir_processor.gui.sql_model import SqliteTableModel
        self.model = m = SqliteTableModel(self.case.db_path)
        m.run_async = True
        m.set_table(self.table, ["RunTime", "ExecutableName"])
        m.set_filter("1")
        m.set_filter("\\3.exe")                                    # replaces the first search
        self.wait(lambda: not m.loading)
        self.assertEqual(m.total, 400)
        m.set_filter("exe")
        m.cancel()
        self.assertFalse(m.loading)
        self.assertEqual(m.total, 0)
        for _ in range(20):                                        # a late result of the stopped search is ignored
            self.app.processEvents()
            time.sleep(0.005)
        self.assertEqual(m.total, 0)


if __name__ == "__main__":
    unittest.main()
