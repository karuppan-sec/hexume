"""Foundation: versioned case files, the examiner's work in examiner.db, the time index and the table model.

    python -m unittest tests.test_foundation
"""

import csv
import sqlite3
import tempfile
import unittest
from pathlib import Path

from dfir_processor.core import timeindex
from dfir_processor.core.case import SCHEMA_VERSION, Case, CaseInfo
from dfir_processor.core.dbschema import SchemaTooNew, upgrade
from dfir_processor.core.examiner import ExaminerDB, ItemRef
from dfir_processor.core.importer import import_csv

US = 1_000_000


def write_csv(path: Path, header: list[str], rows: list[list[str]]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)
    return path


def make_case(root: Path) -> Case:
    case = Case.create(root, CaseInfo(case_number="T-1", investigator="Tester"))
    write_csv(case.ez_output / "prefetch" / "20240101000000_PECmd_Output_Timeline.csv",
              ["RunTime", "ExecutableName"],
              [["2024-03-01 10:00:00.1234567", "C:\\Windows\\cmd.exe"],
               ["2024-03-01 09:00:00", "C:\\Windows\\notepad.exe"],
               ["1601-01-01 00:00:00", "C:\\placeholder.exe"],          # placeholder: not a time
               ["", "C:\\empty.exe"],
               ["2024-03-02 23:59:59.9999999", "C:\\Tools\\evil.exe"]])
    write_csv(case.ez_output / "recyclebin" / "20240101000000_RBCmd_Output.csv",
              ["SourceName", "FileName", "FileSize", "DeletedOn"],
              [["$IABC", "C:\\Users\\a\\secret.docx", "1234", "2024-03-01 11:30:00"]])
    for module, folder in (("prefetch", "prefetch"), ("recyclebin", "recyclebin")):
        for p in (case.ez_output / folder).glob("*.csv"):
            import_csv(case, module, p)
    return case


class SchemaVersions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_new_database_gets_current_version(self):
        conn = sqlite3.connect(":memory:")
        found = upgrade(conn, "test", "CREATE TABLE IF NOT EXISTS a (x);", 3, {})
        self.assertEqual(found, 0)
        self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 3)

    def test_old_database_is_upgraded_step_by_step(self):
        conn = sqlite3.connect(":memory:", isolation_level=None)
        conn.execute("CREATE TABLE a (x)")                     # made before versions existed = version 1
        upgrade(conn, "test", "CREATE TABLE IF NOT EXISTS a (x); CREATE TABLE IF NOT EXISTS b (y);", 3,
                {2: "ALTER TABLE a ADD COLUMN z;", 3: lambda c: c.execute("CREATE INDEX a_z ON a(z)")})
        self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 3)
        cols = [r[1] for r in conn.execute("PRAGMA table_info(a)")]
        self.assertIn("z", cols)
        names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master")}
        self.assertTrue({"a", "b", "a_z"} <= names)

    def test_newer_database_is_refused(self):
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE a (x)")
        conn.execute("PRAGMA user_version = 9")
        with self.assertRaises(SchemaTooNew):
            upgrade(conn, "case", "", 2, {})

    def test_case_created_and_old_case_upgraded(self):
        case = Case.create(self.root / "c", CaseInfo())
        self.assertEqual(case.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
        # make it look like a case from 0.3.0: no version, no index
        case.execute("DROP INDEX extracted_files_path")
        case.execute("PRAGMA user_version = 0")
        case.close()
        case = Case.open(self.root / "c")
        self.assertEqual(case.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
        self.assertTrue(case.execute("SELECT 1 FROM sqlite_master WHERE name = 'extracted_files_path'").fetchone())
        case.close()

    def test_case_from_newer_version_is_refused(self):
        case = Case.create(self.root / "c", CaseInfo())
        case.execute("PRAGMA user_version = 99")
        case.close()
        with self.assertRaises(SchemaTooNew):
            Case.open(self.root / "c")


class Examiner(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.case = make_case(Path(self.tmp.name) / "case")
        self.table = "prefetch__pecmd_output_timeline"
        self.cols = ["RunTime", "ExecutableName"]

    def tearDown(self):
        self.case.close()
        self.tmp.cleanup()

    def ref(self, rowid: int) -> ItemRef:
        vals = self.case.execute(f'SELECT "RunTime", "ExecutableName" FROM "{self.table}" WHERE rowid = ?',
                                 (rowid,)).fetchone()
        return ItemRef("row", self.table, rowid, self.cols, list(vals), title=vals[1])

    def test_default_tags_tag_note_and_activity(self):
        ex = self.case.examiner
        tags = ex.tags()
        self.assertEqual([t["name"] for t in tags][:2], ["Key evidence", "Of interest"])
        key = tags[0]["id"]
        ids = ex.tag([self.ref(1), self.ref(5)], key, examiner="Tester")
        self.assertEqual(len(ids), 2)
        self.assertEqual(ex.tag([self.ref(1)], key, examiner="Tester"), [ids[0]])      # tagging twice: same item
        self.assertEqual(set(ex.tagged_rows(self.table)), {1, 5})
        ex.set_note(ids[0], "Ran right after the logon", examiner="Tester")
        items = ex.items(key)
        self.assertEqual(items[0]["note"], "Ran right after the logon")
        self.assertEqual(items[0]["snapshot"][1], "C:\\Windows\\cmd.exe")
        actions = [a["action"] for a in ex.activity()]
        self.assertIn("tagged", actions)
        self.assertIn("note added", actions)
        with self.assertRaises(sqlite3.DatabaseError):                 # append-only
            ex.conn.execute("UPDATE activity SET examiner = 'someone else'")
        with self.assertRaises(sqlite3.DatabaseError):
            ex.conn.execute("DELETE FROM activity")

    def test_untag_and_delete_tag_remove_orphans_but_keep_noted_items(self):
        ex = self.case.examiner
        t = ex.add_tag("Lateral movement", "#00AA00", examiner="Tester")
        a, b = ex.tag([self.ref(1), self.ref(2)], t)
        ex.set_note(b, "keep me")
        ex.untag([a], t)
        self.assertEqual([i["id"] for i in ex.items()], [b])       # a had no tag or note left
        ex.delete_tag(t)
        self.assertEqual([i["id"] for i in ex.items()], [b])       # b still has its note
        self.assertEqual(ex.items()[0]["tags"], [])

    def test_relink_after_reprocessing(self):
        ex = self.case.examiner
        key = ex.tags()[0]["id"]
        evil, note = ex.tag([self.ref(5), self.ref(2)], key)
        # reprocess: the same rows in another order, one row gone
        write_csv(self.case.ez_output / "prefetch" / "20240101000000_PECmd_Output_Timeline.csv",
                  ["RunTime", "ExecutableName"],
                  [["2024-03-02 23:59:59.9999999", "C:\\Tools\\evil.exe"],
                   ["2024-03-01 10:00:00.1234567", "C:\\Windows\\cmd.exe"]])
        import_csv(self.case, "prefetch", self.case.ez_output / "prefetch" / "20240101000000_PECmd_Output_Timeline.csv")
        st = ex.relink(self.case.db_path)
        self.assertEqual((st["moved"], st["missing"]), (1, 1))
        items = {i["id"]: i for i in ex.items()}
        self.assertEqual(items[evil]["src_rowid"], 1)
        self.assertEqual(items[note]["missing"], 1)
        self.assertEqual(items[note]["snapshot"][1], "C:\\Windows\\notepad.exe")     # the snapshot stays

    def test_case_notes_and_backup_on_close(self):
        ex = self.case.examiner
        n = ex.add_case_note("Started review of the Security log", examiner="Tester")
        ex.edit_case_note(n, "Started review of the Security and System logs", examiner="Tester")
        self.assertEqual(ex.case_notes()[0]["edited_by"], "Tester")
        self.case.close()
        bak = self.case.root / "examiner.db.bak"
        self.assertTrue(bak.exists())
        copy = ExaminerDB(bak)
        self.assertEqual(len(copy.case_notes()), 1)
        copy.close()


class TimeIndexBuild(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.case = make_case(Path(self.tmp.name) / "case")

    def tearDown(self):
        self.case.close()
        self.tmp.cleanup()

    def test_build_query_and_rebuild_when_tables_change(self):
        root = self.case.root
        self.assertTrue(timeindex.needs_build(root))
        st = timeindex.build(root)
        self.assertEqual(st["times"], 4)                     # 3 run times + 1 deletion; placeholder + empty skipped
        self.assertFalse(timeindex.needs_build(root))
        idx = timeindex.TimeIndex(root)
        try:
            srcs = {(s["table_name"], s["column_name"]): s for s in idx.sources()}
            run = srcs[("prefetch__pecmd_output_timeline", "RunTime")]
            self.assertEqual((run["label"], run["layer"], run["rows"]), ("Program run", "Execution", 3))
            self.assertEqual(srcs[("recyclebin__rbcmd_output", "DeletedOn")]["label"], "Deleted to the Recycle Bin")
            self.assertNotIn(("recyclebin__rbcmd_output", "FileSize"), srcs)
            rows = idx.page(None, None)
            self.assertEqual([r[0] for r in rows], sorted(r[0] for r in rows))
            first = rows[0]
            self.assertEqual(first[0], 1709283600 * US)                         # 2024-03-01 09:00:00 UTC
            self.assertEqual(rows[1][0], 1709287200 * US + 123456)               # .1234567 -> microseconds
            self.assertEqual(idx.page(None, None, after=rows[1]), rows[2:])     # keyset continuation
            day1 = idx.count(1709251200 * US, 1709337599 * US)                  # 2024-03-01
            self.assertEqual(day1, 3)
            self.assertEqual(sum(n for _b, n in idx.buckets()), 4)
        finally:
            idx.close()
        write_csv(self.case.ez_output / "recyclebin" / "20240101000000_RBCmd_Output.csv",
                  ["SourceName", "FileName", "FileSize", "DeletedOn"],
                  [["$IA", "a", "1", "2024-03-05 10:00:00"], ["$IB", "b", "2", "2024-03-06 10:00:00"]])
        import_csv(self.case, "recyclebin", self.case.ez_output / "recyclebin" / "20240101000000_RBCmd_Output.csv")
        self.assertTrue(timeindex.needs_build(root))
        self.assertEqual(timeindex.build(root)["times"], 5)

    def test_labels(self):
        self.assertEqual(timeindex.label_for("SQLECmd", "LastVisitTime"), "Web page visited")
        self.assertEqual(timeindex.label_for("X", "SomeOddTimeUTC"), "Some odd time")


class TableModel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            from PySide6.QtCore import QCoreApplication
        except ImportError:
            raise unittest.SkipTest("PySide6 not installed")
        cls.app = QCoreApplication.instance() or QCoreApplication([])

    def setUp(self):
        from dfir_processor.gui.sql_model import SqliteTableModel
        self.tmp = tempfile.TemporaryDirectory()
        self.case = make_case(Path(self.tmp.name) / "case")
        timeindex.build(self.case.root)
        self.model = SqliteTableModel(self.case.db_path)
        self.model.set_table("prefetch__pecmd_output_timeline", ["RunTime", "ExecutableName"], rows=5)

    def tearDown(self):
        self.model.conn.close()
        self.case.close()
        self.tmp.cleanup()

    def test_plain_view_is_direct(self):
        m = self.model
        self.assertTrue(m.direct)
        self.assertEqual(m.total, 5)
        self.assertEqual(m.row_values(4)[1], "C:\\Tools\\evil.exe")
        self.assertEqual(m.rowid_at(4), 5)
        self.assertEqual(m.row_of(5), 4)
        self.assertEqual(m.row_values(5), ())

    def test_sort_search_and_row_of(self):
        from PySide6.QtCore import Qt
        m = self.model
        m.sort(1, Qt.DescendingOrder)
        self.assertFalse(m.direct)
        # byte order, descending: C:\placeholder, C:\empty, C:\Windows\notepad, C:\Windows\cmd, C:\Tools\evil
        self.assertEqual([m.row_values(i)[1] for i in range(m.total)],
                         ["C:\\placeholder.exe", "C:\\empty.exe", "C:\\Windows\\notepad.exe", "C:\\Windows\\cmd.exe",
                          "C:\\Tools\\evil.exe"])
        self.assertEqual(m.row_of(5), m.total - 1)
        m.set_filter("windows")
        self.assertEqual(m.total, 2)
        self.assertIsNone(m.row_of(5))
        sql, params = m.select_sql()
        reader = m.open_reader()
        self.assertEqual(len(reader.execute(sql, params).fetchall()), 2)
        reader.close()

    def test_time_range(self):
        m = self.model
        self.assertTrue(m.set_time_range((1709251200 * US, 1709337599 * US)))     # 2024-03-01
        self.assertTrue(m.time_applies)
        self.assertEqual(m.total, 2)
        self.assertEqual(sorted(m.row_values(i)[1] for i in range(m.total)),
                         ["C:\\Windows\\cmd.exe", "C:\\Windows\\notepad.exe"])
        sql, params = m.select_sql()
        reader = m.open_reader()
        self.assertEqual(len(reader.execute(sql, params).fetchall()), 2)
        reader.close()
        m.set_time_range(None)
        self.assertEqual(m.total, 5)
        self.assertTrue(m.direct)


if __name__ == "__main__":
    unittest.main()
