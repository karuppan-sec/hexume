"""Event logs split into one view per log; table model filters a view and searches inside it."""

import csv
import tempfile
import unittest
from pathlib import Path

from dfir_processor.core.case import Case, CaseInfo
from dfir_processor.core.eventlogs import (ACCOUNTS, DEVICES, EXECUTION, KEY, OTHER, REMOTE, channel_title,
                                           ensure_groups, section_of)
from dfir_processor.core.importer import import_module_output

HEADER = ["RecordNumber", "TimeCreated", "EventId", "Provider", "Channel", "MapDescription", "PayloadData1", "SourceFile"]
ROWS = [
    (1, "2026-11-20 10:00:00", 4624, "Microsoft-Windows-Security-Auditing", "Security", "Successful logon", "alice", "Security.evtx"),
    (2, "2026-11-20 10:01:00", 4625, "Microsoft-Windows-Security-Auditing", "Security", "Failed logon", "bob", "Security.evtx"),
    (3, "2026-11-20 10:02:00", 7045, "Service Control Manager", "System", "Service installed", "PSEXESVC", "System.evtx"),
    (4, "2026-11-20 10:03:00", 4104, "Microsoft-Windows-PowerShell", "Microsoft-Windows-PowerShell/Operational",
     "Script block", "IEX alice", "Microsoft-Windows-PowerShell%4Operational.evtx"),
    (5, "2026-11-20 10:04:00", 400, "Microsoft-Windows-Kernel-PnP", "Microsoft-Windows-Kernel-PnP/Configuration",
     "Device configured", "USBSTOR", "Microsoft-Windows-Kernel-PnP%4Configuration.evtx"),
    (6, "2026-11-20 10:05:00", 0, "", "", "", "", "Unknown.evtx"),
]


def make_case(root: Path) -> Case:
    case = Case.create(root / "case", CaseInfo(case_number="T"))
    out = case.ez_output / "evtx"
    out.mkdir(parents=True)
    with open(out / "EventLogs.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(HEADER)
        w.writerows(ROWS)
    import_module_output(case, "evtx")
    return case


class EventLogViews(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.case = make_case(Path(self.tmp.name))

    def tearDown(self):
        self.case.close()
        self.tmp.cleanup()

    def test_one_view_per_log_known_first(self):
        views = self.case.artifact_groups()["evtx__eventlogs"]
        titles = [v["title"] for v in views]
        self.assertEqual(titles[:3], ["Security", "System", "PowerShell (Operational)"])
        self.assertIn("Plug and Play (device setup)", titles)
        self.assertEqual(titles[-1], "(no channel)")
        self.assertEqual({v["title"]: v["row_count"] for v in views}["Security"], 2)
        self.assertEqual(sum(v["row_count"] for v in views), len(ROWS))

    def test_old_case_gets_views(self):
        self.case.execute("DELETE FROM artifact_groups")
        self.assertEqual(self.case.artifact_groups(), {})
        self.assertEqual(ensure_groups(self.case), 1)
        self.assertEqual(len(self.case.artifact_groups()["evtx__eventlogs"]), 5)
        self.assertEqual(ensure_groups(self.case), 0)                   # only once

    def test_titles(self):
        self.assertEqual(channel_title("Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"),
                         "RDP - Local Session Manager")
        self.assertEqual(channel_title("Microsoft-Windows-Foo-Bar/Admin"), "Foo-Bar (Admin)")
        self.assertEqual(channel_title(""), "(no channel)")

    def test_sections(self):
        for ch in ("Security", "System", "Application", "Microsoft-Windows-PowerShell/Operational",
                   "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
                   "Microsoft-Windows-Windows Defender/Operational", "Microsoft-Windows-WinRM/Operational",
                   "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall"):
            self.assertEqual(section_of(ch), KEY, ch)
        self.assertEqual(section_of("Microsoft-Windows-TerminalServices-RDPClient/Operational"), REMOTE)
        self.assertEqual(section_of("Microsoft-Windows-SMBClient/Connectivity"), REMOTE)          # by name
        self.assertEqual(section_of("Microsoft-Windows-WMI-Activity/Operational"), EXECUTION)
        self.assertEqual(section_of("Microsoft-Windows-Kernel-PnP/Configuration"), DEVICES)
        self.assertEqual(section_of("Microsoft-Windows-Kerberos/Operational"), ACCOUNTS)
        self.assertEqual(section_of("Microsoft-Windows-Store/Operational"), OTHER)
        self.assertEqual(section_of(""), OTHER)


class ProcessingSummary(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.case = Case.create(Path(self.tmp.name) / "case", CaseInfo(case_number="T"))

    def tearDown(self):
        self.case.close()
        self.tmp.cleanup()

    def test_states(self):
        c = self.case
        self.assertFalse(c.processing_summary()["processed"])          # new case: not processed yet
        j = c.job_started("extract"); c.job_finished(j, "done", "3 files")
        self.assertFalse(c.processing_summary()["processed"])          # extraction alone is not processing
        for key, status, msg in (("evtx", "done", ""), ("registry", "failed", "RECmd crashed"),
                                 ("lnk", "skipped", "Cancelled")):
            j = c.job_started(key); c.job_finished(j, status, msg)
        s = c.processing_summary()
        self.assertTrue(s["processed"])
        self.assertEqual(set(s["modules"]), {"evtx", "registry", "lnk"})
        self.assertEqual(s["failed"], ["registry"])
        self.assertTrue(s["stopped"])
        self.assertFalse(s["unfinished"])
        self.assertTrue(s["finished"])
        j = c.job_started("registry"); c.job_finished(j, "done", "")    # a re-run replaces the failure
        self.assertEqual(c.processing_summary()["failed"], [])
        c.job_started("prefetch")                                       # app closed mid-run
        self.assertTrue(c.processing_summary()["unfinished"])


class ModelFilter(unittest.TestCase):
    """SqliteTableModel without a GUI: base filter (one log) combined with search."""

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
        self.case = make_case(Path(self.tmp.name))
        self.cols = self.case.artifact_tables()[0]["columns"]
        self.model = SqliteTableModel(self.case.db_path)

    def tearDown(self):
        self.model.conn.close()
        self.case.close()
        self.tmp.cleanup()

    def test_view_and_search(self):
        m = self.model
        m.set_table("evtx__eventlogs", self.cols, ("Channel", "Security"))
        self.assertEqual(m.total, 2)
        m.set_filter("ALICE")                                   # case-insensitive, inside the log only
        self.assertEqual(m.total, 1)
        self.assertEqual(m.row_values(0)[0], "1")
        self.assertTrue(m.matches("Alice"))
        self.assertFalse(m.matches("bob"))
        m.set_table("evtx__eventlogs", self.cols)                # all logs
        m.set_filter("alice")
        self.assertEqual(m.total, 2)                            # Security + PowerShell
        m.set_table("evtx__eventlogs", self.cols, ("Channel", ""))   # events without a channel
        self.assertEqual(m.total, 1)
        sql, params = m.select_sql()
        self.assertIn("IS NULL", sql)


if __name__ == "__main__":
    unittest.main()
