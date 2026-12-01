"""Core tests that need only the standard library (no dissect / PySide6 / yara-x).

    python -m unittest discover -s tests
"""

import tempfile
import unittest
from pathlib import Path

from dfir_processor.core.case import Case, CaseInfo
from dfir_processor.core.evidence import DirectorySource
from dfir_processor.core.extract import Extractor, resolve
from dfir_processor.core.importer import import_csv
from dfir_processor.core.targets import TARGETS_BY_KEY


def make_triage(root: Path) -> Path:
    """KAPE-like layout: <root>/C/Windows/..., two user profiles."""
    c = root / "C"
    files = {
        "Windows/System32/config/SYSTEM": b"regf-system",
        "Windows/System32/config/SYSTEM.LOG1": b"log1",
        "Windows/System32/config/SOFTWARE": b"regf-software",
        "Windows/Prefetch/CMD.EXE-0BD30981.pf": b"MAM\x04prefetch",
        "Windows/Prefetch/NOTEPAD.EXE-D8414F97.pf": b"MAM\x04prefetch2",
        "Windows/System32/winevt/Logs/Security.evtx": b"ElfFile\x00",
        "Windows/AppCompat/Programs/Amcache.hve": b"regf-amcache",
        "Users/alice/NTUSER.DAT": b"regf-alice",
        "Users/alice/AppData/Roaming/Microsoft/Windows/Recent/report.docx.lnk": b"L\x00\x00\x00",
        "Users/bob/ntuser.dat": b"regf-bob",                      # lower case on purpose
        "Users/Public/NTUSER.DAT": b"should-be-ignored",
        "$MFT": b"FILE0" * 10,
        "$Extend/$J": b"\x00" * 10 + b"USN",
    }
    for rel, data in files.items():
        p = c / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    return root


class CoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.src = DirectorySource(make_triage(self.root / "triage"))
        self.case = Case.create(self.root / "case", CaseInfo(case_number="T-1"))

    def tearDown(self):
        self.case.close()
        self.tmp.cleanup()

    def test_source_detects_windows_and_users(self):
        self.assertEqual(self.src.info.system_drive, "C:")
        self.assertEqual(self.src.info.os, "windows")
        users = sorted(u for u, _ in self.src.users())
        self.assertEqual(users, ["alice", "bob"])

    def test_glob_is_case_insensitive(self):
        hits = list(self.src.glob("C:/windows/prefetch/*.PF"))
        self.assertEqual(len(hits), 2)
        self.assertTrue(self.src.is_file("c:/WINDOWS/system32/CONFIG/system"))

    def test_resolve_user_target(self):
        paths = resolve(self.src, TARGETS_BY_KEY["registry_user"])
        self.assertEqual(sorted(p.split("/")[2] for p in paths), ["alice", "bob"])

    def test_extract_keeps_hierarchy_and_hashes(self):
        res = Extractor(self.case, self.src).extract(["registry_system", "prefetch", "mft", "usnjrnl", "lnk"])
        system = self.case.extracted / "C/Windows/System32/config/SYSTEM"
        self.assertTrue(system.exists())
        self.assertEqual(len(res["prefetch"]), 2)
        self.assertEqual(len(res["mft"]), 1)
        j = res["usnjrnl"][0]
        self.assertEqual(j.read_bytes(), b"\x00" * 10 + b"USN")   # single chunk: not all zero, kept
        rows = self.case.execute("SELECT image_path, sha256 FROM extracted_files").fetchall()
        self.assertTrue(any(r[0].endswith("config/SYSTEM") and len(r[1]) == 64 for r in rows))

    def test_import_csv(self):
        out = self.case.ez_output / "prefetch"
        out.mkdir(parents=True)
        csv_path = out / "20261129101010_PECmd_Output.csv"
        csv_path.write_text("\ufeffSourceFilename,ExecutableName,RunCount,RunCount\n"
                            "C:\\x\\CMD.pf,CMD.EXE,5,1\nshort-row\n", encoding="utf-8")
        table, rows = import_csv(self.case, "prefetch", csv_path)
        self.assertEqual(table, "prefetch__pecmd_output")
        self.assertEqual(rows, 2)
        meta = self.case.artifact_tables()[0]
        self.assertEqual(meta["title"], "Prefetch - files")
        self.assertEqual(meta["columns"], ["SourceFilename", "ExecutableName", "RunCount", "RunCount_1"])


class PathMapperTests(unittest.TestCase):
    def test_working_copy_paths_become_evidence_paths(self):
        from dfir_processor.core.importer import _path_mapper

        class FakeCase:
            extracted = Path(r"D:\cases\x\extracted")

        fix = _path_mapper(FakeCase)
        self.assertEqual(fix(r"D:\cases\x\extracted\C\Users\a\NTUSER.DAT"), r"C:\Users\a\NTUSER.DAT")
        self.assertEqual(fix("d:/cases/x/extracted/C/Windows/Prefetch/A.pf"), "C:/Windows/Prefetch/A.pf")
        self.assertEqual(fix(r"D:\cases\x\extracted\C\$Extend\$UsnJrnl%3A$J"), r"C:\$Extend\$UsnJrnl:$J")
        self.assertEqual(fix(r"C:\Windows\notepad.exe"), r"C:\Windows\notepad.exe")      # untouched
        self.assertEqual(fix(r"D:\cases\x\extractedX\C\y"), r"D:\cases\x\extractedX\C\y")  # lookalike prefix
        self.assertEqual(fix("plain text"), "plain text")


if __name__ == "__main__":
    unittest.main()
