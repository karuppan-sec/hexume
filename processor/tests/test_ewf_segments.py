"""EWF segment discovery: only real segments, in header order, gaps and duplicates reported."""

import tempfile
import unittest
from pathlib import Path

from dfir_processor.core.evidence import EvidenceError, ewf_segments

SIG = b"EVF\x09\x0d\x0a\xff\x00"


def segment(path: Path, number: int) -> None:
    path.write_bytes(SIG + b"\x01" + number.to_bytes(2, "little") + b"\x00\x00" + b"\x00" * 64)


class EwfSegments(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_ignores_imager_files_next_to_the_image(self):
        for i in range(1, 4):
            segment(self.d / f"Evidence.E0{i}", i)
        # what the Hexume Imager writes next to an image; '.log' matches dissect's [E-Z]?? glob on Windows
        (self.d / "Evidence.log").write_text("2026-11-29T16:52:10Z  acquisition started\n")
        (self.d / "Evidence.case.json").write_text("{}")
        (self.d / "Evidence.mapfile").write_text("# ddrescue")
        (self.d / "Other.E01").write_bytes(SIG + b"\x01\x01\x00")
        names = [p.name for p in ewf_segments(self.d / "Evidence.E01")]
        self.assertEqual(names, ["Evidence.E01", "Evidence.E02", "Evidence.E03"])

    def test_order_comes_from_the_header(self):
        segment(self.d / "img.E01", 1)
        segment(self.d / "img.E02", 3)        # misnamed on purpose
        segment(self.d / "img.E03", 2)
        self.assertEqual([p.name for p in ewf_segments(self.d / "img.E01")], ["img.E01", "img.E03", "img.E02"])

    def test_beyond_99_segments(self):
        for i in range(1, 100):
            segment(self.d / f"big.E{i:02d}", i)
        segment(self.d / "big.EAA", 100)
        self.assertEqual(ewf_segments(self.d / "big.E01")[-1].name, "big.EAA")

    def test_missing_segment(self):
        segment(self.d / "gap.E01", 1)
        segment(self.d / "gap.E03", 3)
        with self.assertRaises(EvidenceError) as cm:
            ewf_segments(self.d / "gap.E01")
        self.assertIn("missing", str(cm.exception))
        self.assertIn("2", str(cm.exception))

    def test_duplicate_segment(self):
        segment(self.d / "dup.E01", 1)
        segment(self.d / "dup.E02", 1)
        with self.assertRaises(EvidenceError):
            ewf_segments(self.d / "dup.E01")

    def test_not_ewf(self):
        (self.d / "fake.E01").write_bytes(b"not an image")
        with self.assertRaises(EvidenceError):
            ewf_segments(self.d / "fake.E01")
        self.assertEqual(ewf_segments(self.d / "disk.dd"), [])          # raw images: dissect decides


if __name__ == "__main__":
    unittest.main()
