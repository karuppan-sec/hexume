"""Evidence verification: E01 (written here, chunk by chunk), split raw images, collections, records."""

import csv
import hashlib
import io
import json
import struct
import tempfile
import threading
import unittest
import zipfile
import zlib
from pathlib import Path

from dfir_processor.core import verify
from dfir_processor.core.case import Case, CaseInfo

SECTOR, PER_CHUNK = 512, 8
CHUNK = SECTOR * PER_CHUNK


def _desc(kind: bytes, offset: int, size: int, nxt: int) -> bytes:
    """EWF section descriptor: type, next, size (descriptor included), padding, Adler-32."""
    d = kind.ljust(16, b"\0") + struct.pack("<QQ", nxt, size) + b"\0" * 40
    return d + struct.pack("<I", zlib.adler32(d))


def write_e01(path: Path, media: bytes, digest: tuple[str, str] | None = None, corrupt_chunk: int = -1,
              header: str = "") -> None:
    """A one-segment EWF1 image: header, volume, chunk data, table, digest, done.
    Even chunks are stored compressed, odd ones raw with their Adler-32 (both kinds occur in real images)."""
    chunks = [media[i:i + CHUNK] for i in range(0, len(media), CHUNK)]
    out = bytearray(b"EVF\x09\x0d\x0a\xff\x00" + struct.pack("<BHH", 1, 1, 0))

    def section(kind, data, last=False):
        off = len(out)
        size = 76 + len(data)
        out.extend(_desc(kind, off, size, off if last else off + size))
        out.extend(data)

    text = header or ("1\nmain\nc\tn\ta\te\tt\tav\tov\tm\tu\tp\n"
                      "CASE-7\tEV-2\tTest disk\tA. Examiner\tSeized at desk\t1.0\tWindows\t"
                      "2026 11 29 10 00 00\t2026 11 29 10 00 00\t0\n\n")
    section(b"header", zlib.compress(text.encode("latin-1")))
    total_sectors = len(media) // SECTOR
    vol = struct.pack("<B3xIIIQ", 1, len(chunks), PER_CHUNK, SECTOR, total_sectors)
    section(b"volume", vol.ljust(1052, b"\0"))
    data_start = len(out) + 76
    body, offsets = bytearray(), []
    for i, c in enumerate(chunks):
        offsets.append(len(body) | (0x80000000 if i % 2 == 0 else 0))
        stored = zlib.compress(c) if i % 2 == 0 else c + struct.pack("<I", zlib.adler32(c))
        if i == corrupt_chunk:
            stored = bytearray(stored)
            stored[len(stored) // 2] ^= 0xFF
            stored = bytes(stored)
        body.extend(stored)
    section(b"sectors", bytes(body))
    table = struct.pack("<IIQII", len(chunks), 0, data_start, 0, 0) + struct.pack(f"<{len(offsets)}I", *offsets)
    section(b"table", table)
    if digest:
        section(b"digest", bytes.fromhex(digest[0]) + bytes.fromhex(digest[1]) + b"\0" * 44)
    section(b"done", b"", last=True)
    path.write_bytes(bytes(out))


def media(n_chunks=40) -> bytes:
    import random
    rnd = random.Random(7)
    return b"".join((bytes([i % 256]) * (CHUNK // 2)) + rnd.randbytes(CHUNK // 2) for i in range(n_chunks))


class E01(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.data = media()
        self.md5 = hashlib.md5(self.data).hexdigest()
        self.sha1 = hashlib.sha1(self.data).hexdigest()

    def tearDown(self):
        self.tmp.cleanup()

    def test_good_image_verifies(self):
        p = self.dir / "disk.E01"
        write_e01(p, self.data, (self.md5, self.sha1))
        ins = verify.inspect(p)
        self.assertEqual(ins.kind, "ewf")
        self.assertEqual(ins.size, len(self.data))
        self.assertEqual({r.algo: r.value for r in ins.references}, {"md5": self.md5, "sha1": self.sha1})
        self.assertEqual(ins.notes["case_number"], "CASE-7")
        self.assertEqual(ins.notes["examiner"], "A. Examiner")
        self.assertEqual(ins.notes["acquired"], "2026-11-29 10:00:00")
        r = verify.verify(p)
        self.assertEqual(r.status, "verified", r.error)
        self.assertEqual(r.computed["sha256"], hashlib.sha256(self.data).hexdigest())
        self.assertEqual(len(r.checks), 2)
        self.assertEqual(r.bytes_read, len(self.data))
        self.assertEqual(r.summary(), "MD5, SHA-1 match")

    def test_wrong_stored_hash_is_a_mismatch(self):
        p = self.dir / "disk.E01"
        write_e01(p, self.data, ("0" * 31 + "1", self.sha1))
        r = verify.verify(p)
        self.assertEqual(r.status, "mismatch")
        self.assertEqual([c["algo"] for c in r.mismatches], ["md5"])
        self.assertIn("MD5 differs from Stored in the image", r.summary())

    def test_damaged_chunks_are_located(self):
        for corrupt, expect_reason in ((3, "checksum"), (4, "decompress")):      # raw chunk, compressed chunk
            p = self.dir / f"bad{corrupt}.E01"
            write_e01(p, self.data, None, corrupt_chunk=corrupt)
            r = verify.verify(p)
            self.assertEqual(r.status, "read_errors", r.error)
            self.assertEqual(len(r.bad_chunks), 1)
            self.assertEqual(r.bad_chunks[0]["offset"], corrupt * CHUNK)
            self.assertIn(expect_reason, r.bad_chunks[0]["reason"])
        p = self.dir / "both.E01"                       # damage and a stored hash: the hash differs too
        write_e01(p, self.data, (self.md5, self.sha1), corrupt_chunk=5)
        self.assertEqual(verify.verify(p).status, "mismatch")

    def test_no_stored_hash_is_a_baseline(self):
        p = self.dir / "plain.E01"
        write_e01(p, self.data)
        r = verify.verify(p, algos=("sha256",))
        self.assertEqual(r.status, "baseline")
        self.assertEqual(set(r.computed), {"sha256"})
        typed = verify.typed_reference(self.md5.upper())
        r = verify.verify(p, algos=("sha256",), extra=[typed])
        self.assertEqual(r.status, "verified")               # md5 computed because a reference needs it
        self.assertEqual(r.checks[0]["source"], "Entered by the investigator")

    def test_cancel(self):
        p = self.dir / "disk.E01"
        write_e01(p, self.data, (self.md5, self.sha1))
        stop = threading.Event()
        stop.set()
        self.assertEqual(verify.verify(p, cancel=stop).status, "cancelled")


class Raw(unittest.TestCase):
    def test_split_raw_with_sidecars_and_log(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            data = media(10)
            (d / "img.001").write_bytes(data[:20000])
            (d / "img.002").write_bytes(data[20000:])
            (d / "img.001.txt").write_text("[Computed Hashes]\n MD5 checksum:    "
                                           f"{hashlib.md5(data).hexdigest()}\n SHA1 checksum:   "
                                           f"{hashlib.sha1(data).hexdigest()}\n")
            (d / "img.sha256").write_text(hashlib.sha256(b"something else").hexdigest() + "  img.001\n")
            ins = verify.inspect(d / "img.001")
            self.assertEqual(ins.kind, "raw")
            self.assertEqual(len(ins.files), 2)
            self.assertEqual(ins.size, len(data))
            r = verify.verify(d / "img.001")
            self.assertEqual(r.status, "mismatch")                       # the .sha256 file is wrong
            bad = r.mismatches
            self.assertEqual(len(bad), 1)
            self.assertEqual(bad[0]["source"], "img.sha256")
            ok = [c for c in r.checks if c["source"].startswith("Acquisition log")]
            self.assertEqual(len(ok), 2)

    def test_typed_reference(self):
        self.assertIsNone(verify.typed_reference("not a hash"))
        self.assertIsNone(verify.typed_reference("0" * 32))
        self.assertEqual(verify.typed_reference("AB:CD" + "0" * 36).algo, "sha1")


class Collection(unittest.TestCase):
    def _zip(self, d: Path, tamper=False, drop=False, manifest=verify.MANIFEST) -> Path:
        files = {"C/Windows/System32/config/SYSTEM": b"hive" * 1000, "C/Users/a/NTUSER.DAT": b"user" * 500}
        rows = []
        for name, data in files.items():
            rows.append({"status": "ok", "archive_path": name, "size": len(data),
                         "md5": hashlib.md5(data).hexdigest(), "sha1": hashlib.sha1(data).hexdigest(),
                         "sha256": hashlib.sha256(data).hexdigest()})
        rows.append({"status": "failed", "archive_path": "C/$MFT"})          # not collected: no hashes
        buf = io.StringIO()
        w = csv.DictWriter(buf, ["status", "method", "source_path", "archive_path", "size", "md5", "sha1", "sha256"])
        w.writeheader()
        for r in rows:
            w.writerow(r)
        z = d / "Triage.zip"
        with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as zf:
            for name, data in files.items():
                if drop and "NTUSER" in name:
                    continue
                zf.writestr(name, data + (b"x" if tamper and "SYSTEM" in name else b""))
            zf.writestr(manifest, buf.getvalue())
        rec = d / "Triage.case.json"
        h = {a: hashlib.new(a, z.read_bytes()).hexdigest() for a in verify.ALGOS}
        rec.write_text(json.dumps({"acquisition": {"containerHashes": h}}))
        (d / "Triage.case.json.sha256").write_text(hashlib.sha256(rec.read_bytes()).hexdigest())
        return z

    def test_collection_verifies(self):
        with tempfile.TemporaryDirectory() as d:
            z = self._zip(Path(d))
            ins = verify.inspect(z)
            self.assertEqual((ins.kind, ins.manifest_entries, ins.record_intact), ("zip", 2, True))
            r = verify.verify(z)
            self.assertEqual(r.status, "verified", r.error)
            self.assertEqual(r.files_checked, 2)
            self.assertEqual(len(r.checks), 3)                               # container MD5, SHA-1, SHA-256

    def test_tampered_and_missing_files(self):
        with tempfile.TemporaryDirectory() as d:
            r = verify.verify(self._zip(Path(d), tamper=True, drop=True))
            self.assertEqual(r.status, "mismatch")
            self.assertEqual([m["path"] for m in r.files_mismatched], ["C/Windows/System32/config/SYSTEM"])
            self.assertEqual(r.files_missing, ["C/Users/a/NTUSER.DAT"])

    def test_collection_from_before_the_rename(self):
        with tempfile.TemporaryDirectory() as d:
            z = self._zip(Path(d), manifest="DFIR-Collection-Manifest.csv")
            self.assertEqual(verify.inspect(z).manifest_entries, 2)
            r = verify.verify(z)
            self.assertEqual((r.status, r.files_checked, r.files_unlisted), ("verified", 2, []))

    def test_extracted_folder(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            z = self._zip(d)
            folder = d / "Triage"
            zipfile.ZipFile(z).extractall(folder)
            r = verify.verify(folder)
            self.assertEqual((r.status, r.files_checked), ("verified", 2))
            (folder / "C/Users/a/NTUSER.DAT").write_bytes(b"changed")
            self.assertEqual(verify.verify(folder).status, "mismatch")

    def test_unzipped_collection_points_to_its_zip_and_top_folder(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            z = self._zip(d)
            rec = json.loads((d / "Triage.case.json").read_text())
            rec["image"] = {"container": z.name}
            (d / "Triage.case.json").write_text(json.dumps(rec))
            folder = d / "Triage"
            zipfile.ZipFile(z).extractall(folder)
            top = verify.inspect(folder)
            self.assertEqual(top.original_zip, str(z))               # the .zip is still there: use it instead
            self.assertEqual(top.record, str(d / "Triage.case.json"))
            self.assertEqual(top.collection_root, "")
            for inner in (folder / "C", folder / "C" / "Users" / "a"):  # its C folder, or deeper
                ins = verify.inspect(inner)
                self.assertEqual(ins.collection_root, str(folder), inner)
                self.assertEqual(ins.manifest_entries, 0)
            # a folder the manifest does not list is not taken for part of the collection
            (folder / "Other").mkdir()
            self.assertEqual(verify.inspect(folder / "Other").collection_root, "")
            # without the .zip next to it, the folder is used on its own
            z.rename(d / "moved.bin")
            self.assertEqual(verify.inspect(folder).original_zip, "")

    def test_collection_size_is_the_collected_data(self):
        with tempfile.TemporaryDirectory() as d:
            z = self._zip(Path(d))
            ins = verify.inspect(z)
            self.assertEqual(ins.content_size, sum(i.file_size for i in zipfile.ZipFile(z).infolist()))
            self.assertEqual(ins.size, z.stat().st_size + ins.content_size)   # what verifying reads


class Records(unittest.TestCase):
    def test_history(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            data = media(4)
            img = d / "disk.E01"
            write_e01(img, data, (hashlib.md5(data).hexdigest(), hashlib.sha1(data).hexdigest()))
            case = Case.create(d / "case", CaseInfo(image_path=str(img), case_number="CASE-7"))
            self.assertIsNone(verify.latest(case))
            r1 = verify.verify(img)
            verify.record(case, r1)
            stop = threading.Event()
            stop.set()
            verify.record(case, verify.verify(img, cancel=stop))
            self.assertEqual([h.status for h in verify.history(case)], ["cancelled", "verified"])
            self.assertEqual(verify.latest(case).status, "verified")         # a stopped run does not count
            text = verify.report_text(case.info, verify.latest(case))
            self.assertIn("MATCH", text)
            self.assertIn("CASE-7", text)
            log = (case.logs / "processor.log").read_text()
            self.assertIn("Verification: Evidence verified", log)
            case.close()


if __name__ == "__main__":
    unittest.main()
