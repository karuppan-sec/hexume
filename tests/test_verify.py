"""Evidence verification: E01 (written here, chunk by chunk), split raw images, collections, records."""

import csv
import hashlib
import io
import json
import struct
import tempfile
import threading
import time
import unittest
import zipfile
import zlib
from pathlib import Path
from unittest import mock

from blake3 import blake3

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


def digest(algo: str, data: bytes) -> str:
    return blake3(data).hexdigest() if algo == "blake3" else hashlib.new(algo, data).hexdigest()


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


class E01Threads(unittest.TestCase):
    """The chunks are unpacked in several threads, a few to a block: nothing may depend on which one is done first."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.p = Path(self.tmp.name) / "disk.E01"
        self.data = media(200)
        self.stored = (digest("md5", self.data), digest("sha1", self.data))
        for name, value in (("BLOCK", 3 * CHUNK), ("UNPACKERS", 4)):         # many small blocks
            m = mock.patch.object(verify, name, value)
            m.start()
            self.addCleanup(m.stop)
        self.addCleanup(self.tmp.cleanup)

    def test_order_is_kept(self):
        real, turn = verify._ewf_unpack, iter(range(10 ** 6))

        def uneven(*a):                                  # every other block takes longer
            time.sleep(0.004 * (next(turn) % 2))
            return real(*a)

        write_e01(self.p, self.data, self.stored)
        with mock.patch.object(verify, "_ewf_unpack", uneven):
            r = verify.verify(self.p)
        self.assertEqual((r.status, r.bytes_read), ("verified", len(self.data)), r.error)
        self.assertEqual(r.computed, {a: digest(a, self.data) for a in verify.ALGOS})

    def test_damage_is_located_in_every_block(self):
        for chunk in (0, 1, 2, 3, 100, 198, 199):
            with self.subTest(chunk=chunk):
                write_e01(self.p, self.data, corrupt_chunk=chunk)
                r = verify.verify(self.p)
                self.assertEqual((r.status, [b["offset"] for b in r.bad_chunks]), ("read_errors", [chunk * CHUNK]))
                zeroed = self.data[:chunk * CHUNK] + bytes(CHUNK) + self.data[(chunk + 1) * CHUNK:]
                self.assertEqual(r.computed["sha256"], digest("sha256", zeroed))   # what follows keeps its place

    def test_stop_midway(self):
        write_e01(self.p, self.data, self.stored)
        stop, seen = threading.Event(), []

        def progress(_msg, done, _total):
            seen.append(done)
            stop.set()

        r = verify.verify(self.p, progress=progress, cancel=stop)
        self.assertEqual((r.status, r.computed), ("cancelled", {}))
        self.assertLess(r.bytes_read, len(self.data))
        self.assertFalse([t for t in threading.enumerate() if t.name.startswith("ewf-unpack")])

    def test_damaged_chunk_table(self):
        write_e01(self.p, self.data, self.stored)
        good = self.p.read_bytes()
        entry = good.rfind(b"table\0") + 76 + 24 + 4 * 50
        for value in (0, 0x7FFFFFFF, 0xFFFFFFFF):        # points backwards, and far past the end
            with self.subTest(value=value):
                self.p.write_bytes(good[:entry] + struct.pack("<I", value) + good[entry + 4:])
                r = verify.verify(self.p)
                self.assertEqual(r.status, "mismatch", r.error)
                self.assertTrue(r.bad_chunks)
                self.assertTrue({b["offset"] // CHUNK for b in r.bad_chunks} <= {49, 50})

    def test_an_error_in_a_thread_is_reported(self):
        write_e01(self.p, self.data, self.stored)
        with mock.patch.object(verify, "_ewf_unpack", side_effect=MemoryError("out of memory")):
            r = verify.verify(self.p)
        self.assertEqual((r.status, r.error), ("failed", "out of memory"))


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
    def _zip(self, d: Path, tamper=False, drop=False, manifest=verify.MANIFEST,
             algos=("md5", "sha1", "sha256")) -> Path:
        files = {"C/Windows/System32/config/SYSTEM": b"hive" * 1000, "C/Users/a/NTUSER.DAT": b"user" * 500}
        rows = []
        for name, data in files.items():
            rows.append({"status": "ok", "archive_path": name, "size": len(data)} | {a: digest(a, data) for a in algos})
        rows.append({"status": "failed", "archive_path": "C/$MFT"})          # not collected: no hashes
        buf = io.StringIO()
        w = csv.DictWriter(buf, ["status", "method", "source_path", "archive_path", "size", "md5", "sha1", "sha256"]
                           + (["note", "blake3"] if "blake3" in algos else []))      # older manifests have no blake3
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
        h = {a: digest(a, z.read_bytes()) for a in algos}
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


    def test_blake3_only_collection(self):
        with tempfile.TemporaryDirectory() as d:
            z = self._zip(Path(d), algos=("blake3",))
            self.assertEqual(verify.inspect(z).manifest_entries, 2)
            r = verify.verify(z, algos=("md5", "sha1"))              # BLAKE3 not asked for, but recorded: checked
            self.assertEqual((r.status, r.files_checked), ("verified", 2), r.error)
            self.assertEqual([c["algo"] for c in r.checks], ["blake3"])
        with tempfile.TemporaryDirectory() as d:
            r = verify.verify(self._zip(Path(d), tamper=True, algos=("blake3",)))
            self.assertEqual(r.status, "mismatch")
            self.assertEqual([(m["path"], m["algo"]) for m in r.files_mismatched],
                             [("C/Windows/System32/config/SYSTEM", "blake3")])

    def _damage(self, z: Path, name: str, offset: int = 0) -> None:
        """Flip a bit in the stored data of one entry."""
        with zipfile.ZipFile(z) as zf:
            start = zf.getinfo(name).header_offset + 30 + len(name.encode()) + offset
        data = bytearray(z.read_bytes())
        data[start] ^= 0x04
        z.write_bytes(bytes(data))

    def test_damaged_zip_is_a_mismatch(self):
        # a damaged entry fails in different ways (bad CRC-32, not decompressible) depending on where it is hit
        name = "C/Windows/System32/config/SYSTEM"
        for offset in (0, 3, 6):
            for algos in (("md5", "sha1", "sha256"), ("blake3",)):
                with self.subTest(offset=offset, algos=algos), tempfile.TemporaryDirectory() as d:
                    z = self._zip(Path(d), algos=algos)
                    self._damage(z, name, offset)
                    r = verify.verify(z)
                    self.assertEqual((r.status, r.error), ("mismatch", ""))
                    self.assertEqual({c["algo"] for c in r.mismatches}, set(algos))      # the .zip as a whole
                    self.assertEqual(r.files_checked, 2)                                 # the rest is still checked
                    self.assertEqual([(m["path"], m["algo"], m["computed"]) for m in r.files_mismatched],
                                     [(name, algos[-1], "")])
                    self.assertIn(f"damaged in the .zip: {name} (", verify.report_text(CaseInfo(), r))

    def test_damaged_manifest_still_compares_the_zip(self):
        with tempfile.TemporaryDirectory() as d:
            z = self._zip(Path(d))
            self._damage(z, verify.MANIFEST)
            ins = verify.inspect(z)
            self.assertEqual((ins.kind, ins.manifest_entries, len(ins.problems)), ("zip", 0, 1))
            self.assertEqual(verify.verify(z).status, "mismatch")

    def test_unreadable_disk_is_not_a_mismatch(self):
        with tempfile.TemporaryDirectory() as d:
            z = self._zip(Path(d))
            with mock.patch.object(verify._ZipSource, "open", side_effect=OSError("read error")):
                r = verify.verify(z)
            self.assertEqual((r.status, r.error, r.files_mismatched), ("failed", "read error", []))


class Blake3(unittest.TestCase):
    """BLAKE3 references: the Imager record, files next to the image, typed hashes."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.data = media(6)
        self.b3 = blake3(self.data).hexdigest()
        self.sha256 = hashlib.sha256(self.data).hexdigest()

    def tearDown(self):
        self.tmp.cleanup()

    def _raw(self, name="disk.dd") -> Path:
        p = self.dir / name
        p.write_bytes(self.data)
        return p

    def test_official_vectors(self):
        # test_vectors.json of the BLAKE3 project: input bytes 0, 1, ... 250, 0, 1, ...
        for n, want in ((0, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"),
                        (1025, "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"),
                        (102400, "bc3e3d41a1146b069abffad3c0d44860cf664390afce4d9661f7902e7943e085")):
            data = bytes(i % 251 for i in range(n))
            h = verify.new_hash("blake3")
            for i in range(0, n, 1000):
                h.update(data[i:i + 1000])
            self.assertEqual(h.hexdigest(), want)

    def test_e01_with_blake3_in_the_imager_record(self):
        p = self.dir / "disk.E01"
        write_e01(p, self.data)                                       # nothing stored in the image itself
        rec = self.dir / "disk.case.json"
        rec.write_text(json.dumps({"acquisition": {"hashes": {"blake3": self.b3}}}))
        ins = verify.inspect(p)
        self.assertEqual([(r.algo, r.value) for r in ins.references], [("blake3", self.b3)])
        r = verify.verify(p, algos=("md5", "sha1"))
        self.assertEqual((r.status, r.summary()), ("verified", "BLAKE3 match"), r.error)
        self.assertEqual(set(r.computed), {"md5", "sha1", "blake3"})
        self.assertEqual(CaseInfo.from_imager_record(rec, p).image_blake3, self.b3)
        rec.write_text(json.dumps({"acquisition": {"hashes": {"blake3": self.sha256}}}))   # the SHA-256 as "blake3"
        r = verify.verify(p)
        self.assertEqual(r.status, "mismatch")
        self.assertIn("BLAKE3 differs from Imager record", r.summary())

    def test_files_next_to_the_image(self):
        for ext in (".blake3", ".b3", ".b3sum"):
            with self.subTest(ext=ext):
                p = self._raw(f"img{ext[1:]}.dd")
                side = p.with_name(p.name + ext)
                side.write_text(f"{self.b3}  {p.name}\n")            # as b3sum writes it
                r = verify.verify(p, algos=("md5",))
                self.assertEqual(r.status, "verified", r.error)
                self.assertEqual([(c["source"], c["algo"]) for c in r.checks], [(side.name, "blake3")])

    def test_acquisition_log(self):
        p = self._raw()
        (self.dir / "disk.dd.txt").write_text(f" BLAKE3 checksum: {self.b3}\n")
        self.assertEqual([c["algo"] for c in verify.verify(p).checks], ["blake3"])

    def test_typed_64_characters_are_tried_as_both(self):
        p = self._raw()
        for value, algo in ((self.sha256, "sha256"), (self.b3, "blake3")):
            t = verify.typed_reference(value.upper())
            self.assertEqual((t.algo, t.alt), ("sha256", "blake3"))
            r = verify.verify(p, algos=("md5",), extra=[t])
            self.assertEqual(r.status, "verified")
            self.assertEqual([(c["algo"], c["source"]) for c in r.checks], [(algo, "Entered by the investigator")])
        r = verify.verify(p, extra=[verify.typed_reference("ab" * 32)])
        self.assertEqual((r.status, len(r.checks)), ("mismatch", 1))
        self.assertIn("checked as SHA-256 and as BLAKE3", r.summary())

    def test_typed_with_a_label(self):
        for text in (f"BLAKE3: {self.b3}", f"blake3 {self.b3}", f"Blake-3={self.b3}"):
            t = verify.typed_reference(text)
            self.assertEqual((t.algo, t.alt, t.value), ("blake3", "", self.b3), text)
        self.assertEqual(verify.typed_reference(f"SHA-256: {self.sha256}").alt, "")
        self.assertEqual(verify.typed_reference("MD5: " + "ab" * 16).algo, "md5")
        self.assertIsNone(verify.typed_reference("BLAKE3: " + "ab" * 20))              # wrong length
        r = verify.verify(self._raw(), extra=[verify.typed_reference(f"BLAKE3: {self.sha256}")])
        self.assertEqual(r.status, "mismatch")                       # labelled: not tried as SHA-256


class Defaults(unittest.TestCase):
    def test_sha256_is_on_by_default(self):
        from PySide6.QtCore import QSettings
        from dfir_processor.gui.state import AppState
        from dfir_processor.gui.verify_ui import VerifyPanel
        with tempfile.TemporaryDirectory() as d:
            state = AppState.__new__(AppState)                       # no tool discovery, not the user's settings
            super(AppState, state).__init__()
            state.settings = QSettings(str(Path(d) / "s.ini"), QSettings.IniFormat)
            panel = mock.Mock(state=state)
            self.assertEqual(VerifyPanel.algos(panel), verify.ALGOS)
            state.verify_blake3 = False                              # BLAKE3 comes on top, it replaces nothing
            self.assertEqual(VerifyPanel.algos(panel), ("md5", "sha1", "sha256"))
            state.settings.sync()
            del state.settings


class QuickCheck(unittest.TestCase):
    """BLAKE3 only, against the hash that the last full verification saved in the case."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.data = media(6)
        self.cases = []

    def tearDown(self):
        for c in self.cases:
            c.close()
        self.tmp.cleanup()

    def _case(self, image: Path) -> Case:
        c = Case.create(self.dir / f"case{len(self.cases)}", CaseInfo(image_path=str(image), case_number="CASE-7"))
        self.cases.append(c)
        return c

    def _e01(self, stored=True) -> Path:
        p = self.dir / "disk.E01"
        write_e01(p, self.data, (digest("md5", self.data), digest("sha1", self.data)) if stored else None)
        return p

    def _full(self, case, **kw):
        r = verify.verify(Path(case.info.image_path), **kw)
        verify.record(case, r)
        return r

    def _quick(self, case):
        r = verify.verify(Path(case.info.image_path), quick=verify.quick_basis(case))
        verify.record(case, r)
        return r

    def test_unchanged(self):
        from dfir_processor.gui.verify_ui import integrity
        case = self._case(self._e01())
        self.assertIsNone(verify.quick_basis(case))                      # nothing verified yet
        full = self._full(case)
        before = integrity(case)
        for _ in range(2):                                               # the second one builds on the full one too
            r = self._quick(case)
            self.assertEqual((r.status, r.quick, r.since, r.basis), ("unchanged", True, full.finished, "verified"))
            self.assertEqual(r.computed, {"blake3": digest("blake3", self.data)})      # nothing else computed
            self.assertEqual(r.bytes_read, len(self.data))
            self.assertEqual([c["source"] for c in r.checks], [verify.SAVED])
        self.assertIn("Quick check, BLAKE3 only", verify.report_text(case.info, verify.latest(case)))
        after = integrity(case)                                          # the full verification stays the status
        self.assertEqual(after[:2], before[:2])
        self.assertRegex(after[2], "quick check .*: unchanged")

    def test_changed(self):
        image = self._e01()
        case = self._case(image)
        self._full(case)
        write_e01(image, self.data[:-1] + b"!")
        r = self._quick(case)
        self.assertEqual((r.status, r.quick), ("mismatch", True))
        self.assertIn("BLAKE3 differs from Last full verification", r.summary())
        self.assertIsNone(verify.quick_basis(case))                      # now only a full verification will do

    def test_needs_a_good_full_verification_with_blake3(self):
        case = self._case(self._e01())
        self._full(case, algos=("md5", "sha1", "sha256"))
        self.assertIsNone(verify.quick_basis(case))                      # no BLAKE3 saved (older cases)
        self._full(case)
        self.assertIsNotNone(verify.quick_basis(case))
        stop = threading.Event()
        stop.set()
        self._full(case, cancel=stop)
        self.assertIsNotNone(verify.quick_basis(case))                   # a stopped run changes nothing
        case.info.image_path = str(self.dir / "moved" / "DISK.e01")
        self.assertIsNotNone(verify.quick_basis(case))                   # moved: same evidence
        case.info.image_path = str(self.dir / "other.E01")
        self.assertIsNone(verify.quick_basis(case))                      # other evidence
        case.info.image_path = str(self.dir / "disk.E01")
        self._full(case, extra=[verify.typed_reference("ab" * 16)])
        self.assertIsNone(verify.quick_basis(case))                      # a mismatch since then

    def test_collection_reads_only_the_zip(self):
        z = Collection._zip(None, self.dir)
        case = self._case(z)
        self._full(case)
        r = self._quick(case)
        self.assertEqual((r.status, r.files_checked, r.bytes_read), ("unchanged", 0, z.stat().st_size), r.error)
        data = bytearray(z.read_bytes())
        data[40] ^= 1
        z.write_bytes(bytes(data))
        verify.record(case, verify.verify(z, quick=verify.quick_basis(case)))
        self.assertEqual(verify.latest(case).status, "mismatch")

    def test_unzipped_collection_has_no_quick_check(self):
        z = Collection._zip(None, self.dir)
        folder = self.dir / "Triage"
        zipfile.ZipFile(z).extractall(folder)
        case = self._case(folder)
        self.assertEqual(self._full(case).status, "verified")
        self.assertIsNone(verify.quick_basis(case))

    def test_later_checks_do_not_replace_a_baseline(self):
        from dfir_processor.gui.verify_ui import integrity
        image = self._e01(stored=False)
        case = self._case(image)
        self.assertEqual(verify.saved_baseline(case), [])
        self.assertEqual(self._full(case).status, "baseline")
        r = self._quick(case)
        self.assertEqual((r.status, r.basis), ("unchanged", "baseline"))
        self.assertEqual(integrity(case)[1], "Hashes recorded")          # still never compared with an acquisition hash
        r = self._full(case, extra=verify.saved_baseline(case))
        self.assertEqual((r.status, len(r.checks)), ("baseline", 4))
        self.assertIn("Unchanged", r.headline())
        write_e01(image, self.data[:-1] + b"!")
        for _ in range(2):                                               # asking again does not make it go away
            self.assertEqual(self._full(case, extra=verify.saved_baseline(case)).status, "mismatch")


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
