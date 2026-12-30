"""Evidence integrity: re-read the evidence, recompute its hashes and compare them with the
hashes recorded when it was acquired.

Where the expected hashes come from
  E01 (EWF1)          the MD5 / SHA-1 the acquiring tool stored inside the image (hash, digest
                      and xhash sections), and the Hexume Imager's <name>.case.json
  raw (dd, .001 ...)  <name>.case.json, an acquisition log (<image>.txt, "MD5 checksum: ..."),
                      or .md5 / .sha1 / .sha256 / .blake3 (.b3) files next to the image
  Imager collection   the container hashes in <name>.case.json, then every file in the .zip
                      against the per-file hashes in the manifest inside it
  folder              files against the collection manifest in it, if there is one. A folder inside an
                      unzipped collection (its C folder) points to the collection's top folder, and an
                      unzipped collection whose .zip is still next to it points to the .zip, which is the
                      better choice: only the .zip is covered by the hashes recorded at collection
  anything else       nothing to compare: the computed hashes become the baseline
The investigator can also type a hash from the acquisition paperwork. SHA-256 and BLAKE3 digests look the same
(64 hex characters): a typed one is checked as both, unless it is labelled ("BLAKE3: ..."). Everywhere else the
file or field that holds the hash names its algorithm.

E01 chunks carry their own checksum (Adler-32): every chunk is checked while it is read, so
damage is located even when the image has no stored hash.

Quick check: once a full verification has saved a BLAKE3 hash in the case, the evidence can be checked again with
BLAKE3 alone. It shows that nothing changed since that verification (status "unchanged"); it is not a new comparison
with the acquisition hashes. In the file cache it is about 4 times faster for a raw image and 2 to 3 times for an E01,
whose chunks have to be unpacked. The chunks are unpacked in several threads and hashed in order.

Nothing here writes to the evidence. The result is kept in the case (table `verifications`),
so every check, with what it was compared against, stays on record.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import queue
import re
import threading
import time
import zipfile
import zlib
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from blake3 import blake3

from .. import APP_NAME, __version__

ALGOS = ("md5", "sha1", "sha256", "blake3")
HEX_LEN = {32: "md5", 40: "sha1", 64: "sha256"}
SAME_LEN = {"sha256": "blake3"}      # digests of the same length: the length alone does not say which it is
DIGEST_LEN = {"md5": 32, "sha1": 40, "sha256": 64, "blake3": 64}
LABEL = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256", "blake3": "BLAKE3"}
SIDECAR_EXT = {"md5": (".md5", ".md5sum"), "sha1": (".sha1", ".sha1sum", ".sha"), "sha256": (".sha256", ".sha256sum"),
               "blake3": (".blake3", ".blake3sum", ".b3", ".b3sum")}
MANIFEST = "Hexume-Collection-Manifest.csv"
MANIFESTS = (MANIFEST, "DFIR-Collection-Manifest.csv")      # the second: collections made before the rename
BLOCK = 8 * 1024 * 1024
UNPACKERS = max(1, min(8, (os.cpu_count() or 2) // 2))      # threads that unpack E01 chunks; the rest hash and draw
RAW_EXT = {".dd", ".raw", ".img", ".bin", ".001", ".000"}
VM_EXT = {".vmdk", ".vhd", ".vhdx", ".vdi", ".qcow2"}
# what zipfile raises for a damaged entry; an OSError (the disk cannot be read) is not one of them
ZIP_DAMAGE = (zipfile.BadZipFile, zlib.error, EOFError, RuntimeError, UnicodeDecodeError)

SCHEMA = """
CREATE TABLE IF NOT EXISTS verifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started TEXT, finished TEXT, evidence TEXT, kind TEXT,
    status TEXT,            -- verified / unchanged / mismatch / read_errors / baseline / cancelled / failed
    summary TEXT,           -- one line for lists
    result TEXT,            -- JSON: VerifyResult
    tool TEXT
);
"""

Progress = Callable[[str, int, int], None]        # message, bytes done, bytes total


class VerifyError(Exception):
    pass


STORED = "Stored in the image"       # hashes the acquiring tool wrote into the image itself
SAVED = "Last full verification"         # saved in the case: what a quick check compares with
BASELINE = "First recorded in this case"      # no acquisition hash: what a later verification compares with
OLD_SOURCES = {"Stored in the E01": STORED}      # names used by 0.3.0, in saved results


# =============================================================================== data
@dataclass
class Reference:
    """A hash recorded somewhere else, to compare against."""
    source: str             # e.g. "Stored in the image", "Imager record (.case.json)"
    algo: str
    value: str
    alt: str = ""          # the algorithm it may be instead (typed, 64 hex characters, not labelled)


@dataclass
class Inspection:
    """What a quick look at the evidence found (no full read)."""
    path: str
    kind: str                       # ewf / raw / zip / vm / folder / file
    files: list[str] = field(default_factory=list)
    size: int = 0                   # bytes that a verification reads (media size for E01)
    format: str = ""                # e.g. "E01 · 5 segments · 14.9 GiB"
    references: list[Reference] = field(default_factory=list)
    notes: dict = field(default_factory=dict)        # acquisition notes stored in the image
    record: str = ""                # the Imager's .case.json, if found
    record_intact: bool | None = None   # .case.json matches its .sha256 file
    manifest_entries: int = 0       # files listed in a collection manifest
    content_size: int = 0           # collection: bytes of the files in it (size also counts the .zip itself)
    collection_root: str = ""       # folder: it is part of an unzipped collection whose top folder is this
    original_zip: str = ""          # unzipped collection: its .zip, still next to it
    problems: list[str] = field(default_factory=list)

    @property
    def verifiable(self) -> bool:
        return bool(self.references or self.manifest_entries)


@dataclass
class Check:
    source: str
    algo: str
    expected: str
    computed: str

    @property
    def match(self) -> bool:
        return self.expected.lower() == self.computed.lower()


@dataclass
class VerifyResult:
    status: str = ""
    kind: str = ""
    evidence: str = ""
    computed: dict = field(default_factory=dict)          # algo -> hex
    checks: list = field(default_factory=list)            # [Check as dict]
    bytes_read: int = 0
    seconds: float = 0.0
    started: str = ""
    finished: str = ""
    bad_chunks: list = field(default_factory=list)        # [{"offset", "reason"}] (E01)
    files_checked: int = 0                                # collections
    # [{"path", "algo", "expected", "computed"}]; damaged in the .zip: computed is "" and "reason" says why
    files_mismatched: list = field(default_factory=list)
    files_missing: list = field(default_factory=list)
    files_unlisted: list = field(default_factory=list)
    record_intact: bool | None = None
    quick: bool = False                                   # quick check: BLAKE3 only, against a saved verification
    since: str = ""                                       # quick check: when that verification finished
    basis: str = ""                                       # quick check: its status (verified / baseline)
    error: str = ""
    tool: str = f"{APP_NAME} {__version__}"

    @property
    def mismatches(self) -> list[dict]:
        return [c for c in self.checks if c["expected"].lower() != c["computed"].lower()]

    def headline(self) -> str:
        if self.status == "baseline" and self.checks:
            return "Unchanged since the hashes were first recorded"
        return {
            "verified": "Evidence verified",
            "unchanged": "Unchanged since the last full verification",
            "mismatch": "Hashes do not match",
            "read_errors": "Read errors in the evidence",
            "baseline": "Hashes recorded (nothing to compare against)",
            "cancelled": "Verification stopped",
            "failed": "Verification could not finish",
        }.get(self.status, self.status)

    def summary(self) -> str:
        algos = ", ".join(LABEL[a] for a in ALGOS if a in {c["algo"] for c in self.checks})
        if self.status == "verified":
            parts = [f"{algos} match"] if algos else []
            if self.files_checked:
                parts.append(f"{self.files_checked:,} files match the manifest")
            return "; ".join(parts)
        if self.status == "unchanged":
            return f"Quick check: {algos} matches"
        if self.status == "mismatch":
            parts = [f"{LABEL[c['algo']]} differs from {c['source']}" for c in self.mismatches]
            if self.files_mismatched:
                parts.append(f"{len(self.files_mismatched)} file(s) differ from the manifest")
            if self.files_missing:
                parts.append(f"{len(self.files_missing)} file(s) missing")
            return "; ".join(parts)
        if self.status == "read_errors":
            return f"{len(self.bad_chunks)} damaged chunk(s)"
        if self.status == "baseline":
            return ", ".join(f"{LABEL[a]} {v[:12]}…" for a, v in self.computed.items())
        return self.error or self.headline()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


# ======================================================================= references
def _hex(value: str) -> str:
    v = re.sub(r"[\s:]", "", value or "").lower()
    return v if re.fullmatch(r"[0-9a-f]+", v) and len(v) in HEX_LEN and set(v) != {"0"} else ""


def typed_reference(text: str) -> Reference | None:
    """A hash typed by the investigator. The algorithm follows from a label in front of it ("BLAKE3: ...") or from
    the length; 64 characters without a label can be SHA-256 or BLAKE3 (Reference.alt)."""
    m = re.match(r"\s*(md5|sha-?1|sha-?256|blake-?3)(?![0-9a-z])\s*[:=]?\s*(.*)", text or "", re.I | re.S)
    named = m.group(1).lower().replace("-", "") if m else ""
    v = _hex(m.group(2) if m else text)
    if not v or (named and DIGEST_LEN[named] != len(v)):
        return None
    algo = named or HEX_LEN[len(v)]
    return Reference("Entered by the investigator", algo, v, "" if named else SAME_LEN.get(algo, ""))


def find_record(path: Path) -> Path | None:
    from .case import find_imager_record
    return find_imager_record(path) if path.is_file() else (
        path.with_name(path.name + ".case.json") if path.with_name(path.name + ".case.json").exists() else None)


def _record_refs(record: Path, container: bool) -> tuple[list[Reference], bool | None]:
    """Hashes from the Imager's .case.json, and whether the record matches its .sha256 file."""
    try:
        data = json.loads(record.read_text(encoding="utf-8"))
    except Exception:
        return [], None
    a = data.get("acquisition", {})
    hashes = (a.get("containerHashes") if container else None) or a.get("hashes") or {}
    refs = [Reference("Imager record (.case.json)", k, _hex(hashes.get(k, ""))) for k in ALGOS
            if _hex(hashes.get(k, ""))]
    intact = None
    side = record.with_name(record.name + ".sha256")
    if side.exists():
        m = re.search(r"[0-9a-fA-F]{64}", side.read_text(encoding="utf-8", errors="replace"))
        if m:
            intact = hashlib.sha256(record.read_bytes()).hexdigest() == m.group(0).lower()
    return refs, intact


def _sidecar_refs(image: Path) -> list[Reference]:
    """<image>.md5 / .sha1 / .sha256 / .blake3 files and acquisition logs (<image>.txt: "MD5 checksum: ...")."""
    refs: list[Reference] = []
    stems = {image.name, image.stem}
    for stem in stems:
        for algo in ALGOS:
            for ext in SIDECAR_EXT[algo]:
                p = image.with_name(stem + ext)
                if p.exists() and p.stat().st_size < 1_000_000:
                    m = re.search(r"\b([0-9a-fA-F]{%d})\b" % DIGEST_LEN[algo],
                                  p.read_text(encoding="utf-8", errors="replace"))
                    if m:
                        refs.append(Reference(f"{p.name}", algo, m.group(1).lower()))
        log = image.with_name(stem + ".txt")
        if log.exists() and log.stat().st_size < 5_000_000:
            text = log.read_text(encoding="utf-8", errors="replace")
            for algo, pat in (("md5", r"MD5 checksum:\s*([0-9a-fA-F]{32})"),
                              ("sha1", r"SHA1 checksum:\s*([0-9a-fA-F]{40})"),
                              ("sha256", r"SHA256 checksum:\s*([0-9a-fA-F]{64})"),
                              ("blake3", r"BLAKE3 checksum:\s*([0-9a-fA-F]{64})")):
                m = re.search(pat, text)
                if m:
                    refs.append(Reference(f"Acquisition log ({log.name})", algo, m.group(1).lower()))
    seen, out = set(), []
    for r in refs:
        if (r.source, r.algo) not in seen:
            seen.add((r.source, r.algo))
            out.append(r)
    return out


# ============================================================================ EWF (E01)
def _ewf(paths: list[Path]):
    from dissect.evidence.ewf import EWF
    return EWF([Path(p) for p in paths])


def _sections(ewf, idx: int):
    seg = ewf.segment(idx)
    for s in seg.sections:
        yield seg, s


def _ewf_stored_hashes(ewf, n: int) -> list[Reference]:
    """MD5 / SHA-1 the acquiring tool stored in the image (usually in the last segment)."""
    found: dict[str, str] = {}
    for idx in reversed(range(n)):
        for seg, s in _sections(ewf, idx):
            if s.type not in (b"hash", b"digest", b"xhash"):
                continue
            seg.fh.seek(s.data_offset)
            data = seg.fh.read(max(0, min(s.size, 1_000_000)))
            if s.type == b"digest" and len(data) >= 36:
                found.setdefault("md5", _hex(data[:16].hex()))
                found.setdefault("sha1", _hex(data[16:36].hex()))
            elif s.type == b"hash" and len(data) >= 16:
                found.setdefault("md5", _hex(data[:16].hex()))
            elif s.type == b"xhash":
                try:
                    xml = zlib.decompress(data).decode("utf-8", errors="replace")
                except zlib.error:
                    continue
                for algo, tag in (("md5", "md5"), ("sha1", "sha1"), ("sha256", "sha256")):
                    m = re.search(rf"<{tag}>\s*([0-9a-fA-F]+)\s*</{tag}>", xml)
                    if m:
                        found.setdefault(algo, _hex(m.group(1)))
        if found:
            break
    return [Reference(STORED, a, v) for a, v in found.items() if v]


HEADER_KEYS = {"c": "case_number", "n": "evidence_number", "a": "description", "e": "examiner", "t": "notes",
               "av": "software", "ov": "os", "m": "acquired", "u": "system_date", "md": "model", "sn": "serial"}


def _ewf_header(ewf) -> dict:
    """Acquisition notes the acquiring tool wrote into the image (case number, examiner, date ...)."""
    best = None
    for seg, s in _sections(ewf, 0):
        if s.type in (b"header2", b"header") and (best is None or s.type == b"header2"):
            best = (seg, s)
    if not best:
        return {}
    seg, s = best
    seg.fh.seek(s.data_offset)
    try:
        raw = zlib.decompress(seg.fh.read(s.size))
    except zlib.error:
        return {}
    text = raw.decode("utf-16") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("latin-1")
    lines = [ln.rstrip("\r") for ln in text.split("\n")]
    for i, ln in enumerate(lines):
        if ln.strip() == "main" and i + 2 < len(lines):
            keys, vals = lines[i + 1].split("\t"), lines[i + 2].split("\t")
            out = {}
            for k, v in zip(keys, vals):
                k = k.strip()
                if k in HEADER_KEYS and v.strip():
                    out[HEADER_KEYS[k]] = _ewf_date(v.strip()) if k in ("m", "u") else v.strip()
            return out
    return {}


def _ewf_date(v: str) -> str:
    try:
        if v.isdigit():                                     # header2: Unix time
            return datetime.fromtimestamp(int(v), timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        parts = [int(x) for x in v.split()]                 # header: "2026 11 29 22 22 11"
        if len(parts) >= 6:
            return datetime(*parts[:6]).strftime("%Y-%m-%d %H:%M:%S")
    except (ValueError, OverflowError, OSError):
        pass
    return v


def _ewf_media_size(ewf) -> int:
    v = ewf.volume.volume
    total = getattr(v, "total_sector_count", 0) or 0
    return int(total) * ewf.volume.sector_size if total else int(ewf.size)


def _ewf_unpack(buf: bytes, spans: list[tuple[int, int, bool]], chunk_size: int) -> tuple[bytes, list]:
    """The media bytes of neighbouring chunks, each checked against its own checksum. spans: (offset in buf, stored
    size, compressed). Returns the bytes and the damaged chunks, [(offset in the bytes, reason)]."""
    view, out, bad, at = memoryview(buf), [], [], 0
    for off, size, comp in spans:
        raw = view[off:off + size]
        reason = ""
        if size <= 0:
            reason = "the chunk table is damaged"
        elif len(raw) < size:
            reason = "the segment file ends early"
        elif comp:
            try:
                data = zlib.decompress(raw, bufsize=chunk_size)      # zlib checks the chunk's Adler-32 itself
            except zlib.error as e:
                reason = f"cannot be decompressed ({e})"
        else:
            data = raw[:-4]
            if zlib.adler32(data) != int.from_bytes(raw[-4:], "little"):
                reason = "checksum does not match"
        if reason:
            data = b"\0" * chunk_size                 # keep the offsets of what follows right
            bad.append((at, reason))
        out.append(data)
        at += len(data)
    return b"".join(out), bad


def _ewf_jobs(ewf, n: int):
    """Read the segments in order: (stored bytes, spans) of about BLOCK bytes of media each, for _ewf_unpack."""
    chunk_size = ewf.volume.sector_count * ewf.volume.sector_size
    per_job = max(1, BLOCK // chunk_size)
    most = 2 * chunk_size + 65536                    # no real chunk is larger; a damaged table can claim gigabytes
    for idx in range(n):
        seg = ewf.segment(idx)
        fh = seg.fh
        for table in seg.tables:
            base, entries, num = table.base_offset, table.entries, table.num_entries
            spans = []
            for j in range(num):
                off = base + (entries[j] & 0x7FFFFFFF)
                comp = entries[j] >> 31 == 1
                if j + 1 == num:
                    sec = table.section
                    if off < sec.offset:
                        size = sec.offset - off
                    elif off < sec.offset + sec.size:
                        size = sec.offset + sec.size - off
                    else:
                        raise VerifyError(f"{Path(fh.name).name}: unknown size of the last chunk in a table")
                else:
                    size = base + (entries[j + 1] & 0x7FFFFFFF) - off
                spans.append((off, min(size, most), comp))
            i = 0
            while i < len(spans):                    # neighbouring chunks are read in one go; one with a damaged
                #                                      table entry on its own, so that it does not affect the others
                start = spans[i][0]
                k = i
                while k + 1 < len(spans) and k + 1 - i < per_job and spans[k][1] > 0 and spans[k + 1][1] > 0 \
                        and spans[k + 1][0] == spans[k][0] + spans[k][1] \
                        and spans[k + 1][0] + spans[k + 1][1] - start <= 2 * BLOCK:
                    k += 1
                fh.seek(start)
                yield (fh.read(max(0, spans[k][0] + spans[k][1] - start)),
                       [(off - start, size, comp) for off, size, comp in spans[i:k + 1]])
                i = k + 1


def _ewf_blocks(ewf, n: int, cancel: threading.Event):
    """Yield (media bytes, [(offset in them, reason)]) for the whole image, in order. This thread reads the segments;
    the chunks are unpacked and checked in UNPACKERS threads (zlib releases the GIL), a few blocks ahead."""
    chunk_size = ewf.volume.sector_count * ewf.volume.sector_size
    pool = ThreadPoolExecutor(UNPACKERS, thread_name_prefix="ewf-unpack")
    waiting: deque = deque()
    try:
        for buf, spans in _ewf_jobs(ewf, n):
            if cancel.is_set():
                return
            waiting.append(pool.submit(_ewf_unpack, buf, spans, chunk_size))
            if len(waiting) > UNPACKERS + 1:         # bounds the memory: the hashing sets the pace
                yield waiting.popleft().result()
        while waiting and not cancel.is_set():
            yield waiting.popleft().result()
    finally:
        pool.shutdown(wait=True, cancel_futures=True)


# ============================================================================== hashing
def new_hash(algo: str):
    """A hash object for one of ALGOS (hashlib has no BLAKE3; its default 256-bit digest is what b3sum prints)."""
    return blake3() if algo == "blake3" else hashlib.new(algo)


class _Hasher:
    """The chosen hashes in parallel threads (hashlib and blake3 release the GIL on large blocks)."""

    def __init__(self, algos):
        self.h = {a: new_hash(a) for a in algos}
        self.q = {a: queue.Queue(maxsize=6) for a in algos}
        self.t = [threading.Thread(target=self._run, args=(a,), daemon=True, name=f"hash-{a}") for a in algos]
        for t in self.t:
            t.start()

    def _run(self, algo):
        h, q = self.h[algo], self.q[algo]
        while True:
            b = q.get()
            if b is None:
                return
            h.update(b)

    def update(self, block: bytes):
        for q in self.q.values():
            q.put(block)

    def finish(self) -> dict:
        for q in self.q.values():
            q.put(None)
        for t in self.t:
            t.join()
        return {a: h.hexdigest() for a, h in self.h.items()}


class _Meter:
    def __init__(self, progress: Progress | None, total: int, verb: str):
        self.progress, self.total, self.verb = progress, total, verb
        self.done, self.t0, self.last = 0, time.time(), 0.0

    def add(self, n: int, force=False):
        self.done += n
        now = time.time()
        if self.progress and (force or now - self.last > 0.25):
            self.last = now
            self.progress(self.verb, self.done, self.total)


# =============================================================================== inspect
def _raw_parts(path: Path) -> list[Path]:
    """image.001, image.002, ... (or one file)."""
    m = re.fullmatch(r"(.*)\.(\d{3})", path.name)
    if not m:
        return [path]
    parts, n = [], int(m.group(2))
    while True:
        p = path.with_name(f"{m.group(1)}.{n:03d}")
        if not p.exists():
            break
        parts.append(p)
        n += 1
    return parts or [path]


def size_text(n: int) -> str:
    """One way of writing sizes everywhere: decimal units first (as on the drive's label), binary in brackets
    (as Windows Explorer counts), e.g. "16.0 GB (14.9 GiB)"."""
    if n < 1000:
        return f"{n} bytes"
    dec = next(f"{n / d:.1f} {u}" for u, d in (("TB", 1000 ** 4), ("GB", 1000 ** 3), ("MB", 1000 ** 2), ("KB", 1000))
               if n >= d)
    binary = next(f"{n / d:.1f} {u}" for u, d in (("TiB", 1024 ** 4), ("GiB", 1024 ** 3), ("MiB", 1024 ** 2),
                                                  ("KiB", 1024), ("bytes", 1)) if n >= d)
    return f"{dec} ({binary})"


_gib = size_text


def inspect(path: Path) -> Inspection:
    """Look at the evidence without reading it all: what it is, its parts, and what it can be checked against."""
    from .evidence import ewf_segments
    path = Path(path)
    ins = Inspection(path=str(path), kind="file")
    if path.is_dir():
        ins.kind = "folder"
        man = next((path / m for m in MANIFESTS if (path / m).exists()), None)
        if man:
            rows = _manifest_rows(man.read_bytes())
            ins.manifest_entries = len(rows)
            ins.size = sum(int(r.get("size") or 0) for r in rows)
        ins.format = f"Folder · {ins.manifest_entries:,} files in its collection manifest" if ins.manifest_entries \
            else "Folder"
        ins.content_size = ins.size
        rec = find_record(path) or next(iter(sorted(path.glob("*.case.json"))), None)   # unzipped: a copy inside
        if rec:
            ins.record = str(rec)
            _refs, ins.record_intact = _record_refs(rec, container=False)   # its hashes are the .zip's, not a folder's
        if man:
            z = original_zip(path, rec)
            if z:
                ins.original_zip = str(z)
        else:
            root = collection_above(path)
            if root:
                ins.collection_root = str(root)
        return ins

    ext = path.suffix.lower()
    segs = ewf_segments(path) if ext.startswith(".e") or ext.startswith(".l") or ext.startswith(".s") else []
    if segs:
        ins.kind = "ewf"
        ins.files = [str(p) for p in segs]
        ewf = _ewf(segs)
        try:
            ins.size = _ewf_media_size(ewf)
            ins.references = _ewf_stored_hashes(ewf, len(segs))
            ins.notes = _ewf_header(ewf)
        finally:
            _close_ewf(ewf)
        ins.format = f"E01 · {len(segs)} segment{'s' if len(segs) != 1 else ''} · {_gib(ins.size)}"
    elif ext == ".zip":
        ins.kind = "zip"
        ins.files = [str(path)]
        ins.size = path.stat().st_size
        try:
            with zipfile.ZipFile(path) as z:
                found = next((m for m in MANIFESTS if m in z.namelist()), None)
                if found:
                    rows = _manifest_rows(z.read(found))
                    ins.manifest_entries = len(rows)
                    ins.content_size = sum(i.file_size for i in z.infolist())
                    ins.size += ins.content_size          # the .zip is read once, then every file in it
        except ZIP_DAMAGE as e:
            ins.problems.append(f"The .zip cannot be read: {e}")
        ins.format = f"Collection · {ins.manifest_entries:,} files" if ins.manifest_entries else "ZIP archive"
    else:
        ins.kind = "vm" if ext in VM_EXT else "raw" if ext in RAW_EXT else "file"
        parts = _raw_parts(path)
        ins.files = [str(p) for p in parts]
        ins.size = sum(p.stat().st_size for p in parts)
        ins.format = ({"vm": "Virtual disk", "raw": "Raw image"}.get(ins.kind, "File")
                      + (f" · {len(parts)} parts" if len(parts) > 1 else "") + f" · {_gib(ins.size)}")
        ins.references += _sidecar_refs(path)
    rec = find_record(path)
    if rec:
        ins.record = str(rec)
        refs, ins.record_intact = _record_refs(rec, container=ins.kind == "zip")
        ins.references += refs
    return ins


def collection_above(folder: Path, levels: int = 3) -> Path | None:
    """The top folder of the unzipped collection that ``folder`` is part of (e.g. folder = <collection>/C),
    or None. The folder must be listed in that collection's manifest."""
    folder = Path(folder)
    cur = folder
    for _ in range(levels):
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
        man = next((cur / m for m in MANIFESTS if (cur / m).is_file()), None)
        if man is None:
            continue
        rel = folder.relative_to(cur).as_posix().lower().rstrip("/") + "/"
        try:
            rows = _manifest_rows(man.read_bytes())
        except OSError:
            return None
        if any((r.get("archive_path") or "").replace("\\", "/").lower().startswith(rel) for r in rows):
            return cur
        return None
    return None


def original_zip(folder: Path, record: Path | None = None) -> Path | None:
    """The .zip an unzipped collection came from, if it is still next to it (named in its record, or
    <folder name>.zip beside the folder) and holds a collection manifest."""
    folder = Path(folder)
    names: list[Path] = []
    for rec in [r for r in (record, folder / (folder.name + ".case.json")) if r]:
        try:
            container = json.loads(Path(rec).read_text(encoding="utf-8")).get("image", {}).get("container", "")
        except (OSError, ValueError):
            container = ""
        if container:
            names += [Path(rec).parent / container, folder.parent / container]
    names.append(folder.parent / (folder.name + ".zip"))
    seen = set()
    for z in names:
        key = str(z).lower()
        if key in seen or z.parent == folder:
            continue
        seen.add(key)
        try:
            if z.is_file() and zipfile.is_zipfile(z):
                with zipfile.ZipFile(z) as zf:
                    if any(m in zf.namelist() for m in MANIFESTS):
                        return z
        except (OSError, zipfile.BadZipFile):
            continue
    return None


def _close_ewf(ewf):
    for s in list(getattr(ewf, "_segments", {}).values()):
        try:
            s.fh.close()
        except Exception:
            pass


def _manifest_rows(data: bytes) -> list[dict]:
    text = data.decode("utf-8-sig", errors="replace")
    rows = []
    for r in csv.DictReader(io.StringIO(text)):
        if (r.get("archive_path") or "").strip() and any(_hex(r.get(a, "")) for a in ALGOS):
            rows.append(r)
    return rows


# ================================================================================ verify
def verify(path: Path, algos=ALGOS, extra: list[Reference] | None = None, progress: Progress | None = None,
           cancel: threading.Event | None = None, inspection: Inspection | None = None,
           quick: VerifyResult | None = None) -> VerifyResult:
    """Read the whole evidence once, hash it and compare. Never raises for a bad image: the result says why.
    quick: an earlier full verification (quick_basis). Only BLAKE3 is computed and compared with the one saved there,
    and with a BLAKE3 recorded at acquisition; the files in a collection .zip are covered by the .zip's own hash."""
    path = Path(path)
    cancel = cancel or threading.Event()
    ins = inspection or inspect(path)
    algos = tuple(a for a in ALGOS if a in algos) or ALGOS
    refs = list(ins.references) + [r for r in (extra or []) if r]
    # always compute what a reference needs, even if not asked for
    algos = tuple(a for a in ALGOS if a in algos or any(a in (r.algo, r.alt) for r in refs))
    res = VerifyResult(kind=ins.kind, evidence=str(path), started=_now(), record_intact=ins.record_intact)
    if quick:
        algos = ("blake3",)
        refs = [Reference(SAVED, "blake3", quick.computed["blake3"])]
        refs += [r for r in ins.references if r.algo == "blake3"]
        res.quick, res.since, res.basis = True, quick.finished, quick.status
    t0 = time.time()
    try:
        if ins.kind == "ewf":
            _verify_ewf(ins, algos, res, progress, cancel)
        elif ins.kind == "zip":
            _verify_stream([Path(ins.path)], algos, res, progress, cancel, ins.size - ins.content_size * bool(quick),
                           "Hashing the collection")
            if not cancel.is_set() and ins.manifest_entries and not quick:
                with zipfile.ZipFile(path) as z:
                    _verify_entries(_ZipSource(z), algos, res, progress, cancel, ins.size, res.bytes_read)
        elif ins.kind == "folder":
            if ins.manifest_entries:
                _verify_entries(_DirSource(path), algos, res, progress, cancel, ins.size, 0)
        else:
            _verify_stream([Path(f) for f in ins.files], algos, res, progress, cancel, ins.size, "Hashing")
    except Exception as e:                    # unreadable segment, I/O error ... : say so, keep what was found
        res.error = str(e) or type(e).__name__
        res.status = "failed"
    res.seconds = round(time.time() - t0, 1)
    res.finished = _now()
    if cancel.is_set() and res.status != "failed":
        res.status, res.computed = "cancelled", {}
        return res
    if res.status == "failed":
        return res
    for r in refs:
        algo, source = r.algo, r.source
        if r.alt and r.value.lower() != res.computed.get(algo):
            if r.value.lower() == res.computed.get(r.alt):
                algo = r.alt
            else:
                source += f" (checked as {LABEL[algo]} and as {LABEL[r.alt]})"
        if algo in res.computed:
            res.checks.append(asdict(Check(source, algo, r.value, res.computed[algo])))
    if res.mismatches or res.files_mismatched or res.files_missing:
        res.status = "mismatch"
    elif res.bad_chunks:
        res.status = "read_errors"
    elif quick:
        res.status = "unchanged"
    elif res.files_checked or any(c["source"] != BASELINE for c in res.checks):
        res.status = "verified"
    else:
        res.status = "baseline"
    return res


def _verify_ewf(ins: Inspection, algos, res: VerifyResult, progress, cancel):
    paths = [Path(f) for f in ins.files]
    ewf = _ewf(paths)
    try:
        total = _ewf_media_size(ewf)
        meter = _Meter(progress, total, "Reading the image")
        hasher = _Hasher(algos)
        blocks = _ewf_blocks(ewf, len(paths), cancel)
        try:
            for data, bad in blocks:
                res.bad_chunks += [{"offset": meter.done + at, "reason": reason} for at, reason in bad
                                   if meter.done + at < total]
                left = total - meter.done
                if left <= 0:
                    break
                data = data[:left]
                hasher.update(data)
                meter.add(len(data))
            meter.add(0, force=True)
        finally:
            blocks.close()
            computed = hasher.finish()
        res.bytes_read = meter.done
        if not cancel.is_set():
            if meter.done < total:
                raise VerifyError(f"The image ends early: {meter.done:,} of {total:,} bytes could be read")
            res.computed = computed
    finally:
        _close_ewf(ewf)


def _verify_stream(files: list[Path], algos, res: VerifyResult, progress, cancel, total: int, verb: str):
    meter = _Meter(progress, total, verb)
    hasher = _Hasher(algos)
    try:
        for p in files:
            with open(p, "rb", buffering=0) as f:
                while not cancel.is_set():
                    b = f.read(BLOCK)
                    if not b:
                        break
                    hasher.update(b)
                    meter.add(len(b))
            if cancel.is_set():
                break
    finally:
        computed = hasher.finish()
    meter.add(0, force=True)
    res.bytes_read += meter.done
    if not cancel.is_set():
        res.computed = computed


class _ZipSource:
    def __init__(self, z: zipfile.ZipFile):
        self.z = z
        self.names = {n.replace("\\", "/") for n in z.namelist() if not n.endswith("/")}

    def open(self, name):
        return self.z.open(name)


class _DirSource:
    def __init__(self, root: Path):
        self.root = root
        self.names = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}

    def open(self, name):
        return open(self.root / name, "rb")


def _manifest_of(src) -> bytes:
    with src.open(next((m for m in MANIFESTS if m in src.names), MANIFEST)) as f:
        return f.read()


def _verify_entries(src, algos, res: VerifyResult, progress, cancel, total: int, done: int):
    """Every file listed in the collection manifest, hashed and compared with its listed hashes."""
    rows = _manifest_rows(_manifest_of(src))
    meter = _Meter(progress, total, "Checking the files in the collection")
    meter.done = done
    listed = set()
    for r in rows:
        if cancel.is_set():
            return
        name = r["archive_path"].strip().replace("\\", "/")
        listed.add(name)
        want = {a: _hex(r.get(a, "")) for a in ALGOS if _hex(r.get(a, ""))}
        if name not in src.names:
            res.files_missing.append(name)
            continue
        hs = {a: new_hash(a) for a in want}
        res.files_checked += 1
        try:
            with src.open(name) as f:
                while True:
                    b = f.read(BLOCK)
                    if not b:
                        break
                    for h in hs.values():
                        h.update(b)
                    meter.add(len(b))
        except ZIP_DAMAGE as e:                 # not as it was collected; the other files are still checked
            a = next(a for a in reversed(ALGOS) if a in want)
            res.files_mismatched.append({"path": name, "algo": a, "expected": want[a], "computed": "",
                                         "reason": str(e) or type(e).__name__})
            continue
        for a, v in want.items():
            got = hs[a].hexdigest()
            if got != v:
                res.files_mismatched.append({"path": name, "algo": a, "expected": v, "computed": got})
                break
    meter.add(0, force=True)
    res.files_unlisted = sorted(n for n in src.names - listed if n not in MANIFESTS)[:500]
    if not res.computed and res.kind == "folder":
        res.computed = {}


# ================================================================================ record
def ensure_schema(case) -> None:
    case.db.executescript(SCHEMA)


def record(case, res: VerifyResult) -> int:
    ensure_schema(case)
    cur = case.execute("INSERT INTO verifications(started, finished, evidence, kind, status, summary, result, tool) "
                       "VALUES (?,?,?,?,?,?,?,?)",
                       (res.started, res.finished, res.evidence, res.kind, res.status, res.summary(),
                        json.dumps(asdict(res)), res.tool))
    case.log(f"Verification: {res.headline()} - {res.summary()} ({res.bytes_read:,} bytes, {res.seconds} s)")
    for c in res.checks:
        case.log(f"  {LABEL[c['algo']]} {c['computed']} vs {c['source']} {c['expected']}: "
                 f"{'match' if c['expected'] == c['computed'] else 'DIFFERENT'}")
    return int(cur.lastrowid)


def _load(row) -> VerifyResult:
    data = json.loads(row[0])
    known = {k: v for k, v in data.items() if k in VerifyResult.__dataclass_fields__}
    for c in known.get("checks") or []:
        c["source"] = OLD_SOURCES.get(c.get("source"), c.get("source"))
    return VerifyResult(**known)


def history(case) -> list[VerifyResult]:
    """Every verification of the case's evidence, newest first."""
    ensure_schema(case)
    return [_load(r) for r in case.execute("SELECT result FROM verifications ORDER BY id DESC").fetchall()]


def latest(case) -> VerifyResult | None:
    """The newest finished check (stopped runs do not count)."""
    ensure_schema(case)
    row = case.execute("SELECT result FROM verifications WHERE status != 'cancelled' ORDER BY id DESC LIMIT 1"
                       ).fetchone()
    return _load(row) if row else None


def _same_evidence(case, res: VerifyResult) -> bool:
    """The case's evidence may have moved to another folder or drive, but it keeps its name."""
    return bool(res.evidence) and Path(res.evidence).name.lower() == Path(case.info.image_path).name.lower()


def quick_basis(case) -> VerifyResult | None:
    """The full verification a quick check can build on: the newest one, if it was good and saved a BLAKE3 hash.
    None after a mismatch, read errors or a failure: those need a full verification."""
    for res in history(case):
        if res.status in ("cancelled", "unchanged"):
            continue
        good = res.status in ("verified", "baseline") and res.kind != "folder" and res.computed.get("blake3")
        return res if good and _same_evidence(case, res) else None
    return None


def saved_baseline(case) -> list[Reference]:
    """The hashes first recorded in this case when there was nothing to compare against. Without them, verifying
    evidence that has no acquisition hash would accept any change as the new baseline."""
    first = next((r for r in reversed(history(case)) if r.status == "baseline" and _same_evidence(case, r)), None)
    return [Reference(BASELINE, a, v) for a, v in first.computed.items() if a in ALGOS] if first else []


def report_text(case_info, res: VerifyResult) -> str:
    """Plain-text verification report, for the case file."""
    lines = ["Evidence verification report", "=" * 30, "",
             f"Result:      {res.headline()}", f"Detail:      {res.summary()}",
             f"Evidence:    {res.evidence}", f"Case:        {case_info.case_number}  Evidence: {case_info.evidence_number}",
             f"Examiner:    {case_info.investigator}", f"Started:     {res.started}", f"Finished:    {res.finished}",
             f"Bytes read:  {res.bytes_read:,} in {res.seconds} s", f"Tool:        {res.tool}", "", "Computed:"]
    if res.quick:
        lines[-2:-2] = [f"Type:        Quick check, BLAKE3 only, against the full verification of {res.since}"
                        + (" (which had no acquisition hash to compare against)" if res.basis == "baseline" else "")]
    lines += [f"  {LABEL[a]:<8} {v}" for a, v in res.computed.items()]
    if res.checks:
        lines += ["", "Compared with:"]
        for c in res.checks:
            ok = c["expected"].lower() == c["computed"].lower()
            lines.append(f"  {LABEL[c['algo']]:<8} {c['expected']}  {c['source']}  -> {'MATCH' if ok else 'DIFFERENT'}")
    if res.record_intact is not None:
        lines += ["", f"Imager record (.case.json) unchanged since acquisition: {'yes' if res.record_intact else 'NO'}"]
    if res.files_checked or res.files_missing or res.files_mismatched:
        lines += ["", f"Files checked against the manifest: {res.files_checked:,}",
                  f"Files that differ: {len(res.files_mismatched)}", f"Files missing: {len(res.files_missing)}"]
        lines += [f"  damaged in the .zip: {m['path']} ({m['reason']})" if m.get("reason") else
                  f"  differs: {m['path']} ({LABEL[m['algo']]})" for m in res.files_mismatched[:200]]
        lines += [f"  missing: {m}" for m in res.files_missing[:200]]
    if res.bad_chunks:
        lines += ["", f"Damaged chunks: {len(res.bad_chunks)}"]
        lines += [f"  at byte {b['offset']:,}: {b['reason']}" for b in res.bad_chunks[:200]]
    if res.error:
        lines += ["", f"Error: {res.error}"]
    return "\n".join(lines) + "\n"
