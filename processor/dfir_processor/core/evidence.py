"""Read-only access to evidence: forensic images (via dissect) or folders.

All paths use one convention: drive letter + forward slashes, case-insensitive
like NTFS, e.g. "C:/Windows/System32/config/SYSTEM".

Backends
  DissectSource    E01/Ex01/raw/VMDK/VHD(X)... through dissect.target
  DirectorySource  a folder: KAPE/triage output, or an image mounted elsewhere
"""

from __future__ import annotations

import fnmatch
import os
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import BinaryIO, Iterator


@dataclass
class FileStat:
    size: int = 0
    mtime: str = ""          # ISO 8601 UTC (for display / records)
    atime: str = ""
    ctime: str = ""
    btime: str = ""
    mtime_ts: float = 0.0    # POSIX seconds (for the mount)
    atime_ts: float = 0.0
    ctime_ts: float = 0.0
    btime_ts: float = 0.0


def _ts(value) -> float:
    if value in (None, ""):
        return 0.0
    if isinstance(value, datetime):
        return value.timestamp()
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def make_stat(size, mtime, atime, ctime, btime) -> "FileStat":
    return FileStat(size=int(size or 0), mtime=_iso(mtime), atime=_iso(atime), ctime=_iso(ctime), btime=_iso(btime),
                    mtime_ts=_ts(mtime), atime_ts=_ts(atime), ctime_ts=_ts(ctime), btime_ts=_ts(btime))


@dataclass
class EvidenceInfo:
    kind: str = ""                   # "image" / "folder"
    path: str = ""
    os: str = ""
    os_version: str = ""
    hostname: str = ""
    system_drive: str = "C:"
    drives: list[str] = field(default_factory=list)
    volumes: list[dict] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _iso(ts) -> str:
    if ts in (None, 0, ""):
        return ""
    try:
        if isinstance(ts, datetime):
            dt = ts
        else:
            dt = datetime.fromtimestamp(float(ts), tz=timezone.utc)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat(timespec="seconds")
    except (OverflowError, OSError, ValueError):
        return ""


def split_drive(path: str) -> tuple[str, str]:
    """"C:/Windows/x" -> ("C:", "Windows/x")."""
    p = path.replace("\\", "/")
    if len(p) >= 2 and p[1] == ":":
        return p[:2].upper(), p[2:].lstrip("/")
    return "", p.lstrip("/")


class EvidenceSource(ABC):
    """Minimal read-only filesystem interface used by extraction and YARA."""

    info: EvidenceInfo

    # -- primitives every backend implements ---------------------------------
    @abstractmethod
    def listdir(self, path: str) -> list[tuple[str, bool]]:
        """Entries of a directory as (name, is_dir). Empty list if missing."""

    @abstractmethod
    def is_dir(self, path: str) -> bool: ...

    @abstractmethod
    def is_file(self, path: str) -> bool: ...

    @abstractmethod
    def open(self, path: str) -> BinaryIO: ...

    @abstractmethod
    def stat(self, path: str) -> FileStat: ...

    def open_special(self, name: str) -> BinaryIO | None:
        """NTFS metadata streams of the system volume: "$MFT", "$J", "$LogFile"."""
        return None

    def users(self) -> list[tuple[str, str]]:
        """(username, home path) for every user profile."""
        out = []
        for name, is_dir in self.listdir(f"{self.info.system_drive}/Users"):
            if is_dir and name.lower() not in ("public", "default", "default user", "all users"):
                out.append((name, f"{self.info.system_drive}/Users/{name}"))
        return out

    def close(self) -> None:
        pass

    # -- helpers built on the primitives -------------------------------------
    def glob(self, pattern: str) -> Iterator[str]:
        """Case-insensitive glob. Supports *, ?, [..] per segment and ** for any depth."""
        drive, rest = split_drive(pattern)
        parts = [p for p in rest.split("/") if p]
        yield from self._glob(f"{drive}", parts)

    def _glob(self, base: str, parts: list[str]) -> Iterator[str]:
        if not parts:
            yield base
            return
        head, tail = parts[0], parts[1:]
        if head == "**":
            yield from self._glob(base, tail)              # zero directories
            for name, is_dir in self.listdir(base):
                if is_dir:
                    yield from self._glob(f"{base}/{name}", parts)
            return
        if not any(c in head for c in "*?["):
            # literal segment: resolve case-insensitively
            for name, is_dir in self.listdir(base):
                if name.lower() == head.lower():
                    if tail and not is_dir:
                        return
                    yield from self._glob(f"{base}/{name}", tail)
                    return
            return
        pat = head.lower()
        for name, is_dir in self.listdir(base):
            if fnmatch.fnmatchcase(name.lower(), pat):
                if tail and not is_dir:
                    continue
                yield from self._glob(f"{base}/{name}", tail)

    def walk(self, top: str) -> Iterator[tuple[str, list[str], list[str]]]:
        dirs, files = [], []
        for name, is_dir in self.listdir(top):
            (dirs if is_dir else files).append(name)
        yield top, dirs, files
        for d in dirs:
            yield from self.walk(f"{top}/{d}")

    def copy_out(self, path: str, dest: Path, chunk: int = 4 * 1024 * 1024) -> int:
        dest.parent.mkdir(parents=True, exist_ok=True)
        n = 0
        with self.open(path) as src, open(dest, "wb") as dst:
            while True:
                buf = src.read(chunk)
                if not buf:
                    break
                dst.write(buf)
                n += len(buf)
        return n


# =============================================================================
class DirectorySource(EvidenceSource):
    """A folder treated as the system drive (or containing drive folders such as
    KAPE's "C/" layout). Opened read-only."""

    def __init__(self, folder: Path):
        self.folder = Path(folder)
        if not self.folder.is_dir():
            raise FileNotFoundError(folder)
        # KAPE style: <out>/C/Windows/..., <out>/D/...
        drives = {}
        for child in self.folder.iterdir():
            if child.is_dir() and len(child.name) in (1, 2) and child.name[0].isalpha() and \
                    (len(child.name) == 1 or child.name[1] in ":%"):
                drives[child.name[0].upper() + ":"] = child
        if not drives:
            drives = {"C:": self.folder}
        self.drives = drives
        system = next((d for d, p in drives.items() if (p / "Windows").is_dir() or (p / "windows").is_dir()), None)
        self.info = EvidenceInfo(kind="folder", path=str(self.folder), system_drive=system or "C:",
                                 drives=sorted(drives))
        self.info.os = "windows" if system else "unknown"

    def _real(self, path: str) -> Path | None:
        drive, rest = split_drive(path)
        root = self.drives.get(drive or self.info.system_drive)
        if root is None:
            return None
        cur = root
        for part in [p for p in rest.split("/") if p]:
            nxt = cur / part
            if not nxt.exists():                       # case-insensitive fallback
                try:
                    match = next((c for c in cur.iterdir() if c.name.lower() == part.lower()), None)
                except OSError:
                    return None
                if match is None:
                    return None
                nxt = match
            cur = nxt
        return cur

    def listdir(self, path: str) -> list[tuple[str, bool]]:
        drive, rest = split_drive(path)
        if not drive and not rest:
            return [(d, True) for d in self.drives]
        p = self._real(path)
        if p is None or not p.is_dir():
            return []
        out = []
        try:
            with os.scandir(p) as it:
                for e in it:
                    try:
                        out.append((e.name, e.is_dir(follow_symlinks=False)))
                    except OSError:
                        pass
        except OSError:
            pass
        return out

    def is_dir(self, path: str) -> bool:
        p = self._real(path)
        return bool(p and p.is_dir())

    def is_file(self, path: str) -> bool:
        p = self._real(path)
        return bool(p and p.is_file())

    def open(self, path: str) -> BinaryIO:
        p = self._real(path)
        if p is None:
            raise FileNotFoundError(path)
        return open(p, "rb")

    def stat(self, path: str) -> FileStat:
        p = self._real(path)
        st = p.stat()
        return make_stat(st.st_size, st.st_mtime, st.st_atime, getattr(st, "st_ctime", 0),
                         getattr(st, "st_birthtime", 0))

    def open_special(self, name: str) -> BinaryIO | None:
        # KAPE stores these as files: $MFT, $LogFile, $Extend/$J (or $UsnJrnl%3A$J)
        candidates = {
            "$MFT": ["$MFT"],
            "$LogFile": ["$LogFile"],
            "$J": ["$Extend/$J", "$Extend/$UsnJrnl%3A$J", "$Extend/$UsnJrnl_$J"],
        }.get(name, [])
        for c in candidates:
            p = self._real(f"{self.info.system_drive}/{c}")
            if p and p.is_file():
                return open(p, "rb")
        return None


# =============================================================================
class DissectSource(EvidenceSource):
    """Forensic images through dissect.target (E01, raw, VMDK, VHDX, ...)."""

    def __init__(self, image: Path):
        try:
            from dissect.target import Target
        except ImportError as e:  # pragma: no cover - depends on install
            raise RuntimeError("dissect is not installed (pip install dissect)") from e
        self.image = Path(image)
        self.target = Target.open(str(self.image))
        t = self.target
        info = EvidenceInfo(kind="image", path=str(self.image))
        for attr, key in (("os", "os"), ("hostname", "hostname"), ("version", "os_version")):
            try:
                setattr(info, key, str(getattr(t, attr) or ""))
            except Exception as e:  # plugin may be unavailable for this OS
                info.warnings.append(f"{attr}: {e}")
        mounts = getattr(t.fs, "mounts", {}) or {}
        self._mounts = {k.lower(): v for k, v in mounts.items()}
        info.drives = sorted(k.upper() for k in self._mounts if len(k) == 2 and k.endswith(":"))
        info.system_drive = "C:" if "c:" in self._mounts or "sysvol" in self._mounts else (info.drives[0] if info.drives else "C:")
        try:
            for v in t.volumes:
                info.volumes.append({
                    "name": str(getattr(v, "name", "") or ""),
                    "size": int(getattr(v, "size", 0) or 0),
                    "fs": type(getattr(v, "fs", None)).__name__ if getattr(v, "fs", None) else "",
                })
        except Exception as e:
            info.warnings.append(f"volumes: {e}")
        self.info = info

    def _tpath(self, path: str):
        drive, rest = split_drive(path)
        drive = (drive or self.info.system_drive).lower()
        if drive == self.info.system_drive.lower() and "sysvol" in self._mounts:
            root = "sysvol"
        else:
            root = drive
        return self.target.fs.path(f"{root}/{rest}" if rest else root)

    def listdir(self, path: str) -> list[tuple[str, bool]]:
        drive, rest = split_drive(path)
        if not drive and not rest:
            return [(d, True) for d in self.info.drives]
        try:
            p = self._tpath(path)
            if not p.is_dir():
                return []
            out = []
            for child in p.iterdir():
                try:
                    out.append((child.name, child.is_dir()))
                except Exception:
                    pass
            return out
        except Exception:
            return []

    def is_dir(self, path: str) -> bool:
        try:
            return self._tpath(path).is_dir()
        except Exception:
            return False

    def is_file(self, path: str) -> bool:
        try:
            return self._tpath(path).is_file()
        except Exception:
            return False

    def open(self, path: str) -> BinaryIO:
        return self._tpath(path).open("rb")

    def stat(self, path: str) -> FileStat:
        st = self._tpath(path).stat()
        return make_stat(getattr(st, "st_size", 0), getattr(st, "st_mtime", 0), getattr(st, "st_atime", 0),
                         getattr(st, "st_ctime", 0), getattr(st, "st_birthtime", 0))

    def _ntfs(self):
        fs = self._mounts.get("sysvol") or self._mounts.get(self.info.system_drive.lower())
        return getattr(fs, "ntfs", None)

    def open_special(self, name: str) -> BinaryIO | None:
        ntfs = self._ntfs()
        if ntfs is None:
            return None
        try:
            if name == "$J":
                return ntfs.mft.get("$Extend/$UsnJrnl").open("$J")
            return ntfs.mft.get(name).open()
        except Exception:
            return None

    def users(self) -> list[tuple[str, str]]:
        out = []
        try:
            for ud in self.target.user_details.all_with_home():
                home = str(ud.home_path).replace("\\", "/")
                drive, rest = split_drive(home)
                if not drive:  # dissect may give "sysvol/Users/x" style paths
                    rest = rest.split("/", 1)[1] if "/" in rest else rest
                    drive = self.info.system_drive
                out.append((str(getattr(ud.user, "name", "") or Path(rest).name), f"{drive}/{rest}"))
        except Exception:
            pass
        return out or super().users()

    def close(self) -> None:
        try:
            self.target.close()
        except Exception:
            pass


# =============================================================================
class ZipSource(EvidenceSource):
    """A DFIR Imager collection container (or any ZIP in KAPE "C/..." layout).

    Read-only. Timestamps come from the Imager's manifest (NTFS created /
    modified / accessed) when it is present, otherwise from the ZIP entry."""

    MANIFEST = "DFIR-Collection-Manifest.csv"

    def __init__(self, path: Path):
        import csv
        import io
        import threading
        import zipfile

        self.path = Path(path)
        self._zip = zipfile.ZipFile(self.path)
        self._lock = threading.RLock()
        self._files: dict[str, zipfile.ZipInfo] = {}          # "c:/windows/x" -> entry
        self._dirs: dict[str, dict[str, tuple[str, bool]]] = {}   # "c:/windows" -> {lower name: (name, is_dir)}
        drives: set[str] = set()
        for info in self._zip.infolist():
            name = info.filename.replace("\\", "/").strip("/")
            parts = name.split("/")
            if len(parts) < 2 or len(parts[0]) != 1 or not parts[0].isalpha() or info.is_dir():
                continue                                       # manifest, stray root files
            drive = parts[0].upper() + ":"
            drives.add(drive)
            path_parts = [drive] + parts[1:]
            for i in range(1, len(path_parts)):
                parent = "/".join(path_parts[:i]).lower()
                child = path_parts[i]
                self._dirs.setdefault(parent, {})[child.lower()] = (child, i < len(path_parts) - 1)
            self._files["/".join(path_parts).lower()] = info
        self._times: dict[str, dict] = {}
        try:
            with self._zip.open(self.MANIFEST) as fh:
                for row in csv.DictReader(io.TextIOWrapper(fh, "utf-8-sig")):
                    a = row.get("archive_path", "").strip("/")
                    if a and len(a) > 2 and a[1] == "/":
                        self._times[(a[0].upper() + ":" + a[1:]).lower()] = row
        except KeyError:
            pass
        system = next((d for d in sorted(drives) if f"{d.lower()}/windows" in self._dirs), None)
        self.info = EvidenceInfo(kind="collection", path=str(self.path), system_drive=system or "C:",
                                 drives=sorted(drives), os="windows" if system else "unknown")
        if self._times:
            self.info.os_version = "DFIR Imager collection"

    def _key(self, path: str) -> str:
        drive, rest = split_drive(path)
        drive = drive or self.info.system_drive
        return (drive + ("/" + rest if rest else "")).lower().rstrip("/")

    def listdir(self, path: str) -> list[tuple[str, bool]]:
        drive, rest = split_drive(path)
        if not drive and not rest:
            return [(d, True) for d in self.info.drives]
        return list(self._dirs.get(self._key(path), {}).values())

    def is_dir(self, path: str) -> bool:
        return self._key(path) in self._dirs

    def is_file(self, path: str) -> bool:
        return self._key(path) in self._files

    def open(self, path: str) -> BinaryIO:
        info = self._files.get(self._key(path))
        if info is None:
            raise FileNotFoundError(path)
        with self._lock:
            data = self._zip.open(info)
        lock = self._lock

        class Locked:                       # zipfile reads share one file handle: serialize them
            def read(self, n=-1):
                with lock:
                    return data.read(n)

            def seek(self, *a):
                with lock:
                    return data.seek(*a)

            def tell(self):
                return data.tell()

            def close(self):
                data.close()

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                self.close()

        return Locked()

    def stat(self, path: str) -> FileStat:
        key = self._key(path)
        info = self._files.get(key)
        if info is None:
            raise FileNotFoundError(path)
        row = self._times.get(key)
        if row:
            def parse(v):
                try:
                    return datetime.fromisoformat(v.replace("Z", "+00:00")) if v else None
                except ValueError:
                    return None
            return make_stat(info.file_size, parse(row.get("modified_utc")), parse(row.get("accessed_utc")),
                             parse(row.get("mft_changed_utc")), parse(row.get("created_utc")))
        dt = datetime(*info.date_time)
        return make_stat(info.file_size, dt, dt, dt, 0)

    def open_special(self, name: str) -> BinaryIO | None:
        rel = {"$MFT": "$MFT", "$LogFile": "$LogFile", "$J": "$Extend/$J"}.get(name)
        if not rel:
            return None
        try:
            return self.open(f"{self.info.system_drive}/{rel}")
        except FileNotFoundError:
            return None

    def close(self) -> None:
        self._zip.close()


def open_evidence(path: Path) -> EvidenceSource:
    path = Path(path)
    if path.is_dir():
        return DirectorySource(path)
    if path.suffix.lower() == ".zip":
        return ZipSource(path)
    return DissectSource(path)


def copy_stream(src: BinaryIO, dest: Path, skip_leading_zeros: bool = False, chunk: int = 4 * 1024 * 1024) -> int:
    """Copy a stream to a file. With skip_leading_zeros, leading all-zero chunks
    (the sparse part of $UsnJrnl:$J) are dropped - parsers scan for records."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    started = not skip_leading_zeros
    with open(dest, "wb") as dst:
        while True:
            buf = src.read(chunk)
            if not buf:
                break
            if not started:
                if not buf.strip(b"\0"):
                    continue
                started = True
            dst.write(buf)
            n += len(buf)
    return n


__all__ = ["EvidenceSource", "DirectorySource", "DissectSource", "ZipSource", "EvidenceInfo", "FileStat", "open_evidence",
           "copy_stream", "split_drive"]
