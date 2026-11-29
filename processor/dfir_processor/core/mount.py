"""Read-only, no-execute mount of evidence (WinFsp on Windows, FUSE elsewhere).

The evidence appears as a drive (e.g. M:) with one folder per evidence drive
letter (M:\\C\\Windows\\...), keeping the original hierarchy.

Protections
  * read-only   every write-type operation fails with EROFS, files are r--r--r--
  * no-execute  no execute bit on any file; WinFsp maps POSIX permissions to
                Windows ACLs, so files have no FILE_EXECUTE right and Windows
                refuses to start programs or map DLLs from the drive. Folders
                are r-x (x = traverse a directory, not execute).
  Scripts (.ps1, .bat, ...) can still be *read*; an interpreter that is
  started elsewhere and told to read one could run it, as with noexec on Linux.

The mount runs in its own process (dfir-processor --mount ...). Stopping that
process unmounts the drive.
"""

from __future__ import annotations

import errno
import json
import os
import stat as st
import threading
import time
from pathlib import Path

from .evidence import EvidenceSource

FSP_FUSE_CAP_READ_ONLY = 1 << 22    # WinFsp: whole volume read-only (inc/fuse/fuse_common.h)
FSP_FUSE_CAP_DELETE_ACCESS = 1 << 24  # WinFsp: ask access(path, FSP_FUSE_DELETE_OK) before allowing a delete
FSP_FUSE_DELETE_OK = 0x40000000
FILE_MODE = st.S_IFREG | 0o444      # no x bit -> no FILE_EXECUTE
DIR_MODE = st.S_IFDIR | 0o555       # x on a directory = traverse

_MISSING = object()


def winfsp_dll() -> Path | None:
    """Path of the WinFsp DLL, or None if WinFsp is not installed."""
    if os.name != "nt":
        return None
    try:
        import winreg
        for view in (winreg.KEY_WOW64_32KEY, winreg.KEY_WOW64_64KEY):
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WinFsp", 0, winreg.KEY_READ | view) as k:
                    inst = winreg.QueryValueEx(k, "InstallDir")[0]
                    dll = Path(inst) / "bin" / "winfsp-x64.dll"
                    if dll.exists():
                        return dll
            except OSError:
                continue
    except ImportError:
        pass
    return None


# WinFsp installer bundled with the Processor (official release, Navimatics LLC).
WINFSP_MSI = "winfsp-2.2.26323.msi"
WINFSP_SHA256 = "36ce01f9eedbbe6842b7fb4bedc79d7d4f71983e8aceb6877b46a07b331c7e19"


def bundled_winfsp_msi() -> Path | None:
    import sys
    candidates = []
    if getattr(sys, "frozen", False):
        candidates.append(Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent)) / "winfsp" / WINFSP_MSI)
    candidates.append(Path(__file__).resolve().parents[2] / "third_party" / "winfsp" / WINFSP_MSI)   # dev tree
    return next((c for c in candidates if c.exists()), None)


def install_winfsp() -> tuple[bool, str]:
    """Install the bundled WinFsp silently. Windows shows one UAC prompt.
    Blocking - call from a worker thread."""
    import hashlib

    msi = bundled_winfsp_msi()
    if msi is None:
        return False, f"{WINFSP_MSI} is missing from this installation"
    digest = hashlib.sha256(msi.read_bytes()).hexdigest()
    if digest != WINFSP_SHA256:                      # never run a modified installer
        return False, f"{WINFSP_MSI} failed its integrity check (SHA-256 {digest[:16]}…)"

    from .elevate import run_elevated
    ok, code = run_elevated("msiexec.exe", f'/i "{msi}" /qn /norestart')     # one UAC prompt
    if not ok:
        return False, str(code)
    if code in (0, 3010):                      # 3010 = success, reboot recommended
        return (winfsp_dll() is not None), ("Installed" if winfsp_dll() else "Installer finished but WinFsp was not found")
    if code == 1602:
        return False, "Installation was cancelled"
    return False, f"WinFsp installer failed (msiexec exit code {code})"


def free_drive_letters() -> list[str]:
    if os.name != "nt":
        return []
    import ctypes
    used = ctypes.windll.kernel32.GetLogicalDrives()
    return [f"{chr(65 + i)}:" for i in range(25, 3, -1) if not used & (1 << i)]   # Z: .. E:


class EvidenceFS:
    """fusepy operations over an EvidenceSource. Strictly read-only.

    Not derived from fuse.Operations on purpose: importing fusepy fails when
    WinFsp is not installed, and the rest of the app must keep working.
    fusepy only registers the methods that exist and dispatches via __call__.
    """

    def __call__(self, op, *args):
        fn = getattr(self, op, None)
        if fn is None or op.startswith("_"):
            raise self._err(errno.ENOSYS)
        return fn(*args)

    def __init__(self, source: EvidenceSource, on_mounted=None):
        self.src = source
        self.on_mounted = on_mounted
        self._lock = threading.RLock()
        self._handles: dict[int, tuple[object, threading.Lock]] = {}
        self._next = 1
        self._stat: dict[str, object] = {}
        self._dirs: dict[str, list[tuple[str, bool]]] = {}
        self._t0 = time.time()

    # -- path mapping -----------------------------------------------------------------
    @staticmethod
    def image_path(path: str) -> str:
        """"/C/Windows" -> "C:/Windows", "/" -> "" """
        parts = [p for p in path.replace("\\", "/").split("/") if p]
        if not parts:
            return ""
        drive = parts[0].rstrip(":").upper() + ":"
        return drive + ("/" + "/".join(parts[1:]) if len(parts) > 1 else "")

    def _listdir(self, ipath: str) -> list[tuple[str, bool]]:
        with self._lock:
            if ipath in self._dirs:
                return self._dirs[ipath]
        if ipath == "":
            entries = [(d.rstrip(":"), True) for d in self.src.info.drives]
        else:
            entries = self.src.listdir(ipath)
        with self._lock:
            self._dirs[ipath] = entries
        return entries

    def _err(self, code):
        from fuse import FuseOSError
        return FuseOSError(code)

    # -- reading ------------------------------------------------------------------------
    read_only_volume = False      # set when WinFsp accepted FSP_FUSE_CAP_READ_ONLY
    delete_access_check = False   # set when WinFsp accepted FSP_FUSE_CAP_DELETE_ACCESS

    def init(self, path):
        if self.on_mounted:
            self.on_mounted()

    def getattr(self, path, fh=None):
        with self._lock:
            cached = self._stat.get(path, _MISSING)
        if cached is not _MISSING:
            if cached is None:
                raise self._err(errno.ENOENT)
            return cached
        attrs = self._lookup(path)
        with self._lock:
            self._stat[path] = attrs
        if attrs is None:
            raise self._err(errno.ENOENT)
        return attrs

    def _lookup(self, path: str):
        ipath = self.image_path(path)
        base = dict(st_nlink=1, st_uid=0, st_gid=0)
        if ipath == "":
            return dict(base, st_mode=DIR_MODE, st_size=0, st_mtime=self._t0, st_atime=self._t0, st_ctime=self._t0)
        parent, _, name = ipath.rpartition("/")
        if not parent:                       # a drive folder: "C:"
            return dict(base, st_mode=DIR_MODE, st_size=0, st_mtime=self._t0, st_atime=self._t0, st_ctime=self._t0) \
                if ipath in self.src.info.drives else None
        entry = next((e for e in self._listdir(parent) if e[0].lower() == name.lower()), None)
        if entry is None:
            return None
        try:
            s = self.src.stat(ipath)
            size, times = s.size, (s.mtime_ts, s.atime_ts, s.ctime_ts, s.btime_ts)
        except Exception:
            size, times = 0, (0.0, 0.0, 0.0, 0.0)
        a = dict(base, st_mode=DIR_MODE if entry[1] else FILE_MODE, st_size=0 if entry[1] else size,
                 st_mtime=times[0], st_atime=times[1] or times[0], st_ctime=times[2] or times[0])
        if times[3]:
            a["st_birthtime"] = times[3]
        return a

    def readdir(self, path, fh):
        ipath = self.image_path(path)
        return [".", ".."] + [name for name, _is_dir in self._listdir(ipath)]

    def open(self, path, flags):
        if flags & (os.O_WRONLY | os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_TRUNC):
            raise self._err(errno.EROFS)
        ipath = self.image_path(path)
        try:
            f = self.src.open(ipath)
        except Exception:
            raise self._err(errno.EIO)
        with self._lock:
            fh = self._next
            self._next += 1
            self._handles[fh] = (f, threading.Lock())
        return fh

    def read(self, path, size, offset, fh):
        with self._lock:
            entry = self._handles.get(fh)
        if entry is None:
            raise self._err(errno.EBADF)
        f, lock = entry
        with lock:
            f.seek(offset)
            return f.read(size)

    def release(self, path, fh):
        with self._lock:
            entry = self._handles.pop(fh, None)
        if entry:
            try:
                entry[0].close()
            except Exception:
                pass
        return 0

    def statfs(self, path):
        return dict(f_bsize=4096, f_frsize=4096, f_blocks=1, f_bfree=0, f_bavail=0, f_files=1, f_ffree=0,
                    f_namemax=255)

    def access(self, path, amode):
        if amode & FSP_FUSE_DELETE_OK:          # nothing can be deleted - refuse up front, not at close time
            raise self._err(errno.EACCES)
        if amode & (os.W_OK | getattr(os, "X_OK", 1)) and not (self.getattr(path)["st_mode"] & st.S_IFDIR):
            raise self._err(errno.EACCES)
        return 0

    # -- every modifying call is refused --------------------------------------------------
    def _ro(self, *args, **kwargs):
        raise self._err(errno.EROFS)

    chmod = chown = create = mkdir = mknod = rename = rmdir = symlink = link = truncate = unlink = write = _ro
    utimens = setxattr = removexattr = _ro

    def flush(self, path, fh):
        return 0

    def fsync(self, path, datasync, fh):
        return 0


def run_mount(evidence: str, mountpoint: str, label: str = "Evidence", status_file: str | None = None) -> int:
    """Blocking. Mounts until the process is stopped."""
    from fuse import FUSE

    from .evidence import open_evidence

    def status(state: str, **extra):
        if status_file:
            Path(status_file).write_text(json.dumps(dict(state=state, pid=os.getpid(), mountpoint=mountpoint,
                                                         **extra)), encoding="utf-8")

    try:
        src = open_evidence(Path(evidence))
    except Exception as e:
        status("failed", error=f"Could not open evidence: {e}")
        return 2
    status("starting")
    fs = EvidenceFS(src, on_mounted=lambda: status("mounted", read_only_volume=fs.read_only_volume,
                                                             delete_access_check=fs.delete_access_check))
    label = "".join(c for c in label if c.isalnum() or c in " -_")[:32] or "Evidence"

    class ReadOnlyVolumeFUSE(FUSE):
        """Asks WinFsp to mark the whole volume read-only (FSP_FUSE_CAP_READ_ONLY).
        Windows then refuses every modification - including deletes, which the
        FUSE layer would otherwise only see at close time, too late to fail."""

        def init(self, conn):
            if conn:
                import ctypes
                info = (ctypes.c_uint * 7).from_address(conn)   # struct fuse_conn_info: ..., capable, want
                if info[5] & FSP_FUSE_CAP_READ_ONLY:
                    info[6] |= FSP_FUSE_CAP_READ_ONLY
                    fs.read_only_volume = True
                if info[5] & FSP_FUSE_CAP_DELETE_ACCESS:
                    info[6] |= FSP_FUSE_CAP_DELETE_ACCESS
                    fs.delete_access_check = True
            return super().init(conn)

    try:
        ReadOnlyVolumeFUSE(fs, mountpoint, foreground=True, nothreads=False, uid=-1, gid=-1, umask=0o222,
                           volname=label, FileSystemName="DFIR-RO", FileInfoTimeout=10000, DirInfoTimeout=10000)
    except Exception as e:
        status("failed", error=str(e) or type(e).__name__)
        return 1
    finally:
        src.close()
    status("unmounted")
    return 0
