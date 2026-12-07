"""Eric Zimmerman's tools: discovery and the processing modules built on them.

The tools are not bundled. Point Hexume at a folder created by
Get-ZimmermanTools.ps1 (https://ericzimmerman.github.io). Both the .NET 4 and
.NET 10 builds work; .NET 4 builds run on the .NET Framework that ships with
Windows, .NET 10 builds need the .NET 10 runtime.
"""

from __future__ import annotations

import os
import subprocess
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .case import Case

Progress = Callable[[str, int, int], None]


@dataclass(frozen=True)
class Module:
    key: str
    title: str
    category: str
    tool: str                    # executable name without .exe
    targets: tuple[str, ...]     # extraction targets it needs (targets.py)
    description: str = ""
    default: bool = True


MODULES: tuple[Module, ...] = (
    Module("mft", "$MFT", "File system", "MFTECmd", ("mft",), "Every file and folder record of the NTFS volume"),
    Module("usnjrnl", "USN journal ($J)", "File system", "MFTECmd", ("usnjrnl", "mft"),
           "File create / delete / rename history"),
    Module("prefetch", "Prefetch", "Execution", "PECmd", ("prefetch",), "Programs run, run counts and last run times"),
    Module("amcache", "Amcache", "Execution", "AmcacheParser", ("amcache",), "Installed and executed programs with SHA-1"),
    Module("appcompat", "AppCompatCache (ShimCache)", "Execution", "AppCompatCacheParser", ("registry_system",),
           "Executables seen by the system"),
    Module("recentfilecache", "RecentFileCache", "Execution", "RecentFileCacheParser", ("recentfilecache",),
           "Windows 7 era program execution"),
    Module("srum", "SRUM", "Execution", "SrumECmd", ("srum", "registry_system"),
           "Per-application network and resource usage"),
    Module("registry", "Registry (RECmd Kroll batch)", "Registry", "RECmd", ("registry_system", "registry_user", "amcache"),
           "Hundreds of curated registry keys: USB, services, run keys, user activity ..."),
    Module("shellbags", "ShellBags", "User activity", "SBECmd", ("registry_user",), "Folders opened by each user"),
    Module("lnk", "LNK files", "User activity", "LECmd", ("lnk",), "Recently opened files and their targets"),
    Module("jumplists", "Jump lists", "User activity", "JLECmd", ("jumplists",), "Recent items per application"),
    Module("timeline", "Windows Timeline", "User activity", "WxTCmd", ("timeline",), "ActivitiesCache.db"),
    Module("recyclebin", "Recycle Bin", "User activity", "RBCmd", ("recyclebin",), "Deleted files with original paths"),
    Module("evtx", "Event logs", "Event logs", "EvtxECmd", ("evtx", "evt"),
           "All .evtx logs, normalised with EvtxECmd maps; classic .evt logs (XP / 2003) too"),
    Module("sqlite", "Browsers & SQLite", "Browsers", "SQLECmd", ("browsers", "timeline"),
           "Browser history, downloads, cookies (SQLECmd maps)"),
)
MODULES_BY_KEY = {m.key: m for m in MODULES}
TOOLS = sorted({m.tool for m in MODULES})


# -----------------------------------------------------------------------------
@dataclass
class ToolSet:
    folder: Path | None = None
    paths: dict[str, Path] = field(default_factory=dict)

    @staticmethod
    def discover(folder: str | Path | None) -> "ToolSet":
        ts = ToolSet(Path(folder) if folder else None)
        if not ts.folder or not ts.folder.is_dir():
            return ts
        found: dict[str, list[Path]] = {}
        wanted = {t.lower(): t for t in TOOLS}
        for root, _dirs, files in os.walk(ts.folder):
            for f in files:
                stem, ext = os.path.splitext(f)
                if ext.lower() == ".exe" and stem.lower() in wanted:
                    found.setdefault(wanted[stem.lower()], []).append(Path(root) / f)
        for tool, paths in found.items():
            # Prefer .NET 10/9 builds ("net9"/"net10" folders from Get-ZimmermanTools -NetVersion 0)
            # only if that runtime exists; otherwise the .NET 4 build.
            paths.sort(key=lambda p: (0 if _prefers(p) else 1, len(str(p))))
            ts.paths[tool] = paths[0]
        return ts

    def exe(self, tool: str) -> Path | None:
        return self.paths.get(tool)

    def missing(self) -> list[str]:
        return [t for t in TOOLS if t not in self.paths]


def _dotnet_major_versions() -> set[int]:
    versions: set[int] = set()
    for base in (Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "dotnet/shared/Microsoft.NETCore.App",):
        if base.is_dir():
            for d in base.iterdir():
                try:
                    versions.add(int(d.name.split(".")[0]))
                except ValueError:
                    pass
    return versions


_DOTNET = None


def _prefers(p: Path) -> bool:
    global _DOTNET
    if _DOTNET is None:
        _DOTNET = _dotnet_major_versions()
    s = str(p).lower()
    if "net10" in s or "net9" in s:
        return bool(_DOTNET & {9, 10})
    return "net4" in s or "net10" not in s


# -----------------------------------------------------------------------------
class Runner:
    """Runs one module's tool(s) against the extracted files."""

    def __init__(self, case: Case, tools: ToolSet, cancel: threading.Event | None = None):
        self.case = case
        self.tools = tools
        self.cancel = cancel or threading.Event()
        self._proc: subprocess.Popen | None = None

    def stop(self) -> None:
        self.cancel.set()
        if self._proc and self._proc.poll() is None:
            self._proc.kill()

    def run_module(self, module: Module, inputs: dict[str, list[Path]], progress: Progress | None = None) -> tuple[bool, str]:
        out = self.case.ez_output / module.key
        native = self._native(module, inputs, out)          # parsed in Python, no EZ tool needed
        exe = self.tools.exe(module.tool)
        if exe is None:
            if native:
                return True, f"{module.tool}.exe not found - only classic .evt logs were parsed"
            return False, f"{module.tool}.exe not found - set the EZ tools folder in Settings"
        out.mkdir(parents=True, exist_ok=True)
        commands = self._commands(module, exe, inputs, out)
        if not commands:
            return True, "" if native else "No input artifacts found in this evidence"
        for i, cmd in enumerate(commands):
            if self.cancel.is_set():
                return False, "Cancelled"
            if progress:
                progress(f"{module.tool} {i + 1}/{len(commands)}", i, len(commands))
            rc = self._run(cmd, module, i)
            if rc != 0 and not any(out.glob("*.csv")):
                return False, f"{module.tool} exited with code {rc} (see logs/{module.key}_{i}.log)"
        return True, ""

    def _native(self, module: Module, inputs: dict[str, list[Path]], out: Path) -> bool:
        """Inputs Hexume parses itself: classic .evt logs (EvtxECmd reads only .evtx). True if any were found."""
        if module.key != "evtx":
            return False
        from .classic_evt import CSV_NAME, write_csv
        target = out / CSV_NAME
        evt = [p for p in inputs.get("evt", []) if p.exists()]
        if not evt:
            target.unlink(missing_ok=True)            # left over from an earlier run of this case
            return False
        self.case.log(f"Parsing {len(evt)} classic event log(s) (.evt)")
        n = write_csv(evt, target, self.case.log)
        self.case.log(f"Classic event logs: {n} records")
        return True

    def _run(self, cmd: list[str], module: Module, index: int) -> int:
        log = self.case.logs / f"{module.key}_{index}.log"
        self.case.log("RUN " + subprocess.list2cmdline(cmd))
        with open(log, "w", encoding="utf-8", errors="replace") as fh:
            fh.write(subprocess.list2cmdline(cmd) + "\n\n")
            fh.flush()
            flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
            self._proc = subprocess.Popen(cmd, stdout=fh, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                          cwd=str(Path(cmd[0]).parent), creationflags=flags)
            rc = self._proc.wait()
        self.case.log(f"EXIT {rc} {module.tool}")
        return rc

    # -- command lines per module ----------------------------------------------
    def _commands(self, m: Module, exe: Path, inputs: dict[str, list[Path]], out: Path) -> list[list[str]]:
        e = str(exe)
        files = lambda key: [p for p in inputs.get(key, []) if p.exists()]     # noqa: E731
        first = lambda key, name: next((p for p in files(key) if p.name.lower() == name.lower()), None)  # noqa: E731
        o = str(out)
        users_dir = str(self.case.extracted)       # tools that recurse get the whole extracted tree

        if m.key == "mft":
            mft = first("mft", "$MFT")
            return [[e, "-f", str(mft), "--csv", o, "--csvf", "MFT.csv"]] if mft else []
        if m.key == "usnjrnl":
            j = next(iter(files("usnjrnl")), None)
            mft = first("mft", "$MFT")
            if not j:
                return []
            cmd = [e, "-f", str(j), "--csv", o, "--csvf", "UsnJrnl.csv"]
            return [cmd + (["-m", str(mft)] if mft else [])]
        if m.key == "prefetch":
            pf = files("prefetch")
            return [[e, "-d", str(pf[0].parent), "--csv", o, "-q"]] if pf else []
        if m.key == "amcache":
            hve = first("amcache", "Amcache.hve")
            return [[e, "-f", str(hve), "--csv", o, "-i"] + _nl(hve)] if hve else []
        if m.key == "appcompat":
            system = first("registry_system", "SYSTEM")
            return [[e, "-f", str(system), "--csv", o] + _nl(system)] if system else []
        if m.key == "recentfilecache":
            bcf = next(iter(files("recentfilecache")), None)
            return [[e, "-f", str(bcf), "--csv", o]] if bcf else []
        if m.key == "srum":
            db = first("srum", "SRUDB.dat")
            soft = first("registry_system", "SOFTWARE")
            if not db:
                return []
            return [[e, "-f", str(db), "--csv", o] + (["-r", str(soft)] if soft else [])]
        if m.key == "registry":
            batch = _find_batch(exe)
            if not batch or not (files("registry_system") or files("registry_user")):
                return []
            return [[e, "-d", users_dir, "--bn", str(batch), "--csv", o, "--nl"]]
        if m.key == "shellbags":
            return [[e, "-d", users_dir, "--csv", o, "--nl"]] if files("registry_user") else []
        if m.key == "lnk":
            return [[e, "-d", users_dir, "--csv", o, "-q"]] if files("lnk") else []
        if m.key == "jumplists":
            return [[e, "-d", users_dir, "--csv", o, "-q"]] if files("jumplists") else []
        if m.key == "timeline":
            dbs = [p for p in files("timeline") if p.name.lower() == "activitiescache.db"]
            return [[e, "-f", str(db), "--csv", o] for db in dbs]
        if m.key == "recyclebin":
            rb = files("recyclebin")
            return [[e, "-d", users_dir, "--csv", o, "-q"]] if rb else []
        if m.key == "evtx":
            ev = files("evtx")
            return [[e, "-d", str(ev[0].parent), "--csv", o, "--csvf", "EventLogs.csv"]] if ev else []
        if m.key == "sqlite":
            return [[e, "-d", users_dir, "--csv", o, "--hunt"]] if (files("browsers") or files("timeline")) else []
        return []


def _nl(hive: Path) -> list[str]:
    """Replay transaction logs when they were collected, otherwise tell the
    tool to ignore a dirty hive (--nl) instead of stopping."""
    has_logs = any(hive.with_name(hive.name + s).exists() for s in (".LOG1", ".LOG2"))
    return [] if has_logs else ["--nl"]


def _find_batch(recmd: Path) -> Path | None:
    for name in ("Kroll_Batch.reb", "DFIRBatch.reb", "RECmd_Batch_MC.reb"):
        hits = list(recmd.parent.rglob(name))
        if hits:
            return hits[0]
    return None
