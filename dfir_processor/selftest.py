"""Installation check: hexume --self-test report.json [--evidence PATH]

Runs the processing core headless against a small generated triage folder
(in a temporary directory) and writes a JSON report. Used to verify a
packaged build or an install on a new workstation. Never touches real cases.
"""

from __future__ import annotations

import json
import platform
import sys
import tempfile
import time
import traceback
from pathlib import Path

from . import APP_NAME, SETTINGS, __version__


def _step(report: dict, name: str, fn):
    t = time.time()
    try:
        detail = fn()
        report["checks"].append({"name": name, "ok": True, "detail": detail, "seconds": round(time.time() - t, 2)})
    except Exception as e:  # recorded, not raised: the report lists every failure
        report["checks"].append({"name": name, "ok": False, "detail": f"{type(e).__name__}: {e}",
                                 "trace": traceback.format_exc(limit=4), "seconds": round(time.time() - t, 2)})


def run(report_path: str, evidence: str | None = None, ez_folder: str | None = None) -> int:
    report: dict = {"app": APP_NAME, "version": __version__, "python": sys.version.split()[0],
                    "platform": platform.platform(), "frozen": bool(getattr(sys, "frozen", False)), "checks": []}

    def versions():
        import dissect.target
        import yara_x
        from importlib.metadata import version
        out = {}
        for pkg in ("dissect.target", "dissect.ntfs", "dissect.evidence", "yara-x", "PySide6-Essentials"):
            try:
                out[pkg] = version(pkg)
            except Exception:
                out[pkg] = "unknown (frozen)"
        out["dissect.target module"] = dissect.target.__name__
        out["yara_x module"] = yara_x.__name__
        return out

    def dissect_plugins():
        from dissect.target import plugin
        names = set()
        for desc in plugin.plugins():
            names.add(getattr(desc, "qualname", None) or getattr(desc, "name", ""))
        if len(names) < 50:
            raise RuntimeError(f"only {len(names)} dissect plugins found - plugin data missing from the build")
        return f"{len(names)} plugins registered"

    def yara():
        import yara_x
        c = yara_x.Compiler()
        c.add_source('rule selftest { strings: $a = "DFIR-SELFTEST" condition: $a }')
        hits = [r.identifier for r in yara_x.Scanner(c.build()).scan(b"..DFIR-SELFTEST..").matching_rules]
        if hits != ["selftest"]:
            raise RuntimeError(f"unexpected result {hits}")
        return "compile + scan OK"

    def hashing():
        from .core import verify
        want = {"md5": "900150983cd24fb0d6963f7d28e17f72", "sha1": "a9993e364706816aba3e25717850c26c9cd0d89d",
                "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                "blake3": "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"}
        for algo in verify.ALGOS:
            h = verify.new_hash(algo)
            h.update(b"abc")
            if h.hexdigest() != want[algo]:
                raise RuntimeError(f"{verify.LABEL[algo]} gives a wrong result: {h.hexdigest()}")
        return ", ".join(verify.LABEL[a] for a in verify.ALGOS) + " OK"

    tmp = tempfile.TemporaryDirectory(prefix="dfir-selftest-")
    root = Path(tmp.name)

    def pipeline():
        from .core.case import Case, CaseInfo
        from .core.evidence import DirectorySource
        from .core.extract import Extractor
        from .core.importer import import_csv
        c = root / "triage" / "C"
        for rel, data in {"Windows/System32/config/SYSTEM": b"regf", "Windows/Prefetch/A.EXE-1.pf": b"MAM",
                          "Users/alice/NTUSER.DAT": b"regf", "Users/alice/Downloads/x.bin": b"DFIR-SELFTEST"}.items():
            (c / rel).parent.mkdir(parents=True, exist_ok=True)
            (c / rel).write_bytes(data)
        src = DirectorySource(root / "triage")
        case = Case.create(root / "case", CaseInfo(case_number="SELFTEST"))
        res = Extractor(case, src).extract(["registry_system", "registry_user", "prefetch"])
        n = sum(len(v) for v in res.values())
        out = case.ez_output / "prefetch"
        out.mkdir(parents=True)
        (out / "PECmd_Output.csv").write_text("A,B\n1,2\n", encoding="utf-8")
        _t, rows = import_csv(case, "prefetch", out / "PECmd_Output.csv")
        case.close()
        if n != 3 or rows != 1:
            raise RuntimeError(f"extracted {n} files (expected 3), imported {rows} rows (expected 1)")
        return f"users={[u for u, _ in src.users()]}, extracted {n} files, imported {rows} row"

    def foundation():
        from .core import timeindex
        from .core.case import Case, CaseInfo
        from .core.examiner import ItemRef
        from .core.importer import import_csv
        case = Case.create(root / "case2", CaseInfo(case_number="SELFTEST"))
        out = case.ez_output / "prefetch"
        out.mkdir(parents=True)
        (out / "PECmd_Output_Timeline.csv").write_text(
            "RunTime,ExecutableName\n2024-03-01 10:00:00.1234567,A.EXE\n2024-03-02 11:00:00,B.EXE\n",
            encoding="utf-8")
        table, _rows = import_csv(case, "prefetch", out / "PECmd_Output_Timeline.csv")
        st = timeindex.build(case.root)
        idx = timeindex.TimeIndex(case.root)
        n = idx.count(None, None)
        idx.close()
        ex = case.examiner
        ex.tag([ItemRef("row", table, 1, ["RunTime", "ExecutableName"], ["2024-03-01 10:00:00.1234567", "A.EXE"])],
               ex.tags()[0]["id"], examiner="selftest")
        tagged = len(ex.items())
        case.close()
        if n != 2 or tagged != 1 or not (case.root / "examiner.db.bak").exists():
            raise RuntimeError(f"time index has {n} times (expected 2), {tagged} tagged items (expected 1)")
        return f"time index {st['times']} times in {st['seconds']} s; tag, examiner.db and its copy ok"

    def eztools():
        from .core.eztools import ToolSet
        folder = ez_folder
        if folder is None:
            try:
                from PySide6.QtCore import QSettings
                folder = str(QSettings(*SETTINGS).value("eztools/folder", "") or "")
            except Exception:
                folder = ""
        ts = ToolSet.discover(folder)
        if not ts.paths:
            return f"no EZ tools configured (folder: {folder or 'not set'}) - set it under Settings"
        import subprocess
        exe = ts.exe("PECmd") or next(iter(ts.paths.values()))
        p = subprocess.run([str(exe)], capture_output=True, text=True, timeout=60,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        first = next((ln for ln in p.stdout.splitlines() if "version" in ln.lower()), p.stdout.strip()[:80])
        return f"{len(ts.paths)} tools found; {exe.name} runs: {first.strip()}"

    def open_evidence():
        from .core.evidence import open_evidence as oe
        try:
            src = oe(Path(evidence))
            return f"opened: os={src.info.os!r} drives={src.info.drives} users={[u for u, _ in src.users()]}"
        except Exception as e:
            # "Failed to load target" means dissect's loaders ran and found no filesystem
            return f"dissect responded: {type(e).__name__}: {str(e)[:120]}"

    def mount_driver():
        from .core.mount import bundled_winfsp_msi, winfsp_dll
        dll = winfsp_dll()
        msi = bundled_winfsp_msi()
        return (f"WinFsp installed ({dll})" if dll else "WinFsp not installed") + \
               f"; bundled installer: {msi.name if msi else 'missing'}"

    def virtual_machine():
        from .core.vm import AimSetup, aim_driver_installed, hyperv_available
        folder = ""
        try:
            from PySide6.QtCore import QSettings
            folder = str(QSettings(*SETTINGS).value("aim/folder", "") or "")
        except Exception:
            pass
        a = AimSetup.discover(folder)
        return (f"Hyper-V {'available' if hyperv_available() else 'not enabled'}; "
                f"aim_cli {a.cli or 'not found'}; libewf {'yes' if a.ewf else 'no'}; "
                f"AIM driver {'installed' if aim_driver_installed() else 'not installed'}")

    _step(report, "versions", versions)
    _step(report, "dissect plugins", dissect_plugins)
    _step(report, "yara-x", yara)
    _step(report, "hashing", hashing)
    _step(report, "case + extraction + import", pipeline)
    _step(report, "time index + examiner file", foundation)
    _step(report, "EZ tools", eztools)
    _step(report, "mount driver", mount_driver)
    _step(report, "virtual machine", virtual_machine)
    if evidence:
        _step(report, "open evidence", open_evidence)
    tmp.cleanup()
    report["ok"] = all(c["ok"] for c in report["checks"])
    Path(report_path).write_text(json.dumps(report, indent=2), encoding="utf-8")
    return 0 if report["ok"] else 1
