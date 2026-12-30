# PyInstaller spec for Hexume (one-folder build).
# Build with scripts/build-windows.ps1 - it generates dissect's static plugin
# list first, which frozen builds need (dissect normally scans its package
# folders for plugins, and those are inside the PyInstaller archive).
import os

from PyInstaller.utils.hooks import collect_data_files, collect_submodules, copy_metadata

ROOT = os.path.abspath(os.path.join(SPECPATH, ".."))

# Only the interactive dissect tools (target-shell etc.) pull in IPython; the app never uses them.
hidden = collect_submodules("dissect", filter=lambda n: not n.startswith("dissect.target.tools"))
hidden += collect_submodules("flow.record")
hidden += ["dissect.target.plugins._pluginlist"]

datas = collect_data_files("dissect.target")
datas += [(os.path.join(ROOT, "dfir_processor", "gui", "assets"), os.path.join("dfir_processor", "gui", "assets"))]
# Mimir's knowledge base (what each artifact proves / does not prove, how to read its time)
datas += [(os.path.join(ROOT, "dfir_processor", "core", "mimir", "knowledge.toml"),
           os.path.join("dfir_processor", "core", "mimir"))]
# WinFsp installer: the Mount button installs it on first use (checked against a pinned SHA-256).
datas += [(os.path.join(ROOT, "third_party", "winfsp", "winfsp-2.2.26323.msi"), "winfsp")]
hidden += ["fuse", "blake3", "blake3.blake3"]          # blake3.blake3: compiled extension (evidence verification)
for pkg in ("dissect.target", "dissect.ntfs", "dissect.evidence", "yara-x", "PySide6-Essentials", "flow.record"):
    datas += copy_metadata(pkg)

a = Analysis(
    [os.path.join(SPECPATH, "launcher.py")],
    pathex=[ROOT],
    hiddenimports=hidden,
    datas=datas,
    excludes=["IPython", "jedi", "prompt_toolkit", "parso", "tkinter", "matplotlib", "PySide6.QtNetwork"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="hexume",
    console=False,               # GUI app; --self-test writes its report to a file
    version=os.path.join(SPECPATH, "version_info.txt"),
    icon=os.path.join(SPECPATH, "hexume.ico"),
    upx=False,
)
coll = COLLECT(exe, a.binaries, a.datas, name="hexume", upx=False)
