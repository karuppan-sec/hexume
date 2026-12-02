# Builds dist\hexume\hexume.exe (one-folder PyInstaller build).
#   powershell -ExecutionPolicy Bypass -File scripts\build-windows.ps1
$ErrorActionPreference = "Stop"
$root = Resolve-Path (Join-Path $PSScriptRoot "..")
$py = Join-Path $root ".venv\Scripts\python.exe"
if (-not (Test-Path $py)) { throw "Create the venv first: py -3.12 -m venv .venv; .venv\Scripts\python.exe -m pip install -e . pyinstaller" }

# 1. dissect's static plugin list (frozen apps cannot scan the plugin folders).
$pluginDir = & $py -c "import dissect.target.plugins as p, os; print(os.path.dirname(p.__file__))"
$pluginList = Join-Path $pluginDir "_pluginlist.py"
& $py -m dissect.target.tools.build_pluginlist | Out-File -Encoding utf8 $pluginList
if ($LASTEXITCODE -ne 0) { throw "build_pluginlist failed" }

try {
    # 2. PyInstaller
    Push-Location $root
    & $py -m PyInstaller --noconfirm --clean --distpath dist --workpath build packaging\hexume.spec
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed" }
    Pop-Location
}
finally {
    # Development runs keep discovering plugins dynamically.
    Remove-Item $pluginList -Force -ErrorAction SilentlyContinue
}
Copy-Item (Join-Path $root "LICENSE") (Join-Path $root "dist\hexume\LICENSE.txt")
Write-Host "Done: $root\dist\hexume\hexume.exe"
