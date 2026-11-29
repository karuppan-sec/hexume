# Builds the Windows Imager through MSYS2 (UCRT64). Usage:
#   powershell -ExecutionPolicy Bypass -File scripts\build-windows.ps1 [-SkipDeps]
param(
    [string]$Msys2Root = "C:\msys64",
    [switch]$SkipDeps
)
$ErrorActionPreference = "Stop"

$bash = Join-Path $Msys2Root "usr\bin\bash.exe"
if (-not (Test-Path $bash)) {
    throw "MSYS2 not found at $Msys2Root. Install it from https://www.msys2.org/ or pass -Msys2Root."
}

$script = (Resolve-Path (Join-Path $PSScriptRoot "build-windows.sh")).Path
$unixScript = & $bash -lc "cygpath -u '$script'"

$env:MSYSTEM = "UCRT64"
$env:CHERE_INVOKING = "1"
if ($SkipDeps) { $env:SKIP_DEPS = "1" }

& $bash -lc "'$unixScript'"
if ($LASTEXITCODE -ne 0) { throw "Build failed (exit $LASTEXITCODE)" }
