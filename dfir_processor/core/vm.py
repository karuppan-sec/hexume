"""Boot the evidence as a virtual machine: Arsenal Image Mounter + Hyper-V.

AIM (free) mounts the image as a physical disk: read-only, with every write
from the running VM redirected to a differencing file in the case folder
(--writeoverlay), so the evidence is never modified. A Hyper-V VM is then
created on that disk - isolated: no network adapter, no checkpoints.

Everything that needs administrator rights runs in one PowerShell script
started elevated (one UAC prompt). Progress is reported through a JSON
status file that the GUI polls.

AIM CLI syntax verified against aim_cli 3.12.344 (`aim_cli --help`):
  aim_cli --mount --filename=F --provider=LibEwf --writeoverlay=D --background
  aim_cli --list           aim_cli --dismount=NNNNNN
  aim_ll  --install <driver setup folder>
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from .elevate import run_elevated

BOOTABLE = {".e01": "LibEwf", ".ex01": "LibEwf", ".s01": "LibEwf", ".aff4": "LibAFF4", ".qcow2": "LibQcow",
            ".vhd": "DiscUtils", ".vhdx": "DiscUtils", ".vmdk": "DiscUtils", ".vdi": "DiscUtils",
            ".dd": "None", ".raw": "None", ".img": "None", ".bin": "None", ".001": "MultiPartRaw"}


def provider_for(image: Path) -> str | None:
    return BOOTABLE.get(Path(image).suffix.lower())


@dataclass
class AimSetup:
    cli: Path | None = None          # aim_cli.exe
    ll: Path | None = None           # aim_ll.exe (driver install)
    driver_dir: Path | None = None   # folder with Win10\phdskmnt.inf
    ewf: bool = False                # libewf.dll available for E01

    @staticmethod
    def discover(folder: str | Path | None) -> "AimSetup":
        roots: list[Path] = []
        if folder:
            roots.append(Path(folder))
        if getattr(sys, "frozen", False):
            roots.append(Path(sys.executable).parent / "aim")
        roots += [Path(__file__).resolve().parents[2] / "third_party" / "aim",
                  Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Arsenal Image Mounter"]
        s = AimSetup()
        for root in roots:
            if not root.is_dir():
                continue
            for p in [root, root / "cli", *root.glob("*")]:
                if s.cli is None and (p / "aim_cli.exe").is_file():
                    s.cli = p / "aim_cli.exe"
                if s.ll is None and (p / "x64" / "aim_ll.exe").is_file():
                    s.ll = p / "x64" / "aim_ll.exe"
                if s.ll is None and (p / "aim_ll.exe").is_file():
                    s.ll = p / "aim_ll.exe"
            if s.driver_dir is None:
                for inf in list(root.glob("*/Win10/phdskmnt.inf")) + list(root.glob("Win10/phdskmnt.inf")) + \
                        list(root.glob("*/*/Win10/phdskmnt.inf")):
                    s.driver_dir = inf.parent.parent
                    break
            if s.cli:
                break
        if s.cli:
            s.ewf = ewf_dll(s.cli) is not None
        return s


def ewf_dll(cli: Path) -> Path | None:
    """libewf.dll that aim_cli will load: AIM 3.13+ ships it in runtimes\\win-<arch>\\native and lists it in
    aim_cli.deps.json, so the .NET host finds it there; older AIM needed it next to aim_cli.exe."""
    base = Path(cli).parent
    arch = {"AMD64": "x64", "ARM64": "arm64", "X86": "x86"}.get(
        os.environ.get("PROCESSOR_ARCHITEW6432") or os.environ.get("PROCESSOR_ARCHITECTURE", "AMD64"), "x64")
    for p in (base / "libewf.dll", base / "runtimes" / f"win-{arch}" / "native" / "libewf.dll"):
        if p.is_file():
            return p
    return None


def _service_exists(name: str) -> bool:
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    r = subprocess.run(["sc.exe", "query", name], capture_output=True, text=True, creationflags=flags)
    return r.returncode == 0


def aim_driver_installed() -> bool:
    return os.name == "nt" and _service_exists("phdskmnt")


def hyperv_available() -> bool:
    return os.name == "nt" and _service_exists("vmms")


def vm_name_for(case_number: str, evidence_number: str) -> str:
    raw = "DFIR " + " ".join(x for x in (case_number, evidence_number) if x)
    return re.sub(r"[^A-Za-z0-9 ._-]+", "_", raw).strip()[:60] or "DFIR evidence"


# -----------------------------------------------------------------------------
LAUNCH_PS1 = r'''
param([string]$AimCli, [string]$AimLl, [string]$DriverDir, [string]$Image, [string]$Provider, [string]$Overlay,
      [string]$VmName, [string]$VmDir, [int]$MemoryMB = 4096, [int]$Cpus = 2, [string]$StatusFile, [switch]$NoVm, [switch]$NoConsole,
      [switch]$BypassLogon, [string]$BypassAccounts, [string]$SelfExe, [string]$SelfArgs)
$ErrorActionPreference = 'Stop'
$info = @{}
function Status([string]$state, [string]$msg) {
    $o = [ordered]@{ state = $state; message = $msg; time = (Get-Date).ToString('o') }
    foreach ($k in $info.Keys) { $o[$k] = $info[$k] }
    $o | ConvertTo-Json | Set-Content -Encoding UTF8 -LiteralPath $StatusFile
    Add-Content -Encoding UTF8 -LiteralPath ($StatusFile + '.log') ("{0}  {1,-9} {2}" -f (Get-Date).ToString('s'), $state, $msg)
}
function Log([string]$text) { if ($text) { Add-Content -Encoding UTF8 -LiteralPath ($StatusFile + '.log') $text.TrimEnd() } }
function Native([string]$exe, [string[]]$argv, [int]$TimeoutSec = 300) {
    # Output goes to files, not a pipe: Windows PowerShell 5.1 turns native stderr into errors, and
    # aim_cli --background leaves a process running that would hold a pipe open forever.
    $tag = [guid]::NewGuid().ToString('N').Substring(0, 8)
    $o = Join-Path (Split-Path $StatusFile) "native-$tag.out"; $e = Join-Path (Split-Path $StatusFile) "native-$tag.err"
    $quoted = ($argv | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }) -join ' '
    $p = Start-Process -FilePath $exe -ArgumentList $quoted -NoNewWindow -PassThru -RedirectStandardOutput $o -RedirectStandardError $e
    $null = $p.Handle
    $code = if ($p.WaitForExit($TimeoutSec * 1000)) { $p.ExitCode } else { -1 }
    $text = "$(Get-Content -Raw -LiteralPath $o -ErrorAction SilentlyContinue)$(Get-Content -Raw -LiteralPath $e -ErrorAction SilentlyContinue)"
    Remove-Item -LiteralPath $o, $e -ErrorAction SilentlyContinue
    Log ("> " + (Split-Path $exe -Leaf) + " " + $quoted + "  (exit $code)")
    Log $text
    return [pscustomobject]@{ Code = $code; Text = $text }
}
try {
    # 1. AIM driver (one time per PC)
    if (-not (Get-Service phdskmnt -ErrorAction SilentlyContinue)) {
        if (-not $DriverDir -or -not $AimLl) { throw 'The Arsenal Image Mounter driver is not installed and no driver setup files were found.' }
        Status 'driver' 'Installing the Arsenal Image Mounter driver (one time)'
        [void](Native $AimLl @('--install', $DriverDir))
        if (-not (Get-Service phdskmnt -ErrorAction SilentlyContinue)) { throw 'The Arsenal Image Mounter driver could not be installed - see the log.' }
    }
    # AIM helper drivers are installed for automatic start but are not started by the install itself
    foreach ($svc in 'deviodrv', 'awealloc', 'aimwrfltr') {
        $s = Get-Service $svc -ErrorAction SilentlyContinue
        if ($s -and $s.Status -ne 'Running') {
            $r = Native "$env:SystemRoot\System32\sc.exe" @('start', $svc)
            if ((Get-Service $svc).Status -ne 'Running') {
                if ($svc -eq 'aimwrfltr') { $info.restartRequired = $true
                    throw 'Restart Windows once to finish installing Arsenal Image Mounter: its write-overlay filter driver loads at startup.' }
                throw "The Arsenal Image Mounter service '$svc' could not be started (sc exit $($r.Code))."
            }
        }
    }
    # 2. Mount: read-only image, writes go to the differencing (overlay) file
    $before = @(Get-Disk | ForEach-Object { $_.Number })
    Status 'mounting' "Mounting $Image (read-only; changes go to the overlay file)"
    New-Item -ItemType Directory -Force -Path (Split-Path $Overlay) | Out-Null
    $m = Native $AimCli @('--mount', "--filename=$Image", "--provider=$Provider", "--writeoverlay=$Overlay", '--background')
    # With --background the exit code is the id of the process that keeps serving the image, so success is
    # read from the output: "Device number 000000" / "Device is \\?\PhysicalDrive1" / "Virtual disk mounted".
    $devM = [regex]::Match($m.Text, 'Device number (\d{6})')
    $pdM = [regex]::Match($m.Text, 'PhysicalDrive(\d+)')
    if ($devM.Success) { $info.device = $devM.Groups[1].Value }
    if (-not ($devM.Success -and $m.Text -match 'Virtual disk mounted')) {
        $bad = [regex]::Match($m.Text, '(?m)^.*(Unable to load DLL|Exception|not found|denied|failed|Cannot).*$')
        $why = if ($bad.Success) { $bad.Value.Trim() } else { ($m.Text.Trim() -split "`r?`n" | Select-Object -Last 1) }
        throw ("aim_cli could not mount the image: " + $why)
    }
    $dev = $info.device
    $disk = $null
    for ($i = 0; $i -lt 30 -and -not $disk; $i++) {
        if ($pdM.Success) { $disk = Get-Disk -Number ([int]$pdM.Groups[1].Value) -ErrorAction SilentlyContinue }
        else { $disk = Get-Disk | Where-Object { $before -notcontains $_.Number -and $_.FriendlyName -match 'Arsenal' } |
                   Select-Object -First 1 }
        if (-not $disk) { Start-Sleep -Seconds 1 }
    }
    if (-not $disk) { throw 'The mounted disk did not appear in Windows.' }
    $info.diskNumber = $disk.Number
    $info.device = $dev
    $info.partitionStyle = "$($disk.PartitionStyle)"
    $info.sizeBytes = $disk.Size
    $size = if ($disk.Size -ge 1GB) { '{0:N1} GB' -f ($disk.Size / 1GB) } else { '{0:N0} MB' -f ($disk.Size / 1MB) }
    Status 'mounted' ("Mounted as PhysicalDrive{0} ({1}, {2}), AIM device {3}" -f $disk.Number, $disk.PartitionStyle, $size, $dev)

    # 2b. Optional: clear the Windows logon password on the overlay, so the VM
    # can be signed into without knowing it. Every write goes to the overlay via
    # AIM's write filter, so the evidence image is still untouched.
    if ($BypassLogon) {
        Status 'bypass' 'Clearing the Windows logon password (changes go to the overlay, not the evidence)'
        $sam = $null; $addedLetter = $null; $addedPart = $null
        foreach ($p in (Get-Partition -DiskNumber $disk.Number -ErrorAction SilentlyContinue)) {
            if ($p.Type -eq 'Reserved') { continue }
            $dl = $p.DriveLetter; $temp = $false
            if (-not $dl) {           # no drive letter: give the partition one for a moment
                $free = (68..90 | ForEach-Object { [char]$_ } | Where-Object { -not (Test-Path ("{0}:\" -f $_)) } | Select-Object -First 1)
                if ($free) {
                    try { Add-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber $p.PartitionNumber -AccessPath ("{0}:" -f $free) -ErrorAction Stop
                          $dl = $free; $temp = $true } catch { $dl = $null }
                }
            }
            if ($dl) {
                if (Test-Path -LiteralPath ("{0}:\Windows\System32\config\SAM" -f $dl)) {
                    $sam = "{0}:\Windows\System32\config\SAM" -f $dl
                    if ($temp) { $addedLetter = $dl; $addedPart = $p.PartitionNumber }
                    break
                }
                if ($temp) { Remove-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber $p.PartitionNumber -AccessPath ("{0}:" -f $dl) -ErrorAction SilentlyContinue }
            }
        }
        if ($sam) {
            $bypassStatus = Join-Path (Split-Path $StatusFile) 'bypass.json'
            Remove-Item -LiteralPath $bypassStatus -ErrorAction SilentlyContinue
            $ba = @(); if ($SelfArgs) { $ba += ($SelfArgs -split ' ') }
            $ba += @('--bypass-logon', $sam, '--status', $bypassStatus)
            if ($BypassAccounts) { $ba += @('--accounts', $BypassAccounts) }
            [void](Native $SelfExe $ba 120)
            $j = $null
            try { $j = Get-Content -Raw -LiteralPath $bypassStatus -ErrorAction Stop | ConvertFrom-Json } catch {}
            if ($j -and $j.ok) {
                $parts = @()
                if ($j.cleared)  { $parts += ('password cleared: ' + ((@($j.cleared))  -join ', ')) }
                if ($j.enabled)  { $parts += ('enabled: '          + ((@($j.enabled))  -join ', ')) }
                if ($j.unlocked) { $parts += ('unlocked: '         + ((@($j.unlocked)) -join ', ')) }
                if ($j.adjusted) { $parts += ('adjusted: '         + ((@($j.adjusted)) -join '; ')) }
                $info.bypass = if ($parts.Count) { $parts -join ' | ' } else { 'no local account changed' }
                foreach ($a in @($j.adjusted)) { if ($a) { Log ('   + ' + $a) } }
                foreach ($w in @($j.warnings)) { if ($w) { Log ('   ! ' + $w) } }
                if (@($j.warnings).Count) { $info.bypass = $info.bypass + '  (! ' + ((@($j.warnings)) -join '; ') + ')' }
            } else {
                $info.bypass = 'failed'
                Log ('   logon bypass error: ' + $(if ($j -and $j.error) { $j.error } else { 'no result from the bypass helper' }))
            }
            if ($addedLetter) { Remove-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber $addedPart -AccessPath ("{0}:" -f $addedLetter) -ErrorAction SilentlyContinue }
        } else {
            $info.bypass = 'skipped: no Windows system volume found'
            Log '   logon bypass skipped: no Windows system volume on the image'
        }
        Status 'mounted' ("Image mounted; logon bypass: {0}" -f $info.bypass)
    }
    if ($NoVm) { exit 0 }

    # 3. Isolated Hyper-V VM on the mounted disk
    if (Get-VM -Name $VmName -ErrorAction SilentlyContinue) { throw "A VM named '$VmName' already exists." }
    Set-Disk -Number $disk.Number -IsOffline $true
    $gen = if ("$($disk.PartitionStyle)" -eq 'GPT') { 2 } else { 1 }
    $info.generation = $gen
    Status 'creating' "Creating Hyper-V generation $gen VM '$VmName'"
    New-VM -Name $VmName -Generation $gen -MemoryStartupBytes ([int64]$MemoryMB * 1MB) -NoVHD -Path $VmDir | Out-Null
    Set-VMProcessor -VMName $VmName -Count $Cpus
    Get-VMNetworkAdapter -VMName $VmName | Remove-VMNetworkAdapter          # no network: isolated
    Set-VM -Name $VmName -CheckpointType Disabled -AutomaticStartAction Nothing -AutomaticStopAction TurnOff
    if ($gen -eq 2) {
        Add-VMHardDiskDrive -VMName $VmName -ControllerType SCSI -DiskNumber $disk.Number
        Set-VMFirmware -VMName $VmName -EnableSecureBoot On -SecureBootTemplate MicrosoftWindows `
            -FirstBootDevice (Get-VMHardDiskDrive -VMName $VmName)
    } else {
        Add-VMHardDiskDrive -VMName $VmName -ControllerType IDE -ControllerNumber 0 -ControllerLocation 0 -DiskNumber $disk.Number
    }
    Start-VM -Name $VmName
    $vm = Get-VM -Name $VmName
    $info.vmState = "$($vm.State)"
    $info.vmId = "$($vm.Id)"
    $info.networkAdapters = @(Get-VMNetworkAdapter -VMName $VmName).Count
    if (-not $NoConsole) { Start-Process vmconnect.exe -ArgumentList 'localhost', ('"' + $VmName + '"') }
    Status 'running' "VM '$VmName' is $($vm.State) (generation $gen, no network adapter)"
} catch {
    $why = $_.Exception.Message
    # leave nothing half-done behind: remove the VM if it was created, dismount the image if it was mounted
    $ErrorActionPreference = 'Continue'
    if (-not $NoVm -and $VmName -and $info.generation -and (Get-VM -Name $VmName -ErrorAction SilentlyContinue)) {
        Stop-VM -Name $VmName -TurnOff -Force -ErrorAction SilentlyContinue
        Remove-VM -Name $VmName -Force -ErrorAction SilentlyContinue
    }
    if ($info.device) { [void](Native $AimCli @("--dismount=$($info.device)")); $why += ' (image dismounted again)' }
    $info.device = ''
    Status 'failed' $why
    exit 1
}
'''

STOP_PS1 = r'''
param([string]$AimCli, [string]$VmName, [string]$Device, [string]$Image, [string]$StatusFile)
$ErrorActionPreference = 'Continue'
function Log([string]$text) { if ($text) { Add-Content -Encoding UTF8 -LiteralPath ($StatusFile + '.log') $text.TrimEnd() } }
function Native([string]$exe, [string[]]$argv, [int]$TimeoutSec = 300) {
    # Output goes to files, not a pipe: Windows PowerShell 5.1 turns native stderr into errors, and
    # aim_cli --background leaves a process running that would hold a pipe open forever.
    $tag = [guid]::NewGuid().ToString('N').Substring(0, 8)
    $o = Join-Path (Split-Path $StatusFile) "native-$tag.out"; $e = Join-Path (Split-Path $StatusFile) "native-$tag.err"
    $quoted = ($argv | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }) -join ' '
    $p = Start-Process -FilePath $exe -ArgumentList $quoted -NoNewWindow -PassThru -RedirectStandardOutput $o -RedirectStandardError $e
    $null = $p.Handle
    $code = if ($p.WaitForExit($TimeoutSec * 1000)) { $p.ExitCode } else { -1 }
    $text = "$(Get-Content -Raw -LiteralPath $o -ErrorAction SilentlyContinue)$(Get-Content -Raw -LiteralPath $e -ErrorAction SilentlyContinue)"
    Remove-Item -LiteralPath $o, $e -ErrorAction SilentlyContinue
    Log ("> " + (Split-Path $exe -Leaf) + " " + $quoted + "  (exit $code)")
    Log $text
    return [pscustomobject]@{ Code = $code; Text = $text }
}
function Status([string]$state, [string]$msg) {
    [ordered]@{ state = $state; message = $msg; time = (Get-Date).ToString('o') } | ConvertTo-Json |
        Set-Content -Encoding UTF8 -LiteralPath $StatusFile
    Add-Content -Encoding UTF8 -LiteralPath ($StatusFile + '.log') ("{0}  {1,-9} {2}" -f (Get-Date).ToString('s'), $state, $msg)
}
if ($VmName -and (Get-VM -Name $VmName -ErrorAction SilentlyContinue)) {
    Stop-VM -Name $VmName -TurnOff -Force -ErrorAction SilentlyContinue
    Remove-VM -Name $VmName -Force
}
if (-not $Device) {   # find our device by image file name in the AIM list
    $list = (Native $AimCli @('--list')).Text
    $leaf = [regex]::Escape((Split-Path $Image -Leaf))
    foreach ($block in ($list -split '(?m)^(?=\s*\d{6}\b)')) { if ($block -match $leaf -and $block -match '(\d{6})') { $Device = $Matches[1] } }
}
if ($Device) { [void](Native $AimCli @("--dismount=$Device")) }
Start-Sleep -Seconds 1   # the background aim_cli exits after the dismount and releases its output file
Get-ChildItem -LiteralPath (Split-Path $StatusFile) -Filter 'native-*' -ErrorAction SilentlyContinue | Remove-Item -ErrorAction SilentlyContinue
$left = if ($VmName) { @(Get-VM -Name $VmName -ErrorAction SilentlyContinue).Count } else { 0 }
[void](Native $AimCli @('--list'))
if ($left) { Status 'failed' "The VM '$VmName' could not be removed." ; exit 1 }
Status 'stopped' "VM removed and image dismounted (AIM device $Device). The overlay file with the VM's changes is kept."
'''


class VmLauncher:
    def __init__(self, case_root: Path, aim: AimSetup):
        self.dir = Path(case_root) / "vm"
        self.aim = aim
        self.status_file = self.dir / "vm-status.json"

    def _write(self, name: str, text: str) -> Path:
        self.dir.mkdir(parents=True, exist_ok=True)
        p = self.dir / name
        p.write_text(text.lstrip(), encoding="utf-8-sig")       # BOM: Windows PowerShell reads UTF-8 correctly
        return p

    @staticmethod
    def _ps_args(script: Path, args: list[tuple[str, object]]) -> list[str]:
        out = ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)]
        for k, v in args:
            if str(v):                   # empty values are left out (PowerShell 5.1 can mis-bind them)
                out += [k, str(v)]
        return out

    @property
    def overlay_dir(self) -> Path:
        return self.dir

    def status(self) -> dict:
        try:
            return json.loads(self.status_file.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            return {}

    def log_text(self) -> str:
        try:
            return (self.dir / "vm-status.json.log").read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            return ""

    @staticmethod
    def _self_invocation() -> tuple[str, str]:
        """How to call this application again (the same split page_mount uses):
        the frozen exe on its own, or the Python interpreter plus -m."""
        exe = sys.executable
        return (exe, "") if getattr(sys, "frozen", False) else (exe, "-m dfir_processor")

    def launch(self, image: Path, vm_name: str, memory_mb: int = 4096, cpus: int = 2, no_vm: bool = False,
               wait: bool = False, console: bool = True, bypass_logon: bool = False,
               bypass_accounts: str = "") -> tuple[bool, str]:
        provider = provider_for(image)
        if provider is None:
            return False, f"{Path(image).suffix or 'This evidence'} is not a bootable disk image"
        if not self.aim.cli:
            return False, "aim_cli.exe not found - set the Arsenal Image Mounter folder in Settings"
        if provider == "LibEwf" and not self.aim.ewf:
            return False, "libewf.dll not found for E01 images - use a current Arsenal Image Mounter download (3.13 or newer)"
        script = self._write("launch.ps1", LAUNCH_PS1)
        overlay = self.dir / f"{Path(image).name}.writeoverlay.diff"
        if bypass_logon:
            # Start from the image as acquired: a stale overlay from an earlier boot holds a
            # already-booted (dirty) SAM, and the password edit would then be fighting Windows'
            # transaction-log replay. A fresh overlay makes the edit land on the pristine hive.
            overlay.unlink(missing_ok=True)
        self.status_file.unlink(missing_ok=True)
        self_exe, self_args = self._self_invocation()
        args = [("-AimCli", self.aim.cli), ("-AimLl", self.aim.ll or ""), ("-DriverDir", self.aim.driver_dir or ""),
                ("-Image", image), ("-Provider", provider), ("-Overlay", overlay), ("-VmName", vm_name),
                ("-VmDir", self.dir), ("-MemoryMB", memory_mb), ("-Cpus", cpus), ("-StatusFile", self.status_file),
                ("-SelfExe", self_exe), ("-SelfArgs", self_args), ("-BypassAccounts", bypass_accounts or "")]
        flags = (["-NoVm"] if no_vm else []) + ([] if console else ["-NoConsole"]) + \
                (["-BypassLogon"] if bypass_logon else [])
        return self._run(self._ps_args(script, args) + flags, wait)

    def stop(self, image: Path, vm_name: str, wait: bool = False) -> tuple[bool, str]:
        st = self.status()
        script = self._write("stop.ps1", STOP_PS1)
        args = [("-AimCli", self.aim.cli or ""), ("-VmName", vm_name), ("-Device", st.get("device") or ""),
                ("-Image", image), ("-StatusFile", self.status_file)]
        return self._run(self._ps_args(script, args), wait)

    def _run(self, args: list[str], wait: bool) -> tuple[bool, str]:
        ok, result = run_elevated("powershell.exe", args, wait=wait)
        if not ok:
            return False, str(result)
        if wait and result != 0:
            return False, self.status().get("message") or f"PowerShell exited with code {result}"
        return True, ""

    def open_console(self, vm_name: str) -> tuple[bool, str]:
        ok, result = run_elevated("vmconnect.exe", ["localhost", vm_name], wait=False, show=True)
        return (ok, "" if ok else str(result))
