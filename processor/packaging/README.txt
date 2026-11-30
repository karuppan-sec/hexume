DFIR Processor 0.2.3 for Windows (x64)
======================================

Run dfir-processor.exe. Keep all files of this folder together.
Requirements: Windows 10 or 11, 64-bit. No Python installation needed.

First start
1. Download Eric Zimmerman's tools (not included) with Get-ZimmermanTools.ps1
   from https://ericzimmerman.github.io
     -NetVersion 4   runs on the .NET Framework built into Windows
                     (AmcacheParser, SQLECmd and WxTCmd have no .NET 4 build)
     -NetVersion 10  all tools, needs the .NET 10 runtime
2. Settings > Eric Zimmerman's tools > choose that folder.
3. New Case > choose an E01/raw/VMDK/VHDX image, a DFIR Imager collection
   (.zip from "Targeted logical" or "Windows artifacts" mode), or a triage
   folder (KAPE output). Details from the DFIR Imager's .case.json are filled
   in automatically when it sits next to the evidence.

Evidence is only ever opened read-only. YARA scans read files into memory;
nothing from the evidence is executed.

Overview and Process
  A new case opens on "Evidence loaded - not processed yet" with what was
  found (operating system, drives, user profiles) and Start processing. It
  warns when no Windows installation was found. After processing the same
  banner gives a one-line result; failed modules are named, View log opens
  the case log. On the Process page every module has one coloured status:
  green records, grey "Not in this evidence" (hover: where it looked) or
  "Ran - no records", amber "<tool> missing - Set up", red "Failed - Log".

Appearance
  The moon / sun switch at the bottom of the sidebar changes between light
  and dark; the choice is remembered.

Mount (read-only, no-execute drive)
  One click. The first mount installs the bundled WinFsp file-system driver
  (Windows asks for permission once on this PC). Every write, rename, delete
  and attribute change is refused; programs and DLLs on the drive cannot be
  started or loaded.

Virtual Machine (boot the image in Hyper-V)
  Needs Hyper-V and the free Arsenal Image Mounter command-line tools
  (aim_cli, not included - download from Arsenal Recon, then Settings >
  Arsenal Image Mounter). For E01 images, libewf.dll, zlib.dll and bzip2.dll
  must sit next to aim_cli.exe.
  The image is mounted read-only; everything the running system writes goes
  to a write-overlay file in the case's vm\ folder, which is kept. The VM has
  no network adapter and no checkpoints and is removed again on shut down.
  Windows asks for administrator permission at launch and at shut down; the
  first launch also installs the Arsenal Image Mounter driver. Signing in
  needs a password of an account on the imaged system.

Artifacts
  Results are grouped by category in a tree that folds open and closed
  (right-click: Expand / Collapse all), with a filter box. Event logs are
  listed per log, grouped into Key logs (Security, System, Application,
  PowerShell, Sysmon, RDP, Defender, WinRM, Task Scheduler, Firewall) and
  themed sections (Remote access & network, Execution & code, Devices &
  storage, Accounts & policy, Other logs), plus "All event logs"; search and
  Export CSV work within the selected log. Search highlights the cells that
  contain the text and, on the right, the text in every field of the
  selected record.

Mimir (top of the Artifacts tree)
  Choose a user and a time window: Mimir builds one timeline from event
  logs, Prefetch, Amcache, ShimCache, registry, LNK / jump lists, browser
  history / downloads and YARA hits, and tells stories such as "RDP logon
  from <IP>, then downloaded and ran <file>, then persistence". Every step
  says why it is linked and opens its source record. Routine system noise
  is hidden unless it is part of a story ("All activity" shows everything).
  Rule-based: it points at evidence to check, it does not decide.

Logs (for troubleshooting)
  %LOCALAPPDATA%\DFIR-Suite\DFIR Processor\logs\dfir-processor.log
  Every action and every error with full details. Settings > Logging has
  "Detailed logging" (adds debug messages from dissect) and "Open Log
  Folder". Error messages have "Show Details" with the full error. Start
  with --debug for detailed logging of a single run. Each case also keeps
  its own log in <case>\logs\processor.log.

Check an installation (writes a JSON report):
    dfir-processor.exe --self-test report.json [--evidence image.E01]

Known limits in 0.2.3
- Not yet validated end to end on an E01 of a Windows system disk. Tested
  on a real 16 GB multi-segment E01 of a USB stick (FAT32, no Windows),
  triage folders and collections with genuine LNK files, YARA test rules,
  and dissect itself. The VM launch was tested with a small E01 without an
  operating system (VM created and started, isolated; no OS to boot).
- Mimir is tested on a fictional case in EZ tools' formats and has built
  its index from one real triage collection; its stories on real data have
  not been reviewed yet. AmcacheParser and SQLECmd columns follow their
  documentation and were not yet checked against real output.

Third-party licenses: see THIRD-PARTY-NOTICES.txt (includes AGPL-3.0 and
WinFsp notices).
