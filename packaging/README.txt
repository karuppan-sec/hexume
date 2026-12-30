Hexume 0.4.4 for Windows (x64)   (formerly DFIR Processor)
==============================

Run hexume.exe. Keep all files of this folder together.
Requirements: Windows 10 or 11, 64-bit. No Python installation needed.
Settings from DFIR Processor are carried over on the first start.

First start
1. Download Eric Zimmerman's tools (not included) with Get-ZimmermanTools.ps1
   from https://ericzimmerman.github.io
     -NetVersion 4   runs on the .NET Framework built into Windows
                     (AmcacheParser, SQLECmd and WxTCmd have no .NET 4 build)
     -NetVersion 10  all tools, needs the .NET 10 runtime
2. Settings > Eric Zimmerman's tools > choose that folder.
3. New case: a guided intake, one step per screen, Back / Next.
     Evidence      a disk image (E01 with all its segments, dd / raw, VMDK,
                   VHDX), a triage collection .zip from the Hexume
                   Imager (used as it is, no need to unzip), or a
                   folder. A folder inside an unzipped collection is
                   taken as the whole collection, and the original
                   .zip is offered when it is next to it.
                   Shows the segments, size, and the notes stored in an E01.
     Case details  filled in from the Hexume Imager's .case.json or the
                   E01's own notes; this step creates the case.
     Verify        re-reads the evidence and compares its hashes (see below),
                   or skip and verify later from the Overview.
     Process       Quick triage, Full, Custom, or Not now.
     Review        progress, then where to go next.

Evidence is only ever opened read-only. YARA scans read files into memory;
nothing from the evidence is executed.

Verification
  Reads the whole evidence once and computes MD5, SHA-1 and (optional,
  same pass) SHA-256 and BLAKE3. Compares them with the hashes stored inside an E01,
  the Hexume Imager's .case.json, an acquisition log next to the image
  (<image>.txt, "MD5 checksum: ...") or .md5 / .sha1 / .sha256 / .blake3
  files, and
  a hash you paste from the paperwork. Each E01 chunk's own checksum is
  checked too, so damage is located. Collections: the .zip's hash, then
  every file against the manifest inside it. Every check is kept in the
  case (Overview > Evidence > History) and as a report in <case>\reports\.
  Quick check (Overview > Evidence): once a full verification has saved a
  BLAKE3 hash in the case, reads the evidence again with BLAKE3 alone and
  shows whether anything changed since then. Much faster for raw images and
  collections on a fast drive; only a little faster for an E01.

Overview and Process
  The Evidence card shows whether the evidence is verified, with Verify
  again and History; a hash mismatch turns the banner red. On the Process
  page every module has one coloured status: green records, grey "Not in
  this evidence" (hover: where it looked) or "Ran - no records", amber
  "<tool> missing - Set up", red "Failed - Log".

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
  selected record. Search and sort run in the background, with Stop.

Timeline (its own page in the sidebar)
  Every timed record of the case in one list, with a coloured layer per
  kind of artifact (the $MFT layer is off by default). The Activity map
  shows activity per day (drag to select a period) and per hour of the
  week, in UTC or the evidence's own time zone. Each row opens its
  source record. The time range chip (whole evidence, last 24 hours /
  7 / 30 days of activity, an hour either side of the selected row, or
  From / To) is shared by Artifacts, Timeline and Mimir.

Mimir (its own page in the sidebar)
  Choose a user and a time window: Mimir builds one timeline from event
  logs, Prefetch, Amcache, ShimCache, registry, LNK / jump lists, browser
  history / downloads and YARA hits. Each fact says what it shows, what it
  does not show and how exact its time is; a coverage line says what this
  evidence can and cannot answer. Remote desktop is counted only from a
  remote address (console sign-ins are not RDP); outgoing RDP and Hyper-V
  VM consoles are told apart. Every fact opens its source record.
  Rule-based: it points at evidence to check, it does not decide.

Logs (for troubleshooting)
  %LOCALAPPDATA%\Hexume\logs\hexume.log
  Every action and every error with full details. Settings > Logging has
  "Detailed logging" (adds debug messages from dissect) and "Open Log
  Folder". Error messages have "Show Details" with the full error. Start
  with --debug for detailed logging of a single run. Each case also keeps
  its own log in <case>\logs\processor.log.

Check an installation (writes a JSON report):
    hexume.exe --self-test report.json [--evidence image.E01]

Known limits
- Not yet validated end to end on an E01 of a Windows system disk. Tested
  on a real 16 GB multi-segment E01 of a USB stick (FAT32, no Windows),
  triage folders and collections with genuine LNK files, YARA test rules,
  and dissect itself. The VM launch was tested with a small E01 without an
  operating system (VM created and started, isolated; no OS to boot).
- Ex01 (EWF2) images get a baseline hash of their files, not a check
  against stored hashes.
- Mimir's stories repeat for repeated detections; its stories on real data
  have not been fully reviewed yet.

License and warranty
  Hexume is free software under the GNU AGPL version 3, see LICENSE.txt.
  Source code: https://github.com/karuppan-sec/hexume
  Hexume comes with ABSOLUTELY NO WARRANTY, to the extent permitted by
  law. It is provided "as is"; you use it at your own risk. Check its
  results independently before you rely on them.

Third-party licenses: see THIRD-PARTY-NOTICES.txt (includes AGPL-3.0 and
WinFsp notices).
