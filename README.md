<h1><picture>
  <source media="(prefers-color-scheme: dark)" srcset="branding/hexume-wordmark-dark.svg">
  <img src="branding/hexume-wordmark.svg" alt="Hexume" height="80">
</picture></h1>

Forensic evidence processing for Windows images and collections: a **guided intake**, **evidence verification**
(hashes compared with those recorded at acquisition), artifact extraction parsed with Eric Zimmerman's tools,
**Mimir** per-user timelines and stories, YARA scanning, a one-click **read-only / no-execute mount**, and booting
disk images as an **isolated Hyper-V VM** through Arsenal Image Mounter. Python 3.12 + PySide6.

Version 0.4.4 (formerly *DFIR Processor*; its settings carry over on the first start). Releases (Windows x64,
pre-release): [GitHub Releases](https://github.com/karuppan-sec/hexume/releases).

Acquisition is a separate project: [Hexume Imager](https://github.com/karuppan-sec/hexume-imager). The files the
two share (`.case.json`, the collection manifest, E01 header fields) are described in [FORMATS.md](FORMATS.md).

Python 3.12 + PySide6, minimal Apple-style interface in light or dark (switch at the bottom of the sidebar; the dark
palette matches Hexume Imager's).

## What it does

0. **Overview**: says where the case stands before any numbers. A new case opens on *"Evidence loaded · not
   processed yet"* with one line on what was found (e.g. *Windows on drive C: with 7 user profiles*) and **Start
   processing**; the summary tiles appear only once something has been processed. The same banner shows
   processing progress (modules done), a one-line result afterwards (failed modules named in red, **View log**),
   *"found no artifacts"*, a run that did not finish, or evidence that is missing / will not open (**Retry**). It
   warns when **no Windows installation** was found, so most modules would find nothing.

1. **New case** is a guided intake, one step per screen with big choices and **Back / Next** (finished steps stay
   clickable; **Open workspace** leaves it at any point): **Evidence** (disk image, triage collection .zip, used as it is, or folder;
   segments, size and the notes stored in an E01 are shown), **Case details** (filled in from the Imager's
   `.case.json` or the E01's own notes; creates the case), **Verify** (below; or skip and verify later), **Process**
   (Quick triage, Full, Custom or Not now) and **Review** (progress, then where to go next).

   **Verification** re-reads the evidence once and computes MD5, SHA-1, SHA-256 and BLAKE3
   in parallel (about 400 MiB/s: a 16 GB, five-segment E01 in 37 s). SHA-256 and BLAKE3 can be turned off in Settings;
   one recorded at acquisition is always checked. It compares them with the hashes stored inside the E01 (hash / digest / xhash
   sections), the Imager's `.case.json`, an acquisition log or `.md5` / `.sha1` / `.sha256` / `.blake3` files next to the image,
   or a hash pasted from the paperwork, and checks every E01 chunk's own Adler-32, so damage is located.
   Collections: the ZIP's hash, then every file against the manifest inside it. Each check is kept in `case.db` and
   the case log, with a report in `<case>/reports/`; the Overview's Evidence card has **Verify again** and
   **History**, the sidebar shows *Verified / Not verified / Hash mismatch*, and a mismatch turns the Overview
   banner red. Once a full verification has saved a BLAKE3 hash in the case, **Quick check** reads the evidence again
   with BLAKE3 alone and shows whether anything changed since. On a fast drive that is about 4 times faster for a raw
   image, more for a collection, and 2 to 3 times for an E01, whose chunks have to be unpacked (in several threads). It is not a new
   comparison with the acquisition hashes, and an unzipped collection has none (it has no single hash).

   The evidence is opened through
   [dissect](https://github.com/fox-it/dissect) (AGPL-3.0): E01/raw/VMDK/VHDX images, a Hexume Imager collection
   (`.zip`, read in place with the manifest's original timestamps) or a triage folder (e.g. KAPE output). If the Imager's `<name>.case.json` sits
   next to the evidence, case details and acquisition / container hashes are filled in automatically.
   The evidence is only ever opened read-only.
2. **Forensic-artifact bucket**: artifact files are copied out of the evidence into `<case>/extracted/` with the
   original hierarchy, SHA-256 hashed and logged with their timestamps (`extracted_files` in `case.db`), then parsed
   by EZ tools. Each output CSV becomes a table in `case.db`. Paths in the results are shown as evidence paths
   (`C:\Users\...`), not working-copy paths.

   | Category | Modules (EZ tool) |
   |---|---|
   | File system | $MFT, USN journal (MFTECmd) |
   | Execution | Prefetch (PECmd), Amcache (AmcacheParser), ShimCache (AppCompatCacheParser), RecentFileCache, SRUM (SrumECmd) |
   | Registry | RECmd with the Kroll batch file |
   | User activity | ShellBags (SBECmd), LNK (LECmd), jump lists (JLECmd), Timeline (WxTCmd), Recycle Bin (RBCmd) |
   | Event logs | EvtxECmd with its maps; classic XP / 2003 `.evt` logs with dissect.eventlog |
   | Browsers | SQLECmd (hunt mode) |

   The **Process** page shows one short status per module, coloured by what the investigator has to do:
   green **N records**; grey *Not in this evidence* (hover: where it looked, e.g. `C:\Windows\Prefetch\*.pf`) or
   *Ran · no records*; amber *&lt;tool&gt; missing · Set up*; red *Failed: exit code N · Log* (opens that module's
   log). Statuses are restored from the case's job log when a case is reopened. The top card says how many modules
   will run, which are off because a tool is missing, warns when the evidence has no Windows, and summarises the
   last run.
3. **User-files bucket**: YARA-X scan with a folder of the investigator's own rules. Files are read from the evidence
   into memory (size limit configurable); nothing is extracted or executed. Rule files that fail to compile are
   skipped and listed.
4. **Review (Artifacts)**: tables grouped by category in a foldable tree (chevrons, click a heading, right-click
   *Expand / Collapse all*; open / closed is remembered) with a filter box. **Event logs** are listed one entry per
   log, grouped into **Key logs** (Security, System, Application, PowerShell, Sysmon, RDP Local Session Manager /
   Remote Connection Manager, Windows Defender, WinRM, Task Scheduler, Windows Firewall), *Remote access &
   network*, *Execution & code*, *Devices & storage*, *Accounts & policy* and *Other logs*; logs not in the list are
   placed by name. Each log is a view of the EvtxECmd table filtered on `Channel`, so search, sort and CSV export
   work within it. Instant search highlights matching cells (matched text in find-yellow) and the term in every
   field of the row inspector; lazy paging keeps large $MFT / event-log tables responsive. YARA matches with rule,
   path, SHA-256 and match offsets. Search and sort run in the background (with *Stop*), so the window stays
   responsive on tables of millions of rows.
5. **Timeline** (its own page in the sidebar): every timed record of the case in one list, oldest first, with a
   coloured layer per kind of artifact (event logs, execution, registry, user activity, browsers, file system; the
   $MFT layer is off by default) and a menu of which recorded times are shown. An **Activity map** above it has a
   per-day strip (drag to select a period) and a week-by-hour grid with the busiest hour and day, in UTC or the
   evidence's own time zone (read from the SYSTEM hive). Each row opens its source record. Reading uses the case's
   time index, so opening and jumping stay fast on tens of millions of times.
   A **time range** chip (whole evidence, the last 24 hours / 7 / 30 days of activity, an hour either side of the
   selected row, or From / To) is shared by Artifacts, Timeline and Mimir.
6. **Mimir** (its own page in the sidebar): pick a user and a time window, and Mimir stitches event logs,
   Prefetch, Amcache, ShimCache, registry (UserAssist, BAM, Run keys, services, USB), LNK files / jump lists,
   browser downloads / history and YARA hits into one timeline and a set of **stories**. Rule-based and
   explainable:
   - **Knowledge base** (`core/mimir/knowledge.toml`): every artifact Mimir reads has an entry saying what it
     shows, what it does not show, how to read its time and how it ties to a user. Each record becomes a *fact*
     with a time interval: exact (event logs), about (Prefetch, ±10 s), at or before (Amcache, Run keys) or a
     file time (ShimCache), drawn as a point, a bar, a fading tail or a ring on the timeline.
   - **Coverage** says what this evidence can and cannot answer (e.g. no process-creation auditing, no browser
     history), and why.
   - **Users**: SIDs are resolved to names; events are attributed *directly* (the event names the user), by
     *path* (`C:\Users\<name>\...`), or by *session*, the last only when exactly one interactive or RDP session
     was active at that time.
   - **Sessions** from 4624 / 4634 / 4647 and the RDP Local Session Manager / Remote Connection Manager logs, with
     source IP; disconnects and reconnects are merged.
   - **Noise** (system services, routine binaries) is hidden unless it is part of a story; *All activity* shows
     everything.
   - **Stories**: remote access followed by a payload (logon → download → execution → persistence),
     download-and-run, PowerShell, persistence, malware detections, anti-forensics (e.g. Security log cleared),
     account changes, USB use. Every step says *why* it links to the previous one (same SHA-1, same path, same
     file name, named in the earlier step, inside the session) and carries a confidence (the weakest link).
   - **Evidence**: selecting a fact shows what it shows and does not show, its time reading and what else
     corroborates it; *Open source record* jumps to the row in the artifact table.
   - Timeline strip with a lane per category (Logons, Execution, Files & web, Persistence, Devices, Alerts &
     accounts): drag to zoom, click a session band to focus on it. Facts are grouped (logons, execution, files,
     USB, persistence, defences, ...) next to the stories.

7. **Mount**: one click presents the evidence as a drive letter with the original folder structure, through
   [WinFsp](https://github.com/winfsp/winfsp) (its installer is bundled and runs on first use, one UAC prompt).
   The volume is read-only (writes, renames, deletes and timestamp changes are refused) and files have no
   execute permission (programs cannot be started and DLLs cannot be loaded from it).
8. **Virtual Machine**: boots a disk image in Hyper-V. [Arsenal Image Mounter](https://arsenalrecon.com) (free CLI,
   downloaded by the user) mounts the image read-only with a **write overlay**: everything the running system writes
   goes to a differencing file in `<case>/vm/`, which is kept for analysis. The VM gets the image as a pass-through
   disk, **no network adapter**, no checkpoints, generation 2 + Secure Boot for GPT disks, generation 1 otherwise.
   Launch and shut down each run one elevated script (one UAC prompt); the first launch installs the AIM driver.
   Signing in needs a password of an account on the imaged system (the free AIM does not bypass logon).

Case folder layout: `case.json`, `case.db` (SQLite: artifact tables, event-log views, job log, YARA hits, the
Mimir index), `extracted/`, `ez_output/<module>/`, `logs/`, `vm/`.

**Evidence without Windows** (USB sticks, data disks, installer media): dissect finds no operating system and mounts
the file systems without drive letters; Hexume then shows them as `D:`, `E:`, … in on-disk order (noted under
Warnings on the Overview), and the YARA "User files" scope scans whole drives.

**E01 segments** are found by Hexume itself, not by dissect's glob (which on Windows also matches the Imager's
`<name>.log` next to the image): only files with an EWF signature count, ordered by the segment number in their
header; missing or duplicate segments are reported by number.

**Logging**: `%LOCALAPPDATA%\Hexume\logs\hexume.log` (rotating, 5 × 5 MB) records every
action and every error with its full traceback; everything written to a case's `logs/processor.log` is copied there
too. **Settings → Logging → Detailed logging** (or `--debug`) adds debug output from Hexume and dissect. Error
messages show the root cause, with the traceback and log location under *Show Details*.

## Setup

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\python.exe -m dfir_processor
```

EZ tools are not bundled. Download them with `Get-ZimmermanTools.ps1` from
[ericzimmerman.github.io](https://ericzimmerman.github.io) and select the folder under **Settings**:

- `-NetVersion 4`: runs on the .NET Framework built into Windows. AmcacheParser, SQLECmd and WxTCmd have no
  .NET 4 build.
- `-NetVersion 10`: all tools, needs the .NET 10 runtime.

For **Virtual Machine**, download the Arsenal Image Mounter CLI (aim_cli) and choose its folder under **Settings**
(or place it in `third_party\aim\cli` for development, or an `aim` folder next to the exe). AIM 3.13 and
newer include libewf for E01 images (`runtimes\win-x64\native`, found by aim_cli itself); for older AIM put
`libewf.dll`, `zlib.dll` and `bzip2.dll` next to `aim_cli.exe`. Hyper-V must be enabled.

## Packaging (Windows exe)

```powershell
.\.venv\Scripts\python.exe -m pip install pyinstaller
powershell -ExecutionPolicy Bypass -File scripts\build-windows.ps1
```

Produces `dist\hexume\hexume.exe` (one-folder build, no Python needed on the target). The script
first generates dissect's static plugin list (`dissect.target.plugins._pluginlist`), which frozen builds need, and
removes it again afterwards. Check any build or install with:

```powershell
hexume.exe --self-test report.json [--evidence image.E01]
```

## Tests

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests
```

Tested so far (Windows 11): 84 unit tests, including the time index and Timeline paging, event-log views and sections, the processing status and
the Process page's per-module statuses, E01 segment discovery, and **Mimir** on a fictional case written in EZ
tools' CSV formats (an RDP logon from an external IP, a download, its execution seen in Prefetch, Amcache, BAM and
UserAssist, a service, Run key and scheduled task, Defender detections, a cleared Security log, account changes
and a USB copy): the expected five stories, with every step pointing at its source rows. Mimir has also built its
index from a real Windows triage collection (EZ tools output, about 630,000 records: 5,838 facts, 199
sessions in 2 s); its stories on real data have not been reviewed yet. Earlier: core tests (paths, user discovery,
extraction + hashing, CSV import, path mapping);
a synthetic triage folder with genuine LNK files parsed by LECmd 2026.11 (3 records, evidence paths); YARA-X scan
finding both planted test markers and skipping a broken rule file; all pages rendered off-screen in light and
dark, including switching live with a case open; dissect failing
cleanly on an image without a filesystem; an Imager artifact collection (`.zip`) processed end to end (LECmd rows,
case details pre-filled from the `.case.json`).

Mount (WinFsp 2.2): browse, read, hashes and original timestamps match the source; creating, modifying,
deleting, renaming files, creating folders and changing timestamps are all refused; starting an exe from the
drive and `LoadLibrary` on a DLL from it are refused; files can be copied out.

Virtual Machine (AIM 3.12.344, Hyper-V, 96 MiB test E01 without an OS): AIM driver installed and its services
started without a reboot, image mounted with libewf and a write overlay, disk taken offline on the host,
generation 1 VM created with zero network adapters and started (Hyper-V state Running), then turned off,
removed and the image dismounted; evidence MD5 identical before and after every step.

**Not yet tested: a real Windows E01** (dissect volume/NTFS access, $MFT/$J extraction, the other EZ modules on
genuine registry, Prefetch and event-log files).

## Who made this

Made by [karuppan-sec](https://github.com/karuppan-sec) together with [Claude](https://claude.com), Anthropic's AI.

## License and warranty

Copyright (C) 2026 karuppan-sec. Hexume is free software under the GNU Affero General Public License, version 3
(AGPL-3.0-only); see [LICENSE](LICENSE). Bundled components keep their own licenses: [THIRD-PARTY-NOTICES.txt](packaging/THIRD-PARTY-NOTICES.txt).

**Hexume comes with ABSOLUTELY NO WARRANTY**, to the extent permitted by law. It is provided "as is"; you use
it at your own risk. Check its results independently before you rely on them. See sections 15 and 16 of the
[LICENSE](LICENSE).

Mounting uses WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos:
https://github.com/winfsp/winfsp
