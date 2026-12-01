# Hexume

Two tools that make acquisition and processing of evidence easier. Formerly *DFIR Suite*: the DFIR Processor is now
**Hexume** and the DFIR Imager is now **Hexume Imager**; their settings carry over on the first start.

| Tool | Status | What it does |
|---|---|---|
| **Hexume Imager** (`imager/`) | 0.2.2 | Three modes: **full disk** imaging to E01 / raw, **targeted logical** collection of chosen files and folders, and **Windows forensic artifacts** only. Case details, primary-copy HDD serial, hashing, verification, live sector map and reports. |
| **Hexume** (`processor/`) | 0.2.3 | Opens images, Imager collections or triage folders through a **guided intake**, **verifies the evidence's hashes**, extracts Windows artifacts and parses them with Eric Zimmerman's tools, YARA-scans user files, review UI, **Mimir** per-user stories stitched from the artifacts, one-click **read-only / no-execute mount**, and **boots disk images as an isolated Hyper-V VM** through Arsenal Image Mounter. |

Stack: C++17 + Qt 6 + libewf for Hexume Imager; Python + PySide6 for Hexume. Both have a light and a dark
appearance, switched with the moon / sun switch at the bottom of the sidebar (remembered between starts).

Releases (Windows x64, pre-release): [GitHub Releases](https://github.com/karuppan-sec/DFIR-Suite/releases).

---

## Hexume Imager

Light, minimal interface by default; the switch at the bottom of the sidebar changes to the dark appearance and
back, live. The start screen offers three modes:

| Mode | Output | For |
|---|---|---|
| **Full disk imaging** | E01 / raw image of a physical disk (features below) | complete, sector-level acquisition |
| **Targeted logical imaging** | ZIP64 collection of the files and folders you choose | specific user data, shares, single folders |
| **Windows forensic artifacts** | ZIP64 collection of KAPE-style targets from a Windows volume or folder | fast triage |

### Collections (targeted logical / Windows artifacts)

- **Container**: ZIP64, stored (no compression) so file content is kept byte for byte, UTF-8 names, with each
  file's NTFS created / modified / accessed times in the ZIP's NTFS extra field (7-Zip and Windows show them).
  The archive keeps the original hierarchy; artifact collections are laid out as `C/Windows/...`,
  `C/Users/<name>/...`.
- **Manifest**: `Hexume-Collection-Manifest.csv` (`DFIR-Collection-Manifest.csv` before the rename) inside the
  ZIP and next to it: per file status, method, source and archive path, size, MD5, SHA-1, SHA-256, CRC-32, the four
  NTFS timestamps (UTC), attributes, and why a file was skipped.
- **Locked files** (registry hives, event logs, `$MFT`, `$LogFile`, `$UsnJrnl:$J`): read from the raw NTFS volume
  with [libfsntfs](https://github.com/libyal/libfsntfs) when the Imager runs as administrator and the source is a
  volume root, so they are collected while Windows is running and without changing access times. Otherwise the
  normal file API is used and locked files are listed as skipped.
- **Artifact targets**: $MFT, USN journal, $LogFile, system and user registry hives (incl. RegBack, NTUSER.DAT,
  UsrClass.dat, transaction logs), Amcache, Prefetch, RecentFileCache, SRUM, scheduled tasks, event logs, SUM,
  LNK files, jump lists, Windows Timeline, PowerShell history, Recycle Bin `$I` files, browser profiles.
  Symbolic links and junctions are never followed; Public / Default profiles are skipped.
- **Verification**: re-reads the finished container, checks every entry's CRC-32 and SHA-256 against the
  manifest, and hashes the whole container (MD5, SHA-1, SHA-256, in the case record and report).
- Same case record (`.case.json`), log and HTML/PDF report as disk images; Hexume opens the ZIP directly.

### Full disk imaging: features

- **Sources**: physical disks (`\\.\PhysicalDriveN`, `/dev/sdX`, `/dev/nvmeXnY`), or an existing raw image file.
  Shows model, serial, firmware, bus, size, sector sizes, volumes; flags the **system disk**.
- **Read-only source access**: the device handle is opened `GENERIC_READ` / `O_RDONLY` only, unbuffered
  (`FILE_FLAG_NO_BUFFERING` / `O_DIRECT`). On Linux the kernel read-only flag (`BLKROSET`) can be set too.
  A hardware write-blocker is still recommended.
- **Formats**: E01 (EnCase 6 / EnCase 7), raw `.dd`, split raw `.001…`. Compression none / fast / best,
  configurable segment size.
  - **Ex01 is disabled**: libewf 20240506's experimental EWF2 writer produced an image whose data reads back
    with a different SHA-256 (caught by the Imager's verification and confirmed with `ewfverify`).
    Re-enable it only after a newer libewf passes `engine_test ... ex01`.
- **Case details**: case number, evidence number, investigator, entity / person, description, case notes, and
  **primary-copy HDD serial + model** (auto-detected from the destination drive, editable).
- **Hashing**: MD5 + SHA-1 (stored inside the E01) and optional SHA-256, computed in parallel with writing.
- **Bad sectors**: failed blocks are re-read sector by sector with retries; unreadable sectors are zero-filled,
  logged, written to the E01 error table and listed in the report.
- **Sector map** (replaces the progress bar): a live grid of the whole source. Grey = not read,
  blue = reading, green = imaged, teal = verified, amber = slow or recovered after retries, red = contains
  unreadable sectors. Hover a cell for its LBA range and block states. The final map is shown on the
  Complete page, embedded in the HTML/PDF report, saved as `<name>.sectormap.png`, and exported as a
  **GNU ddrescue mapfile** (`<name>.mapfile`) that opens in ddrescueview, UFS Explorer and other
  ddrescue-compatible tools.
- **Verification**: re-reads the finished image and compares MD5/SHA-1/SHA-256, the hashes stored in the E01,
  and the E01 chunk checksums.
- **Safety checks**: refuses to write onto the source disk, warns about free space, never overwrites existing files.
- **Outputs** next to the image:
  - `<name>.log`: UTC-timestamped audit log
  - `<name>.case.json` (+ `.sha256`): full machine-readable case record (read by Hexume later)
  - `<name>.report.pdf` / `.report.html`: acquisition report with sector map and a sign-off block
  - `<name>.mapfile` (ddrescue format) and `<name>.sectormap.png`

#### Where case fields are stored

The E01 header has fixed fields only. Mapping:

| Imager field | E01 header | case.json |
|---|---|---|
| Case number | `case_number` | `case.caseNumber` |
| Evidence number | `evidence_number` | `case.evidenceNumber` |
| Investigator | `examiner_name` | `case.investigator` |
| Description | `description` | `case.description` |
| Entity / person, Primary-copy HDD serial/model, Notes | combined into `notes` (`Entity/Person: … \| Primary copy HDD S/N: … \| Notes: …`) | separate fields |
| Source model / serial | `model` / `serial_number` | `source.*` |

### Building

#### Windows (MSYS2 / UCRT64)

Requires [MSYS2](https://www.msys2.org/) at `C:\msys64`. The script installs the toolchain and Qt 6 from the MSYS2
repositories, builds libewf from the pinned libyal release, builds the app and collects all DLLs into
`imager\dist\windows`.

```powershell
powershell -ExecutionPolicy Bypass -File imager\scripts\build-windows.ps1
```

The exe requests administrator rights (UAC) because reading physical disks needs them.
Configure with `-DDFIR_REQUIRE_ADMIN=OFF` for a development build that runs unelevated (image-file sources only).

#### Linux

```bash
imager/scripts/build-linux.sh
sudo -E imager/build/linux/hexume-imager
```

#### Options

| CMake option | Default | Meaning |
|---|---|---|
| `DFIR_WITH_LIBEWF` | `ON` | `OFF` builds a raw-only Imager (no E01) |
| `DFIR_REQUIRE_ADMIN` | `ON` | Windows: embed the `requireAdministrator` manifest |
| `LIBEWF_ROOT` | – | libewf install prefix when pkg-config is unavailable (MSVC) |
| `LIBEWF_VERSION` (env, build script) | `20240506` | libewf release tag to build |

### Testing

Configure with `-DDFIR_BUILD_TESTS=ON` to build:

- `engine_test <source> <outdir> <e01|e01v7|ex01|raw|rawsplit> [segmentMiB]`: headless acquisition plus
  verification of a file source. Exits 0 only if the image verifies.
- `gui_snapshot <outdir>`: renders every wizard page to PNG without showing a window, then flips the light /
  dark switch and renders again in dark and back in light.
- `gui_snapshot <outdir> live <source>`: runs a real acquisition through the GUI (off-screen) and captures
  the live sector map mid-acquisition and the Complete page.

Both test tools link a separate copy of the core built with `DFIR_FAULT_INJECTION`, which reads these
environment variables. The shipped `hexume-imager` never contains this code.

| Variable | Effect |
|---|---|
| `DFIR_TEST_BAD=lba:count,...` | sectors that always fail to read |
| `DFIR_TEST_FLAKY=lba:count,...` | fail in block reads, succeed when retried sector by sector |
| `DFIR_TEST_SLOW_LBA=lba:ms,...` | block reads covering `lba` take `ms` longer |
| `DFIR_TEST_DELAY_MS=n` | every block read takes `n` ms (to watch the live map) |

Results so far (96 MiB sample: random / zeros / text, Windows 11, libewf 20240506):

| Format | Engine verify | Cross-check |
|---|---|---|
| E01 (EnCase 6), 40 MiB segments | pass | `ewfverify` SUCCESS, SHA-256 = `sha256sum` of source; `ewfinfo` shows all case fields |
| E01 (EnCase 7) | pass | – |
| Raw single / split | pass | segment sizes 40+40+16 MiB |
| Ex01 | **fail** (data mismatch) | `ewfverify` reads a different SHA-256 → libewf issue, format disabled |
| E01 with injected faults (44 bad sectors in 3 ranges, 1 flaky, 1 slow area) | pass | hashes equal an independent Python calculation of the zero-filled source; `ewfinfo` lists the 3 bad ranges; mapfile offsets exact; 2 slow/retried blocks |

Collections (`collection_test`, Windows 11, not elevated):

| Test | Result |
|---|---|
| Logical: 6 files incl. hidden, empty, Unicode names | verified; Python `zipfile` test OK, files byte-identical, MD5/SHA-256 match; 7-Zip "Everything is Ok" and shows the original NTFS times |
| Artifacts on a synthetic Windows tree (junction, Public profile, `$R` files, non-`.pf` files) | 18 files in `C/...` layout, junction not followed, Public / `$R` / non-`.pf` excluded, `$MFT`/`$J` skipped with the reason "source is a folder"; verified |
| Disk imaging after the refactor (injected faults) | same MD5 as before, 44 bad sectors in 3 ranges, verified |
| Raw NTFS on the live system volume `C:` (administrator), 0.2.1 | a 3 MB file held open exclusively by another process (normal read refused) collected via raw NTFS; SHA-256 equals the original, container verified |
| Real disk: 16 GB USB stick (administrator), 0.2.0 | 5-segment E01 in 15 min, no bad sectors, verification passed |

**Raw NTFS and libcfile.** libyal's bundled file layer (libcfile) takes a raw device's block size from
`FILE_ALIGNMENT_INFO.AlignmentRequirement` on Windows Vista and later. That value is a buffer-alignment mask
(0, 1, 511 …), not the sector size, so reads from `\\.\C:` were not padded to whole sectors and Windows rejected the
first one ("The parameter is incorrect"); libfsntfs then reported only "unable to open volume". `build-libyal.sh`
patches this (`scripts/patches/libcfile-device-sector-size.inc`: the logical sector size from
`IOCTL_DISK_GET_DRIVE_GEOMETRY`, at least 512 bytes) and stops if the patch does not apply. The Imager logs
libfsntfs's full error chain, root cause first.

Not yet tested: a physically failing disk (only simulated faults so far), cancel mid-acquisition, Linux build.

### Roadmap (Hexume Imager)

- HPA / DCO detection (ATA pass-through), NVMe namespace info
- Per-segment hashes in the case record; hashing of a second copy for the working copy
- L01 output for logical collections (in addition to ZIP)
- Command-line mode for scripted acquisitions
- Skip-ahead for large bad areas (ddrescue-style)
- Signed installers (MSI / AppImage)

---

## Hexume

Python 3.12 + PySide6, minimal Apple-style interface in light or dark (switch at the bottom of the sidebar; the dark
palette matches the Imager's).

### What it does

0. **Overview**: says where the case stands before any numbers. A new case opens on *"Evidence loaded · not
   processed yet"* with one line on what was found (e.g. *Windows on drive C: with 7 user profiles*) and **Start
   processing**; the summary tiles appear only once something has been processed. The same banner shows
   processing progress (modules done), a one-line result afterwards (failed modules named in red, **View log**),
   *"found no artifacts"*, a run that did not finish, or evidence that is missing / will not open (**Retry**). It
   warns when **no Windows installation** was found, so most modules would find nothing.

1. **New case** is a guided intake, one step per screen with big choices and **Back / Next** (finished steps stay
   clickable; **Open workspace** leaves it at any point): **Evidence** (disk image, Imager collection or folder;
   segments, size and the notes stored in an E01 are shown), **Case details** (filled in from the Imager's
   `.case.json` or the E01's own notes; creates the case), **Verify** (below; or skip and verify later), **Process**
   (Quick triage, Full, Custom or Not now) and **Review** (progress, then where to go next).

   **Verification** re-reads the evidence once and computes MD5, SHA-1 and SHA-256 in parallel (about 400 MiB/s: a
   16 GB, five-segment E01 in 37 s). It compares them with the hashes stored inside the E01 (hash / digest / xhash
   sections), the Imager's `.case.json`, an acquisition log or `.md5` / `.sha1` / `.sha256` files next to the image,
   or a hash pasted from the paperwork, and checks every E01 chunk's own Adler-32, so damage is located.
   Collections: the ZIP's hash, then every file against the manifest inside it. Each check is kept in `case.db` and
   the case log, with a report in `<case>/reports/`; the Overview's Evidence card has **Verify again** and
   **History**, the sidebar shows *Verified / Not verified / Hash mismatch*, and a mismatch turns the Overview
   banner red.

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
   | Event logs | EvtxECmd with its maps |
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
   path, SHA-256 and match offsets.
5. **Mimir** (its own page in the sidebar): pick a user and a time window, and Mimir stitches event logs,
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

6. **Mount**: one click presents the evidence as a drive letter with the original folder structure, through
   [WinFsp](https://github.com/winfsp/winfsp) (its installer is bundled and runs on first use, one UAC prompt).
   The volume is read-only (writes, renames, deletes and timestamp changes are refused) and files have no
   execute permission (programs cannot be started and DLLs cannot be loaded from it).
7. **Virtual Machine**: boots a disk image in Hyper-V. [Arsenal Image Mounter](https://arsenalrecon.com) (free CLI,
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

### Setup

```powershell
cd processor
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
(or place it in `processor\third_party\aim\cli` for development, or an `aim` folder next to the exe). For E01
images put `libewf.dll`, `zlib.dll` and `bzip2.dll` next to `aim_cli.exe`; AIM does not search its `lib\x64`
folder. Hyper-V must be enabled.

### Packaging (Windows exe)

```powershell
cd processor
.\.venv\Scripts\python.exe -m pip install pyinstaller
powershell -ExecutionPolicy Bypass -File scripts\build-windows.ps1
```

Produces `dist\hexume\hexume.exe` (one-folder build, no Python needed on the target). The script
first generates dissect's static plugin list (`dissect.target.plugins._pluginlist`), which frozen builds need, and
removes it again afterwards. Check any build or install with:

```powershell
hexume.exe --self-test report.json [--evidence image.E01]
```

### Tests

```powershell
cd processor
.\.venv\Scripts\python.exe -m unittest discover -s tests
```

Tested so far (Windows 11): 59 unit tests, including event-log views and sections, the processing status and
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
