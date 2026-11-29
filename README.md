# DFIR Suite

Two tools that make acquisition and processing of evidence easier:

| Tool | Status | What it does |
|---|---|---|
| **Imager** (`imager/`) | v0.1 | Forensic disk acquisition to **E01** / raw on Windows and Linux, with case details, primary-copy HDD serial, hashing, verification, live sector map and reports. |
| **Processor** (`processor/`) | v0.1 | Opens images or triage folders, extracts Windows artifacts and parses them with Eric Zimmerman's tools, YARA-scans user files, review UI. Read-only/no-execute mount: planned. |

Stack: C++17 + Qt 6 + libewf for the Imager; Python + PySide6 for the Processor.

---

## Imager

### Features (v0.1)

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
  - `<name>.case.json` (+ `.sha256`): full machine-readable case record (read by the Processor later)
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
sudo -E imager/build/linux/dfir-imager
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
- `gui_snapshot <outdir>`: renders every wizard page to PNG without showing a window.
- `gui_snapshot <outdir> live <source>`: runs a real acquisition through the GUI (off-screen) and captures
  the live sector map mid-acquisition and the Complete page.

Both test tools link a separate copy of the core built with `DFIR_FAULT_INJECTION`, which reads these
environment variables. The shipped `dfir-imager` never contains this code.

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

Not yet tested: a real physical disk as administrator/root, a physically failing disk (only simulated faults
so far), cancel mid-acquisition, Linux build.

### Roadmap (Imager)

- HPA / DCO detection (ATA pass-through), NVMe namespace info
- Per-segment hashes in the case record; hashing of a second copy for the working copy
- Logical (L01) acquisition of folders
- Command-line mode for scripted acquisitions
- Skip-ahead for large bad areas (ddrescue-style)
- Signed installers (MSI / AppImage)

---

## Processor

Python 3.12 + PySide6, minimal light (Apple-style) interface.

### What it does

1. **New Case**: choose an E01/raw/VMDK/VHDX image (opened through
   [dissect](https://github.com/fox-it/dissect), AGPL-3.0) or a triage folder (e.g. KAPE output). If the Imager's
   `<name>.case.json` sits next to the image, case details and acquisition hashes are filled in automatically.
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
3. **User-files bucket**: YARA-X scan with a folder of the investigator's own rules. Files are read from the evidence
   into memory (size limit configurable); nothing is extracted or executed. Rule files that fail to compile are
   skipped and listed.
4. **Review**: tables grouped by category, instant search, lazy paging (large $MFT / event-log tables stay
   responsive), row inspector, CSV export. YARA matches with rule, path, SHA-256 and match offsets.

Case folder layout: `case.json`, `case.db` (SQLite), `extracted/`, `ez_output/<module>/`, `logs/`.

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

### Packaging (Windows exe)

```powershell
cd processor
.\.venv\Scripts\python.exe -m pip install pyinstaller
powershell -ExecutionPolicy Bypass -File scripts\build-windows.ps1
```

Produces `dist\dfir-processor\dfir-processor.exe` (one-folder build, no Python needed on the target). The script
first generates dissect's static plugin list (`dissect.target.plugins._pluginlist`), which frozen builds need, and
removes it again afterwards. Check any build or install with:

```powershell
dfir-processor.exe --self-test report.json [--evidence image.E01]
```

### Tests

```powershell
cd processor
.\.venv\Scripts\python.exe -m unittest discover -s tests
```

Tested so far (Windows 11): core tests (paths, user discovery, extraction + hashing, CSV import, path mapping);
a synthetic triage folder with genuine LNK files parsed by LECmd 2026.11 (3 records, evidence paths); YARA-X scan
finding both planted test markers and skipping a broken rule file; all pages rendered off-screen; dissect failing
cleanly on an image without a filesystem.

**Not yet tested: a real Windows E01** (dissect volume/NTFS access, $MFT/$J extraction, the other EZ modules on
genuine registry, Prefetch and event-log files).
