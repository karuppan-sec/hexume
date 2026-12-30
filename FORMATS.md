# Files shared by Hexume Imager and Hexume

Hexume Imager writes these files next to every acquisition; Hexume reads them. This note is the contract between
the two projects: a change to any of them needs a matching change on the other side. The same file is kept in both
repositories ([hexume-imager](https://github.com/karuppan-sec/hexume-imager),
[hexume](https://github.com/karuppan-sec/hexume)).

## `<name>.case.json`: the acquisition record

UTF-8 JSON, written beside the image or collection. Schema id `dfir-suite/acquisition/v1` (kept from before the
rename so older and newer files read the same way).

| Key | Holds |
|---|---|
| `schema`, `generated` | schema id; when the record was written (UTC) |
| `tool` | `name` ("Hexume Imager"), `version`, `libewf`, `blake3` (library version), `qt`, `os`, `kernel`, `host`, `elevated`, `timezone` |
| `case` | `caseNumber`, `evidenceNumber`, `investigator`, `entity`, `description`, `notes`, `primaryCopyStorage` {`serial`, `model`} |
| `mode` | `disk` (full disk image) or a collection mode (targeted logical / Windows artifacts) |
| `source` | disk: `path`, `type`, `vendor`, `model`, `serial`, `firmware`, `bus`, `sizeBytes`, sector sizes, `removable`, `systemDisk`, `volumes`, read-only flags. Collection: `items` / `volumeRoot`, `targets`, `rawNtfsRequested` |
| `image` | disk: `format`, `formatName`, `compression`, `segmentSizeBytes`, `destinationDir`, `baseName`, `files` [{`name`, `sizeBytes`}]. Collection: `format`, `container`, `manifest`, `manifestInContainer`, `destinationDir`, `baseName`, `files` |
| `acquisition` | `status`, `error`, `startedUtc`, `finishedUtc`, `durationSeconds`; disk: `bytesAcquired`, `hashes` {`md5`, `sha1`, `sha256`, `blake3`} of the media, `readRetries`, `readErrors` [{`firstSector`, `sectorCount`}], `badSectors`, `slowBlocks`, `ddrescueMapfile`, `sectorMapImage`. Collection: `bytesCollected`, `filesCollected`, `filesViaRawNtfs`, `filesSkipped`, `skipped`, `containerHashes` {`md5`, `sha1`, `sha256`, `blake3`} of the ZIP |
| `verification` | `performed`, `passed`, `message`, `startedUtc`, `finishedUtc`; disk: `hashes`, `checksumErrors`; collection: `containerHashes` |
| `warnings` | list of strings |

Hashes are lower-case hex. Only the algorithms the investigator chose are present, so any of the four keys can be
missing. SHA-256 and BLAKE3 digests are both 64 characters long: the key tells them apart, never the length. BLAKE3 is
the plain (unkeyed) hash with its default 256-bit output, as `b3sum` prints it.

`<name>.case.json.sha256` holds the SHA-256 of the record itself, so a later change to the record can be detected
(Hexume shows it as "Imager record unchanged since acquisition").

Hexume uses: `case.*` to fill in the case details, `acquisition.hashes` (disk) or `acquisition.containerHashes`
(collection) as reference hashes when verifying, and the `.sha256` companion.

## Collection manifest

`Hexume-Collection-Manifest.csv` inside the ZIP (and `<name>.manifest.csv` next to it). Collections made before the
rename use `DFIR-Collection-Manifest.csv`; Hexume reads both names.

UTF-8 CSV, CRLF line ends, one row per collected or skipped file:

| Column | Holds |
|---|---|
| `status` | `ok`, `failed`, ... (failed rows have no size or hashes) |
| `method` | `file API` or `raw NTFS` (locked files read from the volume) |
| `source_path` | path on the source system, e.g. `C:\Windows\System32\config\SYSTEM` |
| `archive_path` | path inside the ZIP, KAPE layout: `C/Windows/System32/config/SYSTEM` |
| `size` | bytes |
| `md5`, `sha1`, `sha256`, `crc32` | hashes of the collected file; empty if that algorithm was not chosen (`crc32` is always there) |
| `created_utc`, `modified_utc`, `accessed_utc`, `mft_changed_utc` | the four NTFS timestamps of the original (ISO 8601, UTC) |
| `attributes` | Windows file attributes (hex) |
| `note` | why a file was skipped, or how it was read |
| `blake3` | BLAKE3 of the collected file, empty if not chosen. Last column; missing in manifests before BLAKE3 support |

Hexume opens the ZIP in place (paths in `archive_path`, original timestamps from the manifest) and, when verifying,
checks every listed file against its hashes.

## E01 images

Standard EWF1 (EnCase 6) written with libewf. The case fields go into the EWF header (case number, evidence
number, examiner, notes; entity and primary-copy disk are combined into `notes`), and the MD5 / SHA-1 of the media
into the hash and digest sections, if they were chosen. The format has no place for SHA-256 or BLAKE3: those are only
in `<name>.case.json`, the log and the report. Hexume reads the header and the stored hashes, and compares the hashes
with the image when verifying.
