// Core data types shared by the acquisition engine and the GUI.
#pragma once

#include <QDateTime>
#include <QMetaType>
#include <QString>
#include <QStringList>
#include <QVector>

#include <cstdint>

namespace dfir {

// A physical disk (or an image file used as a source).
struct DeviceInfo {
    QString path;          // \\.\PhysicalDrive1  |  /dev/sdb  |  C:\cases\disk.dd
    QString displayName;   // PhysicalDrive1      |  sdb
    QString vendor;
    QString model;
    QString serial;
    QString firmware;
    QString busType;
    quint64 sizeBytes = 0;
    quint32 logicalSectorSize = 512;
    quint32 physicalSectorSize = 512;
    QStringList volumes;   // "C:" / "sdb1 -> /media/usb"
    bool removable = false;
    bool isSystemDisk = false;     // holds the running OS - imaging it live is unreliable
    bool kernelReadOnly = false;   // Linux: /sys/block/X/ro == 1
    bool isImageFile = false;      // source is a regular file, not a device
    int diskNumber = -1;           // Windows PhysicalDriveN number

    bool isValid() const { return !path.isEmpty(); }
    QString summary() const;       // "Samsung SSD 870 (S/N ...) - 500.1 GB"
    QString vendorModel() const;   // vendor + model without repeating the vendor
};

enum class ImageFormat {
    EwfEncase6,     // .E01 - EnCase 6 (default, widest tool compatibility)
    EwfEncase7,     // .E01 - EnCase 7 (v1 container)
    EwfV2Encase7,   // .Ex01 - EWF2 (experimental in libewf)
    RawSingle,      // .dd
    RawSplit        // .001, .002, ...
};

enum class Compression { None, Fast, Best };

// Case / chain-of-custody details entered by the investigator.
struct CaseInfo {
    QString caseNumber;
    QString evidenceNumber;
    QString examiner;            // investigator name
    QString entity;              // entity / person the evidence relates to
    QString description;
    QString notes;               // free-form case notes
    QString primaryCopySerial;   // serial of the HDD that stores the primary copy
    QString primaryCopyModel;
};

// What the Imager acquires.
enum class AcquisitionMode {
    PhysicalDisk,   // sector-by-sector image of a whole disk (E01 / raw)
    Logical,        // targeted files and folders -> ZIP container + manifest
    Artifacts       // Windows forensic artifacts (KAPE-style triage) -> ZIP container + manifest
};

struct AcquisitionSettings {
    AcquisitionMode mode = AcquisitionMode::PhysicalDisk;
    DeviceInfo source;
    // Logical mode: files and folders to collect (absolute paths).
    QStringList logicalItems;
    // Artifacts mode: root of the Windows volume ("C:/", "E:/") and target keys.
    QString artifactRoot;
    QStringList artifactTargets;
    bool rawNtfs = true;                      // read via raw NTFS (no locks, no atime change) when possible
    QString destinationDir;
    QString baseName;                         // file name without extension
    ImageFormat format = ImageFormat::EwfEncase6;
    Compression compression = Compression::Fast;
    quint64 segmentSizeBytes = 2ull * 1024 * 1024 * 1024; // 2 GiB
    bool sha256 = true;                       // MD5 + SHA-1 are always computed
    bool verify = true;                       // re-read the image and compare hashes
    int readRetries = 2;                      // per-sector retries on read error
    quint32 blockSize = 4u * 1024 * 1024;     // read block (multiple of 4096)
    bool setKernelReadOnly = false;           // Linux: BLKROSET on the source
    CaseInfo caseInfo;
};

struct ReadErrorRange {
    quint64 firstSector = 0;
    quint64 sectorCount = 0;
};

struct HashSet {
    QString md5;
    QString sha1;
    QString sha256;
    bool isEmpty() const { return md5.isEmpty() && sha1.isEmpty() && sha256.isEmpty(); }
};

struct OutputFile {
    QString path;
    quint64 sizeBytes = 0;
};

struct AcquisitionResult {
    bool success = false;           // acquisition finished and image finalized
    bool cancelled = false;
    QString errorMessage;

    QDateTime started;              // UTC
    QDateTime finished;             // UTC (acquisition only)
    quint64 bytesAcquired = 0;
    HashSet acquisitionHashes;      // hashes of the data read from the source
    QVector<ReadErrorRange> readErrors;
    quint64 slowBlocks = 0;         // blocks that were slow or needed retries
    QVector<OutputFile> outputFiles;

    bool verifyPerformed = false;
    bool verifyPassed = false;
    QString verifyMessage;
    QDateTime verifyStarted;
    QDateTime verifyFinished;
    HashSet verifyHashes;           // hashes of the data read back from the image
    QString storedMd5;              // MD5 stored inside the E01 (if any)
    QString storedSha1;             // SHA-1 stored inside the E01 (if any)
    quint32 checksumErrors = 0;     // chunk CRC errors found while verifying

    QStringList warnings;           // non-fatal issues worth reporting
    bool sourceKernelReadOnly = false; // Linux BLKROSET was applied

    QString logPath;
    QString sidecarPath;
    QString reportHtmlPath;
    QString reportPdfPath;
    QString mapfilePath;            // GNU ddrescue-compatible mapfile
    QString sectorMapImagePath;     // PNG of the final sector map

    // Logical / artifact collections
    QString containerPath;          // <name>.zip
    QString manifestPath;           // <name>.manifest.csv
    int filesCollected = 0;
    int filesFailed = 0;
    int filesRaw = 0;               // read through raw NTFS
    QStringList failedItems;        // "path - reason"

    quint64 badSectorCount() const;
};

// Helpers
QString formatBytes(quint64 bytes);
// Drive strings (serial, model, vendor) as reported by the hardware, without control characters.
QString cleanDeviceString(const QString &s);
// A serial worth recording: at least 4 visible characters (some USB sticks report junk such as "Q").
bool isUsableSerial(const QString &serial);
QString formatDuration(qint64 seconds);
QString formatMiB(quint64 bytes);              // "2048 MiB"
QString imageFormatName(ImageFormat f);
QString imageFormatExtension(ImageFormat f);   // first segment extension, e.g. "E01"
bool isEwfFormat(ImageFormat f);
QString compressionName(Compression c);
QString sanitizeFileName(const QString &name);
inline bool isCollectionMode(AcquisitionMode m) { return m != AcquisitionMode::PhysicalDisk; }
QString modeName(AcquisitionMode m);

} // namespace dfir

Q_DECLARE_METATYPE(dfir::AcquisitionResult)
Q_DECLARE_METATYPE(dfir::DeviceInfo)
