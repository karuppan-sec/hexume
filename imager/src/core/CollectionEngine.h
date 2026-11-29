// Targeted logical imaging and Windows artifact collection:
// selected files -> ZIP64 container (+ per-file hashes in a manifest) -> verify -> record.
#pragma once

#include "AuditLog.h"
#include "Engine.h"
#include "ZipContainer.h"

#include <map>
#include <memory>

namespace dfir {

class NtfsRawVolume;

struct CollectItem {
    QString source;          // path as the OS sees it ("C:/Users/alice/NTUSER.DAT")
    QString archiveName;     // path inside the container ("C/Users/alice/NTUSER.DAT")
    QString category;        // "Registry", "Logical", ...
    QString volume;          // "C:" (Windows) - empty when raw access does not apply
    QString volumePath;      // "/Users/alice/NTUSER.DAT"
    QString stream;          // alternate data stream ("$J")
    bool ntfsMetadata = false;   // $MFT, $LogFile, $J: raw access only
    quint64 size = 0;
};

// Files to collect for the given settings (also used by the GUI for a preview count).
QVector<CollectItem> resolveCollection(const AcquisitionSettings &settings, QStringList *warnings = nullptr);
// Case-insensitive glob below `base` ("Windows/System32/config/SYSTEM*", "**" = any depth).
QStringList globFiles(const QString &base, const QString &pattern);
QStringList userProfiles(const QString &volumeRoot);

class CollectionEngine : public EngineBase {
    Q_OBJECT
public:
    explicit CollectionEngine(AcquisitionSettings settings, QObject *parent = nullptr);
    ~CollectionEngine() override;

public slots:
    void run() override;

private:
    struct ManifestRow {
        QString status, method, source, archiveName, note;
        quint64 size = 0;
        HashSet hashes;
        quint32 crc = 0;
        NtfsTimes times;
        quint32 attributes = 0;
    };
    bool collect(AcquisitionResult &res);
    bool collectOne(const CollectItem &item, ZipWriter &zip, ManifestRow &row, quint64 &bytesDone, quint64 total);
    void verify(AcquisitionResult &res);
    void writeRecords(AcquisitionResult &res);
    void setPhase(Phase p, const QString &label);
    NtfsRawVolume *rawVolume(const QString &volume);
    QByteArray manifestCsv() const;

    AcquisitionSettings m_settings;
    AuditLog m_log;
    std::map<QString, std::unique_ptr<NtfsRawVolume>> m_volumes;
    QVector<ManifestRow> m_rows;
    HashSet m_containerHashes;
    bool m_rawAllowed = false;
    QString m_fatal;          // container write failure: the collection cannot continue
};

} // namespace dfir
