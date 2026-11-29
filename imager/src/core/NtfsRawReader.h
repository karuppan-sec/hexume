// Raw NTFS access through libfsntfs: reads files from the volume device
// (\\.\C:) instead of through Windows. Locked files (registry hives, $MFT,
// event logs in use) can be read, and last-access times are never updated.
#pragma once

#include "ZipContainer.h"

#include <QString>

#include <memory>

namespace dfir {

class NtfsRawFile {
public:
    virtual ~NtfsRawFile() = default;
    virtual quint64 size() const = 0;
    virtual qint64 read(char *buffer, qint64 length) = 0;   // -1 on error
    virtual NtfsTimes times() const = 0;
    virtual quint32 attributes() const = 0;
};

class NtfsRawVolume {
public:
    ~NtfsRawVolume();
    static bool available();
    static QString version();

    // `volume` like "C:" (Windows) or "/dev/sdb1".
    bool open(const QString &volume, QString *error);
    bool isOpen() const { return m_volume != nullptr; }
    // `path` inside the volume with "/" or "\" separators ("/Windows/System32/config/SYSTEM").
    // `stream` selects an alternate data stream ("$J"). Returns null if not found / on error.
    std::unique_ptr<NtfsRawFile> openFile(const QString &path, const QString &stream, QString *error);

private:
    void *m_volume = nullptr;   // libfsntfs_volume_t*
};

} // namespace dfir
