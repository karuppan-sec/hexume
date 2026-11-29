// Enumerates physical disks and resolves which disk holds a given path.
#pragma once

#include "Types.h"

#include <optional>

namespace dfir {

class DeviceEnumerator {
public:
    // All physical disks visible to the OS. Works without elevation for
    // metadata on Windows; reading the disk itself needs admin/root.
    static QVector<DeviceInfo> enumerate();

    // Describe a regular file so it can be used as an acquisition source.
    static DeviceInfo describeImageFile(const QString &filePath);

    // The physical disk that stores `path` (used to detect the primary-copy
    // HDD serial and to stop users writing the image onto the source disk).
    static std::optional<DeviceInfo> diskForPath(const QString &path,
                                                 const QVector<DeviceInfo> &disks);

    // Free bytes available at `path` (0 if unknown).
    static quint64 freeSpace(const QString &path);

    // True if the process has admin (Windows) / root (Linux) rights.
    static bool isElevated();
};

} // namespace dfir
