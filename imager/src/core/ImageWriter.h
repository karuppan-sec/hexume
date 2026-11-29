// Output image writers (E01 via libewf, raw dd).
#pragma once

#include "Types.h"

#include <memory>

namespace dfir {

class ImageWriter {
public:
    virtual ~ImageWriter() = default;

    virtual bool open(const AcquisitionSettings &settings, quint64 mediaSize, QString *error) = 0;
    virtual bool write(const char *data, qint64 length, QString *error) = 0;
    // Record a range of unreadable source sectors (stored in the E01 error table).
    virtual void addReadError(quint64 firstSector, quint64 sectorCount) { Q_UNUSED(firstSector) Q_UNUSED(sectorCount) }
    // Store hashes (where the format supports it) and close the image.
    virtual bool finalize(const HashSet &hashes, QString *error) = 0;
    // Close without finalizing (cancel / fatal error). Files are left in place.
    virtual void abort() = 0;
    // Non-fatal notes produced while writing (e.g. unsupported header field).
    virtual QStringList warnings() const { return {}; }

    // Path of the first segment, e.g. ...\Evidence01.E01
    virtual QString firstSegmentPath() const = 0;

    static std::unique_ptr<ImageWriter> create(ImageFormat format);
    // Every file belonging to an image whose first segment is `firstSegment`.
    static QVector<OutputFile> listSegments(const QString &firstSegment, ImageFormat format);
};

// libewf availability (E01 needs it).
bool ewfAvailable();
QString ewfVersion();

} // namespace dfir
