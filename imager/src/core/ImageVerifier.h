// Re-reads a finished image and recomputes its hashes.
#pragma once

#include "Types.h"

#include <atomic>
#include <functional>

namespace dfir {

struct VerifyOutcome {
    bool ok = false;               // image could be read end to end
    QString error;
    quint64 mediaSize = 0;
    HashSet hashes;                // computed from the image data
    QString storedMd5;             // EWF only: hash stored in the image
    QString storedSha1;
    quint32 checksumErrors = 0;    // EWF only: chunk CRC failures
};

class ImageVerifier {
public:
    using Progress = std::function<void(quint64 done, quint64 total)>;

    static VerifyOutcome verify(const QString &firstSegment, ImageFormat format, bool sha256,
                                const std::atomic_bool &cancel, const Progress &progress);
};

} // namespace dfir
