// Machine-readable acquisition record (<name>.case.json) written beside the
// image. Holds every case field - including ones the E01 header has no slot
// for - plus hashes, errors and tool versions. The Processor reads this file.
#pragma once

#include "Types.h"

#include <QJsonObject>

namespace dfir {

class CaseRecord {
public:
    static constexpr const char *kSchema = "dfir-suite/acquisition/v1";

    static QJsonObject toJson(const AcquisitionSettings &settings, const AcquisitionResult &result);
    // Writes the record and a "<file>.sha256" companion holding its hash.
    static bool write(const QString &path, const AcquisitionSettings &settings, const AcquisitionResult &result,
                      QString *error);
    static QString sha256OfFile(const QString &path);
    static QJsonObject toolInfo();
};

} // namespace dfir
