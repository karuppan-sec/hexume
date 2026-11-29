// Human-readable acquisition report (HTML, and PDF rendered from the HTML).
#pragma once

#include "Types.h"

namespace dfir {

class ReportGenerator {
public:
    static QString html(const AcquisitionSettings &settings, const AcquisitionResult &result);
    static bool writeHtml(const QString &path, const AcquisitionSettings &settings, const AcquisitionResult &result,
                          QString *error);
    // Must be called from the GUI thread (uses QTextDocument / QPdfWriter).
    static bool writePdf(const QString &path, const AcquisitionSettings &settings, const AcquisitionResult &result,
                         QString *error);
};

} // namespace dfir
