#include "Types.h"

#include <QRegularExpression>

namespace dfir {

QString DeviceInfo::vendorModel() const
{
    if (vendor.isEmpty() || model.startsWith(vendor, Qt::CaseInsensitive))
        return model;
    return (vendor + QLatin1Char(' ') + model).trimmed();
}

QString DeviceInfo::summary() const
{
    QString s = model.isEmpty() ? displayName : vendorModel();
    if (!serial.isEmpty())
        s += QStringLiteral(" (S/N %1)").arg(serial);
    if (sizeBytes)
        s += QStringLiteral(" - %1").arg(formatBytes(sizeBytes));
    return s;
}

quint64 AcquisitionResult::badSectorCount() const
{
    quint64 n = 0;
    for (const auto &r : readErrors)
        n += r.sectorCount;
    return n;
}

QString cleanDeviceString(const QString &s)
{
    QString out;
    out.reserve(s.size());
    for (const QChar c : s)
        if (c.isPrint())
            out += c;
    return out.simplified();
}

bool isUsableSerial(const QString &serial)
{
    QString visible = cleanDeviceString(serial);
    visible.remove(QLatin1Char(' '));
    return visible.size() >= 4;
}

QString formatBytes(quint64 bytes)
{
    // Decimal units (as printed on drive labels) plus exact byte count is
    // what investigators usually expect; keep it compact here.
    static const char *units[] = {"B", "KB", "MB", "GB", "TB", "PB"};
    double v = static_cast<double>(bytes);
    int u = 0;
    while (v >= 1000.0 && u < 5) {
        v /= 1000.0;
        ++u;
    }
    return u == 0 ? QStringLiteral("%1 B").arg(bytes)
                  : QStringLiteral("%1 %2").arg(v, 0, 'f', v < 10 ? 2 : 1).arg(QLatin1String(units[u]));
}

QString formatMiB(quint64 bytes)
{
    return QStringLiteral("%1 MiB").arg(bytes / (1024ull * 1024ull));
}

QString formatDuration(qint64 seconds)
{
    if (seconds < 0)
        return QStringLiteral("--:--:--");
    const qint64 h = seconds / 3600;
    const qint64 m = (seconds % 3600) / 60;
    const qint64 s = seconds % 60;
    return QStringLiteral("%1:%2:%3")
        .arg(h, 2, 10, QLatin1Char('0'))
        .arg(m, 2, 10, QLatin1Char('0'))
        .arg(s, 2, 10, QLatin1Char('0'));
}

QString imageFormatName(ImageFormat f)
{
    switch (f) {
    case ImageFormat::EwfEncase6:   return QStringLiteral("E01 - Expert Witness (EnCase 6)");
    case ImageFormat::EwfEncase7:   return QStringLiteral("E01 - Expert Witness (EnCase 7)");
    case ImageFormat::EwfV2Encase7: return QStringLiteral("Ex01 - EWF2 (experimental)");
    case ImageFormat::RawSingle:    return QStringLiteral("Raw (dd) - single file");
    case ImageFormat::RawSplit:     return QStringLiteral("Raw (dd) - split segments");
    }
    return {};
}

QString imageFormatExtension(ImageFormat f)
{
    switch (f) {
    case ImageFormat::EwfEncase6:
    case ImageFormat::EwfEncase7:   return QStringLiteral("E01");
    case ImageFormat::EwfV2Encase7: return QStringLiteral("Ex01");
    case ImageFormat::RawSingle:    return QStringLiteral("dd");
    case ImageFormat::RawSplit:     return QStringLiteral("001");
    }
    return {};
}

bool isEwfFormat(ImageFormat f)
{
    return f == ImageFormat::EwfEncase6 || f == ImageFormat::EwfEncase7 || f == ImageFormat::EwfV2Encase7;
}

QString compressionName(Compression c)
{
    switch (c) {
    case Compression::None: return QStringLiteral("None");
    case Compression::Fast: return QStringLiteral("Fast");
    case Compression::Best: return QStringLiteral("Best");
    }
    return {};
}

QString modeName(AcquisitionMode m)
{
    switch (m) {
    case AcquisitionMode::PhysicalDisk: return QStringLiteral("Full disk image");
    case AcquisitionMode::Logical:      return QStringLiteral("Targeted logical image");
    case AcquisitionMode::Artifacts:    return QStringLiteral("Windows artifact collection");
    }
    return {};
}

QString sanitizeFileName(const QString &name)
{
    QString s = name.trimmed();
    static const QRegularExpression bad(QStringLiteral(R"([<>:"/\\|?*\x00-\x1F])"));
    s.replace(bad, QStringLiteral("_"));
    while (s.endsWith(QLatin1Char('.')) || s.endsWith(QLatin1Char(' ')))
        s.chop(1);
    return s;
}

} // namespace dfir
