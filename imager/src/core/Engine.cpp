#include "Engine.h"

#include <QDateTime>
#include <QDir>
#include <QFileInfo>

namespace dfir {

void EngineBase::emitProgress(quint64 done, quint64 total, bool force)
{
    const qint64 t = QDateTime::currentMSecsSinceEpoch();
    if (!force && t - m_lastEmitMs < 250)
        return;
    if (m_windowStartMs == 0 || done < m_windowStartBytes) {
        m_windowStartMs = t;
        m_windowStartBytes = done;
    }
    const qint64 dt = t - m_windowStartMs;
    if (dt >= 1000) {
        const double inst = double(done - m_windowStartBytes) * 1000.0 / double(dt);
        m_speed = m_speed <= 0 ? inst : 0.7 * m_speed + 0.3 * inst;   // smoothed
        m_windowStartMs = t;
        m_windowStartBytes = done;
    }
    m_lastEmitMs = t;
    emit progress(done, total, m_speed);
}

QStringList existingOutputFiles(const AcquisitionSettings &s)
{
    const QString base = QDir(s.destinationDir).filePath(s.baseName);
    QStringList candidates = {
        base + QStringLiteral(".log"),
        base + QStringLiteral(".case.json"),
        base + QStringLiteral(".report.html"),
        base + QStringLiteral(".report.pdf"),
    };
    if (isCollectionMode(s.mode))
        candidates << base + QStringLiteral(".zip") << base + QStringLiteral(".manifest.csv");
    else
        candidates << base + QLatin1Char('.') + imageFormatExtension(s.format) << base + QStringLiteral(".mapfile")
                   << base + QStringLiteral(".sectormap.png");
    QStringList found;
    for (const QString &c : candidates)
        if (QFileInfo::exists(c))
            found << QDir::toNativeSeparators(c);
    return found;
}

} // namespace dfir
