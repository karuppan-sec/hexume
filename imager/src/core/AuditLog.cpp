#include "AuditLog.h"

#include <QDateTime>
#include <QMutexLocker>

namespace dfir {

AuditLog::~AuditLog() { close(); }

bool AuditLog::open(const QString &path, QString *error)
{
    m_file.setFileName(path);
    if (!m_file.open(QIODevice::WriteOnly | QIODevice::Append | QIODevice::Text)) {
        if (error)
            *error = QStringLiteral("Cannot create log %1: %2").arg(path, m_file.errorString());
        return false;
    }
    return true;
}

void AuditLog::write(const QString &message)
{
    const QString line = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs) + QStringLiteral("  ") + message;
    {
        QMutexLocker lock(&m_mutex);
        if (m_file.isOpen()) {
            m_file.write(line.toUtf8());
            m_file.write("\n");
            m_file.flush();
        }
    }
    if (m_sink)
        m_sink(line);
}

void AuditLog::close()
{
    QMutexLocker lock(&m_mutex);
    if (m_file.isOpen())
        m_file.close();
}

} // namespace dfir
