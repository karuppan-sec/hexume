// Append-only, timestamped (UTC) acquisition log written next to the image.
#pragma once

#include <QFile>
#include <QMutex>
#include <QString>

#include <functional>

namespace dfir {

class AuditLog {
public:
    using Sink = std::function<void(const QString &line)>;

    AuditLog() = default;
    ~AuditLog();

    bool open(const QString &path, QString *error);
    void setSink(Sink sink) { m_sink = std::move(sink); }
    void write(const QString &message);
    void close();
    QString path() const { return m_file.fileName(); }

private:
    QFile m_file;
    QMutex m_mutex;
    Sink m_sink;
};

} // namespace dfir
