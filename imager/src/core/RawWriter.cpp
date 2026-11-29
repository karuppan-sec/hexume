#include "ImageWriter.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QRegularExpression>

#include <algorithm>

namespace dfir {

std::unique_ptr<ImageWriter> createEwfWriter(ImageFormat format); // EwfWriter.cpp

namespace {

class RawWriter final : public ImageWriter {
public:
    explicit RawWriter(bool split) : m_split(split) {}
    ~RawWriter() override { abort(); }

    bool open(const AcquisitionSettings &s, quint64 /*mediaSize*/, QString *error) override
    {
        m_base = QDir(s.destinationDir).filePath(s.baseName);
        m_segmentSize = m_split ? s.segmentSizeBytes : 0;
        m_index = 0;
        return openNext(error);
    }

    bool write(const char *data, qint64 length, QString *error) override
    {
        while (length > 0) {
            qint64 chunk = length;
            if (m_segmentSize) {
                const quint64 room = m_segmentSize - m_written;
                if (room == 0) {
                    if (!openNext(error))
                        return false;
                    continue;
                }
                chunk = qMin<qint64>(chunk, qint64(room));
            }
            if (m_file.write(data, chunk) != chunk) {
                if (error)
                    *error = QStringLiteral("Write failed on %1: %2").arg(m_file.fileName(), m_file.errorString());
                return false;
            }
            m_written += quint64(chunk);
            data += chunk;
            length -= chunk;
        }
        return true;
    }

    bool finalize(const HashSet &, QString *error) override
    {
        if (!m_file.flush()) {
            if (error)
                *error = m_file.errorString();
            return false;
        }
        m_file.close();
        return true;
    }

    void abort() override
    {
        if (m_file.isOpen())
            m_file.close();
    }

    QString firstSegmentPath() const override
    {
        return m_split ? m_base + QStringLiteral(".001") : m_base + QStringLiteral(".dd");
    }

private:
    bool openNext(QString *error)
    {
        if (m_file.isOpen())
            m_file.close();
        ++m_index;
        const QString name = m_split ? QStringLiteral("%1.%2").arg(m_base).arg(m_index, 3, 10, QLatin1Char('0'))
                                     : m_base + QStringLiteral(".dd");
        if (QFile::exists(name)) {
            if (error)
                *error = QStringLiteral("Refusing to overwrite existing file %1").arg(name);
            return false;
        }
        m_file.setFileName(name);
        if (!m_file.open(QIODevice::WriteOnly | QIODevice::NewOnly | QIODevice::Unbuffered)) {
            if (error)
                *error = QStringLiteral("Cannot create %1: %2").arg(name, m_file.errorString());
            return false;
        }
        m_written = 0;
        return true;
    }

    bool m_split;
    QString m_base;
    quint64 m_segmentSize = 0;
    quint64 m_written = 0;
    int m_index = 0;
    QFile m_file;
};

} // namespace

std::unique_ptr<ImageWriter> ImageWriter::create(ImageFormat format)
{
    switch (format) {
    case ImageFormat::RawSingle: return std::make_unique<RawWriter>(false);
    case ImageFormat::RawSplit:  return std::make_unique<RawWriter>(true);
    default:                     return createEwfWriter(format);
    }
}

QVector<OutputFile> ImageWriter::listSegments(const QString &firstSegment, ImageFormat format)
{
    QVector<OutputFile> out;
    const QFileInfo fi(firstSegment);
    const QString base = fi.completeBaseName();
    QRegularExpression re;
    if (format == ImageFormat::RawSingle)
        re.setPattern(QStringLiteral("^%1\\.dd$").arg(QRegularExpression::escape(base)));
    else if (format == ImageFormat::RawSplit)
        re.setPattern(QStringLiteral("^%1\\.\\d{3,}$").arg(QRegularExpression::escape(base)));
    else if (format == ImageFormat::EwfV2Encase7)
        re.setPattern(QStringLiteral("^%1\\.[E-Z]x(\\d{2}|[A-Z]{2})$").arg(QRegularExpression::escape(base)));
    else // E01 ... E99, EAA ... EZZ, FAA ...  (libewf writes upper case;
         // matching case-sensitively keeps "<name>.log" out of the list)
        re.setPattern(QStringLiteral("^%1\\.[E-Z](\\d{2}|[A-Z]{2})$").arg(QRegularExpression::escape(base)));

    QDir dir = fi.absoluteDir();
    for (const QFileInfo &e : dir.entryInfoList(QDir::Files, QDir::Name)) {
        if (re.match(e.fileName()).hasMatch())
            out.push_back({QDir::toNativeSeparators(e.absoluteFilePath()), quint64(e.size())});
    }
    // Segment order: shorter names first (raw .999 < .1000), then by name
    // (E99 < EAA < EZZ < FAA works lexically for EWF).
    std::sort(out.begin(), out.end(), [](const OutputFile &a, const OutputFile &b) {
        if (a.path.size() != b.path.size())
            return a.path.size() < b.path.size();
        return a.path.compare(b.path, Qt::CaseInsensitive) < 0;
    });
    return out;
}

} // namespace dfir
