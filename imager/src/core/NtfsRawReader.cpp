#include "NtfsRawReader.h"

#include <QStringList>

#ifdef DFIR_HAVE_LIBFSNTFS
#  include <libfsntfs.h>
#  include <string>
#endif

namespace dfir {

#ifndef DFIR_HAVE_LIBFSNTFS

NtfsRawVolume::~NtfsRawVolume() = default;
bool NtfsRawVolume::available() { return false; }
QString NtfsRawVolume::version() { return {}; }
bool NtfsRawVolume::open(const QString &, QString *error)
{
    if (error)
        *error = QStringLiteral("built without libfsntfs");
    return false;
}
std::unique_ptr<NtfsRawFile> NtfsRawVolume::openFile(const QString &, const QString &, QString *) { return nullptr; }

#else

namespace {

QString takeError(libfsntfs_error_t *&error)
{
    if (!error)
        return QStringLiteral("unknown libfsntfs error");
    // The whole chain, innermost (the actual reason) first: the last line alone is only the generic
    // summary ("unable to open volume") and hides why, e.g. "unable to read ... The parameter is incorrect".
    char buf[8192] = {};
    if (libfsntfs_error_backtrace_sprint(error, buf, sizeof(buf)) < 0)
        libfsntfs_error_sprint(error, buf, sizeof(buf));
    libfsntfs_error_free(&error);
    error = nullptr;
    QStringList lines;
    for (const QString &l : QString::fromUtf8(buf).split(QLatin1Char('\n')))
        if (!l.trimmed().isEmpty())
            lines << l.trimmed();
    if (lines.isEmpty())
        return QStringLiteral("unknown libfsntfs error");
    if (lines.size() == 1)
        return lines.first();
    return QStringLiteral("%1 | cause: %2 | chain: %3")
        .arg(lines.last(), lines.first(), lines.mid(1, lines.size() - 2).join(QStringLiteral(" > ")));
}

class RawFile final : public NtfsRawFile {
public:
    RawFile(libfsntfs_file_entry_t *entry, libfsntfs_data_stream_t *stream) : m_entry(entry), m_stream(stream)
    {
        size64_t s = 0;
        if (m_stream)
            libfsntfs_data_stream_get_size(m_stream, &s, nullptr);
        else
            libfsntfs_file_entry_get_size(m_entry, &s, nullptr);
        m_size = s;
        uint64_t ft = 0;
        if (libfsntfs_file_entry_get_creation_time(m_entry, &ft, nullptr) == 1) m_times.created = ft;
        if (libfsntfs_file_entry_get_modification_time(m_entry, &ft, nullptr) == 1) m_times.modified = ft;
        if (libfsntfs_file_entry_get_access_time(m_entry, &ft, nullptr) == 1) m_times.accessed = ft;
        if (libfsntfs_file_entry_get_entry_modification_time(m_entry, &ft, nullptr) == 1) m_times.changed = ft;
        uint32_t attr = 0;
        if (libfsntfs_file_entry_get_file_attribute_flags(m_entry, &attr, nullptr) == 1)
            m_attr = attr;
    }
    ~RawFile() override
    {
        if (m_stream)
            libfsntfs_data_stream_free(&m_stream, nullptr);
        libfsntfs_file_entry_free(&m_entry, nullptr);
    }
    quint64 size() const override { return m_size; }
    NtfsTimes times() const override { return m_times; }
    quint32 attributes() const override { return m_attr; }
    qint64 read(char *buffer, qint64 length) override
    {
        libfsntfs_error_t *error = nullptr;
        const ssize_t n = m_stream ? libfsntfs_data_stream_read_buffer(m_stream, buffer, size_t(length), &error)
                                   : libfsntfs_file_entry_read_buffer(m_entry, buffer, size_t(length), &error);
        if (n < 0) {
            libfsntfs_error_free(&error);
            return -1;
        }
        return qint64(n);
    }

private:
    libfsntfs_file_entry_t *m_entry;
    libfsntfs_data_stream_t *m_stream;
    quint64 m_size = 0;
    NtfsTimes m_times;
    quint32 m_attr = 0;
};

} // namespace

NtfsRawVolume::~NtfsRawVolume()
{
    if (m_volume) {
        auto *v = static_cast<libfsntfs_volume_t *>(m_volume);
        libfsntfs_volume_close(v, nullptr);
        libfsntfs_volume_free(&v, nullptr);
    }
}

bool NtfsRawVolume::available() { return true; }
QString NtfsRawVolume::version() { return QString::fromLatin1(libfsntfs_get_version()); }

bool NtfsRawVolume::open(const QString &volume, QString *errorOut)
{
    libfsntfs_error_t *error = nullptr;
    libfsntfs_volume_t *v = nullptr;
    if (libfsntfs_volume_initialize(&v, &error) != 1) {
        if (errorOut)
            *errorOut = takeError(error);
        return false;
    }
    QString device = volume;
#ifdef _WIN32
    if (device.size() >= 2 && device[1] == QLatin1Char(':'))
        device = QStringLiteral("\\\\.\\") + device.left(2);          // C:  ->  \\.\C:
#  if defined(LIBFSNTFS_HAVE_WIDE_CHARACTER_TYPE)
    const std::wstring w = device.toStdWString();
    const int ok = libfsntfs_volume_open_wide(v, w.c_str(), LIBFSNTFS_OPEN_READ, &error);
#  else
    const int ok = libfsntfs_volume_open(v, device.toUtf8().constData(), LIBFSNTFS_OPEN_READ, &error);
#  endif
#else
    const int ok = libfsntfs_volume_open(v, device.toUtf8().constData(), LIBFSNTFS_OPEN_READ, &error);
#endif
    if (ok != 1) {
        if (errorOut)
            *errorOut = QStringLiteral("Cannot open %1 for raw NTFS reading: %2").arg(device, takeError(error));
        libfsntfs_volume_free(&v, nullptr);
        return false;
    }
    m_volume = v;
    return true;
}

std::unique_ptr<NtfsRawFile> NtfsRawVolume::openFile(const QString &path, const QString &stream, QString *errorOut)
{
    if (!m_volume)
        return nullptr;
    auto *v = static_cast<libfsntfs_volume_t *>(m_volume);
    QString p = path;
    p.replace(QLatin1Char('/'), QLatin1Char('\\'));
    if (!p.startsWith(QLatin1Char('\\')))
        p.prepend(QLatin1Char('\\'));
    const QByteArray u = p.toUtf8();
    libfsntfs_error_t *error = nullptr;
    libfsntfs_file_entry_t *entry = nullptr;
    const int found = libfsntfs_volume_get_file_entry_by_utf8_path(
        v, reinterpret_cast<const uint8_t *>(u.constData()), size_t(u.size()), &entry, &error);
    if (found != 1) {
        if (errorOut)
            *errorOut = found == 0 ? QStringLiteral("not found in the MFT") : takeError(error);
        return nullptr;
    }
    libfsntfs_data_stream_t *ads = nullptr;
    if (!stream.isEmpty()) {
        const QByteArray s = stream.toUtf8();
        if (libfsntfs_file_entry_get_alternate_data_stream_by_utf8_name(
                entry, reinterpret_cast<const uint8_t *>(s.constData()), size_t(s.size()), &ads, &error) != 1) {
            if (errorOut)
                *errorOut = QStringLiteral("stream %1 not found").arg(stream);
            libfsntfs_error_free(&error);
            libfsntfs_file_entry_free(&entry, nullptr);
            return nullptr;
        }
    }
    return std::make_unique<RawFile>(entry, ads);
}

#endif

} // namespace dfir
