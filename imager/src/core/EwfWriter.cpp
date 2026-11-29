// Expert Witness (E01 / Ex01) writer built on libewf.
#include "ImageWriter.h"

#include <QDir>
#include <QFile>
#include <QSysInfo>

#include "Version.h"

#ifdef DFIR_HAVE_LIBEWF
#  include <libewf.h>
#  include <cstring>
#  include <string>
#endif

namespace dfir {

#ifndef DFIR_HAVE_LIBEWF

bool ewfAvailable() { return false; }
QString ewfVersion() { return {}; }
std::unique_ptr<ImageWriter> createEwfWriter(ImageFormat) { return nullptr; }

#else

bool ewfAvailable() { return true; }
QString ewfVersion() { return QString::fromLatin1(libewf_get_version()); }

QString takeEwfError(libewf_error_t *&error)
{
    if (!error)
        return QStringLiteral("unknown libewf error");
    char buf[2048] = {};
    libewf_error_sprint(error, buf, sizeof(buf));
    libewf_error_free(&error);
    error = nullptr;
    return QString::fromUtf8(buf).trimmed();
}

namespace {

// libewf constant values (kept numeric so we compile against both the
// 2014 stable and the 2024+ experimental headers, which renamed some macros).
constexpr uint8_t kFormatEncase6 = 0x06;     // LIBEWF_FORMAT_ENCASE6
constexpr uint8_t kFormatEncase7 = 0x07;     // LIBEWF_FORMAT_ENCASE7
constexpr uint8_t kFormatV2Encase7 = 0x37;   // LIBEWF_FORMAT_V2_ENCASE7
constexpr uint8_t kMediaTypeRemovable = 0x00;
constexpr uint8_t kMediaTypeFixed = 0x01;
constexpr uint8_t kMediaFlagPhysical = 0x02;
constexpr uint8_t kCompressEmptyBlock = 0x01; // LIBEWF_COMPRESSION_FLAG_USE_EMPTY_BLOCK_COMPRESSION

// EWF header values are stored as tab/newline separated text: strip both.
QByteArray headerText(const QString &v)
{
    QString s = v;
    s.replace(QLatin1Char('\t'), QLatin1Char(' '));
    s.replace(QStringLiteral("\r\n"), QStringLiteral(" / "));
    s.replace(QLatin1Char('\n'), QStringLiteral(" / "));
    s.replace(QLatin1Char('\r'), QLatin1Char(' '));
    return s.trimmed().toUtf8();
}

class EwfWriter final : public ImageWriter {
public:
    explicit EwfWriter(ImageFormat f) : m_format(f) {}
    ~EwfWriter() override { abort(); }

    bool open(const AcquisitionSettings &s, quint64 mediaSize, QString *errorOut) override
    {
        libewf_error_t *error = nullptr;
        auto fail = [&](const QString &what) {
            if (errorOut)
                *errorOut = QStringLiteral("%1: %2").arg(what, takeEwfError(error));
            abort();
            return false;
        };

        m_base = QDir::toNativeSeparators(QDir(s.destinationDir).filePath(s.baseName));
        if (QFile::exists(firstSegmentPath())) {
            if (errorOut)
                *errorOut = QStringLiteral("Refusing to overwrite existing image %1").arg(firstSegmentPath());
            return false;
        }

        if (libewf_handle_initialize(&m_handle, &error) != 1)
            return fail(QStringLiteral("libewf_handle_initialize"));

        // In write mode libewf takes the base name and appends .E01/.E02/...
#if defined(LIBEWF_HAVE_WIDE_CHARACTER_TYPE) && defined(_WIN32)
        std::wstring wbase = m_base.toStdWString();
        wchar_t *names[1] = {wbase.data()};
        if (libewf_handle_open_wide(m_handle, names, 1, LIBEWF_OPEN_WRITE, &error) != 1)
            return fail(QStringLiteral("Cannot create image"));
#else
        QByteArray base = QFile::encodeName(m_base);
        char *names[1] = {base.data()};
        if (libewf_handle_open(m_handle, names, 1, LIBEWF_OPEN_WRITE, &error) != 1)
            return fail(QStringLiteral("Cannot create image"));
#endif
        m_open = true;

        const uint8_t fmt = m_format == ImageFormat::EwfEncase7   ? kFormatEncase7
                            : m_format == ImageFormat::EwfV2Encase7 ? kFormatV2Encase7
                                                                    : kFormatEncase6;
        if (libewf_handle_set_format(m_handle, fmt, &error) != 1)
            return fail(QStringLiteral("This libewf build cannot write %1").arg(imageFormatName(m_format)));

        const uint32_t bps = s.source.logicalSectorSize ? s.source.logicalSectorSize : 512;
        if (libewf_handle_set_media_size(m_handle, mediaSize, &error) != 1)
            return fail(QStringLiteral("set media size"));
        if (libewf_handle_set_bytes_per_sector(m_handle, bps, &error) != 1)
            return fail(QStringLiteral("set bytes per sector"));
        if (libewf_handle_set_sectors_per_chunk(m_handle, 64, &error) != 1)
            return fail(QStringLiteral("set sectors per chunk"));
        if (libewf_handle_set_maximum_segment_size(m_handle, s.segmentSizeBytes, &error) != 1)
            return fail(QStringLiteral("set segment size"));

        const int8_t level = s.compression == Compression::None ? 0 : s.compression == Compression::Fast ? 1 : 2;
        const uint8_t cflags = s.compression == Compression::None ? kCompressEmptyBlock : 0;
        if (libewf_handle_set_compression_values(m_handle, level, cflags, &error) != 1)
            return fail(QStringLiteral("set compression"));

        if (libewf_handle_set_media_type(m_handle, s.source.removable ? kMediaTypeRemovable : kMediaTypeFixed, &error) != 1)
            return fail(QStringLiteral("set media type"));
        if (!s.source.isImageFile && libewf_handle_set_media_flags(m_handle, kMediaFlagPhysical, &error) != 1)
            return fail(QStringLiteral("set media flags"));

        // ---- Case metadata in the EWF header --------------------------------
        const CaseInfo &c = s.caseInfo;
        // Fields with no native EWF slot are kept, structured, in "notes" (and
        // in full in the JSON sidecar) so other tools still show them.
        QStringList notes;
        if (!c.entity.isEmpty())            notes << QStringLiteral("Entity/Person: ") + c.entity;
        if (!c.primaryCopySerial.isEmpty()) notes << QStringLiteral("Primary copy HDD S/N: ") + c.primaryCopySerial;
        if (!c.primaryCopyModel.isEmpty())  notes << QStringLiteral("Primary copy HDD model: ") + c.primaryCopyModel;
        if (!c.notes.isEmpty())             notes << QStringLiteral("Notes: ") + c.notes;

        struct Field { const char *id; QString value; bool required; };
        const Field fields[] = {
            {"case_number", c.caseNumber, true},
            {"evidence_number", c.evidenceNumber, true},
            {"examiner_name", c.examiner, true},
            {"description", c.description, true},
            {"notes", notes.join(QStringLiteral(" | ")), true},
            {"acquiry_software", QStringLiteral(DFIR_APP_NAME), false},
            {"acquiry_software_version", QStringLiteral(DFIR_VERSION_STRING), false},
            {"acquiry_operating_system", QSysInfo::prettyProductName(), false},
            {"model", s.source.model, false},
            {"serial_number", s.source.serial, false},
        };
        for (const Field &f : fields) {
            if (f.value.isEmpty())
                continue;
            const QByteArray v = headerText(f.value);
            if (libewf_handle_set_utf8_header_value(m_handle, reinterpret_cast<const uint8_t *>(f.id), std::strlen(f.id),
                                                    reinterpret_cast<const uint8_t *>(v.constData()), size_t(v.size()),
                                                    &error) != 1) {
                if (f.required)
                    return fail(QStringLiteral("set header '%1'").arg(QLatin1String(f.id)));
                m_warnings << QStringLiteral("Header field '%1' not stored: %2").arg(QLatin1String(f.id), takeEwfError(error));
            }
        }
        return true;
    }

    bool write(const char *data, qint64 length, QString *errorOut) override
    {
        libewf_error_t *error = nullptr;
        const ssize_t w = libewf_handle_write_buffer(m_handle, data, size_t(length), &error);
        if (w != ssize_t(length)) {
            if (errorOut)
                *errorOut = QStringLiteral("Image write failed: %1").arg(takeEwfError(error));
            return false;
        }
        return true;
    }

    void addReadError(quint64 firstSector, quint64 sectorCount) override
    {
        libewf_error_t *error = nullptr;
        if (libewf_handle_append_acquiry_error(m_handle, firstSector, sectorCount, &error) != 1)
            m_warnings << QStringLiteral("Could not record read error at sector %1: %2").arg(firstSector).arg(takeEwfError(error));
    }

    bool finalize(const HashSet &hashes, QString *errorOut) override
    {
        libewf_error_t *error = nullptr;
        QByteArray md5 = QByteArray::fromHex(hashes.md5.toLatin1());
        QByteArray sha1 = QByteArray::fromHex(hashes.sha1.toLatin1());
        if (md5.size() == 16
            && libewf_handle_set_md5_hash(m_handle, reinterpret_cast<uint8_t *>(md5.data()), 16, &error) != 1)
            m_warnings << QStringLiteral("MD5 not stored in image: ") + takeEwfError(error);
        if (sha1.size() == 20
            && libewf_handle_set_sha1_hash(m_handle, reinterpret_cast<uint8_t *>(sha1.data()), 20, &error) != 1)
            m_warnings << QStringLiteral("SHA-1 not stored in image: ") + takeEwfError(error);

        if (libewf_handle_write_finalize(m_handle, &error) < 0) {
            if (errorOut)
                *errorOut = QStringLiteral("Finalizing image failed: %1").arg(takeEwfError(error));
            return false;
        }
        const bool closed = libewf_handle_close(m_handle, &error) == 0;
        m_open = false;
        QString closeErr = closed ? QString() : takeEwfError(error);
        libewf_handle_free(&m_handle, nullptr);
        m_handle = nullptr;
        if (!closed) {
            if (errorOut)
                *errorOut = QStringLiteral("Closing image failed: %1").arg(closeErr);
            return false;
        }
        return true;
    }

    void abort() override
    {
        if (m_handle) {
            if (m_open)
                libewf_handle_close(m_handle, nullptr);
            libewf_handle_free(&m_handle, nullptr);
            m_handle = nullptr;
            m_open = false;
        }
    }

    QStringList warnings() const override { return m_warnings; }

    QString firstSegmentPath() const override
    {
        return m_base + (m_format == ImageFormat::EwfV2Encase7 ? QStringLiteral(".Ex01") : QStringLiteral(".E01"));
    }

private:
    ImageFormat m_format;
    QString m_base;
    libewf_handle_t *m_handle = nullptr;
    bool m_open = false;
    QStringList m_warnings;
};

} // namespace

std::unique_ptr<ImageWriter> createEwfWriter(ImageFormat format)
{
    return std::make_unique<EwfWriter>(format);
}

#endif // DFIR_HAVE_LIBEWF

} // namespace dfir
