#include "ImageVerifier.h"

#include "ImageWriter.h"
#include "MultiHasher.h"

#include <QFile>

#include <string>
#include <vector>

#ifdef DFIR_HAVE_LIBEWF
#  include <libewf.h>
#endif

namespace dfir {

#ifdef DFIR_HAVE_LIBEWF
QString takeEwfError(libewf_error_t *&error); // EwfWriter.cpp
#endif

namespace {

constexpr size_t kVerifyBlock = 4u * 1024 * 1024;

VerifyOutcome verifyRaw(const QString &firstSegment, ImageFormat format, bool sha256,
                        const std::atomic_bool &cancel, const ImageVerifier::Progress &progress)
{
    VerifyOutcome out;
    const auto segments = ImageWriter::listSegments(firstSegment, format);
    if (segments.isEmpty()) {
        out.error = QStringLiteral("No image segments found for %1").arg(firstSegment);
        return out;
    }
    quint64 total = 0;
    for (const auto &s : segments)
        total += s.sizeBytes;
    out.mediaSize = total;

    MultiHasher hasher(sha256);
    std::vector<char> buf(kVerifyBlock);
    quint64 done = 0;
    for (const auto &seg : segments) {
        QFile f(seg.path);
        if (!f.open(QIODevice::ReadOnly)) {
            out.error = QStringLiteral("Cannot open %1: %2").arg(seg.path, f.errorString());
            return out;
        }
        while (true) {
            if (cancel) {
                out.error = QStringLiteral("Verification cancelled");
                return out;
            }
            const qint64 r = f.read(buf.data(), qint64(buf.size()));
            if (r < 0) {
                out.error = QStringLiteral("Read error in %1: %2").arg(seg.path, f.errorString());
                return out;
            }
            if (r == 0)
                break;
            hasher.addData(buf.data(), r);
            done += quint64(r);
            if (progress)
                progress(done, total);
        }
    }
    out.hashes = hasher.result();
    out.ok = true;
    return out;
}

#ifdef DFIR_HAVE_LIBEWF
VerifyOutcome verifyEwf(const QString &firstSegment, bool sha256, const std::atomic_bool &cancel,
                        const ImageVerifier::Progress &progress)
{
    VerifyOutcome out;
    libewf_error_t *error = nullptr;
    libewf_handle_t *handle = nullptr;
    bool opened = false;

    auto cleanup = [&]() {
        if (handle) {
            if (opened)
                libewf_handle_close(handle, nullptr);
            libewf_handle_free(&handle, nullptr);
        }
    };

    if (libewf_handle_initialize(&handle, &error) != 1) {
        out.error = takeEwfError(error);
        return out;
    }

#if defined(LIBEWF_HAVE_WIDE_CHARACTER_TYPE) && defined(_WIN32)
    const std::wstring first = firstSegment.toStdWString();
    wchar_t **names = nullptr;
    int count = 0;
    if (libewf_glob_wide(first.c_str(), first.size(), LIBEWF_FORMAT_UNKNOWN, &names, &count, &error) != 1) {
        out.error = QStringLiteral("Cannot locate segments: ") + takeEwfError(error);
        cleanup();
        return out;
    }
    opened = libewf_handle_open_wide(handle, names, count, LIBEWF_OPEN_READ, &error) == 1;
    libewf_glob_wide_free(names, count, nullptr);
#else
    const QByteArray first = QFile::encodeName(firstSegment);
    char **names = nullptr;
    int count = 0;
    if (libewf_glob(first.constData(), size_t(first.size()), LIBEWF_FORMAT_UNKNOWN, &names, &count, &error) != 1) {
        out.error = QStringLiteral("Cannot locate segments: ") + takeEwfError(error);
        cleanup();
        return out;
    }
    opened = libewf_handle_open(handle, names, count, LIBEWF_OPEN_READ, &error) == 1;
    libewf_glob_free(names, count, nullptr);
#endif
    if (!opened) {
        out.error = QStringLiteral("Cannot open image: ") + takeEwfError(error);
        cleanup();
        return out;
    }

    size64_t mediaSize = 0;
    if (libewf_handle_get_media_size(handle, &mediaSize, &error) != 1) {
        out.error = takeEwfError(error);
        cleanup();
        return out;
    }
    out.mediaSize = mediaSize;

    uint8_t md5[16] = {};
    if (libewf_handle_get_md5_hash(handle, md5, sizeof(md5), nullptr) == 1)
        out.storedMd5 = QString::fromLatin1(QByteArray(reinterpret_cast<char *>(md5), 16).toHex());
    uint8_t sha1[20] = {};
    if (libewf_handle_get_sha1_hash(handle, sha1, sizeof(sha1), nullptr) == 1)
        out.storedSha1 = QString::fromLatin1(QByteArray(reinterpret_cast<char *>(sha1), 20).toHex());

    MultiHasher hasher(sha256);
    std::vector<char> buf(kVerifyBlock);
    quint64 done = 0;
    while (done < mediaSize) {
        if (cancel) {
            out.error = QStringLiteral("Verification cancelled");
            cleanup();
            return out;
        }
        const size_t want = size_t(qMin<quint64>(buf.size(), mediaSize - done));
        const ssize_t r = libewf_handle_read_buffer(handle, buf.data(), want, &error);
        if (r <= 0) {
            out.error = QStringLiteral("Read error at offset %1: %2").arg(done).arg(takeEwfError(error));
            cleanup();
            return out;
        }
        hasher.addData(buf.data(), r);
        done += quint64(r);
        if (progress)
            progress(done, mediaSize);
    }

    uint32_t crcErrors = 0;
    if (libewf_handle_get_number_of_checksum_errors(handle, &crcErrors, nullptr) == 1)
        out.checksumErrors = crcErrors;

    out.hashes = hasher.result();
    out.ok = true;
    cleanup();
    return out;
}
#endif

} // namespace

VerifyOutcome ImageVerifier::verify(const QString &firstSegment, ImageFormat format, bool sha256,
                                    const std::atomic_bool &cancel, const Progress &progress)
{
    if (!isEwfFormat(format))
        return verifyRaw(firstSegment, format, sha256, cancel, progress);
#ifdef DFIR_HAVE_LIBEWF
    return verifyEwf(firstSegment, sha256, cancel, progress);
#else
    VerifyOutcome out;
    out.error = QStringLiteral("Built without libewf - cannot verify E01 images");
    return out;
#endif
}

} // namespace dfir
