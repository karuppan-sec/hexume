#include "AcquisitionEngine.h"

#include "CaseRecord.h"
#include "ImageVerifier.h"
#include "ImageWriter.h"
#include "MultiHasher.h"
#include "ReportGenerator.h"
#include "SectorMap.h"
#include "SourceDevice.h"
#include "Version.h"

#include <QDateTime>
#include <QDir>
#include <QElapsedTimer>
#include <QFileInfo>
#include <QGuiApplication>
#include <QImage>
#include <QMutexLocker>

#include <condition_variable>
#include <cstring>
#include <deque>
#include <mutex>
#include <thread>
#include <vector>

#ifdef _WIN32
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <windows.h>
#else
#  include <cerrno>
#endif

namespace dfir {

namespace {

// Errors meaning the device is gone - retrying sector by sector is pointless.
bool isFatalDeviceError(int code)
{
#ifdef _WIN32
    switch (code) {
    case ERROR_DEVICE_NOT_CONNECTED:
    case ERROR_NO_SUCH_DEVICE:
    case ERROR_DEV_NOT_EXIST:
    case ERROR_INVALID_HANDLE:
    case ERROR_NOT_READY:
        return true;
    default:
        return false;
    }
#else
    return code == ENODEV || code == ENXIO || code == EBADF;
#endif
}

qint64 nowMs() { return QDateTime::currentMSecsSinceEpoch(); }

} // namespace

QStringList existingOutputFiles(const AcquisitionSettings &s)
{
    const QString base = QDir(s.destinationDir).filePath(s.baseName);
    QStringList found;
    const QStringList candidates = {
        base + QLatin1Char('.') + imageFormatExtension(s.format),
        base + QStringLiteral(".log"),
        base + QStringLiteral(".case.json"),
        base + QStringLiteral(".report.html"),
        base + QStringLiteral(".report.pdf"),
        base + QStringLiteral(".mapfile"),
        base + QStringLiteral(".sectormap.png"),
    };
    for (const QString &c : candidates)
        if (QFileInfo::exists(c))
            found << QDir::toNativeSeparators(c);
    return found;
}

AcquisitionEngine::AcquisitionEngine(AcquisitionSettings settings, QObject *parent)
    : QObject(parent), m_settings(std::move(settings))
{
}

void AcquisitionEngine::setPhase(Phase p, const QString &label)
{
    m_log.write(QStringLiteral("== %1").arg(label));
    emit phaseChanged(int(p), label);
}

void AcquisitionEngine::emitProgress(quint64 done, quint64 total, bool force)
{
    const qint64 t = nowMs();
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

void AcquisitionEngine::run()
{
    AcquisitionResult res;
    res.started = QDateTime::currentDateTimeUtc();
    const AcquisitionSettings &s = m_settings;

    // ---- Preparing ---------------------------------------------------------
    QString err;
    if (!QDir().mkpath(s.destinationDir)) {
        res.errorMessage = QStringLiteral("Cannot create destination folder %1").arg(s.destinationDir);
        emit finished(res);
        return;
    }
    const QString base = QDir(s.destinationDir).filePath(s.baseName);
    // Never touch files from an earlier acquisition with the same name.
    for (const QString &existing : existingOutputFiles(s)) {
        res.errorMessage = QStringLiteral("Refusing to overwrite existing file %1").arg(existing);
        emit finished(res);
        return;
    }
    res.logPath = QDir::toNativeSeparators(base + QStringLiteral(".log"));
    if (!m_log.open(res.logPath, &err)) {
        res.errorMessage = err;
        emit finished(res);
        return;
    }
    m_log.setSink([this](const QString &line) { emit logLine(line); });

    setPhase(Preparing, tr("Preparing"));
    m_log.write(QStringLiteral("%1 %2 starting acquisition").arg(QStringLiteral(DFIR_APP_NAME), QStringLiteral(DFIR_VERSION_STRING)));
    m_log.write(QStringLiteral("Case %1 / Evidence %2 / Investigator %3")
                    .arg(s.caseInfo.caseNumber, s.caseInfo.evidenceNumber, s.caseInfo.examiner));
    m_log.write(QStringLiteral("Source: %1  [%2]").arg(s.source.path, s.source.summary()));
    m_log.write(QStringLiteral("Destination: %1  format=%2  compression=%3  segment=%4")
                    .arg(QDir::toNativeSeparators(base), imageFormatName(s.format), compressionName(s.compression),
                         formatMiB(s.segmentSizeBytes)));

    const bool ok = acquire(res);
    res.finished = QDateTime::currentDateTimeUtc();

    if (ok && s.verify && !m_cancel) {
        const QString first = res.outputFiles.isEmpty() ? QString() : res.outputFiles.first().path;
        verify(res, first);
    }

    setPhase(Reporting, tr("Writing case record and report"));
    writeRecords(res);

    if (res.cancelled)
        m_log.write(QStringLiteral("Acquisition CANCELLED by user. Partial files were left in place."));
    else if (!res.success)
        m_log.write(QStringLiteral("Acquisition FAILED: ") + res.errorMessage);
    else
        m_log.write(QStringLiteral("Acquisition complete. MD5 %1  SHA1 %2").arg(res.acquisitionHashes.md5, res.acquisitionHashes.sha1));
    setPhase(Done, tr("Done"));
    m_log.close();
    emit finished(res);
}

bool AcquisitionEngine::acquire(AcquisitionResult &res)
{
    const AcquisitionSettings &s = m_settings;
    QString err;

    SourceDevice src;
    if (!src.open(s.source.path, s.source.isImageFile, s.setKernelReadOnly, &err)) {
        res.errorMessage = err;
        return false;
    }
    res.sourceKernelReadOnly = src.kernelReadOnlySet();
    if (s.setKernelReadOnly)
        m_log.write(src.kernelReadOnlySet() ? QStringLiteral("Kernel read-only flag (BLKROSET) applied to source")
                                            : QStringLiteral("WARNING: could not set kernel read-only flag on source"));
    const quint64 size = src.size();
    if (s.source.sizeBytes && size != s.source.sizeBytes)
        m_log.write(QStringLiteral("Note: device reports %1 bytes (enumerated %2)").arg(size).arg(s.source.sizeBytes));
    m_log.write(QStringLiteral("Source size: %1 bytes (%2)").arg(size).arg(formatBytes(size)));

    auto writer = ImageWriter::create(s.format);
    if (!writer) {
        res.errorMessage = QStringLiteral("This build has no libewf support - E01 output is unavailable");
        return false;
    }
    if (!writer->open(s, size, &err)) {
        res.errorMessage = err;
        return false;
    }

    // ---- Pipeline: reader thread -> [hash || write] on this thread ----------
    setPhase(Acquiring, tr("Acquiring"));
    const quint32 ss = s.source.isImageFile ? 512u : qMax<quint32>(512u, s.source.logicalSectorSize);
    quint32 block = qMax<quint32>(s.blockSize, 64u * 1024u);
    block -= block % qMax<quint32>(ss, 4096u);        // keep alignment for unbuffered I/O
    if (block == 0)
        block = 1024u * 1024u;

    // Live sector map shared with the GUI (one cell state per read block).
    {
        auto map = std::make_shared<SectorMap>(size, block, ss);
        QMutexLocker lock(&m_mapMutex);
        m_map = map;
    }
    emit sectorMapReady();
    SectorMap &map = *m_map;

    constexpr int kSlots = 4;
    std::vector<AlignedBuffer> buffers;
    for (int i = 0; i < kSlots; ++i) {
        buffers.emplace_back(block);
        if (!buffers.back().data()) {
            res.errorMessage = QStringLiteral("Out of memory allocating read buffers");
            writer->abort();
            return false;
        }
    }

    struct Filled { int slot; quint64 offset; quint32 length; SectorMap::State state; };
    std::mutex mtx;
    std::condition_variable cv;
    std::deque<int> freeSlots;
    std::deque<Filled> filled;
    for (int i = 0; i < kSlots; ++i)
        freeSlots.push_back(i);
    bool readerDone = false;
    std::atomic_bool stop{false};
    QString fatalReadError;

    QVector<ReadErrorRange> errors;
    std::mutex errMtx;
    auto recordBadSector = [&](quint64 sector) {
        quint64 total = 0;
        {
            std::lock_guard<std::mutex> lk(errMtx);
            if (!errors.isEmpty() && errors.last().firstSector + errors.last().sectorCount == sector)
                ++errors.last().sectorCount;
            else
                errors.push_back({sector, 1});
            for (const auto &r : errors)
                total += r.sectorCount;
        }
        map.addBadSector();
        emit badSectorsChanged(total);
    };
    std::atomic<quint64> slowBlocks{0};

    std::thread reader([&]() {
        quint64 offset = 0;
        double emaMs = 0;           // typical block read time, for "slow" detection
        quint64 blocksRead = 0;
        while (offset < size && !stop && !m_cancel) {
            int slot = -1;
            {
                std::unique_lock<std::mutex> lk(mtx);
                cv.wait(lk, [&] { return !freeSlots.empty() || stop || m_cancel; });
                if (stop || m_cancel)
                    break;
                slot = freeSlots.front();
                freeSlots.pop_front();
            }
            char *buf = buffers[size_t(slot)].data();
            const quint32 len = quint32(qMin<quint64>(block, size - offset));
            const quint64 blockIndex = offset / block;
            map.setBlock(blockIndex, SectorMap::Reading);
            SectorMap::State outcome = SectorMap::Ok;
            int osErr = 0;
            QElapsedTimer readTimer;
            readTimer.start();
            const qint64 r = src.readAt(offset, buf, len, &osErr);
            const double ms = double(readTimer.nsecsElapsed()) / 1e6;
            if (r == qint64(len)) {
                // Slow = much slower than usual: an early sign of a failing drive.
                if (blocksRead > 8 && ms > 250.0 && ms > 6.0 * emaMs)
                    outcome = SectorMap::Slow;
                else
                    emaMs = blocksRead == 0 ? ms : 0.9 * emaMs + 0.1 * ms;
                ++blocksRead;
            } else {
                if (r < 0 && isFatalDeviceError(osErr)) {
                    fatalReadError = QStringLiteral("Source device lost at offset %1: %2")
                                         .arg(offset).arg(SourceDevice::osErrorString(osErr));
                    stop = true;
                    cv.notify_all();
                    break;
                }
                // Fall back to sector-by-sector reads; zero-fill what stays unreadable.
                m_log.write(QStringLiteral("Read error at offset %1 (%2) - retrying sector by sector")
                                .arg(offset).arg(r < 0 ? SourceDevice::osErrorString(osErr) : QStringLiteral("short read")));
                for (quint32 pos = 0; pos < len && !m_cancel; pos += ss) {
                    const quint32 n = qMin<quint32>(ss, len - pos);
                    bool good = false;
                    for (int attempt = 0; attempt <= s.readRetries && !good; ++attempt)
                        good = src.readAt(offset + pos, buf + pos, n, &osErr) == qint64(n);
                    if (!good) {
                        std::memset(buf + pos, 0, n);
                        recordBadSector((offset + pos) / ss);
                        outcome = SectorMap::Bad;
                    }
                }
                if (outcome != SectorMap::Bad)
                    outcome = SectorMap::Slow;      // recovered only after retries
            }
            if (outcome == SectorMap::Slow)
                ++slowBlocks;
            {
                std::lock_guard<std::mutex> lk(mtx);
                filled.push_back({slot, offset, len, outcome});
            }
            cv.notify_all();
            offset += len;
        }
        std::lock_guard<std::mutex> lk(mtx);
        readerDone = true;
        cv.notify_all();
    });

    MultiHasher hasher(s.sha256);
    quint64 written = 0;
    QString writeError;
    m_windowStartMs = 0;
    emitProgress(0, size, true);
    while (true) {
        Filled f{};
        {
            std::unique_lock<std::mutex> lk(mtx);
            cv.wait(lk, [&] { return !filled.empty() || readerDone || stop; });
            if (filled.empty() || stop)
                break;
            f = filled.front();
            filled.pop_front();
        }
        const char *data = buffers[size_t(f.slot)].data();
        const bool wrote = hasher.addDataWhile(data, f.length, [&] { return writer->write(data, f.length, &writeError); });
        if (!wrote) {
            stop = true;
            cv.notify_all();
            break;
        }
        written += f.length;
        map.setBlock(f.offset / block, f.state);   // "imaged" only once written
        {
            std::lock_guard<std::mutex> lk(mtx);
            freeSlots.push_back(f.slot);
        }
        cv.notify_all();
        emitProgress(written, size);
        if (m_cancel)
            break;
    }
    stop = true;
    cv.notify_all();
    reader.join();
    emitProgress(written, size, true);

    res.bytesAcquired = written;
    res.readErrors = errors;
    res.slowBlocks = slowBlocks;

    if (m_cancel) {
        res.cancelled = true;
        res.errorMessage = QStringLiteral("Cancelled by user");
        writer->abort();
        return false;
    }
    if (!fatalReadError.isEmpty() || !writeError.isEmpty()) {
        res.errorMessage = !fatalReadError.isEmpty() ? fatalReadError : writeError;
        writer->abort();
        return false;
    }
    if (written != size) {
        res.errorMessage = QStringLiteral("Only %1 of %2 bytes were acquired").arg(written).arg(size);
        writer->abort();
        return false;
    }

    // ---- Finalize --------------------------------------------------------------
    setPhase(Finalizing, tr("Finalizing image"));
    res.acquisitionHashes = hasher.result();
    for (const auto &r : errors)
        writer->addReadError(r.firstSector, r.sectorCount);
    if (!errors.isEmpty())
        m_log.write(QStringLiteral("%1 unreadable sector(s) in %2 range(s) were zero-filled")
                        .arg(res.badSectorCount()).arg(errors.size()));
    if (!writer->finalize(res.acquisitionHashes, &err)) {
        res.errorMessage = err;
        return false;
    }
    for (const QString &w : writer->warnings()) {
        res.warnings << w;
        m_log.write(QStringLiteral("WARNING: ") + w);
    }
    res.outputFiles = ImageWriter::listSegments(writer->firstSegmentPath(), s.format);
    m_log.write(QStringLiteral("Acquisition hashes  MD5 %1  SHA1 %2%3")
                    .arg(res.acquisitionHashes.md5, res.acquisitionHashes.sha1,
                         res.acquisitionHashes.sha256.isEmpty() ? QString()
                                                                : QStringLiteral("  SHA256 ") + res.acquisitionHashes.sha256));
    for (const auto &f : res.outputFiles)
        m_log.write(QStringLiteral("Wrote %1 (%2 bytes)").arg(f.path).arg(f.sizeBytes));
    res.success = true;
    return true;
}

void AcquisitionEngine::verify(AcquisitionResult &res, const QString &firstSegment)
{
    setPhase(Verifying, tr("Verifying image"));
    res.verifyPerformed = true;
    res.verifyStarted = QDateTime::currentDateTimeUtc();
    m_windowStartMs = 0;
    const VerifyOutcome v = ImageVerifier::verify(firstSegment, m_settings.format, m_settings.sha256, m_cancel,
                                                  [this](quint64 d, quint64 t) {
                                                      if (auto m = sectorMap())
                                                          m->setVerifiedBytes(d);
                                                      emitProgress(d, t);
                                                  });
    res.verifyFinished = QDateTime::currentDateTimeUtc();
    res.verifyHashes = v.hashes;
    res.storedMd5 = v.storedMd5;
    res.storedSha1 = v.storedSha1;
    res.checksumErrors = v.checksumErrors;

    QStringList problems;
    if (!v.ok)
        problems << v.error;
    else {
        const HashSet &a = res.acquisitionHashes;
        if (v.mediaSize != res.bytesAcquired)
            problems << QStringLiteral("image size %1 != acquired %2").arg(v.mediaSize).arg(res.bytesAcquired);
        if (v.hashes.md5 != a.md5)
            problems << QStringLiteral("MD5 mismatch");
        if (v.hashes.sha1 != a.sha1)
            problems << QStringLiteral("SHA-1 mismatch");
        if (!a.sha256.isEmpty() && v.hashes.sha256 != a.sha256)
            problems << QStringLiteral("SHA-256 mismatch");
        if (!v.storedMd5.isEmpty() && v.storedMd5 != a.md5)
            problems << QStringLiteral("MD5 stored in image differs");
        if (!v.storedSha1.isEmpty() && v.storedSha1 != a.sha1)
            problems << QStringLiteral("SHA-1 stored in image differs");
        if (v.checksumErrors)
            problems << QStringLiteral("%1 chunk checksum error(s)").arg(v.checksumErrors);
    }
    res.verifyPassed = problems.isEmpty();
    res.verifyMessage = res.verifyPassed ? QStringLiteral("Image verified: all hashes match")
                                         : QStringLiteral("Verification FAILED: ") + problems.join(QStringLiteral("; "));
    m_log.write(res.verifyMessage);
    if (v.ok)
        m_log.write(QStringLiteral("Verification hashes MD5 %1  SHA1 %2%3")
                        .arg(v.hashes.md5, v.hashes.sha1,
                             v.hashes.sha256.isEmpty() ? QString() : QStringLiteral("  SHA256 ") + v.hashes.sha256));
}

void AcquisitionEngine::writeRecords(AcquisitionResult &res)
{
    const QString base = QDir(m_settings.destinationDir).filePath(m_settings.baseName);
    QString err;
    // Sector map: ddrescue mapfile + PNG (QImage painting is safe off the GUI thread).
    if (auto map = sectorMap()) {
        res.mapfilePath = QDir::toNativeSeparators(base + QStringLiteral(".mapfile"));
        if (writeDdrescueMapfile(res.mapfilePath, map->totalBytes(), map->sectorSize(), res.bytesAcquired, res.readErrors,
                                 res.started, res.success, &err))
            m_log.write(QStringLiteral("ddrescue mapfile written: %1").arg(res.mapfilePath));
        else {
            m_log.write(QStringLiteral("WARNING: ") + err);
            res.mapfilePath.clear();
        }
        // Text rendering into a QImage needs a QGuiApplication (fonts).
        const bool canRender = qobject_cast<QGuiApplication *>(QCoreApplication::instance()) != nullptr;
        res.sectorMapImagePath = canRender ? QDir::toNativeSeparators(base + QStringLiteral(".sectormap.png")) : QString();
        const QString caption = QStringLiteral("Source %1 (%2 bytes)  ·  %3 bad sector(s)  ·  %4 slow / retried block(s)")
                                    .arg(formatBytes(map->totalBytes()))
                                    .arg(map->totalBytes())
                                    .arg(res.badSectorCount())
                                    .arg(res.slowBlocks);
        if (canRender && !sectormap::renderImage(*map, QSize(1600, 620), true, caption).save(res.sectorMapImagePath)) {
            m_log.write(QStringLiteral("WARNING: could not save ") + res.sectorMapImagePath);
            res.sectorMapImagePath.clear();
        }
    }

    res.sidecarPath = QDir::toNativeSeparators(base + QStringLiteral(".case.json"));
    if (CaseRecord::write(res.sidecarPath, m_settings, res, &err))
        m_log.write(QStringLiteral("Case record written: %1 (SHA-256 %2)").arg(res.sidecarPath, CaseRecord::sha256OfFile(res.sidecarPath)));
    else {
        m_log.write(QStringLiteral("WARNING: ") + err);
        res.sidecarPath.clear();
    }

    res.reportHtmlPath = QDir::toNativeSeparators(base + QStringLiteral(".report.html"));
    if (ReportGenerator::writeHtml(res.reportHtmlPath, m_settings, res, &err))
        m_log.write(QStringLiteral("Report written: %1").arg(res.reportHtmlPath));
    else {
        m_log.write(QStringLiteral("WARNING: ") + err);
        res.reportHtmlPath.clear();
    }
    // The PDF is rendered by the GUI thread (QTextDocument/QPdfWriter).
    res.reportPdfPath = QDir::toNativeSeparators(base + QStringLiteral(".report.pdf"));
}

} // namespace dfir
