#include "CollectionEngine.h"

#include "ArtifactTargets.h"
#include "CaseRecord.h"
#include "DeviceEnumerator.h"
#include "MultiHasher.h"
#include "NtfsRawReader.h"
#include "ReportGenerator.h"
#include "Version.h"

#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QDirIterator>
#include <QFileInfo>
#include <QSaveFile>
#include <QSet>
#include <QStorageInfo>

#include <vector>

#ifdef Q_OS_WIN
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <windows.h>
#endif

namespace dfir {

namespace {

const QString kManifestEntry = QStringLiteral("Hexume-Collection-Manifest.csv");

bool skipLink(const QFileInfo &fi)
{
    // Real symlinks and junctions (e.g. "Application Data" in profiles) are not followed.
    // NOT isSymLink(): on Windows that is also true for .lnk shortcut files - evidence we want.
    return fi.isSymbolicLink() || fi.isJunction();
}

void globRec(const QDir &dir, const QStringList &segs, int i, QStringList &out)
{
    if (i >= segs.size())
        return;
    const QString &seg = segs[i];
    const bool last = i == segs.size() - 1;
    const QDir::Filters common = QDir::Hidden | QDir::System | QDir::NoDotAndDotDot;
    if (seg == QLatin1String("**")) {
        if (last) {
            QDirIterator it(dir.absolutePath(), QDir::Files | common, QDirIterator::Subdirectories);
            while (it.hasNext()) {
                it.next();
                if (!skipLink(it.fileInfo()))
                    out << it.filePath();
            }
            return;
        }
        globRec(dir, segs, i + 1, out);
        for (const QFileInfo &d : dir.entryInfoList(QDir::Dirs | common))
            if (!skipLink(d))
                globRec(QDir(d.absoluteFilePath()), segs, i, out);
        return;
    }
    // Name filters are case-insensitive by default - matches NTFS behaviour.
    for (const QFileInfo &e : dir.entryInfoList({seg}, (last ? QDir::Files : QDir::Dirs) | common)) {
        if (skipLink(e))
            continue;
        if (last)
            out << e.absoluteFilePath();
        else
            globRec(QDir(e.absoluteFilePath()), segs, i + 1, out);
    }
}

QString archiveNameFor(const QString &absolute)
{
    QString p = QDir::fromNativeSeparators(absolute);
    if (p.size() >= 2 && p[1] == QLatin1Char(':'))
        return p.left(1).toUpper() + p.mid(2);                 // C:/Users/x -> C/Users/x
    if (p.startsWith(QLatin1String("//")))
        return QStringLiteral("UNC") + p.mid(1);                // //srv/share/x -> UNC/srv/share/x
    while (p.startsWith(QLatin1Char('/')))
        p.remove(0, 1);
    return p;
}

void splitVolume(const QString &absolute, QString *volume, QString *volumePath)
{
    const QString p = QDir::fromNativeSeparators(absolute);
#ifdef Q_OS_WIN
    if (p.size() >= 2 && p[1] == QLatin1Char(':')) {
        *volume = p.left(2).toUpper();
        *volumePath = p.mid(2);
        return;
    }
#endif
    volume->clear();
    *volumePath = p;
}

bool isVolumeRoot(const QString &path)
{
    const QString root = QDir::fromNativeSeparators(QStorageInfo(path).rootPath());
    const QString p = QDir::fromNativeSeparators(QDir(path).absolutePath());
    return !root.isEmpty() && QDir::cleanPath(root).compare(QDir::cleanPath(p), Qt::CaseInsensitive) == 0;
}

// Artifact mode: paths in the container are relative to the Windows root, under its
// drive letter ("C/Windows/..."). A folder source (mounted image, copy) becomes "C".
QString artifactArchiveName(const QString &root, const QString &absolute)
{
    const QString rel = QDir(root).relativeFilePath(absolute);
    QString drive = QStringLiteral("C");
    const QString r = QDir::fromNativeSeparators(QDir(root).absolutePath());
    if (isVolumeRoot(root) && r.size() >= 2 && r[1] == QLatin1Char(':'))
        drive = r.left(1).toUpper();
    return drive + QLatin1Char('/') + QDir::fromNativeSeparators(rel);
}

CollectItem makeItem(const QString &absolute, const QString &category)
{
    CollectItem it;
    it.source = QDir::fromNativeSeparators(absolute);
    it.archiveName = archiveNameFor(absolute);
    it.category = category;
    splitVolume(absolute, &it.volume, &it.volumePath);
    it.size = quint64(QFileInfo(absolute).size());
    return it;
}

QString csv(const QString &v)
{
    if (v.contains(QLatin1Char(',')) || v.contains(QLatin1Char('"')) || v.contains(QLatin1Char('\n')))
        return QLatin1Char('"') + QString(v).replace(QLatin1Char('"'), QStringLiteral("\"\"")) + QLatin1Char('"');
    return v;
}

QString isoFt(quint64 ft)
{
    const QDateTime d = filetimeToDateTime(ft);
    return d.isValid() ? d.toString(Qt::ISODateWithMs) : QString();
}

// Timestamps and attributes without reading the file (works on locked files too).
void fileTimes(const QString &path, NtfsTimes *t, quint32 *attributes)
{
#ifdef Q_OS_WIN
    const QString native = QDir::toNativeSeparators(path);
    HANDLE h = CreateFileW(reinterpret_cast<LPCWSTR>(native.utf16()), FILE_READ_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        FILE_BASIC_INFO bi{};
        if (GetFileInformationByHandleEx(h, FileBasicInfo, &bi, sizeof(bi))) {
            t->created = quint64(bi.CreationTime.QuadPart);
            t->modified = quint64(bi.LastWriteTime.QuadPart);
            t->accessed = quint64(bi.LastAccessTime.QuadPart);
            t->changed = quint64(bi.ChangeTime.QuadPart);
            *attributes = bi.FileAttributes;
        }
        CloseHandle(h);
        return;
    }
#endif
    const QFileInfo fi(path);
    t->created = dateTimeToFiletime(fi.birthTime());
    t->modified = dateTimeToFiletime(fi.lastModified());
    t->accessed = dateTimeToFiletime(fi.lastRead());
    t->changed = dateTimeToFiletime(fi.metadataChangeTime());
    *attributes = 0;
}

} // namespace

// ===========================================================================
QStringList globFiles(const QString &base, const QString &pattern)
{
    QStringList out;
    globRec(QDir(base), QDir::fromNativeSeparators(pattern).split(QLatin1Char('/'), Qt::SkipEmptyParts), 0, out);
    return out;
}

QStringList userProfiles(const QString &volumeRoot)
{
    static const QSet<QString> skip = {QStringLiteral("public"), QStringLiteral("default"),
                                       QStringLiteral("default user"), QStringLiteral("all users")};
    QStringList out;
    QDir users(QDir(volumeRoot).filePath(QStringLiteral("Users")));
    for (const QFileInfo &d : users.entryInfoList(QDir::Dirs | QDir::Hidden | QDir::System | QDir::NoDotAndDotDot))
        if (!skipLink(d) && !skip.contains(d.fileName().toLower()))
            out << d.absoluteFilePath();
    return out;
}

QVector<CollectItem> resolveCollection(const AcquisitionSettings &s, QStringList *warnings)
{
    QVector<CollectItem> items;
    QSet<QString> seen;
    auto add = [&](const CollectItem &it) {
        const QString key = it.source.toLower() + QLatin1Char(':') + it.stream.toLower();
        if (!seen.contains(key)) {
            seen.insert(key);
            items.push_back(it);
        }
    };

    if (s.mode == AcquisitionMode::Logical) {
        for (const QString &entry : s.logicalItems) {
            const QFileInfo fi(entry);
            if (!fi.exists()) {
                if (warnings)
                    *warnings << QStringLiteral("Not found: %1").arg(entry);
                continue;
            }
            if (fi.isDir()) {
                QDirIterator it(fi.absoluteFilePath(), QDir::Files | QDir::Hidden | QDir::System | QDir::NoDotAndDotDot,
                                QDirIterator::Subdirectories);
                while (it.hasNext()) {
                    it.next();
                    if (!skipLink(it.fileInfo()))
                        add(makeItem(it.filePath(), QStringLiteral("Logical")));
                }
            } else {
                add(makeItem(fi.absoluteFilePath(), QStringLiteral("Logical")));
            }
        }
        return items;
    }

    // ---- Windows artifacts --------------------------------------------------
    const QString root = QDir::fromNativeSeparators(QDir(s.artifactRoot).absolutePath());
    const QStringList profiles = userProfiles(root);
    const bool volumeRoot = isVolumeRoot(root);
    for (const QString &key : s.artifactTargets) {
        const ArtifactTarget *t = findArtifactTarget(key);
        if (!t)
            continue;
        if (t->scope == ArtifactTarget::NtfsMetadata) {
            for (const QString &p : t->patterns) {
                CollectItem it;
                QString path = p, stream;
                if (p.contains(QLatin1Char(':'))) {                      // "$Extend/$UsnJrnl:$J"
                    path = p.section(QLatin1Char(':'), 0, 0);
                    stream = p.section(QLatin1Char(':'), 1);
                }
                it.source = QDir(root).filePath(p);
                it.archiveName = artifactArchiveName(root, QDir(root).filePath(stream.isEmpty() ? path : QStringLiteral("$Extend/") + stream));
                it.category = t->category;
                // NTFS metadata exists per volume: only meaningful when the source IS a volume root.
                if (volumeRoot)
                    splitVolume(QDir(root).filePath(path), &it.volume, &it.volumePath);
                it.stream = stream;
                it.ntfsMetadata = true;
                add(it);
            }
            continue;
        }
        const QStringList bases = t->scope == ArtifactTarget::System ? QStringList{root} : profiles;
        for (const QString &base : bases)
            for (const QString &pattern : t->patterns)
                for (const QString &f : globFiles(base, pattern)) {
                    CollectItem it = makeItem(f, t->category);
                    it.archiveName = artifactArchiveName(root, f);
                    add(it);
                }
    }
    return items;
}

// ===========================================================================
CollectionEngine::CollectionEngine(AcquisitionSettings settings, QObject *parent)
    : EngineBase(parent), m_settings(std::move(settings))
{
}

CollectionEngine::~CollectionEngine() = default;

void CollectionEngine::setPhase(Phase p, const QString &label)
{
    m_log.write(QStringLiteral("== %1").arg(label));
    emit phaseChanged(int(p), label);
}

NtfsRawVolume *CollectionEngine::rawVolume(const QString &volume)
{
    auto it = m_volumes.find(volume);
    if (it != m_volumes.end())
        return it->second.get();
    std::unique_ptr<NtfsRawVolume> v;
    bool ntfs = true;
#ifdef Q_OS_WIN
    ntfs = QStorageInfo(volume + QLatin1Char('/')).fileSystemType().toUpper() == "NTFS";
#endif
    QString err;
    if (ntfs) {
        v = std::make_unique<NtfsRawVolume>();
        if (!v->open(volume, &err)) {
            m_log.write(QStringLiteral("Raw NTFS access to %1 unavailable: %2 - using normal file access").arg(volume, err));
            v.reset();
        } else {
            m_log.write(QStringLiteral("Raw NTFS access to %1 (libfsntfs %2)").arg(volume, NtfsRawVolume::version()));
        }
    } else {
        m_log.write(QStringLiteral("%1 is not NTFS - using normal file access").arg(volume));
    }
    NtfsRawVolume *raw = v.get();
    m_volumes[volume] = std::move(v);
    return raw;
}

void CollectionEngine::run()
{
    AcquisitionResult res;
    res.started = QDateTime::currentDateTimeUtc();
    const AcquisitionSettings &s = m_settings;
    if (!QDir().mkpath(s.destinationDir)) {
        res.errorMessage = QStringLiteral("Cannot create destination folder %1").arg(s.destinationDir);
        emit finished(res);
        return;
    }
    for (const QString &existing : existingOutputFiles(s)) {
        res.errorMessage = QStringLiteral("Refusing to overwrite existing file %1").arg(existing);
        emit finished(res);
        return;
    }
    const QString base = QDir(s.destinationDir).filePath(s.baseName);
    res.logPath = QDir::toNativeSeparators(base + QStringLiteral(".log"));
    QString err;
    if (!m_log.open(res.logPath, &err)) {
        res.errorMessage = err;
        emit finished(res);
        return;
    }
    m_log.setSink([this](const QString &line) { emit logLine(line); });

    setPhase(Preparing, tr("Finding files"));
    m_log.write(QStringLiteral("%1 %2 - %3").arg(QStringLiteral(DFIR_APP_NAME), QStringLiteral(DFIR_VERSION_STRING), modeName(s.mode)));
    m_log.write(QStringLiteral("Case %1 / Evidence %2 / Investigator %3")
                    .arg(s.caseInfo.caseNumber, s.caseInfo.evidenceNumber, s.caseInfo.examiner));

    const bool ok = collect(res);
    res.finished = QDateTime::currentDateTimeUtc();
    if (ok && s.verify && !m_cancel)
        verify(res);
    setPhase(Reporting, tr("Writing case record and report"));
    writeRecords(res);
    if (res.cancelled)
        m_log.write(QStringLiteral("Collection CANCELLED by user. The container is incomplete."));
    else if (!res.success)
        m_log.write(QStringLiteral("Collection FAILED: ") + res.errorMessage);
    else
        m_log.write(QStringLiteral("Collection complete: %1 file(s), %2 failed").arg(res.filesCollected).arg(res.filesFailed));
    setPhase(Done, tr("Done"));
    m_log.close();
    emit finished(res);
}

bool CollectionEngine::collect(AcquisitionResult &res)
{
    const AcquisitionSettings &s = m_settings;
#ifdef Q_OS_WIN
    m_rawAllowed = s.rawNtfs && NtfsRawVolume::available() && DeviceEnumerator::isElevated();
#else
    m_rawAllowed = false;
#endif
    if (s.rawNtfs && !m_rawAllowed)
        m_log.write(NtfsRawVolume::available()
                        ? QStringLiteral("Not elevated: raw NTFS reading disabled, locked files will be skipped")
                        : QStringLiteral("Built without libfsntfs: raw NTFS reading disabled"));
    if (s.mode == AcquisitionMode::Logical)
        for (const QString &i : s.logicalItems)
            m_log.write(QStringLiteral("Source: ") + QDir::toNativeSeparators(i));
    else
        m_log.write(QStringLiteral("Volume %1, targets: %2").arg(QDir::toNativeSeparators(s.artifactRoot), s.artifactTargets.join(QStringLiteral(", "))));

    QStringList warnings;
    const QVector<CollectItem> items = resolveCollection(s, &warnings);
    for (const QString &w : warnings) {
        m_log.write(QStringLiteral("WARNING: ") + w);
        res.warnings << w;
    }
    quint64 total = 0;
    for (const auto &i : items)
        total += i.size;
    m_log.write(QStringLiteral("%1 file(s) to collect, %2").arg(items.size()).arg(formatBytes(total)));
    if (items.isEmpty()) {
        res.errorMessage = QStringLiteral("No files matched the selection");
        return false;
    }

    const QString base = QDir(s.destinationDir).filePath(s.baseName);
    res.containerPath = QDir::toNativeSeparators(base + QStringLiteral(".zip"));
    ZipWriter zip(true);
    QString err;
    if (!zip.open(res.containerPath, &err)) {
        res.errorMessage = err;
        return false;
    }

    setPhase(Acquiring, tr("Collecting"));
    resetSpeed();
    quint64 done = 0;
    for (int i = 0; i < items.size() && !m_cancel; ++i) {
        emit itemProgress(items[i].source, i, items.size(), res.filesFailed);
        ManifestRow row;
        if (collectOne(items[i], zip, row, done, total)) {
            ++res.filesCollected;
            if (row.method == QLatin1String("raw NTFS"))
                ++res.filesRaw;
        } else {
            ++res.filesFailed;
            res.failedItems << QStringLiteral("%1 - %2").arg(QDir::toNativeSeparators(items[i].source), row.note);
            m_log.write(QStringLiteral("SKIPPED %1: %2").arg(QDir::toNativeSeparators(items[i].source), row.note));
        }
        m_rows.push_back(row);
        if (!m_fatal.isEmpty())
            break;
    }
    emit itemProgress(QString(), items.size(), items.size(), res.filesFailed);
    emitProgress(done, qMax(total, done), true);
    res.bytesAcquired = done;

    if (!m_fatal.isEmpty()) {
        zip.abort();
        res.errorMessage = QStringLiteral("Writing the container failed: ") + m_fatal;
        return false;
    }
    if (m_cancel) {
        zip.abort();
        res.cancelled = true;
        res.errorMessage = QStringLiteral("Cancelled by user");
        return false;
    }

    // ---- manifest inside and next to the container ----------------------------
    setPhase(Finalizing, tr("Writing manifest and closing container"));
    const QByteArray manifest = manifestCsv();
    NtfsTimes now;
    now.modified = now.created = now.accessed = dateTimeToFiletime(QDateTime::currentDateTimeUtc());
    if (!zip.beginEntry(kManifestEntry, now, 0x20, &err) || !zip.write(manifest.constData(), manifest.size(), &err)
        || !zip.endEntry(&err)
        || !zip.close(QStringLiteral("Hexume Imager %1 collection - case %2 evidence %3")
                          .arg(QStringLiteral(DFIR_VERSION_STRING), s.caseInfo.caseNumber, s.caseInfo.evidenceNumber),
                      &err)) {
        res.errorMessage = err;
        zip.abort();
        return false;
    }
    m_containerHashes = zip.containerHashes();
    res.acquisitionHashes = m_containerHashes;
    res.manifestPath = QDir::toNativeSeparators(base + QStringLiteral(".manifest.csv"));
    QSaveFile mf(res.manifestPath);
    if (mf.open(QIODevice::WriteOnly)) {
        mf.write(manifest);
        mf.commit();
    }
    res.outputFiles = {{res.containerPath, quint64(QFileInfo(res.containerPath).size())},
                       {res.manifestPath, quint64(manifest.size())}};
    m_log.write(QStringLiteral("Container %1 (%2 bytes)  MD5 %3  SHA1 %4  SHA256 %5")
                    .arg(res.containerPath).arg(res.outputFiles[0].sizeBytes)
                    .arg(m_containerHashes.md5, m_containerHashes.sha1, m_containerHashes.sha256));
    m_log.write(QStringLiteral("%1 collected (%2 via raw NTFS), %3 skipped").arg(res.filesCollected).arg(res.filesRaw).arg(res.filesFailed));
    res.success = true;
    return true;
}

bool CollectionEngine::collectOne(const CollectItem &item, ZipWriter &zip, ManifestRow &row, quint64 &bytesDone, quint64 total)
{
    row.source = QDir::toNativeSeparators(item.source);
    row.archiveName = item.archiveName;

    std::unique_ptr<NtfsRawFile> raw;
    QFile file;
    QString why;
    if ((item.ntfsMetadata || m_rawAllowed) && !item.volume.isEmpty()) {
        if (NtfsRawVolume *vol = (m_rawAllowed ? rawVolume(item.volume) : nullptr))
            raw = vol->openFile(item.volumePath, item.stream, &why);
        else if (item.ntfsMetadata)
            why = m_rawAllowed ? QStringLiteral("raw NTFS access unavailable") : QStringLiteral("needs raw NTFS access (run elevated)");
    }
    if (raw) {
        row.method = QStringLiteral("raw NTFS");
        row.times = raw->times();
        row.attributes = raw->attributes();
    } else if (item.ntfsMetadata) {
        row.status = QStringLiteral("failed");
        row.note = item.volume.isEmpty()
                       ? QStringLiteral("source is a folder, not an NTFS volume root - $MFT / $J exist only per volume")
                       : why;
        return false;
    } else {
        file.setFileName(item.source);
        if (!file.open(QIODevice::ReadOnly)) {
            row.status = QStringLiteral("failed");
            row.note = QStringLiteral("cannot open (%1)%2").arg(file.errorString(),
                                                                 why.isEmpty() ? QString() : QStringLiteral("; raw: ") + why);
            return false;
        }
        row.method = QStringLiteral("file API");
        fileTimes(item.source, &row.times, &row.attributes);
    }

    QString err;
    if (zip.contains(item.archiveName)) {          // same path reached twice (e.g. via different case)
        row.status = QStringLiteral("failed");
        row.note = QStringLiteral("duplicate path, already collected");
        return false;
    }
    if (!zip.beginEntry(item.archiveName, row.times, row.attributes, &err)) {
        row.status = QStringLiteral("failed");
        row.note = err;
        m_fatal = err;
        return false;
    }
    MultiHasher hasher(true);
    std::vector<char> buf(4 * 1024 * 1024);
    quint64 written = 0, sparseSkipped = 0;
    bool started = item.stream != QLatin1String("$J");
    bool readError = false;
    while (!m_cancel) {
        const qint64 n = raw ? raw->read(buf.data(), qint64(buf.size())) : file.read(buf.data(), qint64(buf.size()));
        if (n < 0) {
            readError = true;
            break;
        }
        if (n == 0)
            break;
        if (!started) {   // $UsnJrnl:$J is sparse: leading zeros are unallocated, skip them
            bool allZero = true;
            for (qint64 k = 0; k < n && allZero; ++k)
                allZero = buf[size_t(k)] == 0;
            if (allZero) {
                sparseSkipped += quint64(n);
                bytesDone += quint64(n);
                continue;
            }
            started = true;
        }
        if (!zip.write(buf.data(), n, &err)) {
            row.status = QStringLiteral("failed");
            row.note = err;
            m_fatal = err;
            return false;
        }
        hasher.addData(buf.data(), n);
        written += quint64(n);
        bytesDone += quint64(n);
        emitProgress(bytesDone, qMax(total, bytesDone));
    }
    row.crc = zip.currentCrc();
    if (!zip.endEntry(&err)) {
        row.status = QStringLiteral("failed");
        row.note = err;
        m_fatal = err;
        return false;
    }
    row.size = written;
    row.hashes = hasher.result();
    row.status = readError ? QStringLiteral("partial") : QStringLiteral("collected");
    if (readError)
        row.note = QStringLiteral("read error after %1 bytes").arg(written);
    if (sparseSkipped)
        row.note = QStringLiteral("leading sparse region of %1 bytes not stored").arg(sparseSkipped);
    return true;
}

QByteArray CollectionEngine::manifestCsv() const
{
    QString out = QStringLiteral("status,method,source_path,archive_path,size,md5,sha1,sha256,crc32,created_utc,"
                                 "modified_utc,accessed_utc,mft_changed_utc,attributes,note\r\n");
    for (const ManifestRow &r : m_rows) {
        const QStringList cells = {
            r.status, r.method, r.source, r.archiveName, r.status == QLatin1String("failed") ? QString() : QString::number(r.size),
            r.hashes.md5, r.hashes.sha1, r.hashes.sha256,
            r.status == QLatin1String("failed") ? QString() : QStringLiteral("%1").arg(r.crc, 8, 16, QLatin1Char('0')),
            isoFt(r.times.created), isoFt(r.times.modified), isoFt(r.times.accessed), isoFt(r.times.changed),
            r.attributes ? QStringLiteral("0x%1").arg(r.attributes, 0, 16) : QString(), r.note};
        QStringList esc;
        for (const QString &c : cells)
            esc << csv(c);
        out += esc.join(QLatin1Char(',')) + QStringLiteral("\r\n");
    }
    return out.toUtf8();
}

void CollectionEngine::verify(AcquisitionResult &res)
{
    setPhase(Verifying, tr("Verifying container"));
    res.verifyPerformed = true;
    res.verifyStarted = QDateTime::currentDateTimeUtc();
    resetSpeed();
    QStringList problems;
    QString err;

    QHash<QString, const ManifestRow *> byName;
    for (const ManifestRow &r : m_rows)
        if (r.status != QLatin1String("failed"))
            byName.insert(r.archiveName, &r);

    ZipReader reader;
    const quint64 containerSize = quint64(QFileInfo(res.containerPath).size());
    quint64 done = 0;
    if (!reader.open(res.containerPath, &err)) {
        problems << err;
    } else {
        int checked = 0;
        for (const ZipReader::Entry &e : reader.entries()) {
            if (m_cancel)
                break;
            if (e.name == kManifestEntry)
                continue;
            const ManifestRow *row = byName.take(e.name);
            if (!row) {
                problems << QStringLiteral("unexpected entry %1").arg(e.name);
                continue;
            }
            quint32 crc = 0;
            QCryptographicHash sha(QCryptographicHash::Sha256);
            if (!reader.read(e, [&](const char *d, qint64 n) {
                    crc = crc32Update(crc, d, n);
                    sha.addData(QByteArrayView(d, n));
                    done += quint64(n);
                    emitProgress(done, containerSize * 2);
                }, &err)) {
                problems << err;
                continue;
            }
            if (crc != row->crc || e.crc != row->crc || e.size != row->size
                || QString::fromLatin1(sha.result().toHex()) != row->hashes.sha256)
                problems << QStringLiteral("%1 does not match the manifest").arg(e.name);
            ++checked;
        }
        for (auto it = byName.cbegin(); it != byName.cend(); ++it)
            problems << QStringLiteral("%1 missing from the container").arg(it.key());
        m_log.write(QStringLiteral("Verified %1 file(s) against their CRC-32 and SHA-256").arg(checked));
    }

    // Whole container: re-read and re-hash.
    QFile f(res.containerPath);
    MultiHasher hasher(true);
    if (f.open(QIODevice::ReadOnly)) {
        std::vector<char> buf(4 * 1024 * 1024);
        qint64 n;
        while ((n = f.read(buf.data(), qint64(buf.size()))) > 0 && !m_cancel) {
            hasher.addData(buf.data(), n);
            done += quint64(n);
            emitProgress(done, containerSize * 2);
        }
        res.verifyHashes = hasher.result();
        if (res.verifyHashes.md5 != m_containerHashes.md5 || res.verifyHashes.sha1 != m_containerHashes.sha1
            || res.verifyHashes.sha256 != m_containerHashes.sha256)
            problems << QStringLiteral("container hash mismatch");
    } else {
        problems << QStringLiteral("cannot re-open container: %1").arg(f.errorString());
    }
    emitProgress(containerSize * 2, containerSize * 2, true);
    res.verifyFinished = QDateTime::currentDateTimeUtc();
    res.verifyPassed = problems.isEmpty();
    res.verifyMessage = res.verifyPassed
                            ? QStringLiteral("Container verified: every file matches its manifest hash, container hashes match")
                            : QStringLiteral("Verification FAILED: ") + problems.mid(0, 10).join(QStringLiteral("; "));
    m_log.write(res.verifyMessage);
}

void CollectionEngine::writeRecords(AcquisitionResult &res)
{
    const QString base = QDir(m_settings.destinationDir).filePath(m_settings.baseName);
    QString err;
    res.sidecarPath = QDir::toNativeSeparators(base + QStringLiteral(".case.json"));
    if (CaseRecord::write(res.sidecarPath, m_settings, res, &err))
        m_log.write(QStringLiteral("Case record written: %1 (SHA-256 %2)").arg(res.sidecarPath, CaseRecord::sha256OfFile(res.sidecarPath)));
    else {
        m_log.write(QStringLiteral("WARNING: ") + err);
        res.sidecarPath.clear();
    }
    res.reportHtmlPath = QDir::toNativeSeparators(base + QStringLiteral(".report.html"));
    if (!ReportGenerator::writeHtml(res.reportHtmlPath, m_settings, res, &err)) {
        m_log.write(QStringLiteral("WARNING: ") + err);
        res.reportHtmlPath.clear();
    }
    res.reportPdfPath = QDir::toNativeSeparators(base + QStringLiteral(".report.pdf"));
}

} // namespace dfir
