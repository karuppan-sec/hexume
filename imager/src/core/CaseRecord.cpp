#include "CaseRecord.h"

#include "DeviceEnumerator.h"
#include "ImageWriter.h"
#include "Version.h"

#include <QCryptographicHash>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QSaveFile>
#include <QSysInfo>
#include <QTimeZone>

namespace dfir {

namespace {

QString iso(const QDateTime &t) { return t.isValid() ? t.toUTC().toString(Qt::ISODateWithMs) : QString(); }

QJsonObject hashes(const HashSet &h)
{
    QJsonObject o;
    o[QStringLiteral("md5")] = h.md5;
    o[QStringLiteral("sha1")] = h.sha1;
    if (!h.sha256.isEmpty())
        o[QStringLiteral("sha256")] = h.sha256;
    return o;
}

QString formatId(ImageFormat f)
{
    switch (f) {
    case ImageFormat::EwfEncase6:   return QStringLiteral("ewf-encase6");
    case ImageFormat::EwfEncase7:   return QStringLiteral("ewf-encase7");
    case ImageFormat::EwfV2Encase7: return QStringLiteral("ewf2-encase7");
    case ImageFormat::RawSingle:    return QStringLiteral("raw");
    case ImageFormat::RawSplit:     return QStringLiteral("raw-split");
    }
    return {};
}

} // namespace

QJsonObject CaseRecord::toolInfo()
{
    QJsonObject t;
    t[QStringLiteral("name")] = QStringLiteral(DFIR_APP_NAME);
    t[QStringLiteral("version")] = QStringLiteral(DFIR_VERSION_STRING);
    t[QStringLiteral("libewf")] = ewfAvailable() ? ewfVersion() : QStringLiteral("not available");
    t[QStringLiteral("qt")] = QString::fromLatin1(qVersion());
    t[QStringLiteral("os")] = QSysInfo::prettyProductName();
    t[QStringLiteral("kernel")] = QSysInfo::kernelType() + QLatin1Char(' ') + QSysInfo::kernelVersion();
    t[QStringLiteral("host")] = QSysInfo::machineHostName();
    t[QStringLiteral("elevated")] = DeviceEnumerator::isElevated();
    t[QStringLiteral("timezone")] = QString::fromUtf8(QTimeZone::systemTimeZoneId());
    return t;
}

QJsonObject CaseRecord::toJson(const AcquisitionSettings &s, const AcquisitionResult &r)
{
    QJsonObject root;
    root[QStringLiteral("schema")] = QString::fromLatin1(kSchema);
    root[QStringLiteral("generated")] = iso(QDateTime::currentDateTimeUtc());
    root[QStringLiteral("tool")] = toolInfo();

    const CaseInfo &c = s.caseInfo;
    QJsonObject cs;
    cs[QStringLiteral("caseNumber")] = c.caseNumber;
    cs[QStringLiteral("evidenceNumber")] = c.evidenceNumber;
    cs[QStringLiteral("investigator")] = c.examiner;
    cs[QStringLiteral("entity")] = c.entity;
    cs[QStringLiteral("description")] = c.description;
    cs[QStringLiteral("notes")] = c.notes;
    QJsonObject primary;
    primary[QStringLiteral("serial")] = c.primaryCopySerial;
    primary[QStringLiteral("model")] = c.primaryCopyModel;
    cs[QStringLiteral("primaryCopyStorage")] = primary;
    root[QStringLiteral("case")] = cs;
    root[QStringLiteral("mode")] = s.mode == AcquisitionMode::Logical     ? QStringLiteral("logical")
                                   : s.mode == AcquisitionMode::Artifacts ? QStringLiteral("windows-artifacts")
                                                                          : QStringLiteral("physical-disk");

    if (isCollectionMode(s.mode)) {
        QJsonObject src;
        src[QStringLiteral("type")] = root[QStringLiteral("mode")];
        if (s.mode == AcquisitionMode::Logical)
            src[QStringLiteral("items")] = QJsonArray::fromStringList(s.logicalItems);
        else {
            src[QStringLiteral("volumeRoot")] = s.artifactRoot;
            src[QStringLiteral("targets")] = QJsonArray::fromStringList(s.artifactTargets);
        }
        src[QStringLiteral("rawNtfsRequested")] = s.rawNtfs;
        root[QStringLiteral("source")] = src;

        QJsonObject img;
        img[QStringLiteral("format")] = QStringLiteral("zip64-stored-collection");
        img[QStringLiteral("container")] = QFileInfo(r.containerPath).fileName();
        img[QStringLiteral("manifest")] = QFileInfo(r.manifestPath).fileName();
        img[QStringLiteral("manifestInContainer")] = QStringLiteral("Hexume-Collection-Manifest.csv");
        img[QStringLiteral("destinationDir")] = s.destinationDir;
        img[QStringLiteral("baseName")] = s.baseName;
        QJsonArray files;
        for (const auto &f : r.outputFiles) {
            QJsonObject fo;
            fo[QStringLiteral("name")] = QFileInfo(f.path).fileName();
            fo[QStringLiteral("sizeBytes")] = QString::number(f.sizeBytes);
            files.append(fo);
        }
        img[QStringLiteral("files")] = files;
        root[QStringLiteral("image")] = img;

        QJsonObject acq;
        acq[QStringLiteral("status")] = r.success ? QStringLiteral("completed") : r.cancelled ? QStringLiteral("cancelled") : QStringLiteral("failed");
        acq[QStringLiteral("error")] = r.errorMessage;
        acq[QStringLiteral("startedUtc")] = iso(r.started);
        acq[QStringLiteral("finishedUtc")] = iso(r.finished);
        acq[QStringLiteral("durationSeconds")] = r.started.isValid() && r.finished.isValid() ? r.started.secsTo(r.finished) : 0;
        acq[QStringLiteral("bytesCollected")] = QString::number(r.bytesAcquired);
        acq[QStringLiteral("filesCollected")] = r.filesCollected;
        acq[QStringLiteral("filesViaRawNtfs")] = r.filesRaw;
        acq[QStringLiteral("filesSkipped")] = r.filesFailed;
        acq[QStringLiteral("skipped")] = QJsonArray::fromStringList(r.failedItems.mid(0, 1000));
        acq[QStringLiteral("containerHashes")] = hashes(r.acquisitionHashes);
        root[QStringLiteral("acquisition")] = acq;

        QJsonObject ver;
        ver[QStringLiteral("performed")] = r.verifyPerformed;
        if (r.verifyPerformed) {
            ver[QStringLiteral("passed")] = r.verifyPassed;
            ver[QStringLiteral("message")] = r.verifyMessage;
            ver[QStringLiteral("startedUtc")] = iso(r.verifyStarted);
            ver[QStringLiteral("finishedUtc")] = iso(r.verifyFinished);
            ver[QStringLiteral("containerHashes")] = hashes(r.verifyHashes);
        }
        root[QStringLiteral("verification")] = ver;
        root[QStringLiteral("warnings")] = QJsonArray::fromStringList(r.warnings);
        return root;
    }

    const DeviceInfo &d = s.source;
    QJsonObject src;
    src[QStringLiteral("path")] = d.path;
    src[QStringLiteral("type")] = d.isImageFile ? QStringLiteral("file") : QStringLiteral("physical-disk");
    src[QStringLiteral("vendor")] = d.vendor;
    src[QStringLiteral("model")] = d.model;
    src[QStringLiteral("serial")] = d.serial;
    src[QStringLiteral("firmware")] = d.firmware;
    src[QStringLiteral("bus")] = d.busType;
    src[QStringLiteral("sizeBytes")] = QString::number(d.sizeBytes);   // string: exceeds 2^53 safely
    src[QStringLiteral("logicalSectorSize")] = qint64(d.logicalSectorSize);
    src[QStringLiteral("physicalSectorSize")] = qint64(d.physicalSectorSize);
    src[QStringLiteral("removable")] = d.removable;
    src[QStringLiteral("systemDisk")] = d.isSystemDisk;
    src[QStringLiteral("volumes")] = QJsonArray::fromStringList(d.volumes);
    src[QStringLiteral("kernelReadOnlyRequested")] = s.setKernelReadOnly;
    src[QStringLiteral("kernelReadOnlyApplied")] = r.sourceKernelReadOnly;
    root[QStringLiteral("source")] = src;

    QJsonObject img;
    img[QStringLiteral("format")] = formatId(s.format);
    img[QStringLiteral("formatName")] = imageFormatName(s.format);
    img[QStringLiteral("compression")] = compressionName(s.compression).toLower();
    img[QStringLiteral("segmentSizeBytes")] = QString::number(s.segmentSizeBytes);
    img[QStringLiteral("destinationDir")] = s.destinationDir;
    img[QStringLiteral("baseName")] = s.baseName;
    QJsonArray files;
    for (const auto &f : r.outputFiles) {
        QJsonObject fo;
        fo[QStringLiteral("name")] = QFileInfo(f.path).fileName();
        fo[QStringLiteral("sizeBytes")] = QString::number(f.sizeBytes);
        files.append(fo);
    }
    img[QStringLiteral("files")] = files;
    root[QStringLiteral("image")] = img;

    QJsonObject acq;
    acq[QStringLiteral("status")] = r.success ? QStringLiteral("completed")
                                  : r.cancelled ? QStringLiteral("cancelled")
                                                : QStringLiteral("failed");
    acq[QStringLiteral("error")] = r.errorMessage;
    acq[QStringLiteral("startedUtc")] = iso(r.started);
    acq[QStringLiteral("finishedUtc")] = iso(r.finished);
    acq[QStringLiteral("durationSeconds")] = r.started.isValid() && r.finished.isValid() ? r.started.secsTo(r.finished) : 0;
    acq[QStringLiteral("bytesAcquired")] = QString::number(r.bytesAcquired);
    acq[QStringLiteral("hashes")] = hashes(r.acquisitionHashes);
    acq[QStringLiteral("readRetries")] = s.readRetries;
    QJsonArray errs;
    for (const auto &e : r.readErrors) {
        QJsonObject eo;
        eo[QStringLiteral("firstSector")] = QString::number(e.firstSector);
        eo[QStringLiteral("sectorCount")] = QString::number(e.sectorCount);
        errs.append(eo);
    }
    acq[QStringLiteral("readErrors")] = errs;
    acq[QStringLiteral("badSectors")] = QString::number(r.badSectorCount());
    acq[QStringLiteral("slowBlocks")] = QString::number(r.slowBlocks);
    acq[QStringLiteral("ddrescueMapfile")] = QFileInfo(r.mapfilePath).fileName();
    acq[QStringLiteral("sectorMapImage")] = QFileInfo(r.sectorMapImagePath).fileName();
    root[QStringLiteral("acquisition")] = acq;

    QJsonObject ver;
    ver[QStringLiteral("performed")] = r.verifyPerformed;
    if (r.verifyPerformed) {
        ver[QStringLiteral("passed")] = r.verifyPassed;
        ver[QStringLiteral("message")] = r.verifyMessage;
        ver[QStringLiteral("startedUtc")] = iso(r.verifyStarted);
        ver[QStringLiteral("finishedUtc")] = iso(r.verifyFinished);
        ver[QStringLiteral("hashes")] = hashes(r.verifyHashes);
        if (!r.storedMd5.isEmpty())
            ver[QStringLiteral("storedMd5")] = r.storedMd5;
        if (!r.storedSha1.isEmpty())
            ver[QStringLiteral("storedSha1")] = r.storedSha1;
        ver[QStringLiteral("checksumErrors")] = qint64(r.checksumErrors);
    }
    root[QStringLiteral("verification")] = ver;
    root[QStringLiteral("warnings")] = QJsonArray::fromStringList(r.warnings);
    return root;
}

QString CaseRecord::sha256OfFile(const QString &path)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly))
        return {};
    QCryptographicHash h(QCryptographicHash::Sha256);
    h.addData(&f);
    return QString::fromLatin1(h.result().toHex());
}

bool CaseRecord::write(const QString &path, const AcquisitionSettings &s, const AcquisitionResult &r, QString *error)
{
    QSaveFile f(path);
    if (!f.open(QIODevice::WriteOnly)) {
        if (error)
            *error = QStringLiteral("Cannot write %1: %2").arg(path, f.errorString());
        return false;
    }
    f.write(QJsonDocument(toJson(s, r)).toJson(QJsonDocument::Indented));
    if (!f.commit()) {
        if (error)
            *error = QStringLiteral("Cannot write %1: %2").arg(path, f.errorString());
        return false;
    }
    QFile sum(path + QStringLiteral(".sha256"));
    if (sum.open(QIODevice::WriteOnly | QIODevice::Text))
        sum.write((sha256OfFile(path) + QStringLiteral("  ") + QFileInfo(path).fileName() + QLatin1Char('\n')).toUtf8());
    return true;
}

} // namespace dfir
