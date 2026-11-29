#include "ReportGenerator.h"

#include "ArtifactTargets.h"
#include "CaseRecord.h"
#include "Version.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QImage>
#include <QUrl>
#include <QJsonObject>
#include <QPageLayout>
#include <QPageSize>
#include <QPdfWriter>
#include <QSaveFile>
#include <QTextDocument>

namespace dfir {

namespace {

QString esc(const QString &s) { return s.isEmpty() ? QStringLiteral("&mdash;") : s.toHtmlEscaped(); }
QString utc(const QDateTime &t) { return t.isValid() ? t.toUTC().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss 'UTC'")) : QStringLiteral("&mdash;"); }

QString row(const QString &k, const QString &vHtml)
{
    return QStringLiteral("<tr><th>%1</th><td>%2</td></tr>").arg(k.toHtmlEscaped(), vHtml);
}

QString mono(const QString &s) { return s.isEmpty() ? QStringLiteral("&mdash;") : QStringLiteral("<span class='mono'>%1</span>").arg(s.toHtmlEscaped()); }

QString section(const QString &title, const QString &rows)
{
    return QStringLiteral("<h2>%1</h2><table class='kv'>%2</table>").arg(title.toHtmlEscaped(), rows);
}

} // namespace

QString ReportGenerator::html(const AcquisitionSettings &s, const AcquisitionResult &r)
{
    const CaseInfo &c = s.caseInfo;
    const DeviceInfo &d = s.source;
    const QJsonObject tool = CaseRecord::toolInfo();

    QString status, statusClass;
    if (r.cancelled) {
        status = QStringLiteral("CANCELLED - image incomplete");
        statusClass = QStringLiteral("bad");
    } else if (!r.success) {
        status = QStringLiteral("FAILED - ") + r.errorMessage;
        statusClass = QStringLiteral("bad");
    } else if (r.verifyPerformed && !r.verifyPassed) {
        status = r.verifyMessage;
        statusClass = QStringLiteral("bad");
    } else if (r.verifyPerformed) {
        status = QStringLiteral("COMPLETED AND VERIFIED");
        statusClass = QStringLiteral("good");
    } else {
        status = QStringLiteral("COMPLETED (not verified)");
        statusClass = QStringLiteral("warn");
    }
    if (r.success && !r.readErrors.isEmpty())
        status += QStringLiteral(" - %1 unreadable sector(s)").arg(r.badSectorCount());

    QString h;
    h += QStringLiteral(
        "<!DOCTYPE html><html><head><meta charset='utf-8'><title>Acquisition report - %1</title>"
        "<style>"
        "body{font-family:'Segoe UI',Arial,sans-serif;font-size:10pt;color:#1b2430;margin:24px;}"
        "h1{font-size:18pt;margin:0 0 2px 0;color:#0f2742;}"
        "h2{font-size:11.5pt;margin:18px 0 6px 0;padding-bottom:3px;border-bottom:2px solid #1f6feb;color:#0f2742;}"
        ".sub{color:#5b6b7f;margin-bottom:12px;}"
        ".status{padding:8px 12px;font-weight:bold;margin:10px 0;}"
        ".good{background:#e3f5e8;color:#11612c;border-left:5px solid #1f9d4c;}"
        ".warn{background:#fff6dd;color:#7a5600;border-left:5px solid #d9a400;}"
        ".bad{background:#fde7e7;color:#8f1d1d;border-left:5px solid #d23b3b;}"
        "table{border-collapse:collapse;width:100%;}"
        "table.kv th{width:30%;text-align:left;vertical-align:top;color:#41546b;font-weight:600;padding:3px 8px 3px 0;}"
        "table.kv td{padding:3px 0;}"
        "table.grid th{background:#eef2f7;text-align:left;padding:4px 6px;border:1px solid #d5dde8;}"
        "table.grid td{padding:4px 6px;border:1px solid #d5dde8;}"
        ".mono{font-family:Consolas,'DejaVu Sans Mono',monospace;font-size:9pt;}"
        ".notes{white-space:pre-wrap;border:1px solid #d5dde8;padding:6px;background:#fafbfd;}"
        ".sig td{padding-top:28px;border-bottom:1px solid #1b2430;}"
        ".foot{margin-top:22px;color:#7b8a9c;font-size:8.5pt;}"
        "</style></head><body>")
             .arg(c.evidenceNumber.toHtmlEscaped());

    const bool collection = isCollectionMode(s.mode);
    h += QStringLiteral("<h1>%1</h1>").arg(collection ? QStringLiteral("Forensic Collection Report") : QStringLiteral("Forensic Acquisition Report"));
    h += QStringLiteral("<div class='sub'>%1 %2 &middot; generated %3</div>")
             .arg(QStringLiteral(DFIR_APP_NAME), QStringLiteral(DFIR_VERSION_STRING), utc(QDateTime::currentDateTimeUtc()));
    h += QStringLiteral("<div class='status %1'>%2</div>").arg(statusClass, status.toHtmlEscaped());

    h += section(QStringLiteral("Case"),
                 row(QStringLiteral("Case number"), esc(c.caseNumber))
                     + row(QStringLiteral("Evidence number"), esc(c.evidenceNumber))
                     + row(QStringLiteral("Investigator"), esc(c.examiner))
                     + row(QStringLiteral("Entity / person"), esc(c.entity))
                     + row(QStringLiteral("Description"), esc(c.description))
                     + row(QStringLiteral("Primary copy HDD serial"), mono(c.primaryCopySerial))
                     + row(QStringLiteral("Primary copy HDD model"), esc(c.primaryCopyModel)));
    if (!c.notes.isEmpty())
        h += QStringLiteral("<h2>Case notes</h2><div class='notes'>%1</div>").arg(c.notes.toHtmlEscaped());

    if (collection) {
        QString srcRows = row(QStringLiteral("Mode"), esc(modeName(s.mode)));
        if (s.mode == AcquisitionMode::Logical) {
            QStringList items;
            for (const QString &i : s.logicalItems)
                items << QDir::toNativeSeparators(i).toHtmlEscaped();
            srcRows += row(QStringLiteral("Selected items"), QStringLiteral("<span class='mono'>%1</span>").arg(items.join(QStringLiteral("<br>"))));
        } else {
            srcRows += row(QStringLiteral("Windows volume"), mono(QDir::toNativeSeparators(s.artifactRoot)));
            QStringList t;
            for (const QString &k : s.artifactTargets)
                if (const ArtifactTarget *a = findArtifactTarget(k))
                    t << a->title;
            srcRows += row(QStringLiteral("Artifact sets"), esc(t.join(QStringLiteral(", "))));
        }
        srcRows += row(QStringLiteral("Read method"), esc(s.rawNtfs ? QStringLiteral("Raw NTFS where possible (no file locks, no access-time changes), file API otherwise")
                                                                   : QStringLiteral("File API")));
        h += section(QStringLiteral("Source"), srcRows);
        h += section(QStringLiteral("Container"),
                     row(QStringLiteral("Format"), esc(QStringLiteral("ZIP64, uncompressed, NTFS timestamps per file")))
                         + row(QStringLiteral("Container"), mono(QFileInfo(r.containerPath).fileName()))
                         + row(QStringLiteral("Manifest"), mono(QFileInfo(r.manifestPath).fileName() + QStringLiteral("  (also inside the container)")))
                         + row(QStringLiteral("Location"), mono(s.destinationDir)));
        const qint64 cs = r.started.isValid() && r.finished.isValid() ? r.started.secsTo(r.finished) : -1;
        h += section(QStringLiteral("Collection"),
                     row(QStringLiteral("Started"), utc(r.started)) + row(QStringLiteral("Finished"), utc(r.finished))
                         + row(QStringLiteral("Duration"), esc(formatDuration(cs)))
                         + row(QStringLiteral("Files collected"), esc(QStringLiteral("%1  (%2 via raw NTFS)").arg(r.filesCollected).arg(r.filesRaw)))
                         + row(QStringLiteral("Data collected"), esc(QStringLiteral("%1 bytes (%2)").arg(r.bytesAcquired).arg(formatBytes(r.bytesAcquired))))
                         + row(QStringLiteral("Files skipped"), esc(QString::number(r.filesFailed))));
        if (!r.failedItems.isEmpty()) {
            QString li;
            for (const QString &f : r.failedItems.mid(0, 200))
                li += QStringLiteral("<li class='mono'>%1</li>").arg(f.toHtmlEscaped());
            if (r.failedItems.size() > 200)
                li += QStringLiteral("<li>... %1 more in the manifest</li>").arg(r.failedItems.size() - 200);
            h += QStringLiteral("<h2>Skipped files</h2><ul>%1</ul>").arg(li);
        }
    } else {
    h += section(QStringLiteral("Source media"),
                 row(QStringLiteral("Device"), mono(d.path))
                     + row(QStringLiteral("Vendor / model"), esc(d.vendorModel()))
                     + row(QStringLiteral("Serial number"), mono(d.serial))
                     + row(QStringLiteral("Firmware"), esc(d.firmware))
                     + row(QStringLiteral("Bus"), esc(d.busType))
                     + row(QStringLiteral("Size"), esc(QStringLiteral("%1 bytes (%2)").arg(r.bytesAcquired ? r.bytesAcquired : d.sizeBytes).arg(formatBytes(r.bytesAcquired ? r.bytesAcquired : d.sizeBytes))))
                     + row(QStringLiteral("Sector size"), esc(QStringLiteral("%1 logical / %2 physical").arg(d.logicalSectorSize).arg(d.physicalSectorSize)))
                     + row(QStringLiteral("Volumes"), esc(d.volumes.join(QStringLiteral(", "))))
                     + row(QStringLiteral("Kernel read-only flag"), esc(s.setKernelReadOnly ? (r.sourceKernelReadOnly ? QStringLiteral("Applied") : QStringLiteral("Requested but NOT applied")) : QStringLiteral("Not requested"))));

    QString files;
    for (const auto &f : r.outputFiles)
        files += QStringLiteral("<tr><td class='mono'>%1</td><td>%2</td></tr>")
                     .arg(QFileInfo(f.path).fileName().toHtmlEscaped()).arg(f.sizeBytes);
    h += section(QStringLiteral("Image"),
                 row(QStringLiteral("Format"), esc(imageFormatName(s.format)))
                     + row(QStringLiteral("Compression"), esc(compressionName(s.compression)))
                     + row(QStringLiteral("Segment size"), esc(formatMiB(s.segmentSizeBytes)))
                     + row(QStringLiteral("Location"), mono(s.destinationDir)));
    if (!files.isEmpty())
        h += QStringLiteral("<table class='grid'><tr><th>Segment file</th><th>Size (bytes)</th></tr>%1</table>").arg(files);

    const qint64 secs = r.started.isValid() && r.finished.isValid() ? r.started.secsTo(r.finished) : -1;
    const double mbps = secs > 0 ? double(r.bytesAcquired) / 1e6 / double(secs) : 0.0;
    h += section(QStringLiteral("Acquisition"),
                 row(QStringLiteral("Started"), utc(r.started))
                     + row(QStringLiteral("Finished"), utc(r.finished))
                     + row(QStringLiteral("Duration"), esc(QStringLiteral("%1  (avg %2 MB/s)").arg(formatDuration(secs)).arg(mbps, 0, 'f', 1)))
                     + row(QStringLiteral("Bytes acquired"), esc(QString::number(r.bytesAcquired)))
                     + row(QStringLiteral("Read retries per sector"), esc(QString::number(s.readRetries)))
                     + row(QStringLiteral("Unreadable sectors"), esc(QString::number(r.badSectorCount())))
                     + row(QStringLiteral("Slow / retried blocks"), esc(QString::number(r.slowBlocks))));
    if (!r.sectorMapImagePath.isEmpty()) {
        const QString img = QFileInfo(r.sectorMapImagePath).fileName().toHtmlEscaped();
        h += QStringLiteral("<h2>Sector map</h2><p><img src='%1' width='640'></p>"
                            "<p style='color:#5b6b7f'>Each cell covers an equal share of the source. Green: imaged, "
                            "teal: imaged and verified, amber: slow or recovered after retries, red: contains unreadable "
                            "sectors, grey: not read. The same map is saved as a GNU ddrescue mapfile "
                            "(<span class='mono'>%2</span>) for ddrescueview and similar tools.</p>")
                 .arg(img, QFileInfo(r.mapfilePath).fileName().toHtmlEscaped());
    }
    }   // disk imaging

    QString hashRows;
    auto hashRow = [&](const QString &alg, const QString &acq, const QString &ver) {
        QString match = QStringLiteral("&mdash;");
        if (r.verifyPerformed && !acq.isEmpty())
            match = acq == ver ? QStringLiteral("<b style='color:#11612c'>MATCH</b>") : QStringLiteral("<b style='color:#8f1d1d'>MISMATCH</b>");
        hashRows += QStringLiteral("<tr><td>%1</td><td class='mono'>%2</td><td class='mono'>%3</td><td>%4</td></tr>")
                        .arg(alg, esc(acq), r.verifyPerformed ? esc(ver) : QStringLiteral("&mdash;"), match);
    };
    hashRow(QStringLiteral("MD5"), r.acquisitionHashes.md5, r.verifyHashes.md5);
    hashRow(QStringLiteral("SHA-1"), r.acquisitionHashes.sha1, r.verifyHashes.sha1);
    if (!r.acquisitionHashes.sha256.isEmpty())
        hashRow(QStringLiteral("SHA-256"), r.acquisitionHashes.sha256, r.verifyHashes.sha256);
    h += QStringLiteral("<h2>%1</h2><table class='grid'>").arg(collection ? QStringLiteral("Container hashes") : QStringLiteral("Hashes"))
       + QStringLiteral("<tr><th>Algorithm</th><th>Acquisition</th><th>Verification</th><th>Result</th></tr>%1</table>")
             .arg(hashRows);
    if (r.verifyPerformed)
        h += QStringLiteral("<p>%1<br>Verification: %2 &rarr; %3. Chunk checksum errors: %4.</p>")
                 .arg(r.verifyMessage.toHtmlEscaped(), utc(r.verifyStarted), utc(r.verifyFinished))
                 .arg(r.checksumErrors);

    if (!r.readErrors.isEmpty()) {
        QString er;
        int shown = 0;
        for (const auto &e : r.readErrors) {
            if (++shown > 200) {
                er += QStringLiteral("<tr><td colspan='2'>... %1 more range(s) listed in the case record</td></tr>").arg(r.readErrors.size() - 200);
                break;
            }
            er += QStringLiteral("<tr><td>%1</td><td>%2</td></tr>").arg(e.firstSector).arg(e.sectorCount);
        }
        h += QStringLiteral("<h2>Unreadable sectors (zero-filled)</h2><table class='grid'><tr><th>First sector</th><th>Count</th></tr>%1</table>").arg(er);
    }
    if (!r.warnings.isEmpty()) {
        h += QStringLiteral("<h2>Warnings</h2><ul>");
        for (const auto &w : r.warnings)
            h += QStringLiteral("<li>%1</li>").arg(w.toHtmlEscaped());
        h += QStringLiteral("</ul>");
    }

    h += section(QStringLiteral("Acquisition system"),
                 row(QStringLiteral("Software"), esc(QStringLiteral("%1 %2").arg(QStringLiteral(DFIR_APP_NAME), QStringLiteral(DFIR_VERSION_STRING))))
                     + row(QStringLiteral("libewf"), esc(tool.value(QStringLiteral("libewf")).toString()))
                     + row(QStringLiteral("Qt"), esc(tool.value(QStringLiteral("qt")).toString()))
                     + row(QStringLiteral("Operating system"), esc(tool.value(QStringLiteral("os")).toString()))
                     + row(QStringLiteral("Host name"), esc(tool.value(QStringLiteral("host")).toString()))
                     + row(QStringLiteral("Time zone"), esc(tool.value(QStringLiteral("timezone")).toString())));

    h += QStringLiteral("<h2>Sign-off</h2><table class='sig'><tr><td style='width:45%'>Investigator: %1</td><td style='width:10%;border:none'></td><td>Date:</td></tr>"
                        "<tr><td>Witness / reviewer:</td><td style='border:none'></td><td>Date:</td></tr></table>")
             .arg(c.examiner.toHtmlEscaped());
    h += QStringLiteral("<div class='foot'>All times UTC. The full machine-readable record is stored in <span class='mono'>%1.case.json</span> "
                        "with its SHA-256 in <span class='mono'>%1.case.json.sha256</span>.</div>")
             .arg(s.baseName.toHtmlEscaped());
    h += QStringLiteral("</body></html>");
    return h;
}

bool ReportGenerator::writeHtml(const QString &path, const AcquisitionSettings &s, const AcquisitionResult &r, QString *error)
{
    QSaveFile f(path);
    if (!f.open(QIODevice::WriteOnly)) {
        if (error)
            *error = QStringLiteral("Cannot write %1: %2").arg(path, f.errorString());
        return false;
    }
    f.write(html(s, r).toUtf8());
    if (!f.commit()) {
        if (error)
            *error = QStringLiteral("Cannot write %1: %2").arg(path, f.errorString());
        return false;
    }
    return true;
}

bool ReportGenerator::writePdf(const QString &path, const AcquisitionSettings &s, const AcquisitionResult &r, QString *error)
{
    QPdfWriter pdf(path);
    pdf.setPageSize(QPageSize(QPageSize::A4));
    pdf.setPageMargins(QMarginsF(14, 14, 14, 14), QPageLayout::Millimeter);
    pdf.setResolution(300);
    pdf.setTitle(QStringLiteral("Acquisition report - %1").arg(s.caseInfo.evidenceNumber));
    pdf.setCreator(QStringLiteral("%1 %2").arg(QStringLiteral(DFIR_APP_NAME), QStringLiteral(DFIR_VERSION_STRING)));

    QTextDocument doc;
    if (!r.sectorMapImagePath.isEmpty())
        doc.addResource(QTextDocument::ImageResource, QUrl(QFileInfo(r.sectorMapImagePath).fileName()),
                        QImage(r.sectorMapImagePath));
    doc.setHtml(html(s, r));
    doc.print(&pdf); // paginates to the writer's page layout
    if (!QFileInfo::exists(path)) {
        if (error)
            *error = QStringLiteral("Could not create %1").arg(path);
        return false;
    }
    return true;
}

} // namespace dfir
