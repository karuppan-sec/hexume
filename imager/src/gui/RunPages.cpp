// Acquire (progress) and Finish (summary) pages.
#include "Pages.h"

#include "core/AcquisitionEngine.h"
#include "SectorMapWidget.h"
#include "Theme.h"

#include <QApplication>
#include <QClipboard>
#include <QColor>
#include <QDateTime>
#include <QDesktopServices>
#include <QDir>
#include <QFileInfo>
#include <QFontDatabase>
#include <QGridLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QProgressBar>
#include <QPushButton>
#include <QStringList>
#include <QStyle>
#include <QTableWidget>
#include <QTextCursor>
#include <QUrl>
#include <QVBoxLayout>

namespace dfir {

namespace {

QLabel *statValue()
{
    auto *l = new QLabel(QStringLiteral("-"));
    l->setObjectName(QStringLiteral("statValue"));
    return l;
}

QLabel *statCaption(const QString &t)
{
    auto *l = new QLabel(t);
    l->setObjectName(QStringLiteral("statCaption"));
    return l;
}

} // namespace

// ===========================================================================
//  AcquirePage
// ===========================================================================
AcquirePage::AcquirePage(WizardContext *ctx, QWidget *parent) : WizardPage(ctx, parent)
{
    auto *lay = new QVBoxLayout(this);
    lay->setSpacing(14);

    m_phase = new QLabel(tr("Waiting"));
    m_phase->setObjectName(QStringLiteral("phase"));
    lay->addWidget(m_phase);

    // Sector map doubles as the progress indicator.
    m_mapBox = new QGroupBox(tr("Sector map"));
    auto *ml = new QVBoxLayout(m_mapBox);
    m_map = new SectorMapWidget;
    m_map->setMinimumHeight(240);
    ml->addWidget(m_map);
    lay->addWidget(m_mapBox, 3);

    // Collections: file progress instead of the sector map.
    m_itemBox = new QGroupBox(tr("Files"));
    auto *il = new QVBoxLayout(m_itemBox);
    m_itemBar = new QProgressBar;
    m_itemBar->setRange(0, 1000);
    m_current = new QLabel(QStringLiteral(" "));
    m_current->setObjectName(QStringLiteral("hint"));
    m_current->setMinimumWidth(100);
    m_current->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    il->addWidget(m_itemBar);
    il->addWidget(m_current);
    il->addStretch();
    lay->addWidget(m_itemBox, 1);

    auto *stats = new QGroupBox;
    stats->setObjectName(QStringLiteral("statsCard"));
    auto *g = new QGridLayout(stats);
    g->setHorizontalSpacing(28);
    m_percent = statValue();
    m_done = statValue();
    m_speed = statValue();
    m_elapsed = statValue();
    m_eta = statValue();
    m_bad = statValue();
    const QList<QPair<QString, QLabel *>> cells = {{tr("Progress"), m_percent},
                                                   {tr("Processed"), m_done},
                                                   {tr("Speed"), m_speed},
                                                   {tr("Elapsed"), m_elapsed},
                                                   {tr("Remaining"), m_eta},
                                                   {tr("Unreadable sectors"), m_bad}};
    for (int i = 0; i < cells.size(); ++i) {
        QLabel *caption = statCaption(cells[i].first);
        if (cells[i].second == m_bad)
            m_badCaption = caption;
        g->addWidget(caption, 0, i);
        g->addWidget(cells[i].second, 1, i);
    }
    lay->addWidget(stats);

    auto *logBox = new QGroupBox(tr("Acquisition log"));
    auto *ll = new QVBoxLayout(logBox);
    m_log = new QPlainTextEdit;
    m_log->setReadOnly(true);
    m_log->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    m_log->setMaximumBlockCount(5000);
    ll->addWidget(m_log);
    logBox->setMaximumHeight(190);
    lay->addWidget(logBox, 1);

    auto *bar = new QHBoxLayout;
    bar->addStretch();
    m_cancel = new QPushButton(tr("Cancel acquisition"));
    m_cancel->setObjectName(QStringLiteral("danger"));
    bar->addWidget(m_cancel);
    lay->addLayout(bar);

    connect(m_cancel, &QPushButton::clicked, this, [this] {
        if (QMessageBox::question(this, m_cancel->text(),
                                  tr("Stop now? The partial output will be incomplete and marked as cancelled."))
            == QMessageBox::Yes) {
            m_cancel->setEnabled(false);
            emit cancelRequested();
        }
    });
}

void AcquirePage::reset()
{
    m_phase->setText(tr("Starting"));
    m_map->clear();
    const bool col = isCollectionMode(m_ctx->settings.mode);
    m_mapBox->setVisible(!col);
    m_itemBox->setVisible(col);
    m_itemBar->setValue(0);
    m_current->setText(QStringLiteral(" "));
    m_badCaption->setText(col ? tr("Files skipped") : tr("Unreadable sectors"));
    m_cancel->setText(col ? tr("Cancel collection") : tr("Cancel acquisition"));
    for (QLabel *l : {m_percent, m_done, m_speed, m_elapsed, m_eta})
        l->setText(QStringLiteral("-"));
    m_bad->setText(QStringLiteral("0"));
    m_bad->setProperty("alert", false);
    m_log->clear();
    m_cancel->setEnabled(true);
    m_startMs = QDateTime::currentMSecsSinceEpoch();
}

void AcquirePage::attach(EngineBase *engine)
{
    reset();
    connect(engine, &EngineBase::phaseChanged, this, &AcquirePage::onPhase);
    connect(engine, &EngineBase::progress, this, &AcquirePage::onProgress);
    connect(engine, &EngineBase::badSectorsChanged, this, &AcquirePage::onBadSectors);
    connect(engine, &EngineBase::itemProgress, this, &AcquirePage::onItem);
    connect(engine, &EngineBase::logLine, this, &AcquirePage::onLog);
}

void AcquirePage::onItem(const QString &current, int done, int total, int failed)
{
    m_itemBar->setValue(total ? int(qint64(done) * 1000 / total) : 0);
    const QString name = QDir::toNativeSeparators(current);
    m_current->setText(current.isEmpty() ? tr("%1 of %2 files").arg(done).arg(total)
                                         : tr("%1 of %2  ·  %3").arg(done + 1).arg(total)
                                               .arg(m_current->fontMetrics().elidedText(name, Qt::ElideMiddle, qMax(200, m_current->width() - 140))));
    onBadSectors(quint64(failed));
}

void AcquirePage::onPhase(int phase, const QString &label)
{
    m_phase->setText(label);
    if (phase == EngineBase::Verifying) {
        m_percent->setText(QStringLiteral("0.0 %"));
        m_startMs = QDateTime::currentMSecsSinceEpoch();
    }
    if (phase >= EngineBase::Reporting)
        m_cancel->setEnabled(false);
}

void AcquirePage::onProgress(quint64 done, quint64 total, double bps)
{
    const double frac = total ? double(done) / double(total) : 0.0;
    m_percent->setText(QStringLiteral("%1 %").arg(frac * 100.0, 0, 'f', 1));
    m_done->setText(QStringLiteral("%1 / %2").arg(formatBytes(done), formatBytes(total)));
    m_speed->setText(bps > 0 ? QStringLiteral("%1/s").arg(formatBytes(quint64(bps))) : QStringLiteral("-"));
    const qint64 elapsed = (QDateTime::currentMSecsSinceEpoch() - m_startMs) / 1000;
    m_elapsed->setText(formatDuration(elapsed));
    m_eta->setText(bps > 0 && total > done ? formatDuration(qint64(double(total - done) / bps)) : QStringLiteral("-"));
}

void AcquirePage::setMap(std::shared_ptr<SectorMap> map)
{
    m_map->setMap(std::move(map));
    m_map->setLive(true);
}

void AcquirePage::stopLive()
{
    m_map->setLive(false);   // final repaint, then stop polling
}

void AcquirePage::onBadSectors(quint64 count)
{
    m_bad->setText(QString::number(count));
    m_bad->setProperty("alert", count > 0);
    m_bad->style()->unpolish(m_bad);
    m_bad->style()->polish(m_bad);
}

namespace {

// Log lines about data that was NOT acquired: shown in red so they stand out while collecting.
bool isProblemLine(const QString &line)
{
    static const QStringList marks = {QStringLiteral(" SKIPPED "), QStringLiteral(" FAILED"), QStringLiteral(" ERROR"),
                                      QStringLiteral("unavailable"), QStringLiteral("unreadable")};
    for (const QString &m : marks)
        if (line.contains(m, Qt::CaseSensitive))
            return true;
    return line.startsWith(QStringLiteral("SKIPPED")) || line.startsWith(QStringLiteral("FAILED"));
}

void appendColoured(QPlainTextEdit *view, const QString &line, const QColor &colour, bool bold = false)
{
    view->appendHtml(QStringLiteral("<span style=\"color:%1;%2 white-space:pre\">%3</span>")
                         .arg(colour.name(), bold ? QStringLiteral(" font-weight:600;") : QString(), line.toHtmlEscaped()));
}

} // namespace

void AcquirePage::onLog(const QString &line)
{
    if (isProblemLine(line))
        appendColoured(m_log, line, themeColor(QStringLiteral("danger")));
    else
        m_log->appendPlainText(line);
}

// ===========================================================================
//  FinishPage
// ===========================================================================
FinishPage::FinishPage(WizardContext *ctx, QWidget *parent) : WizardPage(ctx, parent)
{
    auto *lay = new QVBoxLayout(this);
    lay->setSpacing(12);

    m_banner = new QLabel;
    m_banner->setObjectName(QStringLiteral("banner"));
    m_banner->setWordWrap(true);
    m_banner->setTextFormat(Qt::RichText);
    lay->addWidget(m_banner);

    m_mapBox = new QGroupBox(tr("Sector map"));
    auto *mbl = new QVBoxLayout(m_mapBox);
    m_map = new SectorMapWidget;
    m_map->setMinimumHeight(170);
    mbl->addWidget(m_map);
    lay->addWidget(m_mapBox, 2);

    auto *hb = new QGroupBox(tr("Hashes"));
    m_hashBox = hb;
    auto *hl = new QVBoxLayout(hb);
    // Algorithm | acquisition hash | verification result (the re-read hash is
    // shown only when it differs, keeping SHA-256 rows readable).
    m_hashes = new QTableWidget(0, 3);
    m_hashes->setHorizontalHeaderLabels({tr("Algorithm"), tr("Hash"), tr("Verification")});
    m_hashes->verticalHeader()->setVisible(false);
    m_hashes->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_hashes->setShowGrid(false);
    m_hashes->setWordWrap(false);
    m_hashes->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    m_hashes->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
    m_hashes->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    m_hashes->verticalHeader()->setDefaultSectionSize(34);
    m_hashes->setFixedHeight(46 + 3 * 34);   // header + MD5/SHA-1/SHA-256, never squeezed
    hl->addWidget(m_hashes);
    hb->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Maximum);   // never stretched
    lay->addWidget(hb);

    auto *fb = new QGroupBox(tr("Output files"));
    auto *fl = new QVBoxLayout(fb);
    m_files = new QPlainTextEdit;
    m_files->setReadOnly(true);
    m_files->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    fl->addWidget(m_files);
    fb->setMinimumHeight(130);
    lay->addWidget(fb, 1);

    auto *bar = new QHBoxLayout;
    auto *openDir = new QPushButton(tr("Open folder"));
    openDir->setObjectName(QStringLiteral("secondary"));
    m_openPdf = new QPushButton(tr("Open PDF report"));
    m_openPdf->setObjectName(QStringLiteral("secondary"));
    m_openHtml = new QPushButton(tr("Open HTML report"));
    m_openHtml->setObjectName(QStringLiteral("secondary"));
    auto *copy = new QPushButton(tr("Copy hashes"));
    copy->setObjectName(QStringLiteral("secondary"));
    auto *again = new QPushButton(tr("New acquisition"));
    bar->addWidget(openDir);
    bar->addWidget(m_openPdf);
    bar->addWidget(m_openHtml);
    bar->addWidget(copy);
    bar->addStretch();
    bar->addWidget(again);
    lay->addLayout(bar);

    connect(openDir, &QPushButton::clicked, this, [this] {
        QDesktopServices::openUrl(QUrl::fromLocalFile(m_ctx->settings.destinationDir));
    });
    connect(m_openPdf, &QPushButton::clicked, this, [this] {
        QDesktopServices::openUrl(QUrl::fromLocalFile(m_ctx->result.reportPdfPath));
    });
    connect(m_openHtml, &QPushButton::clicked, this, [this] {
        QDesktopServices::openUrl(QUrl::fromLocalFile(m_ctx->result.reportHtmlPath));
    });
    connect(copy, &QPushButton::clicked, this, [this] {
        const HashSet &h = m_ctx->result.acquisitionHashes;
        QString t = QStringLiteral("MD5     %1\nSHA-1   %2\n").arg(h.md5, h.sha1);
        if (!h.sha256.isEmpty())
            t += QStringLiteral("SHA-256 %1\n").arg(h.sha256);
        QApplication::clipboard()->setText(t);
    });
    connect(again, &QPushButton::clicked, this, &FinishPage::newAcquisition);
}

void FinishPage::enterPage()
{
    const AcquisitionResult &r = m_ctx->result;
    const bool col = isCollectionMode(m_ctx->settings.mode);
    m_mapBox->setVisible(!col);
    m_hashBox->setTitle(col ? tr("Container hashes") : tr("Hashes"));
    QString level, html;
    if (col && r.success && (!r.verifyPerformed || r.verifyPassed)) {
        level = (r.filesFailed || !r.verifyPerformed) ? QStringLiteral("warn") : QStringLiteral("good");
        html = r.verifyPerformed ? tr("<b>Collection complete and verified.</b> Every file matches its manifest hash.")
                                 : tr("<b>Collection complete.</b> The container was not verified.");
        html += tr("<br>%1 files (%2) in %3").arg(r.filesCollected).arg(formatBytes(r.bytesAcquired))
                    .arg(formatDuration(r.started.secsTo(r.finished)));
        if (r.filesRaw)
            html += tr(" · %1 read via raw NTFS").arg(r.filesRaw);
        if (r.filesFailed)
            html += tr("<br><b>%1 file(s) could not be collected</b> - listed below, in the manifest and in the report.").arg(r.filesFailed);
    } else if (r.cancelled) {
        level = QStringLiteral("bad");
        html = tr("<b>Acquisition cancelled.</b> The image is incomplete and must not be used as evidence.");
    } else if (!r.success) {
        level = QStringLiteral("bad");
        html = tr("<b>Acquisition failed.</b><br>%1").arg(r.errorMessage.toHtmlEscaped());
    } else if (r.verifyPerformed && !r.verifyPassed) {
        level = QStringLiteral("bad");
        html = tr("<b>Verification failed.</b><br>%1").arg(r.verifyMessage.toHtmlEscaped());
    } else if (r.verifyPerformed) {
        // Verified, but unreadable sectors still deserve attention -> amber.
        level = r.readErrors.isEmpty() ? QStringLiteral("good") : QStringLiteral("warn");
        html = tr("<b>Acquisition complete and verified.</b> All hashes match.");
    } else {
        level = QStringLiteral("warn");
        html = tr("<b>Acquisition complete.</b> The image was not verified.");
    }
    if (r.success && !col) {
        const qint64 secs = r.started.secsTo(r.finished);
        html += tr("<br>%1 in %2").arg(formatBytes(r.bytesAcquired), formatDuration(secs));
        if (!r.readErrors.isEmpty())
            html += tr("<br><b>%1 unreadable sector(s)</b> were zero-filled and recorded in the image and report.").arg(r.badSectorCount());
    }
    m_banner->setProperty("level", level);
    m_banner->setText(html);
    m_banner->style()->unpolish(m_banner);
    m_banner->style()->polish(m_banner);

    struct Row { QString alg, acq, ver; };
    QVector<Row> rows = {{QStringLiteral("MD5"), r.acquisitionHashes.md5, r.verifyHashes.md5},
                         {QStringLiteral("SHA-1"), r.acquisitionHashes.sha1, r.verifyHashes.sha1}};
    if (!r.acquisitionHashes.sha256.isEmpty())
        rows.push_back({QStringLiteral("SHA-256"), r.acquisitionHashes.sha256, r.verifyHashes.sha256});
    m_hashes->setRowCount(r.success ? rows.size() : 0);
    for (int i = 0; r.success && i < rows.size(); ++i) {
        const Row &row = rows[i];
        QString res = tr("not verified");
        QColor color = themeColor(QStringLiteral("secondary"));
        if (r.verifyPerformed) {
            const bool match = row.acq == row.ver;
            res = match ? tr("✓ MATCH") : tr("✗ MISMATCH  (image: %1)").arg(row.ver.isEmpty() ? tr("unreadable") : row.ver);
            color = match ? themeColor(QStringLiteral("success")) : themeColor(QStringLiteral("danger"));
        }
        const QStringList cells = {row.alg, row.acq, res};
        for (int c = 0; c < 3; ++c) {
            auto *it = new QTableWidgetItem(cells[c]);
            if (c == 2) {
                it->setForeground(color);
                it->setToolTip(tr("Hash of the data read back from the image: %1").arg(row.ver));
            }
            m_hashes->setItem(i, c, it);
        }
    }

    QStringList files;
    for (const auto &f : r.outputFiles)
        files << QStringLiteral("%1   (%2)").arg(f.path, formatBytes(f.sizeBytes));
    for (const QString &p : {r.sidecarPath, r.reportPdfPath, r.reportHtmlPath, r.mapfilePath, r.sectorMapImagePath, r.logPath})
        if (!p.isEmpty() && QFileInfo::exists(p))
            files << p;
    if (!r.warnings.isEmpty())
        files << QString() << tr("Warnings:") << r.warnings;
    m_files->setPlainText(files.join(QLatin1Char('\n')));
    if (!r.failedItems.isEmpty()) {           // files that were not collected: in red, after the outputs
        const QColor red = themeColor(QStringLiteral("danger"));
        m_files->appendPlainText(QString());
        appendColoured(m_files, tr("Not collected (%1):").arg(r.failedItems.size()), red, true);
        for (const QString &item : r.failedItems.mid(0, 100))
            appendColoured(m_files, item, red);
        if (r.failedItems.size() > 100)
            appendColoured(m_files, tr("... %1 more in the manifest").arg(r.failedItems.size() - 100), red);
        m_files->moveCursor(QTextCursor::Start);
    }
    m_map->setMap(m_ctx->map);
    m_map->setLive(false);
    m_openPdf->setEnabled(QFileInfo::exists(r.reportPdfPath));
    m_openHtml->setEnabled(QFileInfo::exists(r.reportHtmlPath));
}

} // namespace dfir
