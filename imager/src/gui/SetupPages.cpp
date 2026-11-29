// Source, Destination, Case and Review pages.
#include "Pages.h"

#include "core/AcquisitionEngine.h"
#include "core/DeviceEnumerator.h"
#include "core/ImageWriter.h"

#include <QCheckBox>
#include <QColor>
#include <QComboBox>
#include <QDateTime>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSettings>
#include <QSpinBox>
#include <QStyle>
#include <QTableWidget>
#include <QTextBrowser>
#include <QVBoxLayout>

namespace dfir {

namespace {

QLabel *makeBanner(const QString &cls)
{
    auto *l = new QLabel;
    l->setObjectName(QStringLiteral("banner"));
    l->setProperty("level", cls);
    l->setWordWrap(true);
    l->setTextFormat(Qt::RichText);
    return l;
}

void setBanner(QLabel *l, const QString &level, const QString &html)
{
    l->setProperty("level", level);
    l->setText(html);
    l->setVisible(!html.isEmpty());
    l->style()->unpolish(l);
    l->style()->polish(l);
}

QString required(const QString &label) { return label + QStringLiteral(" <span style='color:#f85149'>*</span>"); }

QLabel *formLabel(const QString &html)
{
    auto *l = new QLabel(html);
    l->setTextFormat(Qt::RichText);
    return l;
}

QString esc(const QString &s) { return s.isEmpty() ? QStringLiteral("&mdash;") : s.toHtmlEscaped(); }

} // namespace

// ===========================================================================
//  SourcePage
// ===========================================================================
SourcePage::SourcePage(WizardContext *ctx, QWidget *parent) : WizardPage(ctx, parent)
{
    auto *lay = new QVBoxLayout(this);
    lay->setSpacing(12);

    m_privBanner = makeBanner(QStringLiteral("warn"));
    lay->addWidget(m_privBanner);

    auto *bar = new QHBoxLayout;
    auto *refresh = new QPushButton(tr("Refresh"));
    refresh->setObjectName(QStringLiteral("secondary"));
    auto *addFile = new QPushButton(tr("Use image file..."));
    addFile->setObjectName(QStringLiteral("secondary"));
    addFile->setToolTip(tr("Re-acquire an existing raw image or device file into E01"));
    bar->addWidget(refresh);
    bar->addWidget(addFile);
    bar->addStretch();
    lay->addLayout(bar);

    m_table = new QTableWidget(0, 8);
    m_table->setHorizontalHeaderLabels({tr("Disk"), tr("Model"), tr("Serial number"), tr("Size"), tr("Bus"),
                                        tr("Sector"), tr("Volumes"), tr("Flags")});
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setSelectionMode(QAbstractItemView::SingleSelection);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->verticalHeader()->setVisible(false);
    m_table->setAlternatingRowColors(true);
    m_table->setShowGrid(false);
    m_table->horizontalHeader()->setStretchLastSection(true);
    m_table->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    m_table->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    lay->addWidget(m_table, 1);

    auto *box = new QGroupBox(tr("Selected source"));
    auto *bl = new QVBoxLayout(box);
    m_details = new QLabel(tr("No disk selected."));
    m_details->setTextFormat(Qt::RichText);
    m_details->setWordWrap(true);
    m_details->setTextInteractionFlags(Qt::TextSelectableByMouse);
    bl->addWidget(m_details);
    lay->addWidget(box);

    connect(refresh, &QPushButton::clicked, this, &SourcePage::refresh);
    connect(addFile, &QPushButton::clicked, this, &SourcePage::addImageFile);
    connect(m_table, &QTableWidget::itemSelectionChanged, this, &SourcePage::updateDetails);
}

void SourcePage::enterPage()
{
    if (m_ctx->disks.isEmpty())
        refresh();
    if (!DeviceEnumerator::isElevated()) {
#ifdef Q_OS_WIN
        setBanner(m_privBanner, QStringLiteral("warn"),
                  tr("<b>Not running as Administrator.</b> Disks are listed, but reading a physical disk requires "
                     "elevation. Restart the Imager with <i>Run as administrator</i>."));
#else
        setBanner(m_privBanner, QStringLiteral("warn"),
                  tr("<b>Not running as root.</b> Disks are listed, but reading a block device requires root "
                     "(e.g. <i>sudo dfir-imager</i> or pkexec)."));
#endif
    } else {
        setBanner(m_privBanner, QStringLiteral("info"),
                  tr("Use a hardware write-blocker whenever possible. The Imager only opens the source read-only, "
                     "but the operating system may still write to mounted volumes."));
    }
}

void SourcePage::refresh()
{
    m_ctx->disks = DeviceEnumerator::enumerate();
    populate();
}

void SourcePage::populate()
{
    const QString selectedPath = m_ctx->settings.source.path;
    m_rows = m_ctx->disks + m_files;
    m_table->setRowCount(m_rows.size());
    int selectRow = -1;
    for (int i = 0; i < m_rows.size(); ++i) {
        const DeviceInfo &d = m_rows[i];
        QStringList flags;
        if (d.isSystemDisk) flags << tr("SYSTEM DISK");
        if (d.removable) flags << tr("Removable");
        if (d.kernelReadOnly) flags << tr("Read-only");
        if (d.isImageFile) flags << tr("File");
        const QString model = d.vendorModel();
        const QStringList cells = {d.displayName, model, d.serial, formatBytes(d.sizeBytes), d.busType,
                                   QStringLiteral("%1 / %2").arg(d.logicalSectorSize).arg(d.physicalSectorSize),
                                   d.volumes.join(QStringLiteral(", ")), flags.join(QStringLiteral(", "))};
        for (int c = 0; c < cells.size(); ++c) {
            auto *item = new QTableWidgetItem(cells[c]);
            if (d.isSystemDisk)
                item->setForeground(QColor(0xf8, 0x51, 0x49));
            if (c == 3)
                item->setToolTip(QStringLiteral("%1 bytes").arg(d.sizeBytes));
            m_table->setItem(i, c, item);
        }
        if (d.path == selectedPath)
            selectRow = i;
    }
    if (selectRow >= 0)
        m_table->selectRow(selectRow);
    updateDetails();
}

void SourcePage::addImageFile()
{
    const QString f = QFileDialog::getOpenFileName(this, tr("Select raw image or device file"), QString(),
                                                   tr("Raw images (*.dd *.raw *.img *.bin *.001);;All files (*)"));
    if (f.isEmpty())
        return;
    m_files.push_back(DeviceEnumerator::describeImageFile(f));
    m_ctx->settings.source = m_files.last();
    populate();
}

void SourcePage::updateDetails()
{
    const auto rows = m_table->selectionModel()->selectedRows();
    if (rows.isEmpty()) {
        m_details->setText(tr("No disk selected."));
        return;
    }
    const DeviceInfo &d = m_rows[rows.first().row()];
    QString html = QStringLiteral("<table cellspacing='3'>"
                                  "<tr><td style='color:#8b9bb0'>Device</td><td><b>%1</b></td></tr>"
                                  "<tr><td style='color:#8b9bb0'>Model</td><td>%2 %3</td></tr>"
                                  "<tr><td style='color:#8b9bb0'>Serial</td><td>%4</td></tr>"
                                  "<tr><td style='color:#8b9bb0'>Firmware</td><td>%5</td></tr>"
                                  "<tr><td style='color:#8b9bb0'>Size</td><td>%6 (%7 bytes)</td></tr>"
                                  "<tr><td style='color:#8b9bb0'>Volumes</td><td>%8</td></tr></table>")
                       .arg(esc(d.path), esc(d.vendor), d.model.toHtmlEscaped(), esc(d.serial), esc(d.firmware),
                            formatBytes(d.sizeBytes))
                       .arg(d.sizeBytes)
                       .arg(esc(d.volumes.join(QStringLiteral(", "))));
    if (d.isSystemDisk)
        html += tr("<p style='color:#f85149'><b>This disk holds the running operating system.</b> A live image of it "
                   "will be inconsistent. Boot from forensic media or remove the disk to image it properly.</p>");
    m_details->setText(html);
}

bool SourcePage::commitPage()
{
    const auto rows = m_table->selectionModel()->selectedRows();
    if (rows.isEmpty()) {
        QMessageBox::information(this, tr("Select source"), tr("Select the disk you want to acquire."));
        return false;
    }
    const DeviceInfo &d = m_rows[rows.first().row()];
    if (d.isSystemDisk
        && QMessageBox::warning(this, tr("System disk"),
                                tr("%1 is the disk the operating system is running from.\n\nA live image will not be "
                                   "consistent. Continue anyway?").arg(d.displayName),
                                QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes)
        return false;
    if (!d.isImageFile && !DeviceEnumerator::isElevated()
        && QMessageBox::warning(this, tr("Insufficient privileges"),
                                tr("Reading a physical disk needs administrator/root rights and will fail in this "
                                   "session. Continue anyway?"),
                                QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes)
        return false;
    m_ctx->settings.source = d;
    return true;
}

// ===========================================================================
//  DestinationPage
// ===========================================================================
DestinationPage::DestinationPage(WizardContext *ctx, QWidget *parent) : WizardPage(ctx, parent)
{
    auto *lay = new QVBoxLayout(this);
    lay->setSpacing(12);

    auto *where = new QGroupBox(tr("Destination"));
    auto *wf = new QFormLayout(where);
    wf->setLabelAlignment(Qt::AlignRight);
    auto *dirRow = new QHBoxLayout;
    m_dir = new QLineEdit;
    m_dir->setPlaceholderText(tr("Folder on the evidence storage drive"));
    auto *browse = new QPushButton(tr("Browse..."));
    browse->setObjectName(QStringLiteral("secondary"));
    dirRow->addWidget(m_dir, 1);
    dirRow->addWidget(browse);
    wf->addRow(formLabel(required(tr("Folder"))), dirRow);
    m_base = new QLineEdit;
    m_base->setPlaceholderText(tr("File name without extension"));
    wf->addRow(formLabel(required(tr("Image name"))), m_base);
    lay->addWidget(where);

    auto *fmt = new QGroupBox(tr("Format"));
    auto *ff = new QFormLayout(fmt);
    ff->setLabelAlignment(Qt::AlignRight);
    m_format = new QComboBox;
    const ImageFormat formats[] = {ImageFormat::EwfEncase6, ImageFormat::EwfEncase7, ImageFormat::EwfV2Encase7,
                                   ImageFormat::RawSingle, ImageFormat::RawSplit};
    for (ImageFormat f : formats)
        m_format->addItem(imageFormatName(f), int(f));
    // Ex01: libewf 20240506 writes Ex01 files whose data reads back with a
    // different hash (found by our verification and by ewfverify). Disabled
    // until a libewf release passes the engine test (tests/engine_test.cpp).
    m_format->setItemData(2, 0, Qt::UserRole - 1);  // disable item
    m_format->setItemText(2, imageFormatName(ImageFormat::EwfV2Encase7) + tr("  - unavailable in this libewf"));
    m_format->setItemData(2, tr("libewf's experimental Ex01 writer failed verification; use E01."), Qt::ToolTipRole);
    if (!ewfAvailable()) {
        for (int i = 0; i < 3; ++i)
            m_format->setItemData(i, 0, Qt::UserRole - 1);  // disable item
        m_format->setCurrentIndex(3);
    }
    ff->addRow(tr("Image format"), m_format);
    m_compression = new QComboBox;
    m_compression->addItem(tr("Fast (recommended)"), int(Compression::Fast));
    m_compression->addItem(tr("Best (smallest, slower)"), int(Compression::Best));
    m_compression->addItem(tr("None (fastest, largest)"), int(Compression::None));
    ff->addRow(tr("Compression"), m_compression);
    m_segment = new QSpinBox;
    m_segment->setRange(64, 1024 * 1024);
    m_segment->setSingleStep(512);
    m_segment->setValue(2048);
    m_segment->setSuffix(tr(" MiB"));
    ff->addRow(tr("Segment size"), m_segment);
    lay->addWidget(fmt);

    auto *integ = new QGroupBox(tr("Integrity"));
    auto *iv = new QVBoxLayout(integ);
    auto *hashRow = new QHBoxLayout;
    auto *md5 = new QCheckBox(QStringLiteral("MD5"));
    auto *sha1 = new QCheckBox(QStringLiteral("SHA-1"));
    md5->setChecked(true);
    sha1->setChecked(true);
    md5->setEnabled(false);
    sha1->setEnabled(false);
    m_sha256 = new QCheckBox(QStringLiteral("SHA-256"));
    m_sha256->setChecked(true);
    hashRow->addWidget(new QLabel(tr("Hashes:")));
    hashRow->addWidget(md5);
    hashRow->addWidget(sha1);
    hashRow->addWidget(m_sha256);
    hashRow->addStretch();
    iv->addLayout(hashRow);
    m_verify = new QCheckBox(tr("Verify image after acquisition (re-read and compare hashes)"));
    m_verify->setChecked(true);
    iv->addWidget(m_verify);
    auto *retryRow = new QHBoxLayout;
    m_retries = new QSpinBox;
    m_retries->setRange(0, 20);
    m_retries->setValue(2);
    retryRow->addWidget(new QLabel(tr("Retries per unreadable sector:")));
    retryRow->addWidget(m_retries);
    retryRow->addStretch();
    iv->addLayout(retryRow);
    m_kernelRo = new QCheckBox(tr("Set kernel read-only flag on the source block device (BLKROSET)"));
    m_kernelRo->setChecked(true);
#ifdef Q_OS_WIN
    m_kernelRo->setVisible(false);
#endif
    iv->addWidget(m_kernelRo);
    lay->addWidget(integ);

    m_info = makeBanner(QStringLiteral("info"));
    lay->addWidget(m_info);
    lay->addStretch();

    QSettings st;
    m_dir->setText(st.value(QStringLiteral("destination/lastDir")).toString());

    connect(browse, &QPushButton::clicked, this, &DestinationPage::browse);
    connect(m_dir, &QLineEdit::editingFinished, this, &DestinationPage::updateInfo);
    connect(m_base, &QLineEdit::textChanged, this, &DestinationPage::updateInfo);
    connect(m_format, qOverload<int>(&QComboBox::currentIndexChanged), this, &DestinationPage::formatChanged);
    formatChanged();
}

ImageFormat DestinationPage::currentFormat() const { return ImageFormat(m_format->currentData().toInt()); }

void DestinationPage::enterPage()
{
    if (m_base->text().isEmpty())
        m_base->setText(QStringLiteral("Evidence_%1").arg(QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd_HHmm"))));
    updateInfo();
}

void DestinationPage::browse()
{
    const QString d = QFileDialog::getExistingDirectory(this, tr("Select destination folder"), m_dir->text());
    if (!d.isEmpty()) {
        m_dir->setText(QDir::toNativeSeparators(d));
        updateInfo();
    }
}

void DestinationPage::formatChanged()
{
    const ImageFormat f = currentFormat();
    m_compression->setEnabled(isEwfFormat(f));
    m_segment->setEnabled(f != ImageFormat::RawSingle);
    updateInfo();
}

void DestinationPage::updateInfo()
{
    const QString dir = m_dir->text().trimmed();
    if (dir.isEmpty()) {
        m_ctx->destinationDisk.reset();
        setBanner(m_info, QStringLiteral("info"), tr("Choose the folder on the drive that will hold the <b>primary copy</b> of the evidence."));
        return;
    }
    // Resolve the deepest existing parent so a not-yet-created folder still works.
    QString probe = dir;
    while (!probe.isEmpty() && !QFileInfo::exists(probe))
        probe = QFileInfo(probe).path() == probe ? QString() : QFileInfo(probe).path();

    if (m_ctx->disks.isEmpty())
        m_ctx->disks = DeviceEnumerator::enumerate();
    m_ctx->destinationDisk = probe.isEmpty() ? std::nullopt : DeviceEnumerator::diskForPath(probe, m_ctx->disks);
    const quint64 free = probe.isEmpty() ? 0 : DeviceEnumerator::freeSpace(probe);
    const quint64 need = m_ctx->settings.source.sizeBytes;

    QString html;
    QString level = QStringLiteral("info");
    if (m_ctx->destinationDisk) {
        const DeviceInfo &d = *m_ctx->destinationDisk;
        html += tr("Destination drive: <b>%1</b> &nbsp; S/N <b>%2</b>").arg(esc(d.model), esc(d.serial));
        html += tr("<br>This serial will be recorded as the <b>primary copy HDD</b>.");
        if (!m_ctx->settings.source.isImageFile && d.path == m_ctx->settings.source.path) {
            html += tr("<br><b>The destination is on the source disk. Choose another drive.</b>");
            level = QStringLiteral("bad");
        }
    } else {
        html += tr("Destination drive could not be identified (network share or virtual volume). Enter the primary copy HDD serial manually on the next page.");
    }
    if (free) {
        html += tr("<br>Free space: <b>%1</b> &nbsp; Source size: <b>%2</b>").arg(formatBytes(free), formatBytes(need));
        if (free < need && level != QLatin1String("bad")) {
            html += isEwfFormat(currentFormat())
                        ? tr("<br>Free space is below the source size. A compressed E01 may still fit, but it is not guaranteed.")
                        : tr("<br><b>Not enough free space for a raw image.</b>");
            level = isEwfFormat(currentFormat()) ? QStringLiteral("warn") : QStringLiteral("bad");
        }
    }
    setBanner(m_info, level, html);
}

bool DestinationPage::commitPage()
{
    updateInfo();
    const QString dir = QDir::toNativeSeparators(QDir::cleanPath(m_dir->text().trimmed()));
    const QString base = sanitizeFileName(m_base->text());
    if (dir.isEmpty() || base.isEmpty()) {
        QMessageBox::information(this, title(), tr("Choose a destination folder and an image name."));
        return false;
    }
    if (base != m_base->text().trimmed())
        m_base->setText(base);
    if (m_ctx->destinationDisk && !m_ctx->settings.source.isImageFile
        && m_ctx->destinationDisk->path == m_ctx->settings.source.path) {
        QMessageBox::critical(this, title(), tr("The destination folder is on the source disk. Writing there would alter the evidence."));
        return false;
    }
    if (!QDir().mkpath(dir)) {
        QMessageBox::critical(this, title(), tr("Cannot create folder %1.").arg(dir));
        return false;
    }
    const quint64 free = DeviceEnumerator::freeSpace(dir);
    const quint64 need = m_ctx->settings.source.sizeBytes;
    if (free && free < need) {
        if (!isEwfFormat(currentFormat())) {
            QMessageBox::critical(this, title(), tr("Not enough free space for a raw image (%1 free, %2 needed).").arg(formatBytes(free), formatBytes(need)));
            return false;
        }
        if (QMessageBox::warning(this, title(), tr("Only %1 free for a %2 source. Continue and rely on compression?").arg(formatBytes(free), formatBytes(need)),
                                 QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes)
            return false;
    }

    AcquisitionSettings &s = m_ctx->settings;
    s.destinationDir = dir;
    s.baseName = base;
    s.format = currentFormat();
    s.compression = Compression(m_compression->currentData().toInt());
    s.segmentSizeBytes = quint64(m_segment->value()) * 1024ull * 1024ull;
    s.sha256 = m_sha256->isChecked();
    s.verify = m_verify->isChecked();
    s.readRetries = m_retries->value();
#ifdef Q_OS_WIN
    s.setKernelReadOnly = false;
#else
    s.setKernelReadOnly = m_kernelRo->isChecked() && !s.source.isImageFile;
#endif

    const QStringList existing = existingOutputFiles(s);
    if (!existing.isEmpty()) {
        QMessageBox::critical(this, title(), tr("These files already exist and will not be overwritten:\n\n%1\n\nChoose another image name.")
                                                 .arg(existing.join(QLatin1Char('\n'))));
        return false;
    }
    QSettings().setValue(QStringLiteral("destination/lastDir"), dir);
    return true;
}

// ===========================================================================
//  CasePage
// ===========================================================================
CasePage::CasePage(WizardContext *ctx, QWidget *parent) : WizardPage(ctx, parent)
{
    auto *lay = new QVBoxLayout(this);
    lay->setSpacing(12);

    auto *box = new QGroupBox(tr("Case"));
    auto *f = new QFormLayout(box);
    f->setLabelAlignment(Qt::AlignRight);
    m_case = new QLineEdit;
    m_evidence = new QLineEdit;
    m_examiner = new QLineEdit;
    m_entity = new QLineEdit;
    m_description = new QLineEdit;
    m_case->setPlaceholderText(tr("e.g. 2026-CYB-0142"));
    m_evidence->setPlaceholderText(tr("e.g. EV-001 / HDD-01"));
    m_entity->setPlaceholderText(tr("Person or organisation the evidence belongs to / was seized from"));
    m_description->setPlaceholderText(tr("e.g. Laptop internal SSD, seized at ..."));
    f->addRow(formLabel(required(tr("Case number"))), m_case);
    f->addRow(formLabel(required(tr("Evidence number"))), m_evidence);
    f->addRow(formLabel(required(tr("Investigator name"))), m_examiner);
    f->addRow(formLabel(tr("Entity / person")), m_entity);
    f->addRow(formLabel(tr("Description")), m_description);
    lay->addWidget(box);

    auto *store = new QGroupBox(tr("Primary copy storage"));
    auto *sf = new QFormLayout(store);
    sf->setLabelAlignment(Qt::AlignRight);
    m_primarySerial = new QLineEdit;
    m_primarySerial->setPlaceholderText(tr("Serial number of the HDD that stores the primary copy"));
    m_primaryModel = new QLineEdit;
    m_primaryHint = new QLabel;
    m_primaryHint->setObjectName(QStringLiteral("hint"));
    m_primaryHint->setWordWrap(true);
    sf->addRow(formLabel(required(tr("HDD serial number"))), m_primarySerial);
    sf->addRow(formLabel(tr("HDD model")), m_primaryModel);
    sf->addRow(QString(), m_primaryHint);
    lay->addWidget(store);

    auto *nbox = new QGroupBox(tr("Case notes"));
    auto *nl = new QVBoxLayout(nbox);
    m_notes = new QPlainTextEdit;
    m_notes->setPlaceholderText(tr("Seizure circumstances, condition of the media, write-blocker used, ..."));
    nl->addWidget(m_notes);
    lay->addWidget(nbox, 1);

    m_examiner->setText(QSettings().value(QStringLiteral("case/investigator")).toString());
}

void CasePage::enterPage()
{
    // Pre-fill the primary copy HDD from the destination drive, unless the
    // investigator has typed something else.
    const auto &dd = m_ctx->destinationDisk;
    const QString serial = dd ? dd->serial : QString();
    const QString model = dd ? dd->model : QString();
    if (m_primarySerial->text().isEmpty() || m_primarySerial->text() == m_lastAutoSerial)
        m_primarySerial->setText(serial);
    if (m_primaryModel->text().isEmpty() || m_primaryModel->text() == m_lastAutoModel)
        m_primaryModel->setText(model);
    m_lastAutoSerial = serial;
    m_lastAutoModel = model;
    m_primaryHint->setText(dd ? tr("Detected from the destination drive %1. Edit if the primary copy is stored elsewhere.").arg(dd->displayName)
                              : tr("Destination drive could not be identified - enter the serial from the drive label."));
}

bool CasePage::commitPage()
{
    QStringList missing;
    if (m_case->text().trimmed().isEmpty()) missing << tr("Case number");
    if (m_evidence->text().trimmed().isEmpty()) missing << tr("Evidence number");
    if (m_examiner->text().trimmed().isEmpty()) missing << tr("Investigator name");
    if (m_primarySerial->text().trimmed().isEmpty()) missing << tr("Primary copy HDD serial number");
    if (!missing.isEmpty()) {
        QMessageBox::information(this, title(), tr("Please fill in:\n\n- %1").arg(missing.join(QStringLiteral("\n- "))));
        return false;
    }
    CaseInfo &c = m_ctx->settings.caseInfo;
    c.caseNumber = m_case->text().trimmed();
    c.evidenceNumber = m_evidence->text().trimmed();
    c.examiner = m_examiner->text().trimmed();
    c.entity = m_entity->text().trimmed();
    c.description = m_description->text().trimmed();
    c.primaryCopySerial = m_primarySerial->text().trimmed();
    c.primaryCopyModel = m_primaryModel->text().trimmed();
    c.notes = m_notes->toPlainText().trimmed();
    QSettings().setValue(QStringLiteral("case/investigator"), c.examiner);
    return true;
}

// ===========================================================================
//  ReviewPage
// ===========================================================================
ReviewPage::ReviewPage(WizardContext *ctx, QWidget *parent) : WizardPage(ctx, parent)
{
    auto *lay = new QVBoxLayout(this);
    m_summary = new QTextBrowser;
    m_summary->setObjectName(QStringLiteral("review"));
    lay->addWidget(m_summary, 1);
    m_confirm = new QCheckBox(tr("I have checked these details and the source is protected against writes (write-blocker or read-only)."));
    lay->addWidget(m_confirm);
}

void ReviewPage::enterPage()
{
    const AcquisitionSettings &s = m_ctx->settings;
    const CaseInfo &c = s.caseInfo;
    auto row = [](const QString &k, const QString &v) {
        return QStringLiteral("<tr><td style='color:#8b9bb0;padding:3px 16px 3px 0'>%1</td><td>%2</td></tr>").arg(k, esc(v));
    };
    auto head = [](const QString &t) {
        return QStringLiteral("<tr><td colspan='2' style='padding-top:14px;color:#58a6ff;font-weight:600'>%1</td></tr>").arg(t);
    };
    QString h = QStringLiteral("<table cellspacing='0'>");
    h += head(tr("SOURCE"));
    h += row(tr("Device"), s.source.path);
    h += row(tr("Model"), s.source.vendorModel());
    h += row(tr("Serial"), s.source.serial);
    h += row(tr("Size"), QStringLiteral("%1 (%2 bytes)").arg(formatBytes(s.source.sizeBytes)).arg(s.source.sizeBytes));
    h += head(tr("DESTINATION"));
    h += row(tr("Image"), QDir::toNativeSeparators(QDir(s.destinationDir).filePath(s.baseName)) + QLatin1Char('.') + imageFormatExtension(s.format));
    h += row(tr("Format"), imageFormatName(s.format));
    if (isEwfFormat(s.format))
        h += row(tr("Compression"), compressionName(s.compression));
    if (s.format != ImageFormat::RawSingle)
        h += row(tr("Segment size"), formatMiB(s.segmentSizeBytes));
    h += row(tr("Hashes"), s.sha256 ? QStringLiteral("MD5, SHA-1, SHA-256") : QStringLiteral("MD5, SHA-1"));
    h += row(tr("Verify"), s.verify ? tr("Yes") : tr("No"));
    h += head(tr("CASE"));
    h += row(tr("Case number"), c.caseNumber);
    h += row(tr("Evidence number"), c.evidenceNumber);
    h += row(tr("Investigator"), c.examiner);
    h += row(tr("Entity / person"), c.entity);
    h += row(tr("Description"), c.description);
    h += row(tr("Primary copy HDD"), QStringLiteral("%1  %2").arg(c.primaryCopySerial, c.primaryCopyModel).trimmed());
    h += row(tr("Notes"), c.notes);
    h += QStringLiteral("</table>");
    m_summary->setHtml(h);
    m_confirm->setChecked(false);
}

bool ReviewPage::commitPage()
{
    if (!m_confirm->isChecked()) {
        QMessageBox::information(this, title(), tr("Confirm that you have checked the details before starting."));
        return false;
    }
    return true;
}

} // namespace dfir
