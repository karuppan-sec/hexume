// Start screen (mode choice) and the source pages of the two collection modes.
#include "Pages.h"
#include "Theme.h"

#include "core/ArtifactTargets.h"
#include "core/CollectionEngine.h"
#include "core/DeviceEnumerator.h"
#include "core/NtfsRawReader.h"
#include "Version.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDir>
#include <QFileDialog>
#include <QFontDatabase>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QSettings>
#include <QStorageInfo>
#include <QStyle>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <QtConcurrent/QtConcurrentRun>

namespace dfir {

namespace {

QString iconFont()
{
    const QStringList fams = QFontDatabase::families();
    for (const char *f : {"Segoe Fluent Icons", "Segoe MDL2 Assets"})
        if (fams.contains(QLatin1String(f)))
            return QLatin1String(f);
    return {};
}

QPushButton *modeCard(const QString &glyph, const QString &fallback, const QString &title, const QString &text,
                      const QString &output)
{
    auto *card = new QPushButton;
    card->setObjectName(QStringLiteral("modeCard"));
    card->setCursor(Qt::PointingHandCursor);
    card->setMinimumSize(260, 230);
    card->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    auto *lay = new QVBoxLayout(card);
    lay->setContentsMargins(22, 22, 22, 20);
    lay->setSpacing(8);
    auto *icon = new QLabel;
    icon->setObjectName(QStringLiteral("modeIcon"));
    const QString fam = iconFont();
    if (!fam.isEmpty()) {
        // A widget stylesheet: the application's "* { font-family }" rule would override setFont().
        icon->setStyleSheet(QStringLiteral("font-family: '%1'; font-size: 30px;").arg(fam));
        icon->setText(glyph);
    } else {
        icon->setText(fallback);
    }
    auto *t = new QLabel(title);
    t->setObjectName(QStringLiteral("modeTitle"));
    auto *d = new QLabel(text);
    d->setObjectName(QStringLiteral("modeText"));
    d->setWordWrap(true);
    auto *o = new QLabel(output);
    o->setObjectName(QStringLiteral("hint"));
    o->setWordWrap(true);
    for (QLabel *l : {icon, t, d, o})
        l->setAttribute(Qt::WA_TransparentForMouseEvents);   // clicks reach the card
    lay->addWidget(icon);
    lay->addSpacing(4);
    lay->addWidget(t);
    lay->addWidget(d, 1);
    lay->addWidget(o);
    return card;
}

void polishBanner(QLabel *l, const QString &level, const QString &html)
{
    l->setProperty("level", level);
    l->setText(html);
    l->setVisible(!html.isEmpty());
    l->style()->unpolish(l);
    l->style()->polish(l);
}

QStringList rootsOf(const AcquisitionSettings &s)
{
    QStringList roots;
    auto addRoot = [&](const QString &path) {
        const QString r = QStorageInfo(path).rootPath();
        if (!r.isEmpty() && !roots.contains(r, Qt::CaseInsensitive))
            roots << r;
    };
    if (s.mode == AcquisitionMode::Logical)
        for (const QString &i : s.logicalItems)
            addRoot(i);
    else if (!s.artifactRoot.isEmpty())
        addRoot(s.artifactRoot);
    return roots;
}

} // namespace

// ===========================================================================
//  StartPage
// ===========================================================================
StartPage::StartPage(WizardContext *ctx, QWidget *parent) : WizardPage(ctx, parent)
{
    auto *outer = new QVBoxLayout(this);
    outer->setContentsMargins(40, 0, 40, 0);
    outer->addStretch(2);
    auto *title = new QLabel(QStringLiteral(DFIR_APP_NAME));
    title->setObjectName(QStringLiteral("heroTitle"));
    auto *sub = new QLabel(tr("What do you want to acquire?"));
    sub->setObjectName(QStringLiteral("pageSubtitle"));
    outer->addWidget(title, 0, Qt::AlignHCenter);
    outer->addWidget(sub, 0, Qt::AlignHCenter);
    outer->addSpacing(30);

    auto *row = new QHBoxLayout;
    row->setSpacing(18);
    auto *disk = modeCard(QStringLiteral(""), QStringLiteral("◼"), tr("Full disk image"),
                          tr("Sector-by-sector copy of a whole disk, including deleted data and unallocated space."),
                          tr("E01 or raw · hashes · verification · sector map"));
    auto *logical = modeCard(QStringLiteral(""), QStringLiteral("▤"), tr("Targeted logical image"),
                             tr("Only the files and folders you choose, with their original paths and timestamps."),
                             tr("ZIP container · per-file MD5 / SHA-1 / SHA-256 manifest"));
    auto *artifacts = modeCard(QStringLiteral(""), QStringLiteral("◆"), tr("Windows artifacts"),
                               tr("Registry, event logs, $MFT, Prefetch, Amcache, SRUM, LNK, browsers ... ready for the Processor."),
                               tr("ZIP container · locked files read via raw NTFS"));
    row->addWidget(disk);
    row->addWidget(logical);
    row->addWidget(artifacts);
    outer->addLayout(row);
    outer->addStretch(3);

    connect(disk, &QPushButton::clicked, this, [this] { emit modeChosen(AcquisitionMode::PhysicalDisk); });
    connect(logical, &QPushButton::clicked, this, [this] { emit modeChosen(AcquisitionMode::Logical); });
    connect(artifacts, &QPushButton::clicked, this, [this] { emit modeChosen(AcquisitionMode::Artifacts); });
}

// ===========================================================================
//  CollectionSourceBase
// ===========================================================================
CollectionSourceBase::CollectionSourceBase(WizardContext *ctx, QWidget *parent) : WizardPage(ctx, parent)
{
    m_banner = new QLabel;
    m_banner->setObjectName(QStringLiteral("banner"));
    m_banner->setWordWrap(true);
    m_banner->setTextFormat(Qt::RichText);
    m_summary = new QLabel(tr("Nothing selected yet."));
    m_summary->setObjectName(QStringLiteral("hint"));
    m_raw = new QCheckBox(tr("Read through raw NTFS when possible (reads locked files, never changes access times)"));
    m_raw->setChecked(QSettings().value(QStringLiteral("collection/rawNtfs"), true).toBool());
    m_scanTimer.setSingleShot(true);
    m_scanTimer.setInterval(350);
    connect(&m_scanTimer, &QTimer::timeout, this, &CollectionSourceBase::runScan);
    connect(&m_scan, &QFutureWatcher<QPair<int, quint64>>::finished, this, [this] {
        const auto r = m_scan.result();
        m_ctx->collectionFiles = r.first;
        m_ctx->collectionBytes = r.second;
        m_summary->setText(r.first ? tr("%1 files · %2").arg(QLocale().toString(r.first), formatBytes(r.second))
                                   : tr("No files match the selection."));
    });
    connect(m_raw, &QCheckBox::toggled, this, &CollectionSourceBase::updateBanner);
}

void CollectionSourceBase::updateBanner()
{
    const bool lib = NtfsRawVolume::available();
    const bool admin = DeviceEnumerator::isElevated();
#ifdef Q_OS_WIN
    if (!lib)
        polishBanner(m_banner, QStringLiteral("warn"), tr("This build has no raw NTFS support. Locked files (registry hives, "
                                                          "event logs in use) and $MFT / $J will be skipped."));
    else if (!admin)
        polishBanner(m_banner, QStringLiteral("warn"), tr("<b>Not running as Administrator.</b> Raw NTFS reading needs elevation: "
                                                          "locked files and NTFS metadata ($MFT, $J) will be skipped."));
    else if (!m_raw->isChecked())
        polishBanner(m_banner, QStringLiteral("info"), tr("Raw NTFS reading is off: files are read through Windows. Locked "
                                                          "files will be skipped and access times may change."));
    else
        polishBanner(m_banner, QStringLiteral("info"), tr("Files are read directly from the NTFS volume: locked files can be "
                                                          "collected and access times are not changed."));
    m_raw->setEnabled(lib && admin);
#else
    Q_UNUSED(lib)
    Q_UNUSED(admin)
    m_raw->setVisible(false);
    polishBanner(m_banner, QStringLiteral("info"), tr("Files are read through the file system. Mount evidence volumes read-only."));
#endif
}

void CollectionSourceBase::scheduleScan()
{
    m_summary->setText(tr("Counting files…"));
    m_scanTimer.start();
}

void CollectionSourceBase::runScan()
{
    if (m_scan.isRunning()) {          // try again once the current scan is done
        m_scanTimer.start();
        return;
    }
    const AcquisitionSettings s = draftSettings();
    m_scan.setFuture(QtConcurrent::run([s] {
        const auto items = resolveCollection(s);
        quint64 bytes = 0;
        for (const auto &i : items)
            bytes += i.size;
        return qMakePair(int(items.size()), bytes);
    }));
}

// ===========================================================================
//  LogicalSourcePage
// ===========================================================================
LogicalSourcePage::LogicalSourcePage(WizardContext *ctx, QWidget *parent) : CollectionSourceBase(ctx, parent)
{
    auto *lay = new QVBoxLayout(this);
    lay->setSpacing(12);
    lay->addWidget(m_banner);

    auto *bar = new QHBoxLayout;
    auto *addDir = new QPushButton(tr("Add folder…"));
    addDir->setObjectName(QStringLiteral("secondary"));
    auto *addFiles = new QPushButton(tr("Add files…"));
    addFiles->setObjectName(QStringLiteral("secondary"));
    auto *remove = new QPushButton(tr("Remove"));
    remove->setObjectName(QStringLiteral("secondary"));
    bar->addWidget(addDir);
    bar->addWidget(addFiles);
    bar->addWidget(remove);
    bar->addStretch();
    bar->addWidget(m_summary);
    lay->addLayout(bar);

    m_list = new QTreeWidget;
    m_list->setColumnCount(2);
    m_list->setHeaderLabels({tr("Selected item"), tr("Type")});
    m_list->setRootIsDecorated(false);
    m_list->setSelectionMode(QAbstractItemView::ExtendedSelection);
    m_list->header()->setSectionResizeMode(0, QHeaderView::Stretch);
    m_list->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    lay->addWidget(m_list, 1);
    lay->addWidget(m_raw);

    connect(addDir, &QPushButton::clicked, this, [this] {
        const QString d = QFileDialog::getExistingDirectory(this, tr("Add folder"));
        if (!d.isEmpty())
            addPaths({d});
    });
    connect(addFiles, &QPushButton::clicked, this, [this] {
        const QStringList f = QFileDialog::getOpenFileNames(this, tr("Add files"));
        if (!f.isEmpty())
            addPaths(f);
    });
    connect(remove, &QPushButton::clicked, this, [this] {
        qDeleteAll(m_list->selectedItems());
        scheduleScan();
    });
}

void LogicalSourcePage::addPaths(const QStringList &paths)
{
    for (const QString &p : paths) {
        const QString native = QDir::toNativeSeparators(QFileInfo(p).absoluteFilePath());
        bool dup = false;
        for (int i = 0; i < m_list->topLevelItemCount() && !dup; ++i)
            dup = m_list->topLevelItem(i)->text(0).compare(native, Qt::CaseInsensitive) == 0;
        if (!dup)
            new QTreeWidgetItem(m_list, {native, QFileInfo(p).isDir() ? tr("Folder") : tr("File")});
    }
    scheduleScan();
}

void LogicalSourcePage::enterPage()
{
    updateBanner();
    scheduleScan();
}

AcquisitionSettings LogicalSourcePage::draftSettings() const
{
    AcquisitionSettings s = m_ctx->settings;
    s.mode = AcquisitionMode::Logical;
    s.logicalItems.clear();
    for (int i = 0; i < m_list->topLevelItemCount(); ++i)
        s.logicalItems << QDir::fromNativeSeparators(m_list->topLevelItem(i)->text(0));
    return s;
}

bool LogicalSourcePage::commitPage()
{
    const AcquisitionSettings s = draftSettings();
    if (s.logicalItems.isEmpty()) {
        QMessageBox::information(this, title(), tr("Add at least one file or folder."));
        return false;
    }
    m_ctx->settings.mode = AcquisitionMode::Logical;
    m_ctx->settings.logicalItems = s.logicalItems;
    m_ctx->settings.rawNtfs = m_raw->isChecked() && m_raw->isEnabled();
    m_ctx->collectionRoots = rootsOf(m_ctx->settings);
    QSettings().setValue(QStringLiteral("collection/rawNtfs"), m_raw->isChecked());
    return true;
}

// ===========================================================================
//  ArtifactSourcePage
// ===========================================================================
ArtifactSourcePage::ArtifactSourcePage(WizardContext *ctx, QWidget *parent) : CollectionSourceBase(ctx, parent)
{
    auto *lay = new QVBoxLayout(this);
    lay->setSpacing(12);
    lay->addWidget(m_banner);

    auto *vrow = new QHBoxLayout;
    auto *vl = new QLabel(tr("Windows volume"));
    vl->setObjectName(QStringLiteral("hint"));
    m_volume = new QComboBox;
    m_volume->setMinimumWidth(360);
    auto *browse = new QPushButton(tr("Other folder…"));
    browse->setObjectName(QStringLiteral("secondary"));
    browse->setToolTip(tr("A mounted image or a folder that contains Windows\\, Users\\ ..."));
    vrow->addWidget(vl);
    vrow->addWidget(m_volume, 1);
    vrow->addWidget(browse);
    lay->addLayout(vrow);

    m_targets = new QTreeWidget;
    m_targets->setColumnCount(2);
    m_targets->setHeaderLabels({tr("Artifact"), tr("Contents")});
    m_targets->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_targets->header()->setSectionResizeMode(1, QHeaderView::Stretch);
    QMap<QString, QTreeWidgetItem *> cats;
    for (const ArtifactTarget &t : artifactTargets()) {
        QTreeWidgetItem *cat = cats.value(t.category);
        if (!cat) {
            cat = new QTreeWidgetItem(m_targets, {t.category});
            cat->setFlags(cat->flags() | Qt::ItemIsAutoTristate | Qt::ItemIsUserCheckable);
            QFont f = cat->font(0);
            f.setBold(true);
            cat->setFont(0, f);
            cats.insert(t.category, cat);
        }
        auto *it = new QTreeWidgetItem(cat, {t.title, t.description});
        it->setFlags(it->flags() | Qt::ItemIsUserCheckable);
        it->setCheckState(0, t.defaultOn ? Qt::Checked : Qt::Unchecked);
        it->setData(0, Qt::UserRole, t.key);
    }
    m_targets->expandAll();
    lay->addWidget(m_targets, 1);
    auto *bottom = new QHBoxLayout;
    bottom->addWidget(m_raw, 1);
    bottom->addWidget(m_summary);
    lay->addLayout(bottom);

    connect(browse, &QPushButton::clicked, this, [this] {
        const QString d = QFileDialog::getExistingDirectory(this, tr("Folder that contains the Windows installation"));
        if (d.isEmpty())
            return;
        const QString native = QDir::toNativeSeparators(d);
        m_volume->insertItem(0, native, QDir::fromNativeSeparators(d));
        m_volume->setCurrentIndex(0);
    });
    connect(m_volume, qOverload<int>(&QComboBox::currentIndexChanged), this, [this] { scheduleScan(); });
    connect(m_targets, &QTreeWidget::itemChanged, this, [this] { scheduleScan(); });
    fillVolumes();
}

void ArtifactSourcePage::fillVolumes()
{
    m_volume->blockSignals(true);
    m_volume->clear();
    int pick = -1;
    const QString sysRoot = QDir::fromNativeSeparators(QDir::rootPath());
#ifdef Q_OS_WIN
    const QString sysDrive = qEnvironmentVariable("SystemDrive", QStringLiteral("C:")) + QLatin1Char('/');
#else
    const QString sysDrive = sysRoot;
#endif
    for (const QStorageInfo &v : QStorageInfo::mountedVolumes()) {
        if (!v.isValid() || !v.isReady())
            continue;
        const QString root = QDir::fromNativeSeparators(v.rootPath());
        const bool windows = QDir(root).exists(QStringLiteral("Windows/System32"));
        QString label = QStringLiteral("%1   %2 · %3").arg(QDir::toNativeSeparators(root), QString::fromLatin1(v.fileSystemType()),
                                                        formatBytes(quint64(v.bytesTotal())));
        if (windows)
            label += root.compare(sysDrive, Qt::CaseInsensitive) == 0 ? tr(" · Windows installation (this computer, live)")
                                                                       : tr(" · Windows installation");
        else if (!v.displayName().isEmpty() && v.displayName() != v.rootPath())
            label += QStringLiteral(" · ") + v.displayName();
        m_volume->addItem(label, root);
        if (windows && (pick < 0 || root.compare(sysDrive, Qt::CaseInsensitive) == 0))
            pick = m_volume->count() - 1;
    }
    if (pick >= 0)
        m_volume->setCurrentIndex(pick);
    m_volume->blockSignals(false);
}

QString ArtifactSourcePage::currentRoot() const { return m_volume->currentData().toString(); }

void ArtifactSourcePage::enterPage()
{
    updateBanner();
    scheduleScan();
}

AcquisitionSettings ArtifactSourcePage::draftSettings() const
{
    AcquisitionSettings s = m_ctx->settings;
    s.mode = AcquisitionMode::Artifacts;
    s.artifactRoot = currentRoot();
    s.artifactTargets.clear();
    for (int i = 0; i < m_targets->topLevelItemCount(); ++i) {
        QTreeWidgetItem *cat = m_targets->topLevelItem(i);
        for (int j = 0; j < cat->childCount(); ++j)
            if (cat->child(j)->checkState(0) == Qt::Checked)
                s.artifactTargets << cat->child(j)->data(0, Qt::UserRole).toString();
    }
    return s;
}

bool ArtifactSourcePage::commitPage()
{
    const AcquisitionSettings s = draftSettings();
    if (s.artifactRoot.isEmpty()) {
        QMessageBox::information(this, title(), tr("Choose the Windows volume or folder."));
        return false;
    }
    if (s.artifactTargets.isEmpty()) {
        QMessageBox::information(this, title(), tr("Select at least one artifact set."));
        return false;
    }
    if (!QDir(s.artifactRoot).exists(QStringLiteral("Windows"))
        && QMessageBox::question(this, title(), tr("%1 does not contain a Windows folder. Collect from it anyway?")
                                                    .arg(QDir::toNativeSeparators(s.artifactRoot))) != QMessageBox::Yes)
        return false;
    m_ctx->settings.mode = AcquisitionMode::Artifacts;
    m_ctx->settings.artifactRoot = s.artifactRoot;
    m_ctx->settings.artifactTargets = s.artifactTargets;
    m_ctx->settings.rawNtfs = m_raw->isChecked() && m_raw->isEnabled();
    m_ctx->collectionRoots = rootsOf(m_ctx->settings);
    QSettings().setValue(QStringLiteral("collection/rawNtfs"), m_raw->isChecked());
    return true;
}

} // namespace dfir
