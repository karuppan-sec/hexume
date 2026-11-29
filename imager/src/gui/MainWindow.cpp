#include "MainWindow.h"

#include "Theme.h"
#include "core/AcquisitionEngine.h"
#include "core/CollectionEngine.h"
#include "core/DeviceEnumerator.h"
#include "core/ImageWriter.h"
#include "core/NtfsRawReader.h"
#include "core/ReportGenerator.h"
#include "core/SectorMap.h"
#include "Version.h"

#include <QApplication>
#include <QCloseEvent>
#include <QHBoxLayout>
#include <QLabel>
#include <QListWidget>
#include <QMessageBox>
#include <QPushButton>
#include <QScrollArea>
#include <QStackedWidget>
#include <QStyle>
#include <QThread>
#include <QVBoxLayout>

namespace dfir {

namespace {

// Every wizard page sits in a frameless, transparent scroll area: when the window is shorter than a page,
// the page keeps its natural size and scrolls instead of squeezing its fields.
QWidget *scrollable(QWidget *page)
{
    auto *area = new QScrollArea;
    area->setObjectName(QStringLiteral("pageScroll"));
    area->setFrameShape(QFrame::NoFrame);
    area->setWidgetResizable(true);
    area->setHorizontalScrollBarPolicy(Qt::ScrollBarAsNeeded);
    area->setWidget(page);
    area->viewport()->setAutoFillBackground(false);
    page->setAutoFillBackground(false);
    return area;
}

} // namespace

MainWindow::MainWindow(QWidget *parent) : QMainWindow(parent)
{
    setWindowTitle(QStringLiteral("%1 %2").arg(QStringLiteral(DFIR_APP_NAME), QStringLiteral(DFIR_VERSION_STRING)));
    resize(1240, 820);
    setMinimumSize(1040, 680);      // widest page (SHA-256 hash table) fits without horizontal scrolling

    auto *central = new QWidget;
    auto *root = new QHBoxLayout(central);
    root->setContentsMargins(0, 0, 0, 0);
    root->setSpacing(0);
    root->addWidget(buildSidebar());

    auto *pageArea = new QWidget;
    pageArea->setObjectName(QStringLiteral("pageArea"));
    auto *pl = new QVBoxLayout(pageArea);
    pl->setContentsMargins(36, 30, 36, 22);
    pl->setSpacing(4);
    m_titles = new QWidget;
    auto *tl = new QVBoxLayout(m_titles);
    tl->setContentsMargins(0, 0, 0, 14);
    tl->setSpacing(2);
    m_pageTitle = new QLabel;
    m_pageTitle->setObjectName(QStringLiteral("pageTitle"));
    m_pageSubtitle = new QLabel;
    m_pageSubtitle->setObjectName(QStringLiteral("pageSubtitle"));
    m_pageSubtitle->setWordWrap(true);
    tl->addWidget(m_pageTitle);
    tl->addWidget(m_pageSubtitle);
    pl->addWidget(m_titles);

    m_stack = new QStackedWidget;
    m_start = new StartPage(&m_ctx);
    m_disk = new SourcePage(&m_ctx);
    m_logical = new LogicalSourcePage(&m_ctx);
    m_artifacts = new ArtifactSourcePage(&m_ctx);
    m_dest = new DestinationPage(&m_ctx);
    m_case = new CasePage(&m_ctx);
    m_review = new ReviewPage(&m_ctx);
    m_acquire = new AcquirePage(&m_ctx);
    m_finish = new FinishPage(&m_ctx);
    for (QWidget *w : std::initializer_list<QWidget *>{m_start, m_disk, m_logical, m_artifacts, m_dest, m_case, m_review,
                                                        m_acquire, m_finish})
        m_stack->addWidget(scrollable(w));
    pl->addWidget(m_stack, 1);

    m_nav = new QWidget;
    auto *nav = new QHBoxLayout(m_nav);
    nav->setContentsMargins(0, 14, 0, 0);
    m_back = new QPushButton(tr("Back"));
    m_back->setObjectName(QStringLiteral("secondary"));
    m_next = new QPushButton(tr("Continue"));
    m_next->setDefault(true);
    nav->addStretch();
    nav->addWidget(m_back);
    nav->addWidget(m_next);
    pl->addWidget(m_nav);

    root->addWidget(pageArea, 1);
    setCentralWidget(central);

    connect(m_start, &StartPage::modeChosen, this, &MainWindow::setMode);
    connect(m_next, &QPushButton::clicked, this, &MainWindow::next);
    connect(m_back, &QPushButton::clicked, this, &MainWindow::back);
    connect(m_acquire, &AcquirePage::cancelRequested, this, [this] {
        if (m_engine)
            m_engine->cancel();
    });
    connect(m_finish, &FinishPage::newAcquisition, this, &MainWindow::newAcquisition);
    showStart();
}

MainWindow::~MainWindow()
{
    if (m_thread) {
        if (m_engine)
            m_engine->cancel();
        m_thread->quit();
        m_thread->wait();
    }
}

QWidget *MainWindow::buildSidebar()
{
    auto *side = new QWidget;
    side->setObjectName(QStringLiteral("sidebar"));
    side->setFixedWidth(236);
    auto *l = new QVBoxLayout(side);
    l->setContentsMargins(14, 24, 14, 16);
    l->setSpacing(2);
    auto *name = new QLabel(QStringLiteral(DFIR_APP_NAME));
    name->setObjectName(QStringLiteral("appName"));
    m_modeLabel = new QLabel(tr("Forensic acquisition"));
    m_modeLabel->setObjectName(QStringLiteral("appCaption"));
    l->addWidget(name);
    l->addWidget(m_modeLabel);
    l->addSpacing(16);

    m_steps = new QListWidget;
    m_steps->setObjectName(QStringLiteral("steps"));
    m_steps->setFocusPolicy(Qt::NoFocus);
    m_steps->setSelectionMode(QAbstractItemView::NoSelection);
    l->addWidget(m_steps, 1);

    auto info = [&](const QString &text, bool warn) {
        auto *lab = new QLabel(text);
        lab->setObjectName(QStringLiteral("sideInfo"));
        lab->setProperty("level", warn ? QStringLiteral("warn") : QString());
        lab->setWordWrap(true);
        l->addWidget(lab);
    };
    const bool elevated = DeviceEnumerator::isElevated();
#ifdef Q_OS_WIN
    info(elevated ? tr("● Administrator") : tr("● Not elevated"), !elevated);
#else
    info(elevated ? tr("● root") : tr("● Not root"), !elevated);
#endif
    info(ewfAvailable() ? QStringLiteral("libewf %1").arg(ewfVersion()) : tr("libewf missing - raw images only"), !ewfAvailable());
    info(NtfsRawVolume::available() ? tr("Raw NTFS · libfsntfs %1").arg(NtfsRawVolume::version()) : tr("Raw NTFS unavailable"),
         !NtfsRawVolume::available());
    l->addSpacing(8);
    m_themeBtn = new QPushButton;
    m_themeBtn->setObjectName(QStringLiteral("link"));
    m_themeBtn->setText(darkThemeEnabled() ? tr("Light appearance") : tr("Dark appearance"));
    connect(m_themeBtn, &QPushButton::clicked, this, &MainWindow::toggleTheme);
    l->addWidget(m_themeBtn, 0, Qt::AlignLeft);
    return side;
}

void MainWindow::toggleTheme()
{
    setDarkThemeEnabled(!darkThemeEnabled());
    applyTheme(*qApp);
    m_themeBtn->setText(darkThemeEnabled() ? tr("Light appearance") : tr("Dark appearance"));
    updateSteps();
    if (m_index >= 0 && m_flow.value(m_index))
        m_flow[m_index]->enterPage();     // re-render pages that paint theme colours
}

void MainWindow::showStart()
{
    m_index = -1;
    m_flow.clear();
    m_stack->setCurrentWidget(m_start->parentWidget()->parentWidget());   // its scroll area
    m_titles->setVisible(false);
    m_nav->setVisible(false);
    m_modeLabel->setText(tr("Forensic acquisition"));
    updateSteps();
}

void MainWindow::setMode(AcquisitionMode mode)
{
    m_ctx.settings.mode = mode;
    WizardPage *source = mode == AcquisitionMode::PhysicalDisk ? static_cast<WizardPage *>(m_disk)
                         : mode == AcquisitionMode::Logical    ? static_cast<WizardPage *>(m_logical)
                                                               : static_cast<WizardPage *>(m_artifacts);
    m_flow = {source, m_dest, m_case, m_review, m_acquire, m_finish};
    m_modeLabel->setText(modeName(mode));
    goTo(FSource);
}

void MainWindow::showPage(int index)
{
    if (index < 0) {
        showStart();
        return;
    }
    if (m_flow.isEmpty())
        setMode(m_ctx.settings.mode);
    goTo(index);
}

void MainWindow::updateSteps()
{
    m_steps->clear();
    for (int i = 0; i < m_flow.size(); ++i) {
        auto *it = new QListWidgetItem;
        it->setFlags(Qt::ItemIsEnabled);
        const QString label = m_flow[i]->title();
        it->setText(i < m_index ? QStringLiteral("✓   %1").arg(label) : QStringLiteral("%1   %2").arg(i + 1).arg(label));
        QFont f = it->font();
        f.setWeight(i == m_index ? QFont::DemiBold : QFont::Normal);
        it->setFont(f);
        it->setForeground(i == m_index ? themeColor(QStringLiteral("text"))
                          : i < m_index ? themeColor(QStringLiteral("success"))
                                        : themeColor(QStringLiteral("tertiary")));
        it->setBackground(i == m_index ? themeColor(QStringLiteral("selection")) : QColor(Qt::transparent));
        m_steps->addItem(it);
    }
}

void MainWindow::goTo(int index)
{
    m_index = index;
    WizardPage *p = m_flow[index];
    m_stack->setCurrentWidget(p->parentWidget()->parentWidget());         // its scroll area
    m_titles->setVisible(true);
    m_pageTitle->setText(p->title());
    m_pageSubtitle->setText(p->subtitle());
    m_pageSubtitle->setVisible(!p->subtitle().isEmpty());
    updateSteps();
    const bool setup = index <= FReview;
    const bool col = isCollectionMode(m_ctx.settings.mode);
    m_nav->setVisible(setup);
    m_back->setText(index == FSource ? tr("Change mode") : tr("Back"));
    m_next->setText(index == FReview ? (col ? tr("Start collection") : tr("Start acquisition")) : tr("Continue"));
    m_next->setObjectName(index == FReview ? QStringLiteral("primaryStart") : QString());
    m_next->style()->unpolish(m_next);
    m_next->style()->polish(m_next);
    p->enterPage();
    m_pageTitle->setText(p->title());          // titles can depend on what enterPage() prepared
    m_pageSubtitle->setText(p->subtitle());
}

void MainWindow::next()
{
    if (m_index < 0 || !m_flow[m_index]->commitPage())
        return;
    if (m_index == FReview)
        startAcquisition();
    else
        goTo(m_index + 1);
}

void MainWindow::back()
{
    if (m_index == FSource)
        showStart();
    else if (m_index > FSource && m_index <= FReview)
        goTo(m_index - 1);
}

void MainWindow::startAcquisition()
{
    if (m_flow.isEmpty())
        setMode(m_ctx.settings.mode);
    m_ctx.result = AcquisitionResult();
    m_ctx.map.reset();
    m_thread = new QThread(this);
    EngineBase *engine = nullptr;
    if (isCollectionMode(m_ctx.settings.mode)) {
        engine = new CollectionEngine(m_ctx.settings);
    } else {
        auto *disk = new AcquisitionEngine(m_ctx.settings);
        connect(disk, &AcquisitionEngine::sectorMapReady, this, [this, disk] {
            m_ctx.map = disk->sectorMap();     // engine lives until its thread finishes
            m_acquire->setMap(m_ctx.map);
        });
        engine = disk;
    }
    m_engine = engine;
    engine->moveToThread(m_thread);
    m_acquire->attach(engine);
    connect(m_thread, &QThread::started, engine, &EngineBase::run);
    connect(engine, &EngineBase::finished, this, &MainWindow::onFinished);
    connect(m_thread, &QThread::finished, engine, &QObject::deleteLater);
    goTo(FAcquire);
    m_thread->start();
}

void MainWindow::onFinished(const AcquisitionResult &result)
{
    m_ctx.result = result;
    m_acquire->stopLive();
    // PDF rendering needs the GUI thread.
    if (!result.reportPdfPath.isEmpty()) {
        QString err;
        if (!ReportGenerator::writePdf(result.reportPdfPath, m_ctx.settings, result, &err)) {
            m_ctx.result.warnings << err;
            m_ctx.result.reportPdfPath.clear();
        }
    }
    if (m_thread) {
        m_thread->quit();   // engine's run() has returned; stop its event loop
        m_thread->wait();
        m_thread->deleteLater();
        m_thread = nullptr;
    }
    if (m_closeAfterCancel) {
        close();
        return;
    }
    goTo(FFinish);
    QApplication::alert(this);
}

void MainWindow::newAcquisition()
{
    const QString dir = m_ctx.settings.destinationDir;
    m_ctx.settings = AcquisitionSettings();
    m_ctx.settings.destinationDir = dir;
    m_ctx.result = AcquisitionResult();
    m_ctx.disks.clear();
    m_ctx.collectionFiles = 0;
    m_ctx.collectionBytes = 0;
    m_ctx.collectionRoots.clear();
    showStart();
}

void MainWindow::closeEvent(QCloseEvent *event)
{
    if (!running()) {
        event->accept();
        return;
    }
    if (QMessageBox::warning(this, tr("Acquisition running"), tr("An acquisition is in progress. Cancel it and exit?"),
                             QMessageBox::Yes | QMessageBox::No, QMessageBox::No) == QMessageBox::Yes) {
        m_closeAfterCancel = true;
        if (m_engine)
            m_engine->cancel();
    }
    event->ignore(); // close once the engine has stopped cleanly
}

} // namespace dfir
