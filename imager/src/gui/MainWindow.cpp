#include "MainWindow.h"

#include "core/AcquisitionEngine.h"
#include "core/DeviceEnumerator.h"
#include "core/ImageWriter.h"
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
#include <QStackedWidget>
#include <QStyle>
#include <QThread>
#include <QVBoxLayout>

namespace dfir {

MainWindow::MainWindow(QWidget *parent) : QMainWindow(parent)
{
    setWindowTitle(QStringLiteral("%1 %2").arg(QStringLiteral(DFIR_APP_NAME), QStringLiteral(DFIR_VERSION_STRING)));
    resize(1180, 780);
    setMinimumSize(980, 660);

    auto *central = new QWidget;
    auto *root = new QVBoxLayout(central);
    root->setContentsMargins(0, 0, 0, 0);
    root->setSpacing(0);
    root->addWidget(buildHeader());

    auto *body = new QHBoxLayout;
    body->setContentsMargins(0, 0, 0, 0);
    body->setSpacing(0);

    // ---- Step navigator --------------------------------------------------
    m_steps = new QListWidget;
    m_steps->setObjectName(QStringLiteral("steps"));
    m_steps->setFixedWidth(220);
    m_steps->setFocusPolicy(Qt::NoFocus);
    m_steps->setSelectionMode(QAbstractItemView::NoSelection);
    body->addWidget(m_steps);

    // ---- Page area -------------------------------------------------------
    auto *pageArea = new QWidget;
    pageArea->setObjectName(QStringLiteral("pageArea"));
    auto *pl = new QVBoxLayout(pageArea);
    pl->setContentsMargins(28, 22, 28, 18);
    pl->setSpacing(4);
    m_pageTitle = new QLabel;
    m_pageTitle->setObjectName(QStringLiteral("pageTitle"));
    m_pageSubtitle = new QLabel;
    m_pageSubtitle->setObjectName(QStringLiteral("pageSubtitle"));
    pl->addWidget(m_pageTitle);
    pl->addWidget(m_pageSubtitle);
    pl->addSpacing(12);

    m_stack = new QStackedWidget;
    m_pages = {new SourcePage(&m_ctx), new DestinationPage(&m_ctx), new CasePage(&m_ctx), new ReviewPage(&m_ctx)};
    m_acquire = new AcquirePage(&m_ctx);
    m_finish = new FinishPage(&m_ctx);
    m_pages << m_acquire << m_finish;
    for (WizardPage *p : m_pages) {
        m_stack->addWidget(p);
        auto *item = new QListWidgetItem(QStringLiteral("%1   %2").arg(m_steps->count() + 1).arg(p->title()));
        item->setFlags(Qt::ItemIsEnabled);
        m_steps->addItem(item);
    }
    pl->addWidget(m_stack, 1);

    auto *nav = new QHBoxLayout;
    nav->setContentsMargins(0, 12, 0, 0);
    m_back = new QPushButton(tr("Back"));
    m_back->setObjectName(QStringLiteral("secondary"));
    m_next = new QPushButton(tr("Next"));
    m_next->setDefault(true);
    nav->addStretch();
    nav->addWidget(m_back);
    nav->addWidget(m_next);
    pl->addLayout(nav);

    body->addWidget(pageArea, 1);
    root->addLayout(body, 1);
    setCentralWidget(central);

    connect(m_next, &QPushButton::clicked, this, &MainWindow::next);
    connect(m_back, &QPushButton::clicked, this, &MainWindow::back);
    connect(m_acquire, &AcquirePage::cancelRequested, this, [this] {
        if (m_engine)
            m_engine->cancel();
    });
    connect(m_finish, &FinishPage::newAcquisition, this, &MainWindow::newAcquisition);

    goTo(PSource);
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

QWidget *MainWindow::buildHeader()
{
    auto *header = new QWidget;
    header->setObjectName(QStringLiteral("header"));
    auto *hl = new QHBoxLayout(header);
    hl->setContentsMargins(22, 12, 22, 12);

    auto *logo = new QLabel(QStringLiteral("DF"));
    logo->setObjectName(QStringLiteral("logo"));
    logo->setAlignment(Qt::AlignCenter);
    logo->setFixedSize(38, 38);
    hl->addWidget(logo);

    auto *titles = new QVBoxLayout;
    titles->setSpacing(0);
    auto *t = new QLabel(QStringLiteral(DFIR_APP_NAME));
    t->setObjectName(QStringLiteral("appTitle"));
    auto *st = new QLabel(tr("Forensic disk acquisition  ·  E01 / raw"));
    st->setObjectName(QStringLiteral("appSubtitle"));
    titles->addWidget(t);
    titles->addWidget(st);
    hl->addLayout(titles);
    hl->addStretch();

    auto badge = [](const QString &text, const QString &level) {
        auto *b = new QLabel(text);
        b->setObjectName(QStringLiteral("badge"));
        b->setProperty("level", level);
        return b;
    };
    const bool elevated = DeviceEnumerator::isElevated();
#ifdef Q_OS_WIN
    hl->addWidget(badge(elevated ? tr("Administrator") : tr("Not elevated"), elevated ? QStringLiteral("good") : QStringLiteral("warn")));
#else
    hl->addWidget(badge(elevated ? tr("root") : tr("Not root"), elevated ? QStringLiteral("good") : QStringLiteral("warn")));
#endif
    hl->addWidget(badge(ewfAvailable() ? QStringLiteral("libewf %1").arg(ewfVersion()) : tr("libewf missing - raw only"),
                        ewfAvailable() ? QStringLiteral("info") : QStringLiteral("bad")));
    return header;
}

void MainWindow::goTo(int index)
{
    m_stack->setCurrentIndex(index);
    WizardPage *p = m_pages[index];
    m_pageTitle->setText(p->title());
    m_pageSubtitle->setText(p->subtitle());
    for (int i = 0; i < m_steps->count(); ++i) {
        QListWidgetItem *it = m_steps->item(i);
        const QString state = i < index ? QStringLiteral("done") : i == index ? QStringLiteral("current") : QStringLiteral("todo");
        it->setData(Qt::UserRole, state);
        QFont f = it->font();
        f.setBold(i == index);
        it->setFont(f);
        it->setForeground(i == index ? QColor(0xe6, 0xed, 0xf3) : i < index ? QColor(0x3f, 0xb9, 0x50) : QColor(0x6e, 0x7d, 0x91));
        it->setBackground(i == index ? QColor(0x1f, 0x6f, 0xeb, 60) : QColor(Qt::transparent));
        const QString label = m_pages[i]->title();
        it->setText(i < index ? QStringLiteral("✓   %1").arg(label) : QStringLiteral("%1   %2").arg(i + 1).arg(label));
    }
    const bool setup = index <= PReview;
    m_back->setVisible(setup);
    m_next->setVisible(setup);
    m_back->setEnabled(index > PSource);
    m_next->setText(index == PReview ? tr("Start acquisition") : tr("Next"));
    m_next->setObjectName(index == PReview ? QStringLiteral("primaryStart") : QString());
    m_next->style()->unpolish(m_next);
    m_next->style()->polish(m_next);
    p->enterPage();
}

int MainWindow::currentPage() const { return m_stack->currentIndex(); }

void MainWindow::next()
{
    const int i = m_stack->currentIndex();
    if (!m_pages[i]->commitPage())
        return;
    if (i == PReview)
        startAcquisition();
    else
        goTo(i + 1);
}

void MainWindow::back()
{
    const int i = m_stack->currentIndex();
    if (i > PSource && i <= PReview)
        goTo(i - 1);
}

void MainWindow::startAcquisition()
{
    m_ctx.result = AcquisitionResult();
    m_thread = new QThread(this);
    auto *engine = new AcquisitionEngine(m_ctx.settings);
    m_engine = engine;
    engine->moveToThread(m_thread);
    m_acquire->attach(engine);
    m_ctx.map.reset();
    connect(engine, &AcquisitionEngine::sectorMapReady, this, [this, engine] {
        m_ctx.map = engine->sectorMap();   // engine lives until its thread finishes
        m_acquire->setMap(m_ctx.map);
    });
    connect(m_thread, &QThread::started, engine, &AcquisitionEngine::run);
    connect(engine, &AcquisitionEngine::finished, this, &MainWindow::onFinished);
    connect(m_thread, &QThread::finished, engine, &QObject::deleteLater);
    goTo(PAcquire);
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
    goTo(PFinish);
    QApplication::alert(this);
}

void MainWindow::newAcquisition()
{
    const QString dir = m_ctx.settings.destinationDir;
    m_ctx.settings = AcquisitionSettings();
    m_ctx.settings.destinationDir = dir;
    m_ctx.result = AcquisitionResult();
    m_ctx.disks.clear();
    goTo(PSource);
}

void MainWindow::closeEvent(QCloseEvent *event)
{
    if (!running()) {
        event->accept();
        return;
    }
    if (QMessageBox::warning(this, tr("Acquisition running"),
                             tr("An acquisition is in progress. Cancel it and exit?"),
                             QMessageBox::Yes | QMessageBox::No, QMessageBox::No) == QMessageBox::Yes) {
        m_closeAfterCancel = true;
        if (m_engine)
            m_engine->cancel();
    }
    event->ignore(); // close once the engine has stopped cleanly
}

} // namespace dfir
