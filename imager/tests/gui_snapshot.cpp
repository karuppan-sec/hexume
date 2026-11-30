// Renders every wizard page to PNG without showing a window.
//   gui_snapshot <output-dir>                  demo data on every page
//   gui_snapshot <output-dir> live <source>    runs a real acquisition of <source>
//                                              and captures the live sector map
#include "core/SectorMap.h"
#include "core/DeviceEnumerator.h"
#include "gui/MainWindow.h"
#include "gui/Theme.h"
#include "gui/ThemeSwitch.h"

#include <QApplication>
#include <QDir>
#include <QPixmap>
#include <QScrollArea>
#include <QScrollBar>
#include <QTextStream>
#include <QTimer>
#include <QFileInfo>
#include <QTreeWidget>
#include <QElapsedTimer>

using namespace dfir;

int main(int argc, char *argv[])
{
    QApplication app(argc, argv);
    QApplication::setOrganizationName(QStringLiteral("DFIR-Suite-Snapshot"));
    QApplication::setApplicationName(QStringLiteral("DFIR Imager"));
    qRegisterMetaType<AcquisitionResult>("dfir::AcquisitionResult");
    applyTheme(app);
    const QString outDir = argc > 1 ? QString::fromLocal8Bit(argv[1]) : QStringLiteral(".");
    QDir().mkpath(outDir);

    MainWindow w;
    w.setAttribute(Qt::WA_DontShowOnScreen);
    w.resize(1280, 900);
    w.show();
    QTextStream out(stdout);

    if (argc > 3 && QString::fromLatin1(argv[2]) == QLatin1String("live")) {
        WizardContext &c = w.context();
        c.settings.source = DeviceEnumerator::describeImageFile(QString::fromLocal8Bit(argv[3]));
        c.settings.destinationDir = QDir(outDir).filePath(QStringLiteral("live_image"));
        c.settings.baseName = QStringLiteral("live_test");
        c.settings.blockSize = 256u * 1024u;          // many cells for a small sample
        c.settings.segmentSizeBytes = 64ull * 1024 * 1024;
        c.settings.caseInfo = {QStringLiteral("2026-CYB-0142"), QStringLiteral("EV-002"), QStringLiteral("A. Investigator"),
                               QStringLiteral("ACME Trading Pvt Ltd"), QStringLiteral("Simulated failing disk"),
                               QStringLiteral("Fault-injection test"), QStringLiteral("WD-WX12A3456789"), QStringLiteral("WDC WD40EZAZ 4TB")};
        w.startAcquisition();
        bool midShot = false;
        QTimer poll;
        QObject::connect(&poll, &QTimer::timeout, [&] {
            auto map = c.map;
            if (!midShot && map) {
                const auto n = map->counts();
                const double done = double(n.ok + n.slow + n.bad) / double(map->blockCount());
                if (done > 0.55) {
                    midShot = true;
                    const QString f = QDir(outDir).filePath(QStringLiteral("live-acquiring.png"));
                    out << (w.grab().save(f) ? "saved " : "FAILED ") << f << Qt::endl;
                }
            }
            if (w.currentPage() == 5) {
                app.processEvents();
                const QString f = QDir(outDir).filePath(QStringLiteral("live-complete.png"));
                out << (w.grab().save(f) ? "saved " : "FAILED ") << f << Qt::endl;
                out << "success=" << c.result.success << " verified=" << c.result.verifyPassed
                    << " bad=" << c.result.badSectorCount() << " slow=" << c.result.slowBlocks << Qt::endl;
                app.quit();
            }
        });
        poll.start(50);
        return app.exec();
    }

    // Demo state so later pages have content.
    WizardContext &c = w.context();
    c.disks = DeviceEnumerator::enumerate();
    DeviceInfo src;
    src.path = QStringLiteral("\\\\.\\PhysicalDrive2");
    src.displayName = QStringLiteral("PhysicalDrive2");
    src.vendor = QStringLiteral("Samsung");
    src.model = QStringLiteral("Samsung SSD 870 EVO 500GB");
    src.serial = QStringLiteral("S6PXNM0T123456A");
    src.busType = QStringLiteral("USB");
    src.sizeBytes = 500107862016ull;
    src.volumes = {QStringLiteral("F:")};
    c.settings.source = src;
    c.settings.destinationDir = QStringLiteral("E:\\Cases\\2026-CYB-0142");
    c.settings.baseName = QStringLiteral("EV-001_Samsung870");
    c.settings.caseInfo = {QStringLiteral("2026-CYB-0142"), QStringLiteral("EV-001"), QStringLiteral("A. Investigator"),
                           QStringLiteral("ACME Trading Pvt Ltd"), QStringLiteral("Laptop internal SSD"),
                           QStringLiteral("Seized from office desk 3. Sealed bag #4471. Tableau T8u write-blocker."),
                           QStringLiteral("WD-WX12A3456789"), QStringLiteral("WDC WD40EZAZ 4TB")};
    AcquisitionResult &r = c.result;
    r.success = true;
    r.verifyPerformed = r.verifyPassed = true;
    r.verifyMessage = QStringLiteral("Image verified: all hashes match");
    r.started = QDateTime::currentDateTimeUtc().addSecs(-2710);
    r.finished = QDateTime::currentDateTimeUtc().addSecs(-620);
    r.bytesAcquired = src.sizeBytes;
    r.acquisitionHashes = {QStringLiteral("73065d923d1238ab548fb7be0f756eca"), QStringLiteral("dec039b85899a4391e9b1d748027c15552a31271"),
                           QStringLiteral("72f8afc0f89dec9719b9f33987d263e0ae2011df25b53ea84ffde0ff4a06e8a1")};
    r.verifyHashes = r.acquisitionHashes;
    r.outputFiles = {{QStringLiteral("E:\\Cases\\2026-CYB-0142\\EV-001_Samsung870.E01"), 2147483648ull},
                     {QStringLiteral("E:\\Cases\\2026-CYB-0142\\EV-001_Samsung870.E02"), 1873741824ull}};

    auto shot = [&](const QString &name) {
        app.processEvents();
        const QString file = QDir(outDir).filePath(name + QStringLiteral(".png"));
        out << (w.grab().save(file) ? "saved " : "FAILED ") << file << "\n";
    };
    auto settle = [&](int ms) {             // let background scans finish
        QElapsedTimer t;
        t.start();
        while (t.elapsed() < ms)
            app.processEvents(QEventLoop::AllEvents, 50);
    };

    w.showPage(-1);
    shot(QStringLiteral("0-start"));

    w.setMode(AcquisitionMode::PhysicalDisk);
    const char *names[] = {"1-source", "2-destination", "3-case", "4-review", "5-acquire", "6-complete"};
    for (int i = 0; i < 6; ++i) {
        w.showPage(i);
        shot(QString::fromLatin1(names[i]));
    }

    // Targeted logical imaging
    w.setMode(AcquisitionMode::Logical);
    if (auto *page = w.findChild<LogicalSourcePage *>())
        if (auto *tree = page->findChild<QTreeWidget *>()) {
            for (const char *p : {"C:/Users/Public/Documents", "C:/Windows/System32/drivers/etc/hosts"})
                new QTreeWidgetItem(tree, {QString::fromLatin1(p), QFileInfo(QString::fromLatin1(p)).isDir() ? "Folder" : "File"});
            w.showPage(0);
        }
    settle(2500);
    shot(QStringLiteral("L1-logical-source"));

    // Windows artifacts
    w.setMode(AcquisitionMode::Artifacts);
    settle(4000);
    shot(QStringLiteral("A1-artifacts-source"));
    c.settings.mode = AcquisitionMode::Artifacts;
    c.settings.artifactRoot = QStringLiteral("C:/");
    c.settings.artifactTargets = {QStringLiteral("registry_system"), QStringLiteral("evtx"), QStringLiteral("mft"), QStringLiteral("lnk")};
    c.settings.baseName = QStringLiteral("Triage_EV-002");
    c.collectionFiles = 412;
    c.collectionBytes = 1623456789ull;
    w.showPage(1);
    shot(QStringLiteral("A2-artifacts-destination"));
    w.showPage(3);
    shot(QStringLiteral("A4-artifacts-review"));
    r.filesCollected = 409;
    r.filesRaw = 37;
    r.filesFailed = 3;
    r.bytesAcquired = 1623456789ull;
    r.failedItems = {QStringLiteral("C:/Windows/System32/winevt/Logs/Microsoft-Windows-Bits.evtx - cannot open (Access is denied)")};
    r.outputFiles = {{QStringLiteral("E:/Cases/2026-CYB-0142/Triage_EV-002.zip"), 1624987654ull},
                     {QStringLiteral("E:/Cases/2026-CYB-0142/Triage_EV-002.manifest.csv"), 98213ull}};
    w.showPage(5);
    shot(QStringLiteral("A6-artifacts-complete"));

    // Small (not maximized) window: pages must scroll, not squeeze their fields
    w.resize(w.minimumSize());
    w.showPage(2);
    shot(QStringLiteral("S1-case-small-light"));

    // Log colouring: lines about files that were not collected are red
    w.showPage(4);
    if (auto *acq = w.findChild<AcquirePage *>()) {
        for (const char *line : {
                 "2026-11-29T17:33:38.700Z  Collecting 412 files from C:\\ (Windows artifacts)",
                 "2026-11-29T17:33:38.808Z  Raw NTFS access to C: unavailable: Cannot open \\\\.\\C: for raw NTFS reading - using normal file access",
                 "2026-11-29T17:33:38.808Z  SKIPPED C:\\$MFT: raw NTFS access unavailable",
                 "2026-11-29T17:33:38.809Z  SKIPPED C:\\Windows\\System32\\config\\SYSTEM: cannot open (The process cannot access the file because it is being used by another process.)",
                 "2026-11-29T17:33:39.120Z  Collected C:\\Windows\\Prefetch\\CMD.EXE-0BD30981.pf (4.2 KiB)",
                 "2026-11-29T17:33:39.300Z  Verifying container"})
            QMetaObject::invokeMethod(acq, "onLog", Qt::DirectConnection, Q_ARG(QString, QString::fromLatin1(line)));
        if (auto *area = qobject_cast<QScrollArea *>(acq->parentWidget()->parentWidget())) {   // show the log
            app.processEvents();
            area->verticalScrollBar()->setValue(area->verticalScrollBar()->maximum());
        }
    }
    shot(QStringLiteral("S2-collecting-log-light"));
    r.failedItems = {QStringLiteral("C:\\$MFT - raw NTFS access unavailable"),
                     QStringLiteral("C:\\Windows\\System32\\config\\SYSTEM - cannot open (being used by another process)"),
                     QStringLiteral("C:\\Users\\alice\\NTUSER.DAT - cannot open (being used by another process)")};
    r.filesFailed = 3;
    w.showPage(5);
    shot(QStringLiteral("S3-complete-skipped-light"));

    auto *themeSwitch = w.findChild<ThemeSwitch *>();      // switch to dark the way a user does
    themeSwitch->click();
    settle(400);                                          // knob animation
    out << "dark after click: " << (darkThemeEnabled() ? "yes" : "no") << "\n";
    w.showPage(-1);
    shot(QStringLiteral("S6-start-dark"));
    w.showPage(2);
    shot(QStringLiteral("S4-case-small-dark"));
    w.showPage(5);
    shot(QStringLiteral("S5-complete-skipped-dark"));
    themeSwitch->click();                                 // and back to light, live
    settle(400);
    w.showPage(-1);
    shot(QStringLiteral("S7-start-light-again"));
    setDarkThemeEnabled(false);
    return 0;
}
