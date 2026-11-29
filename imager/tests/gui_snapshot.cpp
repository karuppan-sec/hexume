// Renders every wizard page to PNG without showing a window.
//   gui_snapshot <output-dir>
#include "core/DeviceEnumerator.h"
#include "gui/MainWindow.h"
#include "gui/Theme.h"

#include <QApplication>
#include <QDir>
#include <QPixmap>
#include <QTextStream>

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
    w.resize(1280, 820);
    w.show();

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

    const char *names[] = {"1-source", "2-destination", "3-case", "4-review", "5-acquire", "6-complete"};
    QTextStream out(stdout);
    for (int i = 0; i < 6; ++i) {
        w.showPage(i);
        app.processEvents();
        const QString file = QDir(outDir).filePath(QString::fromLatin1(names[i]) + QStringLiteral(".png"));
        out << (w.grab().save(file) ? "saved " : "FAILED ") << file << "\n";
    }
    return 0;
}
