// Headless test of logical / artifact collection.
//   collection_test logical   <outdir> <name> <path> [path ...]
//   collection_test artifacts <outdir> <name> <volume-root> <target,target,...> [raw|noraw]
// Exits 0 only if the collection completed and verified.
#include "core/CollectionEngine.h"

#include <QGuiApplication>
#include <QTextStream>

using namespace dfir;

int main(int argc, char *argv[])
{
    QGuiApplication app(argc, argv);
    QTextStream out(stdout);
    if (argc < 5) {
        out << "usage: collection_test logical|artifacts <outdir> <name> ...\n";
        return 2;
    }
    const QString mode = QString::fromLocal8Bit(argv[1]);
    AcquisitionSettings s;
    s.destinationDir = QString::fromLocal8Bit(argv[2]);
    s.baseName = QString::fromLocal8Bit(argv[3]);
    if (mode == QLatin1String("logical")) {
        s.mode = AcquisitionMode::Logical;
        for (int i = 4; i < argc; ++i)
            s.logicalItems << QString::fromLocal8Bit(argv[i]);
    } else {
        s.mode = AcquisitionMode::Artifacts;
        s.artifactRoot = QString::fromLocal8Bit(argv[4]);
        s.artifactTargets = QString::fromLocal8Bit(argc > 5 ? argv[5] : "").split(QLatin1Char(','), Qt::SkipEmptyParts);
        s.rawNtfs = !(argc > 6 && QString::fromLocal8Bit(argv[6]) == QLatin1String("noraw"));
    }
    s.verify = true;
    s.caseInfo.caseNumber = QStringLiteral("CASE-COLL-001");
    s.caseInfo.evidenceNumber = QStringLiteral("EV-C1");
    s.caseInfo.examiner = QStringLiteral("Test Investigator");
    s.caseInfo.primaryCopySerial = QStringLiteral("TEST-SERIAL");

    CollectionEngine engine(s);
    AcquisitionResult r;
    QObject::connect(&engine, &EngineBase::finished, [&](const AcquisitionResult &res) { r = res; });
    engine.run();

    out << "success=" << r.success << " error=" << r.errorMessage << "\n";
    out << "files collected=" << r.filesCollected << " raw=" << r.filesRaw << " failed=" << r.filesFailed
        << " bytes=" << r.bytesAcquired << "\n";
    for (const QString &f : r.failedItems)
        out << "  skipped: " << f << "\n";
    out << "container md5=" << r.acquisitionHashes.md5 << " sha256=" << r.acquisitionHashes.sha256 << "\n";
    out << "verify performed=" << r.verifyPerformed << " passed=" << r.verifyPassed << " msg=" << r.verifyMessage << "\n";
    out << "container=" << r.containerPath << "\nmanifest=" << r.manifestPath << "\nrecord=" << r.sidecarPath << "\n";
    return (r.success && r.verifyPassed) ? 0 : 1;
}
