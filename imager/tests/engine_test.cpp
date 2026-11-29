// Headless end-to-end test of the acquisition engine.
//   engine_test <source-file> <output-dir> <format> [segmentMiB] [blockKiB]
// In test builds, faults can be injected with DFIR_TEST_BAD / DFIR_TEST_FLAKY /
// DFIR_TEST_SLOW_LBA / DFIR_TEST_DELAY_MS (see SourceDevice.cpp).
//   format: e01 | e01v7 | ex01 | raw | rawsplit
// Prints the result and exits 0 only if acquisition + verification passed.
#include "core/AcquisitionEngine.h"
#include "core/DeviceEnumerator.h"

#include <QGuiApplication>
#include <QTextStream>

using namespace dfir;

int main(int argc, char *argv[])
{
    QGuiApplication app(argc, argv);   // GUI app: the sector-map PNG needs fonts
    QTextStream out(stdout);
    if (argc < 4) {
        out << "usage: engine_test <source> <outdir> <e01|e01v7|ex01|raw|rawsplit> [segmentMiB]\n";
        return 2;
    }
    const QString fmt = QString::fromLocal8Bit(argv[3]);

    AcquisitionSettings s;
    s.source = DeviceEnumerator::describeImageFile(QString::fromLocal8Bit(argv[1]));
    s.destinationDir = QString::fromLocal8Bit(argv[2]);
    s.baseName = QStringLiteral("test_") + fmt;
    s.format = fmt == QLatin1String("e01v7")    ? ImageFormat::EwfEncase7
               : fmt == QLatin1String("ex01")   ? ImageFormat::EwfV2Encase7
               : fmt == QLatin1String("raw")    ? ImageFormat::RawSingle
               : fmt == QLatin1String("rawsplit") ? ImageFormat::RawSplit
                                                : ImageFormat::EwfEncase6;
    s.compression = Compression::Fast;
    s.segmentSizeBytes = quint64(argc > 4 ? QString::fromLocal8Bit(argv[4]).toULongLong() : 2048) * 1024 * 1024;
    if (argc > 5)
        s.blockSize = quint32(QString::fromLocal8Bit(argv[5]).toUInt() * 1024u);
    s.sha256 = true;
    s.verify = true;
    s.caseInfo.caseNumber = QStringLiteral("CASE-TEST-001");
    s.caseInfo.evidenceNumber = QStringLiteral("EV-01");
    s.caseInfo.examiner = QStringLiteral("Test Investigator");
    s.caseInfo.entity = QStringLiteral("ACME Test Ltd");
    s.caseInfo.description = QStringLiteral("Engine self-test");
    s.caseInfo.notes = QStringLiteral("Line one\nLine two\twith tab");
    s.caseInfo.primaryCopySerial = QStringLiteral("WD-TEST-SERIAL-123");
    s.caseInfo.primaryCopyModel = QStringLiteral("WDC Test 4TB");

    AcquisitionEngine engine(s);
    AcquisitionResult r;
    QObject::connect(&engine, &AcquisitionEngine::finished, [&](const AcquisitionResult &res) { r = res; });
    engine.run();   // synchronous on this thread

    out << "success=" << r.success << " cancelled=" << r.cancelled << " error=" << r.errorMessage << "\n";
    out << "bytes=" << r.bytesAcquired << "\n";
    out << "acq md5=" << r.acquisitionHashes.md5 << " sha1=" << r.acquisitionHashes.sha1 << "\n";
    out << "acq sha256=" << r.acquisitionHashes.sha256 << "\n";
    out << "verify performed=" << r.verifyPerformed << " passed=" << r.verifyPassed << " msg=" << r.verifyMessage << "\n";
    out << "bad sectors=" << r.badSectorCount() << " ranges=" << r.readErrors.size() << " slow blocks=" << r.slowBlocks << "\n";
    for (const auto &e : r.readErrors)
        out << "  bad range lba " << e.firstSector << " count " << e.sectorCount << "\n";
    out << "mapfile=" << r.mapfilePath << "\nsectormap=" << r.sectorMapImagePath << "\n";
    out << "stored md5=" << r.storedMd5 << " sha1=" << r.storedSha1 << " crcErrors=" << r.checksumErrors << "\n";
    for (const auto &f : r.outputFiles)
        out << "file " << f.path << " " << f.sizeBytes << "\n";
    for (const auto &w : r.warnings)
        out << "warning " << w << "\n";
    out << "sidecar=" << r.sidecarPath << "\nreport=" << r.reportHtmlPath << "\n";
    return (r.success && r.verifyPassed) ? 0 : 1;
}
