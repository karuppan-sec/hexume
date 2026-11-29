// Runs one acquisition: read source -> hash -> write image -> verify -> record.
// Lives in a worker QThread; communicates with the GUI through signals only.
#pragma once

#include "AuditLog.h"
#include "Types.h"

#include <QMutex>
#include <QObject>

#include <atomic>
#include <memory>

namespace dfir {

class SectorMap;

// Output files (image, log, case record, reports) that already exist for these
// settings. Acquisition refuses to start if this is non-empty.
QStringList existingOutputFiles(const AcquisitionSettings &settings);

class AcquisitionEngine : public QObject {
    Q_OBJECT
public:
    enum Phase { Preparing, Acquiring, Finalizing, Verifying, Reporting, Done };
    Q_ENUM(Phase)

    explicit AcquisitionEngine(AcquisitionSettings settings, QObject *parent = nullptr);

    // Thread-safe; may be called directly from the GUI thread.
    void cancel() { m_cancel = true; }
    const AcquisitionSettings &settings() const { return m_settings; }
    // Live sector map (valid after sectorMapReady). Thread-safe.
    std::shared_ptr<SectorMap> sectorMap() const
    {
        QMutexLocker lock(&m_mapMutex);
        return m_map;
    }

public slots:
    void run();

signals:
    void phaseChanged(int phase, const QString &label);
    void progress(quint64 done, quint64 total, double bytesPerSecond);
    void badSectorsChanged(quint64 count);
    void sectorMapReady();
    void logLine(const QString &line);
    void finished(const dfir::AcquisitionResult &result);

private:
    bool acquire(AcquisitionResult &res);
    void verify(AcquisitionResult &res, const QString &firstSegment);
    void writeRecords(AcquisitionResult &res);
    void setPhase(Phase p, const QString &label);
    void emitProgress(quint64 done, quint64 total, bool force = false);

    AcquisitionSettings m_settings;
    AuditLog m_log;
    std::atomic_bool m_cancel{false};
    mutable QMutex m_mapMutex;
    std::shared_ptr<SectorMap> m_map;

    // progress throttling / speed estimate
    qint64 m_lastEmitMs = 0;
    qint64 m_windowStartMs = 0;
    quint64 m_windowStartBytes = 0;
    double m_speed = 0.0;
};

} // namespace dfir
