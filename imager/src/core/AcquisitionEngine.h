// Disk imaging: read source -> hash -> write image -> verify -> record.
#pragma once

#include "AuditLog.h"
#include "Engine.h"

#include <QMutex>

#include <memory>

namespace dfir {

class SectorMap;

class AcquisitionEngine : public EngineBase {
    Q_OBJECT
public:
    explicit AcquisitionEngine(AcquisitionSettings settings, QObject *parent = nullptr);

    const AcquisitionSettings &settings() const { return m_settings; }
    // Live sector map (valid after sectorMapReady). Thread-safe.
    std::shared_ptr<SectorMap> sectorMap() const
    {
        QMutexLocker lock(&m_mapMutex);
        return m_map;
    }

public slots:
    void run() override;

signals:
    void sectorMapReady();

private:
    bool acquire(AcquisitionResult &res);
    void verify(AcquisitionResult &res, const QString &firstSegment);
    void writeRecords(AcquisitionResult &res);
    void setPhase(Phase p, const QString &label);

    AcquisitionSettings m_settings;
    AuditLog m_log;
    mutable QMutex m_mapMutex;
    std::shared_ptr<SectorMap> m_map;
};

} // namespace dfir
