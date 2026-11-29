// Common base of the acquisition engines (disk imaging, file collection).
// An engine lives in a worker QThread and talks to the GUI through signals.
#pragma once

#include "Types.h"

#include <QObject>

#include <atomic>

namespace dfir {

class EngineBase : public QObject {
    Q_OBJECT
public:
    enum Phase { Preparing, Acquiring, Finalizing, Verifying, Reporting, Done };
    Q_ENUM(Phase)

    explicit EngineBase(QObject *parent = nullptr) : QObject(parent) {}

    // Thread-safe; may be called directly from the GUI thread.
    void cancel() { m_cancel = true; }

public slots:
    virtual void run() = 0;

signals:
    void phaseChanged(int phase, const QString &label);
    void progress(quint64 done, quint64 total, double bytesPerSecond);
    void badSectorsChanged(quint64 count);                          // disk imaging
    void itemProgress(const QString &current, int done, int total, int failed);   // file collection
    void logLine(const QString &line);
    void finished(const dfir::AcquisitionResult &result);

protected:
    void emitProgress(quint64 done, quint64 total, bool force = false);
    void resetSpeed() { m_windowStartMs = 0; }

    std::atomic_bool m_cancel{false};

private:
    qint64 m_lastEmitMs = 0;
    qint64 m_windowStartMs = 0;
    quint64 m_windowStartBytes = 0;
    double m_speed = 0.0;
};

// Output files (image or container, log, case record, reports) that already
// exist for these settings. Acquisition refuses to start if this is non-empty.
QStringList existingOutputFiles(const AcquisitionSettings &settings);

} // namespace dfir
