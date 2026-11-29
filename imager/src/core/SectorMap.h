// Live per-block state of the source media, shared between the acquisition
// engine (writer, worker threads) and the GUI (reader, polling). Lock-free:
// every block is one relaxed atomic byte.
#pragma once

#include "Types.h"

#include <QColor>
#include <QRectF>
#include <QVector>

#include <atomic>
#include <memory>
#include <vector>

class QImage;
class QPainter;

namespace dfir {

class SectorMap {
public:
    enum State : quint8 { Pending = 0, Reading, Ok, Slow, Bad };

    SectorMap(quint64 totalBytes, quint32 blockSize, quint32 sectorSize);

    quint64 totalBytes() const { return m_total; }
    quint32 blockSize() const { return m_blockSize; }
    quint32 sectorSize() const { return m_sectorSize; }
    quint64 blockCount() const { return quint64(m_states.size()); }

    void setBlock(quint64 index, State s)
    {
        if (index < m_states.size())
            m_states[size_t(index)].store(s, std::memory_order_relaxed);
    }
    State block(quint64 index) const { return State(m_states[size_t(index)].load(std::memory_order_relaxed)); }

    void addBadSector() { m_badSectors.fetch_add(1, std::memory_order_relaxed); }
    quint64 badSectors() const { return m_badSectors.load(std::memory_order_relaxed); }
    void setVerifiedBytes(quint64 b) { m_verified.store(b, std::memory_order_relaxed); }
    quint64 verifiedBytes() const { return m_verified.load(std::memory_order_relaxed); }

    struct Counts { quint64 pending = 0, reading = 0, ok = 0, slow = 0, bad = 0; };
    Counts counts() const;

private:
    quint64 m_total;
    quint32 m_blockSize;
    quint32 m_sectorSize;
    std::vector<std::atomic<quint8>> m_states;
    std::atomic<quint64> m_badSectors{0};
    std::atomic<quint64> m_verified{0};
};

// Turns a SectorMap into a grid of cells and paints it. Shared by the live
// widget and the PNG written next to the image (so both look identical).
namespace sectormap {

enum Cell : quint8 { CPending = 0, CReading, COk, CVerified, CSlow, CBad, CCount };

struct Layout {
    int cols = 0;
    int rows = 0;
    int cells = 0;
    double cell = 0;   // cell edge in px
    double gap = 0;
    QRectF grid;
    int cellAt(const QPointF &p) const;   // -1 if outside
    QRectF cellRect(int index) const;
};

Layout layoutFor(const QRectF &area, quint64 blockCount, double targetCell = 12.0);
QVector<quint8> aggregate(const SectorMap &map, int cells);
// Blocks covered by a cell: [first, last)
void cellBlocks(int cell, int cells, quint64 blockCount, quint64 *first, quint64 *last);

QColor color(Cell c, bool lightBackground = false);
QString label(Cell c);

void paintGrid(QPainter &p, const Layout &layout, const QVector<quint8> &cellStates, bool light = false);
// Legend row ("■ Not read  ■ Reading ..."), returns the height used.
double paintLegend(QPainter &p, const QRectF &area, bool light = false);
// Stand-alone image (legend + grid + caption) for reports.
QImage renderImage(const SectorMap &map, const QSize &size, bool light, const QString &caption);

} // namespace sectormap

// GNU ddrescue-compatible mapfile so ddrescueview, UFS Explorer, etc. can open
// the acquisition map. Unreadable sectors -> '-', read -> '+', not read -> '?'.
bool writeDdrescueMapfile(const QString &path, quint64 totalBytes, quint32 sectorSize, quint64 bytesProcessed,
                          const QVector<ReadErrorRange> &errors, const QDateTime &started, bool finished,
                          QString *error);

} // namespace dfir
