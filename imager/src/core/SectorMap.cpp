#include "SectorMap.h"

#include "Version.h"

#include <QFontMetricsF>
#include <QImage>
#include <QPainter>
#include <QPainterPath>
#include <QSaveFile>
#include <QTextStream>

#include <algorithm>
#include <cmath>

namespace dfir {

SectorMap::SectorMap(quint64 totalBytes, quint32 blockSize, quint32 sectorSize)
    : m_total(totalBytes), m_blockSize(blockSize ? blockSize : 1u), m_sectorSize(sectorSize ? sectorSize : 512u),
      m_states(size_t((totalBytes + m_blockSize - 1) / m_blockSize))
{
    for (auto &s : m_states)
        s.store(Pending, std::memory_order_relaxed);
}

SectorMap::Counts SectorMap::counts() const
{
    Counts c;
    for (const auto &s : m_states) {
        switch (s.load(std::memory_order_relaxed)) {
        case Pending: ++c.pending; break;
        case Reading: ++c.reading; break;
        case Ok:      ++c.ok; break;
        case Slow:    ++c.slow; break;
        case Bad:     ++c.bad; break;
        }
    }
    return c;
}

// ===========================================================================
namespace sectormap {

int Layout::cellAt(const QPointF &p) const
{
    if (cells <= 0 || !grid.adjusted(0, 0, gap, gap).contains(p))
        return -1;
    const double step = cell + gap;
    const int c = int((p.x() - grid.left()) / step);
    const int r = int((p.y() - grid.top()) / step);
    if (c < 0 || c >= cols || r < 0 || r >= rows)
        return -1;
    const int idx = r * cols + c;
    return idx < cells ? idx : -1;
}

QRectF Layout::cellRect(int index) const
{
    const double step = cell + gap;
    const int r = index / cols;
    const int c = index % cols;
    return QRectF(grid.left() + c * step, grid.top() + r * step, cell, cell);
}

Layout layoutFor(const QRectF &area, quint64 blockCount, double targetCell)
{
    Layout l;
    if (area.width() < 4 || area.height() < 4 || blockCount == 0)
        return l;
    const double ratio = 0.22;                     // gap relative to cell
    double cell = targetCell;
    auto fit = [&](double c, int *cols, int *rows) {
        const double g = std::max(1.0, c * ratio);
        *cols = std::max(1, int((area.width() + g) / (c + g)));
        *rows = std::max(1, int((area.height() + g) / (c + g)));
    };
    int cols = 0, rows = 0;
    fit(cell, &cols, &rows);
    if (quint64(cols) * quint64(rows) > blockCount) {
        // Fewer blocks than cells: grow the cells (up to 30 px) so the grid
        // fills the area instead of leaving most of it empty.
        for (double c = 30.0; c >= targetCell; c -= 0.5) {
            int cc = 0, rr = 0;
            fit(c, &cc, &rr);
            const quint64 needRows = (blockCount + quint64(cc) - 1) / quint64(cc);
            if (needRows <= quint64(rr)) {
                cell = c;
                cols = cc;
                rows = int(needRows);
                break;
            }
        }
        l.cells = int(std::min<quint64>(blockCount, quint64(cols) * quint64(rows)));
        rows = (l.cells + cols - 1) / cols;
    } else {
        l.cells = cols * rows;
    }
    l.cols = cols;
    l.rows = rows;
    l.cell = cell;
    l.gap = std::max(1.0, cell * ratio);
    const double w = cols * cell + (cols - 1) * l.gap;
    const double h = rows * cell + (rows - 1) * l.gap;
    l.grid = QRectF(area.left() + (area.width() - w) / 2.0, area.top(), w, h);
    return l;
}

void cellBlocks(int cell, int cells, quint64 blockCount, quint64 *first, quint64 *last)
{
    *first = quint64(cell) * blockCount / quint64(cells);
    *last = std::max(*first + 1, quint64(cell + 1) * blockCount / quint64(cells));
    *last = std::min(*last, blockCount);
}

QVector<quint8> aggregate(const SectorMap &map, int cells)
{
    QVector<quint8> out(cells, CPending);
    const quint64 n = map.blockCount();
    if (cells <= 0 || n == 0)
        return out;
    const quint64 verified = map.verifiedBytes();
    for (int i = 0; i < cells; ++i) {
        quint64 b0, b1;
        cellBlocks(i, cells, n, &b0, &b1);
        bool bad = false, reading = false, pending = false, slow = false;
        for (quint64 b = b0; b < b1; ++b) {
            switch (map.block(b)) {
            case SectorMap::Bad:     bad = true; break;
            case SectorMap::Reading: reading = true; break;
            case SectorMap::Pending: pending = true; break;
            case SectorMap::Slow:    slow = true; break;
            case SectorMap::Ok:      break;
            }
            if (bad)
                break;
        }
        const quint64 cellEnd = std::min(map.totalBytes(), b1 * quint64(map.blockSize()));
        if (bad)          out[i] = CBad;
        else if (reading) out[i] = CReading;
        else if (pending) out[i] = CPending;
        else if (slow)    out[i] = CSlow;
        else if (verified && verified >= cellEnd) out[i] = CVerified;
        else              out[i] = COk;
    }
    return out;
}

QColor color(Cell c, bool light)
{
    switch (c) {
    case CPending:  return light ? QColor(0xd8, 0xde, 0xe4) : QColor(0x2a, 0x31, 0x3c);
    case CReading:  return QColor(0x38, 0x8b, 0xfd);
    case COk:       return QColor(0x2e, 0xa0, 0x43);
    case CVerified: return QColor(0x1f, 0x88, 0x7a);
    case CSlow:     return QColor(0xd2, 0x99, 0x22);
    case CBad:      return QColor(0xf8, 0x51, 0x49);
    default:        return Qt::gray;
    }
}

QString label(Cell c)
{
    switch (c) {
    case CPending:  return QStringLiteral("Not read");
    case CReading:  return QStringLiteral("Reading");
    case COk:       return QStringLiteral("Imaged");
    case CVerified: return QStringLiteral("Verified");
    case CSlow:     return QStringLiteral("Slow / retried");
    case CBad:      return QStringLiteral("Bad sector");
    default:        return {};
    }
}

void paintGrid(QPainter &p, const Layout &l, const QVector<quint8> &states, bool light)
{
    p.save();
    p.setRenderHint(QPainter::Antialiasing, l.cell >= 5);
    p.setPen(Qt::NoPen);
    const double radius = l.cell >= 6 ? l.cell * 0.22 : 0.0;
    QColor colors[CCount];
    for (int c = 0; c < CCount; ++c)
        colors[c] = color(Cell(c), light);
    for (int i = 0; i < l.cells && i < states.size(); ++i) {
        p.setBrush(colors[states[i] < CCount ? states[i] : 0]);
        if (radius > 0)
            p.drawRoundedRect(l.cellRect(i), radius, radius);
        else
            p.drawRect(l.cellRect(i));
    }
    p.restore();
}

double paintLegend(QPainter &p, const QRectF &area, bool light)
{
    p.save();
    QFont f = p.font();
    f.setPointSizeF(9.0);
    p.setFont(f);
    const QFontMetricsF fm(f);
    const double sq = fm.height() * 0.72;
    const double h = fm.height() + 6;
    // Centered row of "■ label" items.
    double total = 0;
    for (int c = 0; c < CCount; ++c)
        total += sq + 6 + fm.horizontalAdvance(label(Cell(c))) + 18;
    double x = area.left() + std::max(0.0, (area.width() - total) / 2.0);
    const double y = area.top();
    p.setRenderHint(QPainter::Antialiasing);
    for (int c = 0; c < CCount; ++c) {
        p.setPen(Qt::NoPen);
        p.setBrush(color(Cell(c), light));
        p.drawRoundedRect(QRectF(x, y + (h - sq) / 2.0, sq, sq), 2.5, 2.5);
        x += sq + 6;
        p.setPen(light ? QColor(0x41, 0x54, 0x6b) : QColor(0x8b, 0x9b, 0xb0));
        const QString t = label(Cell(c));
        p.drawText(QRectF(x, y, fm.horizontalAdvance(t) + 2, h), Qt::AlignVCenter | Qt::AlignLeft, t);
        x += fm.horizontalAdvance(t) + 18;
    }
    p.restore();
    return h;
}

QImage renderImage(const SectorMap &map, const QSize &size, bool light, const QString &caption)
{
    QImage img(size, QImage::Format_ARGB32_Premultiplied);
    img.fill(light ? Qt::white : QColor(0x16, 0x1b, 0x22));
    QPainter p(&img);
    QRectF area(12, 10, size.width() - 24, size.height() - 20);
    const double lh = paintLegend(p, area, light);
    area.setTop(area.top() + lh + 8);
    if (!caption.isEmpty()) {
        QFont f = p.font();
        f.setPointSizeF(8.5);
        p.setFont(f);
        const double ch = QFontMetricsF(f).height() + 4;
        p.setPen(light ? QColor(0x5b, 0x6b, 0x7f) : QColor(0x8b, 0x9b, 0xb0));
        p.drawText(QRectF(area.left(), area.bottom() - ch, area.width(), ch), Qt::AlignCenter, caption);
        area.setBottom(area.bottom() - ch - 6);
    }
    const Layout l = layoutFor(area, map.blockCount(), 9.0);
    paintGrid(p, l, aggregate(map, l.cells), light);
    p.end();
    return img;
}

} // namespace sectormap

// ===========================================================================
bool writeDdrescueMapfile(const QString &path, quint64 totalBytes, quint32 sectorSize, quint64 bytesProcessed,
                          const QVector<ReadErrorRange> &errors, const QDateTime &started, bool finished,
                          QString *error)
{
    struct Range { quint64 pos, size; char status; };
    QVector<Range> ranges;
    auto add = [&](quint64 pos, quint64 size, char st) {
        if (!size)
            return;
        if (!ranges.isEmpty() && ranges.last().status == st && ranges.last().pos + ranges.last().size == pos)
            ranges.last().size += size;
        else
            ranges.push_back({pos, size, st});
    };
    quint64 pos = 0;
    const quint64 done = std::min(bytesProcessed, totalBytes);
    for (const auto &e : errors) {
        const quint64 b = e.firstSector * sectorSize;
        const quint64 len = std::min(e.sectorCount * sectorSize, totalBytes > b ? totalBytes - b : 0);
        if (b >= done)
            break;
        add(pos, b - pos, '+');
        add(b, len, '-');
        pos = b + len;
    }
    if (pos < done)
        add(pos, done - pos, '+');
    if (done < totalBytes)
        add(done, totalBytes - done, '?');

    QSaveFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Text)) {
        if (error)
            *error = QStringLiteral("Cannot write %1: %2").arg(path, f.errorString());
        return false;
    }
    QTextStream ts(&f);
    auto hex = [](quint64 v) { return QStringLiteral("0x%1").arg(v, 8, 16, QLatin1Char('0')).toUpper().replace(QLatin1String("0X"), QLatin1String("0x")); };
    ts << "# Mapfile. Created by " << DFIR_APP_NAME << " " << DFIR_VERSION_STRING << "\n";
    ts << "# GNU ddrescue mapfile format: open with ddrescueview or any ddrescue-compatible tool.\n";
    ts << "# Start time:   " << started.toUTC().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss")) << " UTC\n";
    ts << "# Sector size:  " << sectorSize << "\n";
    ts << "# current_pos  current_status  current_pass\n";
    ts << hex(done >= totalBytes ? 0 : done) << "     " << (finished ? '+' : '?') << "               1\n";
    ts << "#      pos        size  status\n";
    for (const auto &r : ranges)
        ts << hex(r.pos) << "  " << hex(r.size) << "  " << r.status << "\n";
    ts.flush();
    if (!f.commit()) {
        if (error)
            *error = QStringLiteral("Cannot write %1: %2").arg(path, f.errorString());
        return false;
    }
    return true;
}

} // namespace dfir
