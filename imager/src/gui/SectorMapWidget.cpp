#include "SectorMapWidget.h"
#include "Theme.h"

#include <QMouseEvent>
#include <QPainter>
#include <QToolTip>

#include <algorithm>

namespace dfir {

namespace {
constexpr double kLegendHeight = 28.0;
}

SectorMapWidget::SectorMapWidget(QWidget *parent) : QWidget(parent)
{
    setMouseTracking(true);
    setAttribute(Qt::WA_OpaquePaintEvent, false);
    m_timer.setInterval(160);
    connect(&m_timer, &QTimer::timeout, this, &SectorMapWidget::refresh);
}

void SectorMapWidget::setMap(std::shared_ptr<SectorMap> map)
{
    m_map = std::move(map);
    m_layout = {};
    refresh();
}

void SectorMapWidget::setLive(bool live)
{
    if (live)
        m_timer.start();
    else
        m_timer.stop();
    refresh();
}

void SectorMapWidget::clear()
{
    m_timer.stop();
    m_map.reset();
    m_cells.clear();
    m_layout = {};
    update();
}

QRectF SectorMapWidget::gridArea() const
{
    return QRectF(4, kLegendHeight + 8, width() - 8, height() - kLegendHeight - 12);
}

void SectorMapWidget::refresh()
{
    if (!m_map) {
        update();
        return;
    }
    const sectormap::Layout l = sectormap::layoutFor(gridArea(), m_map->blockCount());
    m_layout = l;
    m_cells = sectormap::aggregate(*m_map, l.cells);
    update();
}

void SectorMapWidget::resizeEvent(QResizeEvent *)
{
    refresh();
}

void SectorMapWidget::paintEvent(QPaintEvent *)
{
    QPainter p(this);
    const bool light = !darkThemeEnabled();
    sectormap::paintLegend(p, QRectF(0, 2, width(), kLegendHeight), light);
    if (!m_map || m_layout.cells == 0) {
        // Placeholder grid before the source is opened.
        sectormap::Layout l = sectormap::layoutFor(gridArea(), 100000);
        QVector<quint8> empty(l.cells, sectormap::CPending);
        sectormap::paintGrid(p, l, empty, light);
        return;
    }
    sectormap::paintGrid(p, m_layout, m_cells, light);
    if (m_hover >= 0 && m_hover < m_layout.cells) {
        p.setRenderHint(QPainter::Antialiasing);
        p.setPen(QPen(themeColor(QStringLiteral("text")), 1.5));
        p.setBrush(Qt::NoBrush);
        const double r = m_layout.cell * 0.22;
        p.drawRoundedRect(m_layout.cellRect(m_hover).adjusted(-1, -1, 1, 1), r, r);
    }
}

void SectorMapWidget::mouseMoveEvent(QMouseEvent *e)
{
    const int idx = m_map ? m_layout.cellAt(e->position()) : -1;
    if (idx != m_hover) {
        m_hover = idx;
        update();
    }
    if (idx < 0) {
        QToolTip::hideText();
        return;
    }
    quint64 b0, b1;
    sectormap::cellBlocks(idx, m_layout.cells, m_map->blockCount(), &b0, &b1);
    quint64 n[5] = {};
    for (quint64 b = b0; b < b1; ++b)
        ++n[m_map->block(b)];
    const quint64 bs = m_map->blockSize();
    const quint64 start = b0 * bs;
    const quint64 end = std::min(m_map->totalBytes(), b1 * bs);
    const quint64 ss = m_map->sectorSize();
    QString tip = QStringLiteral("<b>Cell %1 of %2</b><br>LBA %3 - %4<br>Offset %5 - %6 (%7)<br>")
                      .arg(idx + 1)
                      .arg(m_layout.cells)
                      .arg(start / ss)
                      .arg(end / ss - 1)
                      .arg(start)
                      .arg(end)
                      .arg(formatBytes(end - start));
    QStringList parts;
    if (n[SectorMap::Ok])      parts << QStringLiteral("%1 imaged").arg(n[SectorMap::Ok]);
    if (n[SectorMap::Slow])    parts << QStringLiteral("<span style='color:#d29922'>%1 slow/retried</span>").arg(n[SectorMap::Slow]);
    if (n[SectorMap::Bad])     parts << QStringLiteral("<span style='color:#f85149'>%1 with bad sectors</span>").arg(n[SectorMap::Bad]);
    if (n[SectorMap::Reading]) parts << QStringLiteral("%1 reading").arg(n[SectorMap::Reading]);
    if (n[SectorMap::Pending]) parts << QStringLiteral("%1 not read").arg(n[SectorMap::Pending]);
    tip += QStringLiteral("Blocks (%1 each): %2").arg(formatBytes(bs), parts.join(QStringLiteral(", ")));
    if (m_map->verifiedBytes() >= end)
        tip += QStringLiteral("<br><span style='color:#2bb3a0'>Verified</span>");
    QToolTip::showText(e->globalPosition().toPoint(), tip, this);
}

void SectorMapWidget::leaveEvent(QEvent *)
{
    m_hover = -1;
    update();
}

} // namespace dfir
