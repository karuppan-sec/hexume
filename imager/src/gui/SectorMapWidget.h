// Live grid view of the source media: one cell per equal slice of the disk.
// Grey = not read, blue = reading, green = imaged, teal = verified,
// amber = slow / recovered after retries, red = contains bad sectors.
#pragma once

#include "core/SectorMap.h"

#include <QTimer>
#include <QWidget>

#include <memory>

namespace dfir {

class SectorMapWidget : public QWidget {
    Q_OBJECT
public:
    explicit SectorMapWidget(QWidget *parent = nullptr);

    void setMap(std::shared_ptr<SectorMap> map);
    std::shared_ptr<SectorMap> map() const { return m_map; }
    // Live: poll the map ~6x per second. Off: paint once (finished acquisition).
    void setLive(bool live);
    void clear();

    QSize sizeHint() const override { return {900, 320}; }
    QSize minimumSizeHint() const override { return {320, 160}; }

protected:
    void paintEvent(QPaintEvent *) override;
    void resizeEvent(QResizeEvent *) override;
    void mouseMoveEvent(QMouseEvent *) override;
    void leaveEvent(QEvent *) override;

private:
    void refresh();
    QRectF gridArea() const;

    std::shared_ptr<SectorMap> m_map;
    sectormap::Layout m_layout;
    QVector<quint8> m_cells;
    QTimer m_timer;
    int m_hover = -1;
};

} // namespace dfir
