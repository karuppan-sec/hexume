#include "ThemeSwitch.h"

#include <QPainter>
#include <QPainterPath>
#include <QPropertyAnimation>
#include <QtMath>

namespace dfir {

namespace {

QColor mix(const QColor &a, const QColor &b, qreal t)
{
    return QColor::fromRgbF(a.redF() + (b.redF() - a.redF()) * t, a.greenF() + (b.greenF() - a.greenF()) * t,
                            a.blueF() + (b.blueF() - a.blueF()) * t, a.alphaF() + (b.alphaF() - a.alphaF()) * t);
}

void drawMoon(QPainter &p, QPointF c, qreal r, const QColor &color)
{
    QPainterPath disc, bite;
    disc.addEllipse(c, r, r);
    bite.addEllipse(QPointF(c.x() + r * 0.55, c.y() - r * 0.45), r * 0.82, r * 0.82);
    p.fillPath(disc.subtracted(bite), color);
}

void drawSun(QPainter &p, QPointF c, qreal r, const QColor &color)
{
    p.setPen(Qt::NoPen);
    p.setBrush(color);
    p.drawEllipse(c, r * 0.42, r * 0.42);
    p.setPen(QPen(color, qMax(1.4, r * 0.16), Qt::SolidLine, Qt::RoundCap));
    for (int i = 0; i < 8; ++i) {
        const qreal a = M_PI / 4 * i;
        const QPointF d(qCos(a), qSin(a));
        p.drawLine(c + d * r * 0.66, c + d * r * 0.98);
    }
}

const QColor kTrackDark(0x0b, 0x4a, 0x66), kKnobDark(0x22, 0xc3, 0xd6), kIconOnKnobDark(0x06, 0x21, 0x2e);
const QColor kTrackLight(0xd6, 0xe2, 0xee), kKnobLight(Qt::white), kIconOnKnobLight(0xf5, 0xa3, 0x00);

} // namespace

ThemeSwitch::ThemeSwitch(bool dark, QWidget *parent) : QAbstractButton(parent)
{
    setCheckable(true);
    setChecked(dark);
    setCursor(Qt::PointingHandCursor);
    setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    setFocusPolicy(Qt::TabFocus);
    setAccessibleName(tr("Dark mode"));
    m_pos = dark ? 0.0 : 1.0;
    m_anim = new QPropertyAnimation(this, "knob", this);
    m_anim->setDuration(180);
    m_anim->setEasingCurve(QEasingCurve::OutCubic);
    connect(this, &QAbstractButton::toggled, this, [this](bool on) {
        updateTip();
        m_anim->stop();
        m_anim->setStartValue(m_pos);
        m_anim->setEndValue(on ? 0.0 : 1.0);
        m_anim->start();
    });
    updateTip();
}

QSize ThemeSwitch::sizeHint() const
{
    return {60, 30};
}

void ThemeSwitch::setKnob(qreal v)
{
    m_pos = v;
    update();
}

void ThemeSwitch::updateTip()
{
    setToolTip(isChecked() ? tr("Switch to light appearance") : tr("Switch to dark appearance"));
}

void ThemeSwitch::paintEvent(QPaintEvent *)
{
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    const qreal t = m_pos;
    const QRectF r(1, 1, width() - 2, height() - 2);
    p.setPen(t > 0.5 ? QPen(QColor(0, 0, 0, 30), 1) : QPen(Qt::NoPen));
    p.setBrush(mix(kTrackDark, kTrackLight, t));
    p.drawRoundedRect(r, r.height() / 2, r.height() / 2);

    const qreal d = r.height() - 6;                       // knob diameter
    const QPointF leftC(r.left() + 3 + d / 2, r.center().y()), rightC(r.right() - 3 - d / 2, r.center().y());
    const qreal iconR = d * 0.36;
    p.setOpacity(0.55 * t);                               // resting icons on the track
    drawMoon(p, leftC, iconR, QColor(0x5b, 0x6b, 0x7d));
    p.setOpacity(0.7 * (1 - t));
    drawSun(p, rightC, iconR, QColor(0x9f, 0xd8, 0xe6));
    p.setOpacity(1.0);

    const QPointF kc = leftC + (rightC - leftC) * t;
    p.setPen(Qt::NoPen);
    p.setBrush(QColor(0, 0, 0, 40));
    p.drawEllipse(kc + QPointF(0, 0.8), d / 2, d / 2);
    p.setBrush(mix(kKnobDark, kKnobLight, t));
    p.drawEllipse(kc, d / 2, d / 2);
    if (t < 0.5) {
        p.setOpacity(1 - t * 2);
        drawMoon(p, kc, iconR, kIconOnKnobDark);
    } else {
        p.setOpacity(t * 2 - 1);
        drawSun(p, kc, iconR, kIconOnKnobLight);
    }
    p.setOpacity(1.0);
    if (hasFocus()) {
        p.setPen(QPen(QColor(0x1f, 0x6f, 0xeb), 2));
        p.setBrush(Qt::NoBrush);
        p.drawRoundedRect(r.adjusted(-0.5, -0.5, 0.5, 0.5), r.height() / 2, r.height() / 2);
    }
}

} // namespace dfir
