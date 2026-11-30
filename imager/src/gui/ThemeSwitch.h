#pragma once

#include <QAbstractButton>

class QPropertyAnimation;

namespace dfir {

// Dark / light switch with the moon and sun drawn inside the track. Checked = dark.
// The knob sits over the moon (left) in dark mode and over the sun (right) in light mode;
// the active icon is drawn on the knob, the other one faintly on the track.
// Same look as the DFIR Processor's ThemeSwitch.
class ThemeSwitch : public QAbstractButton {
    Q_OBJECT
    Q_PROPERTY(qreal knob READ knob WRITE setKnob)
public:
    explicit ThemeSwitch(bool dark, QWidget *parent = nullptr);
    QSize sizeHint() const override;
    qreal knob() const { return m_pos; }
    void setKnob(qreal v);

protected:
    void paintEvent(QPaintEvent *) override;

private:
    void updateTip();
    qreal m_pos = 1.0;      // 0 dark .. 1 light
    QPropertyAnimation *m_anim = nullptr;
};

} // namespace dfir
