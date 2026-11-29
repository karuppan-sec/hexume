#include "Theme.h"

#include <QApplication>
#include <QColor>
#include <QFile>
#include <QFontDatabase>
#include <QPalette>
#include <QSettings>
#include <QStyleFactory>

namespace dfir {

bool darkThemeEnabled()
{
    return QSettings().value(QStringLiteral("ui/dark"), false).toBool();
}

void setDarkThemeEnabled(bool dark)
{
    QSettings().setValue(QStringLiteral("ui/dark"), dark);
}

QColor themeColor(const QString &role)
{
    const bool dark = darkThemeEnabled();
    if (role == QLatin1String("text"))      return dark ? QColor(0xe6, 0xed, 0xf3) : QColor(0x1d, 0x1d, 0x1f);
    if (role == QLatin1String("secondary")) return dark ? QColor(0x8b, 0x9b, 0xb0) : QColor(0x6e, 0x6e, 0x73);
    if (role == QLatin1String("tertiary"))  return dark ? QColor(0x6e, 0x7d, 0x91) : QColor(0xa1, 0xa1, 0xa6);
    if (role == QLatin1String("accent"))    return dark ? QColor(0x58, 0xa6, 0xff) : QColor(0x00, 0x71, 0xe3);
    if (role == QLatin1String("success"))   return dark ? QColor(0x3f, 0xb9, 0x50) : QColor(0x24, 0x8a, 0x3d);
    if (role == QLatin1String("selection")) return dark ? QColor(0x1f, 0x6f, 0xeb, 60) : QColor(0xe3, 0xe3, 0xe8);
    if (role == QLatin1String("danger"))    return dark ? QColor(0xf8, 0x51, 0x49) : QColor(0xff, 0x3b, 0x30);
    return dark ? Qt::white : Qt::black;
}

void applyTheme(QApplication &app)
{
    app.setStyle(QStyleFactory::create(QStringLiteral("Fusion")));
    const bool dark = darkThemeEnabled();

    QFont f = app.font();
    for (const char *fam : {"Segoe UI Variable Text", "Segoe UI", "Inter", "Noto Sans"}) {
        if (QFontDatabase::families().contains(QLatin1String(fam))) {
            f.setFamily(QLatin1String(fam));
            break;
        }
    }
    f.setPointSizeF(10);
    app.setFont(f);

    QPalette p;
    if (dark) {
        const QColor bg(0x0d, 0x11, 0x17), panel(0x16, 0x1b, 0x22), text(0xe6, 0xed, 0xf3), muted(0x8b, 0x9b, 0xb0);
        p.setColor(QPalette::Window, bg);
        p.setColor(QPalette::WindowText, text);
        p.setColor(QPalette::Base, panel);
        p.setColor(QPalette::AlternateBase, QColor(0x1b, 0x22, 0x2c));
        p.setColor(QPalette::Text, text);
        p.setColor(QPalette::Button, panel);
        p.setColor(QPalette::ButtonText, text);
        p.setColor(QPalette::Highlight, QColor(0x1f, 0x6f, 0xeb));
        p.setColor(QPalette::HighlightedText, Qt::white);
        p.setColor(QPalette::ToolTipBase, panel);
        p.setColor(QPalette::ToolTipText, text);
        p.setColor(QPalette::PlaceholderText, QColor(0x6e, 0x7d, 0x91));
        p.setColor(QPalette::Link, QColor(0x58, 0xa6, 0xff));
        for (auto role : {QPalette::Text, QPalette::ButtonText, QPalette::WindowText})
            p.setColor(QPalette::Disabled, role, muted);
    } else {
        const QColor text(0x1d, 0x1d, 0x1f);
        p.setColor(QPalette::Window, QColor(0xfb, 0xfb, 0xfd));
        p.setColor(QPalette::WindowText, text);
        p.setColor(QPalette::Base, Qt::white);
        p.setColor(QPalette::AlternateBase, QColor(0xfa, 0xfa, 0xfc));
        p.setColor(QPalette::Text, text);
        p.setColor(QPalette::Button, QColor(0xf2, 0xf2, 0xf7));
        p.setColor(QPalette::ButtonText, text);
        p.setColor(QPalette::Highlight, QColor(0x00, 0x71, 0xe3));
        p.setColor(QPalette::HighlightedText, Qt::white);
        p.setColor(QPalette::ToolTipBase, Qt::white);
        p.setColor(QPalette::ToolTipText, text);
        p.setColor(QPalette::PlaceholderText, QColor(0x86, 0x86, 0x8b));
        p.setColor(QPalette::Link, QColor(0x00, 0x71, 0xe3));
        for (auto role : {QPalette::Text, QPalette::ButtonText, QPalette::WindowText})
            p.setColor(QPalette::Disabled, role, QColor(0xa1, 0xa1, 0xa6));
    }
    app.setPalette(p);

    QFile qss(dark ? QStringLiteral(":/style/dark.qss") : QStringLiteral(":/style/light.qss"));
    if (qss.open(QIODevice::ReadOnly))
        app.setStyleSheet(QString::fromUtf8(qss.readAll()));
}

} // namespace dfir
