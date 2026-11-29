#pragma once

class QApplication;
class QColor;
class QString;

namespace dfir {

// Light (default) or dark appearance; the choice is remembered in QSettings.
bool darkThemeEnabled();
void setDarkThemeEnabled(bool dark);
void applyTheme(QApplication &app);

// A few colours code paints itself (step list, sector map) - theme aware.
QColor themeColor(const QString &role);   // "text" "secondary" "tertiary" "accent" "success" "selection"

} // namespace dfir
