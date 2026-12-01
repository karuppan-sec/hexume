#include "core/Types.h"
#include "gui/MainWindow.h"
#include "gui/Theme.h"
#include "Version.h"

#include <QApplication>
#include <QSettings>

// First start after the rename to Hexume Imager: copy the settings saved as "DFIR Imager".
static void carryOverSettings()
{
    QSettings now;
    if (now.value(QStringLiteral("meta/carriedOver"), false).toBool())
        return;
    QSettings old(QStringLiteral("DFIR-Suite"), QStringLiteral("DFIR Imager"));
    for (const QString &key : old.allKeys())
        if (!now.contains(key))
            now.setValue(key, old.value(key));
    now.setValue(QStringLiteral("meta/carriedOver"), true);
}

int main(int argc, char *argv[])
{
    QApplication app(argc, argv);
    QApplication::setApplicationName(QStringLiteral(DFIR_APP_NAME));
    QApplication::setApplicationVersion(QStringLiteral(DFIR_VERSION_STRING));
    QApplication::setOrganizationName(QStringLiteral("Hexume"));
    carryOverSettings();
    qRegisterMetaType<dfir::AcquisitionResult>("dfir::AcquisitionResult");
    dfir::applyTheme(app);

    dfir::MainWindow w;
    w.show();
    return app.exec();
}
