#include "core/Types.h"
#include "gui/MainWindow.h"
#include "gui/Theme.h"
#include "Version.h"

#include <QApplication>

int main(int argc, char *argv[])
{
    QApplication app(argc, argv);
    QApplication::setApplicationName(QStringLiteral(DFIR_APP_NAME));
    QApplication::setApplicationVersion(QStringLiteral(DFIR_VERSION_STRING));
    QApplication::setOrganizationName(QStringLiteral("DFIR-Suite"));
    qRegisterMetaType<dfir::AcquisitionResult>("dfir::AcquisitionResult");
    dfir::applyTheme(app);

    dfir::MainWindow w;
    w.show();
    return app.exec();
}
