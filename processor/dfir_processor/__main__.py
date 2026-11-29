"""Entry point:  python -m dfir_processor   (or dfir-processor.exe)

    dfir-processor                       start the application
    dfir-processor --self-test OUT.json  check the installation, write a report
                   [--evidence PATH] [--ez-folder DIR]
"""

import sys


def main() -> int:
    args = sys.argv[1:]
    if args and args[0] == "--self-test":
        from .selftest import run

        def opt(name):
            return args[args.index(name) + 1] if name in args and args.index(name) + 1 < len(args) else None

        out = args[1] if len(args) > 1 and not args[1].startswith("--") else "dfir-processor-selftest.json"
        return run(out, evidence=opt("--evidence"), ez_folder=opt("--ez-folder"))

    from PySide6.QtWidgets import QApplication

    from . import APP_NAME
    from .gui import theme
    from .gui.main_window import MainWindow

    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setOrganizationName("DFIR-Suite")
    theme.apply(app)
    w = MainWindow()
    w.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
