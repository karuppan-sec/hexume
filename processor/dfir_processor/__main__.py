"""Entry point:  python -m dfir_processor   (or dfir-processor.exe)

    dfir-processor                       start the application
    dfir-processor --self-test OUT.json  check the installation, write a report
                   [--evidence PATH] [--ez-folder DIR]
    dfir-processor --mount EVIDENCE DRIVE [--label NAME] [--status FILE]
                                         read-only, no-execute mount (needs WinFsp);
                                         runs until the process is stopped
    --debug                              detailed logging for this run (also: Settings > Logging)

Log files: %LOCALAPPDATA%/DFIR-Suite/DFIR Processor/logs/
"""

import sys


def _debug_setting(args: list[str]) -> bool:
    if "--debug" in args:
        return True
    try:
        from PySide6.QtCore import QSettings
        return QSettings("DFIR-Suite", "DFIR Processor").value("log/debug", False) in (True, "true", "1", 1)
    except Exception:
        return False


def main() -> int:
    args = sys.argv[1:]
    if args and args[0] == "--self-test":
        from .core import applog
        from .selftest import run

        applog.setup("dfir-processor-selftest", debug=_debug_setting(args))

        def opt(name):
            return args[args.index(name) + 1] if name in args and args.index(name) + 1 < len(args) else None

        out = args[1] if len(args) > 1 and not args[1].startswith("--") else "dfir-processor-selftest.json"
        return run(out, evidence=opt("--evidence"), ez_folder=opt("--ez-folder"))

    if args and args[0] == "--mount" and len(args) >= 3:
        from .core.mount import run_mount

        def opt2(name):
            return args[args.index(name) + 1] if name in args and args.index(name) + 1 < len(args) else None

        return run_mount(args[1], args[2], label=opt2("--label") or "Evidence", status_file=opt2("--status"))

    from .core import applog

    applog.setup("dfir-processor", debug=_debug_setting(args))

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
