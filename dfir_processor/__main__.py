"""Entry point:  python -m dfir_processor   (or hexume.exe)

    hexume                               start the application
    hexume --self-test OUT.json          check the installation, write a report
                   [--evidence PATH] [--ez-folder DIR]
    hexume --mount EVIDENCE DRIVE [--label NAME] [--status FILE]
                                         read-only, no-execute mount (needs WinFsp);
                                         runs until the process is stopped
    --debug                              detailed logging for this run (also: Settings > Logging)

Log files: %LOCALAPPDATA%/Hexume/logs/
"""

import sys


def _debug_setting(args: list[str]) -> bool:
    if "--debug" in args:
        return True
    try:
        from PySide6.QtCore import QSettings

        from . import SETTINGS
        return QSettings(*SETTINGS).value("log/debug", False) in (True, "true", "1", 1)
    except Exception:
        return False


def _carry_over_settings() -> None:
    """First start after the rename to Hexume: copy the settings saved as "DFIR Processor"."""
    try:
        from PySide6.QtCore import QSettings

        from . import OLD_SETTINGS, SETTINGS
        new = QSettings(*SETTINGS)
        if new.value("meta/carried_over", False) in (True, "true", "1", 1):
            return
        old = QSettings(*OLD_SETTINGS)
        for key in old.allKeys():
            if not new.contains(key):
                new.setValue(key, old.value(key))
        new.setValue("meta/carried_over", True)
        new.sync()
    except Exception:
        pass


def main() -> int:
    args = sys.argv[1:]
    if args and args[0] == "--self-test":
        from .core import applog
        from .selftest import run

        applog.setup("hexume-selftest", debug=_debug_setting(args))

        def opt(name):
            return args[args.index(name) + 1] if name in args and args.index(name) + 1 < len(args) else None

        out = args[1] if len(args) > 1 and not args[1].startswith("--") else "hexume-selftest.json"
        return run(out, evidence=opt("--evidence"), ez_folder=opt("--ez-folder"))

    if args and args[0] == "--mount" and len(args) >= 3:
        from .core.mount import run_mount

        def opt2(name):
            return args[args.index(name) + 1] if name in args and args.index(name) + 1 < len(args) else None

        return run_mount(args[1], args[2], label=opt2("--label") or "Evidence", status_file=opt2("--status"))

    from .core import applog

    applog.setup("hexume", debug=_debug_setting(args))

    from PySide6.QtWidgets import QApplication

    from . import APP_NAME, SETTINGS
    from .gui import theme
    from .gui.main_window import MainWindow

    _carry_over_settings()
    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setOrganizationName(SETTINGS[0])
    if sys.platform == "win32" and not getattr(sys, "frozen", False):
        # run from source: without its own id the taskbar shows Python's icon
        import ctypes
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Hexume")
    app.setWindowIcon(theme.app_icon())
    theme.apply(app)
    w = MainWindow()
    w.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
