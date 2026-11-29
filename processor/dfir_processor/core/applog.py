"""Application log: a rotating file for troubleshooting.

    %LOCALAPPDATA%/DFIR-Suite/DFIR Processor/logs/<name>.log   (5 MB x 5 files)

Normal logging records what the Processor does (evidence opened, modules run,
errors with full tracebacks). Detailed logging (Settings, or --debug) adds
debug messages from the Processor and from dissect. Everything written to a
case's own logs/processor.log is copied here too.
"""

from __future__ import annotations

import logging
import logging.handlers
import os
import platform
import sys
import threading
import time
from pathlib import Path

FORMAT = "%(asctime)s.%(msecs)03dZ %(levelname)-7s [%(threadName)s] %(name)s: %(message)s"
_handler: logging.Handler | None = None
_file: Path | None = None


def log_dir() -> Path:
    base = os.environ.get("LOCALAPPDATA") or str(Path.home() / ".local" / "share")
    return Path(base) / "DFIR-Suite" / "DFIR Processor" / "logs"


def log_file() -> Path | None:
    return _file


def setup(name: str = "dfir-processor", debug: bool = False) -> Path | None:
    """Start file logging (once per process). Returns the log file, or None if it cannot be written."""
    global _handler, _file
    # Only the parent "dissect" logger is configured here: dissect installs a TRACE-capable logger class when
    # it is imported, and a child logger created before that (e.g. "dissect.target.plugin") would break it.
    root = logging.getLogger()
    if _handler is None:
        try:
            d = log_dir()
            d.mkdir(parents=True, exist_ok=True)
            _file = d / f"{name}.log"
            _handler = logging.handlers.RotatingFileHandler(_file, maxBytes=5 * 1024 * 1024, backupCount=5,
                                                            encoding="utf-8", delay=False)
        except OSError:
            _handler, _file = logging.NullHandler(), None
        fmt = logging.Formatter(FORMAT, datefmt="%Y-%m-%dT%H:%M:%S")
        fmt.converter = time.gmtime
        _handler.setFormatter(fmt)
        root.addHandler(_handler)
        _install_hooks()
    set_debug(debug)
    from .. import __version__
    logging.getLogger("dfir").info(
        "---- DFIR Processor %s (%s) | Python %s | %s | %s | detailed logging %s | args %s",
        __version__, "exe" if getattr(sys, "frozen", False) else "source", platform.python_version(),
        platform.platform(), platform.node(), "on" if debug else "off", sys.argv[1:])
    return _file


def set_debug(debug: bool) -> None:
    logging.getLogger().setLevel(logging.DEBUG if debug else logging.INFO)
    logging.getLogger("dfir").setLevel(logging.DEBUG if debug else logging.INFO)
    # dissect is very chatty below INFO; its warnings (e.g. "no OS plugin found") are always kept
    logging.getLogger("dissect").setLevel(logging.DEBUG if debug else logging.WARNING)
    logging.getLogger("flow.record").setLevel(logging.INFO if debug else logging.WARNING)
    if _handler is not None:
        logging.getLogger("dfir").info("Detailed logging %s", "on" if debug else "off")


def _install_hooks() -> None:
    crash = logging.getLogger("dfir.crash")
    previous = sys.excepthook

    def excepthook(t, v, tb):
        crash.critical("Unhandled exception", exc_info=(t, v, tb))
        if previous and previous is not sys.__excepthook__:
            previous(t, v, tb)
        elif sys.stderr:
            sys.__excepthook__(t, v, tb)

    sys.excepthook = excepthook

    def thread_hook(args):
        crash.critical("Unhandled exception in thread %s", getattr(args.thread, "name", "?"),
                       exc_info=(args.exc_type, args.exc_value, args.exc_traceback))

    threading.excepthook = thread_hook

    try:   # Qt warnings (e.g. failed image loads, style sheet errors)
        from PySide6.QtCore import QtMsgType, qInstallMessageHandler
        qt = logging.getLogger("dfir.qt")
        levels = {QtMsgType.QtDebugMsg: logging.DEBUG, QtMsgType.QtInfoMsg: logging.INFO,
                  QtMsgType.QtWarningMsg: logging.WARNING, QtMsgType.QtCriticalMsg: logging.ERROR,
                  QtMsgType.QtFatalMsg: logging.CRITICAL}

        def qt_handler(mode, context, message):
            qt.log(levels.get(mode, logging.INFO), message)

        qInstallMessageHandler(qt_handler)
    except Exception:
        pass


def root_cause(e: BaseException) -> BaseException:
    """The innermost exception of a chain (dissect wraps the real reason several times)."""
    seen = set()
    while (e.__cause__ or e.__context__) and id(e) not in seen:
        seen.add(id(e))
        e = e.__cause__ or e.__context__
    return e


def describe(e: BaseException) -> str:
    """'Outer error' plus the root cause when it says something different."""
    text = f"{type(e).__name__}: {e}"
    inner = root_cause(e)
    if inner is not e:
        text += f"\nCause: {type(inner).__name__}: {inner}"
    return text
