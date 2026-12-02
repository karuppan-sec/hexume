"""Minimal, Apple-like theme: light (default) or dark, switched live from the sidebar.

Every colour lives in the LIGHT / DARK palettes below. The module-level names (TEXT,
ACCENT, ...) always hold the active palette, so code that reads `theme.X` while it paints
or builds HTML follows the switch; pages re-render on AppState.themeChanged.
The dark palette matches the Hexume Imager's dark appearance.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from PySide6.QtCore import QPointF, QSize, Qt
from PySide6.QtGui import QColor, QFont, QFontDatabase, QIcon, QPainter, QPalette, QPen, QPixmap
from PySide6.QtWidgets import QApplication

ASSETS = Path(__file__).parent / "assets"


def app_icon() -> QIcon:
    """The Hexume logo; each size is its own drawing (branding/make_branding.py)."""
    icon = QIcon()
    for size in (16, 20, 24, 32, 40, 48, 64, 128, 256):
        icon.addFile(str(ASSETS / f"hexume-{size}.png"), QSize(size, size))
    return icon


SETTING = "ui/dark"

LIGHT = dict(
    TEXT="#1d1d1f", SECONDARY="#6e6e73", TERTIARY="#86868b",
    ACCENT="#0071e3", ACCENT_HOVER="#0077ed", ACCENT_PRESSED="#006edb", ON_ACCENT="#ffffff",
    SIDEBAR="#f5f5f7", CONTENT="#fbfbfd", CARD="#ffffff", SEPARATOR="#e5e5ea", CONTROL="#f2f2f7",
    SUCCESS="#34c759", WARNING="#ff9f0a", DANGER="#ff3b30",
    SUCCESS_TEXT="#248a3d", WARNING_TEXT="#b25000", DANGER_TEXT="#d70015",   # readable text versions
    MUTED="#c7c7cc",                    # dot for waiting / stopped
    FIND_CELL="#ffefa6",                # search: background of a cell that contains the search text
    FIND_MATCH="#ffd60a",               # search: the matched characters themselves
    NAV_SELECTED="#e3e3e8", NAV_HOVER="#ececf0",
    BUTTON_BORDER="#e0e0e5", BUTTON_HOVER="#e9e9ee", BUTTON_PRESSED="#dedee3",
    DISABLED_TEXT="#b0b0b5", DISABLED_BG="#f5f5f7", DISABLED_BORDER="#ececf0", PRIMARY_DISABLED="#9cc4ef",
    INPUT="#ffffff", INPUT_BORDER="#d2d2d7", FOCUS="#7fb5f0", TEXT_SELECTION="#b3d7ff",
    VIEW="#ffffff", ALT_ROW="#fafafc", ROW_SELECTED="#dbe9fb", GRID="#eeeef2",
    SCROLL="#c7c7cc", SCROLL_HOVER="#aeaeb2", TRACK="#e8e8ed", TOGGLE_OFF="#e3e3e8", KNOB="#ffffff",
    INFO_BG="#f0f6ff", INFO_BORDER="#cfe1fa", WARN_BG="#fff8eb", WARN_BORDER="#ffe1a8",
    ERROR_BG="#fff2f1", ERROR_BORDER="#ffcdc9", STORY_BG="#fbfbfd",
    OK_BG="#effaf2", OK_BORDER="#bfe8cb",
)

DARK = dict(
    TEXT="#e6edf3", SECONDARY="#8b9bb0", TERTIARY="#6e7d91",
    ACCENT="#58a6ff", ACCENT_HOVER="#79b8ff", ACCENT_PRESSED="#4493f8", ON_ACCENT="#0d1117",
    SIDEBAR="#11161d", CONTENT="#0d1117", CARD="#161b22", SEPARATOR="#263040", CONTROL="#21262d",
    SUCCESS="#3fb950", WARNING="#d29922", DANGER="#f85149",
    SUCCESS_TEXT="#3fb950", WARNING_TEXT="#e3b341", DANGER_TEXT="#ff7b72",
    MUTED="#484f58",
    FIND_CELL="#4b3d0a", FIND_MATCH="#9e6a03",
    NAV_SELECTED="#1f2937", NAV_HOVER="#1b2230",
    BUTTON_BORDER="#30363d", BUTTON_HOVER="#2a313b", BUTTON_PRESSED="#1b2129",
    DISABLED_TEXT="#57606a", DISABLED_BG="#161b22", DISABLED_BORDER="#21262d", PRIMARY_DISABLED="#1f3d66",
    INPUT="#0d1117", INPUT_BORDER="#30363d", FOCUS="#1f6feb", TEXT_SELECTION="#1f4f8f",
    VIEW="#161b22", ALT_ROW="#1a2029", ROW_SELECTED="#1f3a5f", GRID="#222a35",
    SCROLL="#3a4350", SCROLL_HOVER="#4c5666", TRACK="#21262d", TOGGLE_OFF="#30363d", KNOB="#e6edf3",
    INFO_BG="#0f2138", INFO_BORDER="#1f4a7a", WARN_BG="#272010", WARN_BORDER="#5c4515",
    ERROR_BG="#2a1416", ERROR_BORDER="#6e2a2a", STORY_BG="#11161d",
    OK_BG="#10241a", OK_BORDER="#1f5a32",
)

DARK_MODE = False
globals().update(LIGHT)          # TEXT, ACCENT, ... = active palette


def set_dark(dark: bool) -> None:
    """Switch the module colours; call apply() afterwards to restyle the app."""
    global DARK_MODE
    DARK_MODE = bool(dark)
    globals().update(DARK if DARK_MODE else LIGHT)


def saved_dark() -> bool:
    from PySide6.QtCore import QSettings
    from .. import SETTINGS
    return QSettings(*SETTINGS).value(SETTING, False) in (True, "true", "1", 1)


def ui_font_family() -> str:
    fams = set(QFontDatabase.families())
    for f in ("Segoe UI Variable Text", "SF Pro Text", "Inter", "Segoe UI", "Helvetica Neue"):
        if f in fams:
            return f
    return QApplication.font().family()


def display_font_family() -> str:
    fams = set(QFontDatabase.families())
    for f in ("Segoe UI Variable Display", "SF Pro Display", "Inter", "Segoe UI"):
        if f in fams:
            return f
    return ui_font_family()


def icon_font_family() -> str | None:
    fams = set(QFontDatabase.families())
    for f in ("Segoe Fluent Icons", "Segoe MDL2 Assets"):
        if f in fams:
            return f
    return None


def _chevron() -> str:
    """Combo-box arrow in the current secondary colour (a stylesheet needs a file)."""
    path = Path(tempfile.gettempdir()) / f"hexume-chevron-{SECONDARY.lstrip('#')}.png"
    if not path.exists():
        pm = QPixmap(20, 12)
        pm.fill(Qt.transparent)
        p = QPainter(pm)
        p.setRenderHint(QPainter.Antialiasing)
        p.setPen(QPen(QColor(SECONDARY), 2.4, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
        p.drawPolyline([QPointF(3, 3), QPointF(10, 9), QPointF(17, 3)])
        p.end()
        pm.save(str(path))
    return path.as_posix()


def stylesheet() -> str:
    arrow = _chevron()
    disp = display_font_family()
    return f"""
* {{ color: {TEXT}; }}
QMainWindow, QDialog {{ background: {CONTENT}; }}
#content {{ background: {CONTENT}; }}

/* Sidebar */
#sidebar {{ background: {SIDEBAR}; border: none; border-right: 1px solid {SEPARATOR}; }}
#sidebar QListWidget {{ background: transparent; border: none; outline: 0; padding: 4px 10px; }}
#sidebar QListWidget::item {{ padding: 7px 10px; margin: 1px 0; border-radius: 7px; color: {TEXT}; }}
#sidebar QListWidget::item:selected {{ background: {NAV_SELECTED}; color: {TEXT}; }}
#sidebar QListWidget::item:hover:!selected {{ background: {NAV_HOVER}; }}
#sidebar QListWidget::item:disabled {{ color: {TERTIARY}; }}
#appName {{ font-family: "{disp}"; font-size: 13pt; font-weight: 600; padding: 2px 0 0 0; }}
#appCaption {{ color: {SECONDARY}; font-size: 8.5pt; }}

/* Typography */
#pageTitle {{ font-family: "{disp}"; font-size: 21pt; font-weight: 600; }}
#pageSubtitle {{ color: {SECONDARY}; font-size: 10.5pt; }}
#sectionTitle {{ font-size: 11pt; font-weight: 600; }}
#secondary {{ color: {SECONDARY}; }}
#tertiary {{ color: {TERTIARY}; font-size: 9pt; }}
#statValue {{ font-family: "{disp}"; font-size: 20pt; font-weight: 600; }}
#statLabel {{ color: {SECONDARY}; font-size: 9pt; }}
#heroTitle {{ font-family: "{disp}"; font-size: 30pt; font-weight: 600; }}
/* Evidence summary (guided intake, step 1) */
#evidenceName {{ font-family: "{disp}"; font-size: 15pt; font-weight: 600; }}
#statSub {{ color: {SECONDARY}; font-size: 10pt; }}
#fieldLabel {{ color: {SECONDARY}; }}
#fieldGroup {{ color: {TERTIARY}; font-size: 8.5pt; font-weight: 600; letter-spacing: 0.6px; }}
#card QLabel#segChip {{ background: {CONTROL}; border: 1px solid {SEPARATOR}; border-radius: 7px;
    padding: 4px 10px; }}
#card QLabel#segChip[bad="true"] {{ background: {ERROR_BG}; border: 1px solid {ERROR_BORDER}; color: {DANGER_TEXT}; }}

/* Cards */
#card {{ background: {CARD}; border: 1px solid {SEPARATOR}; border-radius: 12px; }}
#card QLabel {{ background: transparent; }}
/* Overview banner: where the case stands */
#banner {{ background: {INFO_BG}; border: 1px solid {INFO_BORDER}; border-radius: 12px; }}
#banner[tone="ok"] {{ background: {CARD}; border: 1px solid {SEPARATOR}; }}
#banner[tone="warn"] {{ background: {WARN_BG}; border: 1px solid {WARN_BORDER}; }}
#banner[tone="error"] {{ background: {ERROR_BG}; border: 1px solid {ERROR_BORDER}; }}
#banner[tone="verified"] {{ background: {OK_BG}; border: 1px solid {OK_BORDER}; }}
#banner QLabel {{ background: transparent; }}
#bannerTitle {{ font-family: "{disp}"; font-size: 13pt; font-weight: 600; }}
#bannerTitle[slim="true"] {{ font-family: "{disp}"; font-size: 10pt; font-weight: 500; }}
#bannerBody {{ color: {SECONDARY}; font-size: 10pt; }}
#emptyTitle {{ font-family: "{disp}"; font-size: 15pt; font-weight: 600; }}
#emptyBody {{ color: {SECONDARY}; font-size: 10pt; }}
/* Guided intake: big choice tiles, footer */
QPushButton#tile {{ background: {CARD}; border: 1px solid {SEPARATOR}; border-radius: 14px; padding: 0;
    text-align: left; font-weight: 400; }}
QPushButton#tile:hover {{ border: 1px solid {INPUT_BORDER}; background: {CARD}; }}
QPushButton#tile:pressed {{ background: {CONTROL}; }}
QPushButton#tile:checked {{ border: 2px solid {ACCENT}; background: {CARD}; }}
QPushButton#tile:disabled {{ background: {DISABLED_BG}; border: 1px solid {DISABLED_BORDER}; }}
#tileTitle {{ font-family: "{disp}"; font-size: 12.5pt; font-weight: 600; background: transparent; }}
#tileBody {{ color: {SECONDARY}; font-size: 9.5pt; background: transparent; }}
#intakeFooter {{ background: {CONTENT}; border-top: 1px solid {SEPARATOR}; }}
#rowSeparator {{ background: {SEPARATOR}; max-height: 1px; min-height: 1px; border: none; }}

/* Mimir: chips, panes, group list */
QPushButton#chip {{ background: {CONTROL}; border: 1px solid {BUTTON_BORDER}; border-radius: 13px; padding: 4px 12px;
    font-weight: 500; min-height: 16px; }}
QPushButton#chip:hover {{ background: {BUTTON_HOVER}; }}
QPushButton#chip:checked {{ background: {ROW_SELECTED}; border: 1px solid {ACCENT}; color: {TEXT}; }}
QPushButton#chip[active="true"] {{ background: {ROW_SELECTED}; border: 1px solid {ACCENT}; color: {TEXT}; }}
QToolButton#chipClear {{ background: transparent; border: none; color: {SECONDARY}; padding: 2px 6px;
    border-radius: 10px; font-size: 9pt; }}
QToolButton#chipClear:hover {{ background: {BUTTON_HOVER}; color: {TEXT}; }}
QPushButton#menuItem {{ background: transparent; border: none; border-radius: 6px; padding: 6px 10px;
    text-align: left; font-weight: 400; min-height: 16px; }}
QPushButton#menuItem:hover {{ background: {ACCENT}; color: {ON_ACCENT}; }}
QPushButton#menuItem:disabled {{ background: transparent; color: {DISABLED_TEXT}; }}
QPushButton#layer {{ background: {CONTROL}; border: 1px solid {BUTTON_BORDER}; border-radius: 13px;
    padding: 4px 12px; font-weight: 500; min-height: 16px; color: {SECONDARY}; }}
QPushButton#layer:hover {{ background: {BUTTON_HOVER}; }}
QPushButton#layer:checked {{ background: {CARD}; border: 1px solid {INPUT_BORDER}; color: {TEXT}; }}
#danger {{ color: {DANGER_TEXT}; font-size: 9pt; }}
QToolButton#chipMenu {{ background: transparent; border: none; color: {ACCENT}; padding: 4px 6px; font-weight: 500; }}
QToolButton#chipMenu::menu-indicator {{ image: none; width: 0; }}
QToolButton#more {{ background: transparent; border: none; border-radius: 7px; padding: 5px; }}
QToolButton#more:hover {{ background: {BUTTON_HOVER}; }}
QToolButton#more::menu-indicator {{ image: none; width: 0; }}
#paneTitle {{ color: {SECONDARY}; font-size: 9pt; font-weight: 600; }}
QListWidget#groups {{ background: {VIEW}; border: 1px solid {SEPARATOR}; border-radius: 10px; padding: 4px; outline: 0; }}
QListWidget#groups::item {{ padding: 2px 8px; border-radius: 7px; color: {TEXT}; }}
QListWidget#groups::item:selected {{ background: {ROW_SELECTED}; color: {TEXT}; }}
QListWidget#groups::item:hover:!selected {{ background: {ALT_ROW}; }}

/* Buttons */
QPushButton {{
    background: {CONTROL}; color: {TEXT}; border: 1px solid {BUTTON_BORDER}; border-radius: 8px;
    padding: 6px 16px; font-weight: 500; min-height: 18px;
}}
QPushButton:hover {{ background: {BUTTON_HOVER}; }}
QPushButton:pressed {{ background: {BUTTON_PRESSED}; }}
QPushButton:disabled {{ color: {DISABLED_TEXT}; background: {DISABLED_BG}; border-color: {DISABLED_BORDER}; }}
QPushButton#primary {{ background: {ACCENT}; color: {ON_ACCENT}; border: none; font-weight: 600; padding: 7px 18px; }}
QPushButton#primary:hover {{ background: {ACCENT_HOVER}; }}
QPushButton#primary:pressed {{ background: {ACCENT_PRESSED}; }}
QPushButton#primary:disabled {{ background: {PRIMARY_DISABLED}; color: {ON_ACCENT}; }}
QPushButton#link {{ background: transparent; border: none; color: {ACCENT}; padding: 2px 4px; font-weight: 500; }}
QPushButton#link:hover {{ text-decoration: underline; }}
QPushButton#destructive {{ background: {CONTROL}; color: {DANGER}; }}

/* Inputs */
QLineEdit, QComboBox, QSpinBox, QPlainTextEdit, QTextBrowser {{
    background: {INPUT}; border: 1px solid {INPUT_BORDER}; border-radius: 7px; padding: 5px 9px;
    selection-background-color: {TEXT_SELECTION}; selection-color: {TEXT};
}}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QPlainTextEdit:focus {{ border: 2px solid {FOCUS}; padding: 4px 8px; }}
QLineEdit#search {{ background: {CONTROL}; border: 1px solid transparent; border-radius: 8px; padding-left: 10px; }}
QLineEdit#search:focus {{ background: {INPUT}; border: 2px solid {FOCUS}; }}
QLineEdit:read-only {{ background: {CONTROL}; color: {SECONDARY}; }}
QComboBox::drop-down {{ border: none; width: 24px; }}
QComboBox::down-arrow {{ image: url({arrow}); width: 10px; height: 6px; }}
QComboBox QAbstractItemView {{ background: {CARD}; border: 1px solid {SEPARATOR}; border-radius: 8px;
    selection-background-color: {ACCENT}; selection-color: {ON_ACCENT}; padding: 4px; }}
QSpinBox::up-button, QSpinBox::down-button {{ width: 0; border: none; }}

/* Tables & trees */
QTableView, QTreeWidget, QListWidget#plain {{
    background: {VIEW}; border: 1px solid {SEPARATOR}; border-radius: 10px;
    gridline-color: transparent; alternate-background-color: {ALT_ROW};
    selection-background-color: {ROW_SELECTED}; selection-color: {TEXT}; outline: 0;
}}
QTableView::item {{ padding: 0 8px; border: none; }}
QTreeWidget {{ show-decoration-selected: 1; padding: 4px; }}
QTreeWidget::item {{ padding: 5px 4px; border: none; }}
QTreeWidget::item:selected {{ background: {ROW_SELECTED}; color: {TEXT}; }}
QTreeWidget::branch {{ background: transparent; image: none; border-image: none; }}
QHeaderView::section {{
    background: {VIEW}; color: {SECONDARY}; border: none; border-bottom: 1px solid {SEPARATOR};
    padding: 6px 8px; font-size: 9pt; font-weight: 600;
}}
QTableCornerButton::section {{ background: {VIEW}; border: none; }}

/* Progress */
QProgressBar {{ background: {TRACK}; border: none; border-radius: 3px; max-height: 6px; min-height: 6px; text-align: center; color: transparent; }}
QProgressBar::chunk {{ background: {ACCENT}; border-radius: 3px; }}

/* Splitter / scroll */
QSplitter::handle {{ background: transparent; }}
QScrollArea {{ background: transparent; border: none; }}
QScrollArea > QWidget > QWidget {{ background: transparent; }}
QScrollBar:vertical {{ background: transparent; width: 10px; margin: 2px; }}
QScrollBar::handle:vertical {{ background: {SCROLL}; border-radius: 4px; min-height: 30px; }}
QScrollBar::handle:vertical:hover {{ background: {SCROLL_HOVER}; }}
QScrollBar:horizontal {{ background: transparent; height: 10px; margin: 2px; }}
QScrollBar::handle:horizontal {{ background: {SCROLL}; border-radius: 4px; min-width: 30px; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
QScrollBar::add-page, QScrollBar::sub-page {{ background: none; }}
QToolTip {{ background: {CARD}; color: {TEXT}; border: 1px solid {SEPARATOR}; padding: 5px 8px; border-radius: 6px; }}
QMenu {{ background: {CARD}; border: 1px solid {SEPARATOR}; border-radius: 8px; padding: 4px; }}
QMenu::item {{ padding: 6px 18px; border-radius: 5px; }}
QMenu::item:selected {{ background: {ACCENT}; color: {ON_ACCENT}; }}
QMessageBox {{ background: {CONTENT}; }}
"""


def apply(app: QApplication, dark: bool | None = None) -> None:
    """Style the app. dark=None uses the saved choice (first start: light)."""
    set_dark(saved_dark() if dark is None else dark)
    app.setStyle("Fusion")
    f = QFont(ui_font_family(), 10)
    f.setHintingPreference(QFont.PreferNoHinting)
    app.setFont(f)
    p = QPalette()
    p.setColor(QPalette.Window, QColor(CONTENT))
    p.setColor(QPalette.Base, QColor(VIEW))
    p.setColor(QPalette.AlternateBase, QColor(ALT_ROW))
    p.setColor(QPalette.Text, QColor(TEXT))
    p.setColor(QPalette.WindowText, QColor(TEXT))
    p.setColor(QPalette.ButtonText, QColor(TEXT))
    p.setColor(QPalette.Button, QColor(CONTROL))
    p.setColor(QPalette.Highlight, QColor(ACCENT))
    p.setColor(QPalette.HighlightedText, QColor(ON_ACCENT))
    p.setColor(QPalette.PlaceholderText, QColor(TERTIARY))
    p.setColor(QPalette.ToolTipBase, QColor(CARD))
    p.setColor(QPalette.ToolTipText, QColor(TEXT))
    p.setColor(QPalette.Link, QColor(ACCENT))
    for role in (QPalette.Text, QPalette.ButtonText, QPalette.WindowText):
        p.setColor(QPalette.Disabled, role, QColor(DISABLED_TEXT))
    app.setPalette(p)
    app.setStyleSheet(stylesheet())
