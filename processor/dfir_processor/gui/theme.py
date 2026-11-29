"""Minimal, Apple-like light theme (default)."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtGui import QColor, QFont, QFontDatabase, QPalette
from PySide6.QtWidgets import QApplication

ASSETS = Path(__file__).parent / "assets"

# Palette (close to macOS light appearance)
TEXT = "#1d1d1f"
SECONDARY = "#6e6e73"
TERTIARY = "#86868b"
ACCENT = "#0071e3"
ACCENT_HOVER = "#0077ed"
ACCENT_PRESSED = "#006edb"
SIDEBAR = "#f5f5f7"
CONTENT = "#fbfbfd"
CARD = "#ffffff"
SEPARATOR = "#e5e5ea"
CONTROL = "#f2f2f7"
SUCCESS = "#34c759"
WARNING = "#ff9f0a"
DANGER = "#ff3b30"
FIND_CELL = "#ffefa6"      # search: background of a cell that contains the search text
FIND_MATCH = "#ffd60a"     # search: the matched characters themselves (Apple find highlight)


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


def stylesheet() -> str:
    arrow = (ASSETS / "chevron-down.png").as_posix()
    disp = display_font_family()
    return f"""
* {{ color: {TEXT}; }}
QMainWindow, QDialog {{ background: {CONTENT}; }}
#content {{ background: {CONTENT}; }}

/* Sidebar */
#sidebar {{ background: {SIDEBAR}; border: none; border-right: 1px solid {SEPARATOR}; }}
#sidebar QListWidget {{ background: transparent; border: none; outline: 0; padding: 4px 10px; }}
#sidebar QListWidget::item {{ padding: 7px 10px; margin: 1px 0; border-radius: 7px; color: {TEXT}; }}
#sidebar QListWidget::item:selected {{ background: #e3e3e8; color: {TEXT}; }}
#sidebar QListWidget::item:hover:!selected {{ background: #ececf0; }}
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

/* Cards */
#card {{ background: {CARD}; border: 1px solid {SEPARATOR}; border-radius: 12px; }}
#card QLabel {{ background: transparent; }}
#rowSeparator {{ background: {SEPARATOR}; max-height: 1px; min-height: 1px; border: none; }}

/* Buttons */
QPushButton {{
    background: {CONTROL}; color: {TEXT}; border: 1px solid #e0e0e5; border-radius: 8px;
    padding: 6px 16px; font-weight: 500; min-height: 18px;
}}
QPushButton:hover {{ background: #e9e9ee; }}
QPushButton:pressed {{ background: #dedee3; }}
QPushButton:disabled {{ color: #b0b0b5; background: #f5f5f7; border-color: #ececf0; }}
QPushButton#primary {{ background: {ACCENT}; color: white; border: none; font-weight: 600; padding: 7px 18px; }}
QPushButton#primary:hover {{ background: {ACCENT_HOVER}; }}
QPushButton#primary:pressed {{ background: {ACCENT_PRESSED}; }}
QPushButton#primary:disabled {{ background: #9cc4ef; color: white; }}
QPushButton#link {{ background: transparent; border: none; color: {ACCENT}; padding: 2px 4px; font-weight: 500; }}
QPushButton#link:hover {{ text-decoration: underline; }}
QPushButton#destructive {{ background: {CONTROL}; color: {DANGER}; }}

/* Inputs */
QLineEdit, QComboBox, QSpinBox, QPlainTextEdit, QTextBrowser {{
    background: white; border: 1px solid #d2d2d7; border-radius: 7px; padding: 5px 9px;
    selection-background-color: #b3d7ff; selection-color: {TEXT};
}}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QPlainTextEdit:focus {{ border: 2px solid #7fb5f0; padding: 4px 8px; }}
QLineEdit#search {{ background: {CONTROL}; border: 1px solid transparent; border-radius: 8px; padding-left: 10px; }}
QLineEdit#search:focus {{ background: white; border: 2px solid #7fb5f0; }}
QLineEdit:read-only {{ background: {CONTROL}; color: {SECONDARY}; }}
QComboBox::drop-down {{ border: none; width: 24px; }}
QComboBox::down-arrow {{ image: url({arrow}); width: 10px; height: 6px; }}
QComboBox QAbstractItemView {{ background: white; border: 1px solid {SEPARATOR}; border-radius: 8px;
    selection-background-color: {ACCENT}; selection-color: white; padding: 4px; }}
QSpinBox::up-button, QSpinBox::down-button {{ width: 0; border: none; }}

/* Tables & trees */
QTableView, QTreeWidget, QListWidget#plain {{
    background: white; border: 1px solid {SEPARATOR}; border-radius: 10px;
    gridline-color: transparent; alternate-background-color: #fafafc;
    selection-background-color: #dbe9fb; selection-color: {TEXT}; outline: 0;
}}
QTableView::item {{ padding: 0 8px; border: none; }}
QTreeWidget {{ show-decoration-selected: 1; padding: 4px; }}
QTreeWidget::item {{ padding: 5px 4px; border: none; }}
QTreeWidget::item:selected {{ background: #dbe9fb; color: {TEXT}; }}
QTreeWidget::branch {{ background: transparent; }}
QHeaderView::section {{
    background: white; color: {SECONDARY}; border: none; border-bottom: 1px solid {SEPARATOR};
    padding: 6px 8px; font-size: 9pt; font-weight: 600;
}}
QTableCornerButton::section {{ background: white; border: none; }}

/* Progress */
QProgressBar {{ background: #e8e8ed; border: none; border-radius: 3px; max-height: 6px; min-height: 6px; text-align: center; color: transparent; }}
QProgressBar::chunk {{ background: {ACCENT}; border-radius: 3px; }}

/* Splitter / scroll */
QSplitter::handle {{ background: transparent; }}
QScrollArea {{ background: transparent; border: none; }}
QScrollArea > QWidget > QWidget {{ background: transparent; }}
QScrollBar:vertical {{ background: transparent; width: 10px; margin: 2px; }}
QScrollBar::handle:vertical {{ background: #c7c7cc; border-radius: 4px; min-height: 30px; }}
QScrollBar::handle:vertical:hover {{ background: #aeaeb2; }}
QScrollBar:horizontal {{ background: transparent; height: 10px; margin: 2px; }}
QScrollBar::handle:horizontal {{ background: #c7c7cc; border-radius: 4px; min-width: 30px; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
QScrollBar::add-page, QScrollBar::sub-page {{ background: none; }}
QToolTip {{ background: white; color: {TEXT}; border: 1px solid {SEPARATOR}; padding: 5px 8px; border-radius: 6px; }}
QMenu {{ background: white; border: 1px solid {SEPARATOR}; border-radius: 8px; padding: 4px; }}
QMenu::item {{ padding: 6px 18px; border-radius: 5px; }}
QMenu::item:selected {{ background: {ACCENT}; color: white; }}
"""


def apply(app: QApplication) -> None:
    app.setStyle("Fusion")
    f = QFont(ui_font_family(), 10)
    f.setHintingPreference(QFont.PreferNoHinting)
    app.setFont(f)
    p = app.palette()
    p.setColor(QPalette.Window, QColor(CONTENT))
    p.setColor(QPalette.Base, QColor("white"))
    p.setColor(QPalette.AlternateBase, QColor("#fafafc"))
    p.setColor(QPalette.Text, QColor(TEXT))
    p.setColor(QPalette.WindowText, QColor(TEXT))
    p.setColor(QPalette.ButtonText, QColor(TEXT))
    p.setColor(QPalette.Button, QColor(CONTROL))
    p.setColor(QPalette.Highlight, QColor(ACCENT))
    p.setColor(QPalette.HighlightedText, QColor("white"))
    p.setColor(QPalette.PlaceholderText, QColor(TERTIARY))
    p.setColor(QPalette.ToolTipBase, QColor("white"))
    p.setColor(QPalette.ToolTipText, QColor(TEXT))
    app.setPalette(p)
    app.setStyleSheet(stylesheet())
