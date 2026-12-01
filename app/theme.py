"""
app/theme.py
MailIntel – Global QSS Theme (Threat Intelligence Dark Mode)

Extracted from main.py to keep the entry point minimal.
Colour palette: Deep Navy (#1a1d24), Slate Grey (#64748b), Electric Neon (#00f0ff).
Light mode (chosen on the Config page) is made from the same styles by swapping colours.
"""
from __future__ import annotations

import re

from PyQt6.QtCore import QEvent, QObject
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import QApplication, QWidget

DARK_THEME_QSS: str = """
/* ========================================================================= */
/* MailIntel Threat Intelligence Theme                                       */
/* Deep Navy/Charcoal (#1a1d24), Slate Grey (#64748b), Electric Neon (#00f0ff)*/
/* ========================================================================= */

* {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
    color: #e2e8f0;
}

QMainWindow, QWidget#contentContainer {
    background-color: #1a1d24;
}

/* ---------------- LEFT SIDEBAR ---------------- */
QFrame#leftSidebar {
    background-color: #13151b;
    border-right: 1px solid #232834;
}

QLabel#brandLogo {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #00f0ff, stop:1 #0284c7);
    color: #0a0e17;
    font-size: 16px;
    font-weight: 900;
    border-radius: 12px;
    letter-spacing: 1px;
}

QFrame#sidebarDivider {
    color: #262c3a;
    background-color: #262c3a;
    max-height: 1px;
}

QPushButton#navButton {
    background-color: transparent;
    color: #94a3b8;
    border: none;
    border-radius: 8px;
    font-size: 10px;
    font-weight: 600;
    padding: 6px;
}

QPushButton#navButton:hover {
    background-color: #1f2533;
    color: #00f0ff;
}

QPushButton#navButtonActive {
    background-color: rgba(0, 240, 255, 0.15);
    color: #00f0ff;
    border: 1px solid rgba(0, 240, 255, 0.6);
    border-radius: 8px;
    font-size: 10px;
    font-weight: 700;
    padding: 6px;
}

QLabel#statusLive {
    color: #10b981;
    font-size: 11px;
    font-weight: 700;
    padding: 4px 8px;
    background-color: rgba(16, 185, 129, 0.12);
    border-radius: 10px;
}

/* ---------------- TOP HEADER ---------------- */
QLabel#headerTitle {
    font-size: 22px;
    font-weight: 800;
    color: #ffffff;
    letter-spacing: 0.5px;
}

QLabel#headerSubtitle {
    font-size: 12px;
    color: #64748b;
    font-weight: 500;
}

QLineEdit#searchBar {
    background-color: #12141a;
    border: 1px solid #2d3545;
    border-radius: 8px;
    padding: 8px 14px;
    font-size: 13px;
    color: #f1f5f9;
}

QLineEdit#searchBar:focus {
    border: 1px solid #00f0ff;
    background-color: #151821;
}

QPushButton#alertBadgeButton {
    background-color: #162432;
    color: #00f0ff;
    border: 1px solid rgba(0, 240, 255, 0.45);
    border-radius: 8px;
    padding: 6px 14px;
    font-size: 12px;
    font-weight: 700;
}

QPushButton#alertBadgeButton:hover {
    background-color: rgba(0, 240, 255, 0.2);
}

/* ---------------- CENTER AREA: CRITICAL IP CARD ---------------- */
QFrame#criticalIpCard {
    background-color: #202530;
    border: 1px solid #2b3242;
    border-left: 4px solid #00f0ff;
    border-radius: 10px;
}

QLabel#cardBadge {
    color: #00f0ff;
    font-size: 11px;
    font-weight: 800;
    letter-spacing: 1.2px;
}

QLabel#criticalIpLabel {
    font-size: 28px;
    font-weight: 900;
    color: #ffffff;
    font-family: "Consolas", "Fira Code", monospace;
}

QLabel#criticalIpMeta {
    font-size: 12px;
    color: #94a3b8;
}

QLabel#criticalScoreValue {
    font-size: 24px;
    font-weight: 900;
    color: #00f0ff;
}

QLabel#criticalScoreLabel {
    font-size: 10px;
    font-weight: 700;
    color: #64748b;
    letter-spacing: 0.8px;
}

/* ---------------- EXTRACTED IOC TABLE ---------------- */
QFrame#tableContainer {
    background-color: #202530;
    border: 1px solid #2a3140;
    border-radius: 10px;
}

QLabel#sectionTitle {
    font-size: 16px;
    font-weight: 700;
    color: #f8fafc;
}

QLabel#recordCountLabel {
    font-size: 12px;
    font-weight: 600;
    color: #94a3b8;
    background-color: #151821;
    border-radius: 6px;
    padding: 3px 10px;
}

QTableWidget#iocTable {
    background-color: #161922;
    border: none;
    border-radius: 8px;
    gridline-color: transparent;
    selection-background-color: rgba(0, 240, 255, 0.2);
    selection-color: #ffffff;
}

/* Dark and borderless table header */
QHeaderView::section {
    background-color: #12141c;
    color: #94a3b8;
    padding: 10px 14px;
    font-size: 12px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.6px;
    border: none;
    border-bottom: 2px solid #232835;
}

QTableWidget#iocTable QTableCornerButton::section {
    background-color: #12141c;
    border: none;
}

QTableWidget#iocTable::item {
    padding: 6px 12px;
    border-bottom: 1px solid #1f2533;
    color: #cbd5e1;
}

QTableWidget#iocTable::item:selected {
    background-color: rgba(0, 240, 255, 0.25);
    color: #ffffff;
}

/* Button below table */
QPushButton#analyzeButton {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #00f0ff, stop:1 #0284c7);
    color: #0a0e17;
    font-size: 14px;
    font-weight: 800;
    letter-spacing: 0.5px;
    border: 1px solid #00f0ff;
    border-radius: 8px;
    padding: 10px 24px;
}

QPushButton#analyzeButton:hover {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #38bdf8, stop:1 #00f0ff);
    border: 1px solid #38bdf8;
    color: #0a0e17;
}

QPushButton#analyzeButton:pressed {
    background-color: #0369a1;
    border: 1px solid #0369a1;
    color: #ffffff;
}

/* ---------------- RIGHT SIDEBAR ---------------- */
QFrame#rightSidebar {
    background-color: #202530;
    border: 1px solid #2a3140;
    border-radius: 10px;
}

QLabel#rightSidebarTitle {
    font-size: 12px;
    font-weight: 800;
    color: #94a3b8;
    letter-spacing: 1px;
}

QFrame#metricCard {
    background-color: #161922;
    border: 1px solid #242a38;
    border-radius: 8px;
    padding: 12px;
}

QLabel#metricSubTitle {
    font-size: 10px;
    font-weight: 700;
    color: #64748b;
    letter-spacing: 0.8px;
}

QLabel#severityValueLabel {
    font-size: 18px;
    font-weight: 800;
    color: #00f0ff;
}

QLabel#categoryValueLabel {
    font-size: 14px;
    font-weight: 600;
    color: #e2e8f0;
}

QFrame#incidentsCard {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #102635, stop:1 #141824);
    border: 1px solid rgba(0, 240, 255, 0.45);
    border-radius: 8px;
    padding: 14px;
}

QLabel#incidentsLargeLabel {
    font-size: 22px;
    font-weight: 900;
    color: #00f0ff;
}

QLabel#incidentsSubText {
    font-size: 11px;
    color: #94a3b8;
    line-height: 1.4;
}

QLabel#intelBullet {
    font-size: 11px;
    color: #cbd5e1;
    padding: 2px 0px;
}

/* ---------------- SCROLLBAR STYLING ---------------- */
QScrollBar:vertical {
    border: none;
    background: #161922;
    width: 8px;
    margin: 0px;
    border-radius: 4px;
}

QScrollBar::handle:vertical {
    background: #334155;
    min-height: 24px;
    border-radius: 4px;
}

QScrollBar::handle:vertical:hover {
    background: #00f0ff;
}

QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
}

QScrollBar::add-page, QScrollBar::sub-page {
    background: none;
}

/* tab bars take the colour of the page behind them */
QTabBar {
    background: transparent;
    qproperty-drawBase: 0;
}

QScrollBar:horizontal {
    border: none;
    background: #161922;
    height: 8px;
    margin: 0px;
    border-radius: 4px;
}

QScrollBar::handle:horizontal {
    background: #334155;
    min-width: 24px;
    border-radius: 4px;
}

/* ---------------- CONTEXT MENU & DROPDOWNS ---------------- */
QMenu {
    background-color: #1a1d26;
    border: 1px solid #2d3748;
    border-radius: 8px;
    padding: 6px;
    color: #e2e8f0;
}

QMenu::item {
    padding: 8px 24px 8px 12px;
    border-radius: 4px;
    font-size: 12px;
}

QMenu::item:selected {
    background-color: rgba(0, 240, 255, 0.15);
    color: #00f0ff;
}

QMenu::separator {
    height: 1px;
    background: #283144;
    margin: 4px 8px;
}

QComboBox {
    background-color: #12141a;
    border: 1px solid #2d3545;
    border-radius: 8px;
    padding: 6px 12px;
    color: #f1f5f9;
    font-size: 12px;
    font-weight: 600;
}

QComboBox:hover {
    border: 1px solid #00f0ff;
}

QComboBox QAbstractItemView {
    background-color: #1a1d26;
    border: 1px solid #2d3748;
    border-radius: 6px;
    selection-background-color: rgba(0, 240, 255, 0.2);
    selection-color: #ffffff;
    color: #e2e8f0;
    padding: 4px;
}

/* ---------------- TEXT EDITORS & DIALOGS ---------------- */
QTextEdit, QPlainTextEdit {
    background-color: #12141a;
    border: 1px solid #2d3545;
    border-radius: 8px;
    padding: 10px;
    font-size: 12px;
    color: #f1f5f9;
    font-family: "Consolas", "Fira Code", monospace;
}

QTextEdit:focus, QPlainTextEdit:focus {
    border: 1px solid #00f0ff;
}

QDialog {
    background-color: #1a1d24;
    color: #e2e8f0;
}

QSplitter::handle {
    background-color: #232835;
}
"""


# =============================================================================
# Light mode
# =============================================================================
# The whole program is styled with the dark colours above (and in setStyleSheet
# calls on single widgets).  Light mode swaps every dark colour for its light
# partner in one pass, so a colour is never swapped twice.
LIGHT_COLORS: dict[str, str] = {
    # backgrounds, darkest first
    "#0a0e17": "#ffffff", "#0d1117": "#ffffff",           # text on bright buttons
    "#12141a": "#ffffff", "#12141c": "#eef1f5", "#13151b": "#e9edf2",
    "#141824": "#f0f9ff", "#151821": "#f6f8fa", "#15181e": "#ffffff", "#161922": "#ffffff",
    "#1a1d24": "#f3f5f8", "#1a1d26": "#ffffff", "#1a1e27": "#f6f8fa",
    "#1e2432": "#eef1f5", "#1e2533": "#eef1f5", "#1f2533": "#e8edf3",
    "#202530": "#ffffff", "#222836": "#eef1f5", "#232834": "#dfe4ea", "#232835": "#dfe4ea",
    "#242a38": "#e2e8f0", "#262c3a": "#dfe4ea", "#273246": "#e0f2fe", "#282f3d": "#e2e8f0",
    "#283144": "#e2e8f0", "#2a3140": "#dfe4ea", "#2a3242": "#dfe4ea", "#2b3242": "#dfe4ea",
    "#2d3545": "#cbd5e1", "#2d3748": "#cbd5e1", "#334155": "#cbd5e1", "#475569": "#94a3b8",
    "#102635": "#e0f2fe", "#162432": "#e0f7fa", "#1d3340": "#e0f2fe", "#3b1d24": "#ffe4e6",
    # text, brightest first
    "#ffffff": "#0f172a", "#f8fafc": "#0f172a", "#f1f5f9": "#0f172a", "#e2e8f0": "#1e293b",
    "#cbd5e1": "#334155", "#94a3b8": "#475569", "#64748b": "#64748b",
    # accents: darker, so they stay readable on white
    "#00f0ff": "#0891b2", "#00d2ff": "#0e7490", "#38bdf8": "#0284c7", "#0284c7": "#0369a1",
    "#0369a1": "#7dd3fc", "#60a5fa": "#2563eb", "#3b82f6": "#2563eb", "#2563eb": "#1d4ed8",
    "#10b981": "#059669", "#059669": "#047857", "#f59e0b": "#b45309", "#d97706": "#b45309",
    "#eab308": "#a16207", "#fbbf24": "#b45309", "#f97316": "#ea580c",
    "#f43f5e": "#e11d48", "#fb7185": "#e11d48", "#e11d48": "#be123c", "#ef4444": "#dc2626",
    "#a78bfa": "#7c3aed", "#c084fc": "#9333ea", "#8b5cf6": "#7c3aed",
}

_HEX = re.compile(r"#[0-9a-fA-F]{6}\b")
_CYAN_RGBA = re.compile(r"rgba\(\s*0\s*,\s*240\s*,\s*255\s*,")
_WHITE_RGBA = re.compile(r"rgba\(\s*255\s*,\s*255\s*,\s*255\s*,")

_current: str = "dark"


def current_theme() -> str:
    return _current


def translate(text: str, theme: str | None = None) -> str:
    """``text`` (QSS or HTML written with the dark colours) in the colours of ``theme``."""
    if (theme or _current) != "light" or not text:
        return text
    text = _HEX.sub(lambda m: LIGHT_COLORS.get(m.group(0).lower(), m.group(0)), text)
    text = _CYAN_RGBA.sub("rgba(8, 145, 178,", text)
    return _WHITE_RGBA.sub("rgba(15, 23, 42,", text)


def color(hex_color: str) -> QColor:
    """A dark-theme colour as a QColor of the current theme (for table text)."""
    return QColor(translate(hex_color))


def app_stylesheet(theme: str | None = None) -> str:
    return translate(DARK_THEME_QSS, theme)


_DARK = "mi_dark_qss"
_LIGHT = "mi_light_qss"


def _restyle(widget: QWidget) -> None:
    """Give one widget the light version of its own stylesheet."""
    sheet = widget.styleSheet()
    if not sheet or widget.property(_LIGHT) == sheet:
        return
    light = translate(sheet, "light")
    widget.setProperty(_DARK, sheet)
    widget.setProperty(_LIGHT, light)
    if light != sheet:
        widget.setStyleSheet(light)


class _LightRestyler(QObject):
    """While light mode is on, restyles widgets made or restyled later."""

    def eventFilter(self, obj: QObject | None, event: QEvent | None) -> bool:  # noqa: N802 (Qt override)
        if (event is not None and event.type() in (QEvent.Type.Polish, QEvent.Type.StyleChange)
                and isinstance(obj, QWidget)):
            _restyle(obj)
        return False


_restyler: _LightRestyler | None = None


def apply_theme(theme: str) -> None:
    """Switch the running program to ``theme`` ("dark" or "light")."""
    global _current, _restyler
    app = QApplication.instance()
    if not isinstance(app, QApplication):
        return
    _current = "light" if theme == "light" else "dark"
    app.setStyleSheet(app_stylesheet())
    if _current == "light":
        if _restyler is None:
            _restyler = _LightRestyler()
            app.installEventFilter(_restyler)
        for widget in app.allWidgets():
            _restyle(widget)
        return
    if _restyler is not None:                 # back to dark: no filter, own sheets back
        app.removeEventFilter(_restyler)
        _restyler = None
    for widget in app.allWidgets():
        dark = widget.property(_DARK)
        if dark is None:                      # never restyled: nothing to undo
            continue
        current = widget.styleSheet()
        if current == widget.property(_LIGHT) and current != dark:
            widget.setStyleSheet(dark)
        widget.setProperty(_LIGHT, None)
        widget.setProperty(_DARK, None)
