"""
app/header_page.py
"Headers" page: pick a mail CSV (or the scan on screen), list its mails, and
right-click a mail -> "Analyse header" to see its delivery path, the delay
between hops, authentication results, plain-language checks and every header.

All mail text is attacker-controlled: the report is HTML-escaped and shown in a
QTextBrowser, which runs no scripts and opens no links.
"""
from __future__ import annotations

import json
from datetime import timezone
from html import escape
from pathlib import Path
from typing import TYPE_CHECKING, Any

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QAction, QCursor
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMenu,
    QPushButton,
    QSizePolicy,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from app.theme import color as theme_color
from app.theme import translate as theme_translate
from core.detection.config import load_config
from core.header_analysis import HeaderReport, Hop, analyze_mail, human_delay
from core.scan_csv import data_dir, list_saved, load_scan, stamp_label

if TYPE_CHECKING:
    from core.scan import ScanSession

CURRENT_SCAN = "__current__"
BROWSE = "__browse__"

LEVEL_COLORS = {"bad": "#f43f5e", "warn": "#f59e0b", "info": "#38bdf8", "ok": "#10b981"}
LEVEL_ICONS = {"bad": "✕", "warn": "⚠", "info": "ℹ", "ok": "✓"}
HINT = ("Pick a mail file above, then click a mail in the list on the left. "
        "The report shows the delivery path hop by hop with the delay between "
        "servers, the SPF / DKIM / DMARC results, warnings in plain words and every header of the mail.")


def _json(text: Any, default: Any) -> Any:
    try:
        return json.loads(text) if isinstance(text, str) and text else (text or default)
    except ValueError:
        return default


def _wrap(text: str, width: int = 60) -> str:
    """Escape *text* and let very long tokens (signatures, IDs) wrap."""
    out = []
    for word in text.split(" "):
        if len(word) > width:
            word = "​".join(word[i:i + width] for i in range(0, len(word), width))
        out.append(word)
    return escape(" ".join(out))


def _time(hop: Hop) -> str:
    if hop.time is None:
        return escape(hop.time_text or "-")
    return hop.time.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def report_html(report: HeaderReport, title: str = "") -> str:
    """The analysis as safe HTML for a QTextBrowser."""
    css = ("<style>body{color:#e2e8f0;font-family:'Segoe UI';font-size:10pt}"
           "h3{color:#00f0ff;margin:16px 0 6px 0;font-family:'Segoe UI'}td,th{padding:4px 8px;vertical-align:top}"
           "th{background:#1e2533;color:#94a3b8;text-align:left}.k{color:#94a3b8;font-weight:600}"
           ".mono{font-family:Consolas}</style>")
    parts = [css]
    if title:
        parts.append(f"<p style='color:#64748b'>{escape(title)}</p>")
    if not report.headers_complete:
        parts.append("<p style='color:#f59e0b'>⚠ This mail was saved by an older version and its original "
                     ".eml file was not found, so only the main header fields are available.</p>")

    parts.append("<h3>Summary</h3><table cellspacing='0'>")
    for k, v in report.summary:
        parts.append(f"<tr><td class='k'>{escape(k)}</td><td>{_wrap(v)}</td></tr>")
    parts.append("</table>")

    parts.append("<h3>Findings</h3><table cellspacing='0'>")
    for c in report.checks:
        col = LEVEL_COLORS.get(c.level, "#94a3b8")
        parts.append(f"<tr><td style='color:{col};font-weight:700'>{LEVEL_ICONS.get(c.level, '')}</td>"
                     f"<td><b style='color:{col}'>{escape(c.title)}</b>"
                     f"{'<br><span style=color:#94a3b8>' + _wrap(c.detail) + '</span>' if c.detail else ''}"
                     f"</td></tr>")
    parts.append("</table>")

    parts.append("<h3>Authentication</h3><table cellspacing='0'><tr>")
    for method, verdict, level in report.auth:
        col = LEVEL_COLORS.get(level, "#94a3b8")
        parts.append(f"<td style='border:1px solid {col};color:{col};font-weight:700;padding:4px 14px'>"
                     f"{escape(method)}: {escape(verdict.upper())}</td><td width='10'></td>")
    parts.append("</tr></table>")

    total = human_delay(report.total_delay) if report.total_delay is not None else "unknown"
    parts.append(f"<h3>Delivery path ({len(report.hops)} hops, total delay {escape(total)})</h3>")
    if report.hops:
        longest = max((abs(h.delay) for h in report.hops if h.delay is not None), default=0) or 1
        parts.append("<table cellspacing='0' width='100%'><tr><th>Hop</th><th>From</th><th>By</th><th>With</th>"
                     "<th>Time</th><th>Delay</th><th width='16%'></th></tr>")
        for h in report.hops:
            bg = "#1d3340" if h.sending_server else ("#3b1d24" if "forged" in h.note else "transparent")
            pct = int(100 * abs(h.delay) / longest) if h.delay else 0
            bar_col = "#f43f5e" if (h.delay or 0) < 0 else "#3b82f6"
            bar = (f"<table cellspacing='0' cellpadding='0' width='{max(pct, 1)}%'><tr>"
                   f"<td bgcolor='{bar_col}' height='9'></td></tr></table>") if pct else ""
            note = []
            if h.sending_server:
                note.append("<span style='color:#38bdf8'>sending server</span>")
            if h.note:
                note.append(f"<span style='color:#f59e0b'>{escape(h.note)}</span>")
            parts.append(
                f"<tr style='background:{bg}'><td>{h.number}</td>"
                f"<td class='mono'>{_wrap(h.from_text or '-', 45)}{'<br>' + ' · '.join(note) if note else ''}</td>"
                f"<td class='mono'>{_wrap(h.by or '-', 40)}</td><td>{_wrap(h.with_ or '-', 30)}</td>"
                f"<td>{_time(h)}</td><td>{escape(human_delay(h.delay))}</td><td>{bar}</td></tr>")
        parts.append("</table>")
    else:
        parts.append("<p style='color:#94a3b8'>No Received headers.</p>")

    parts.append(f"<h3>All other headers ({len(report.other_headers)})</h3><table cellspacing='0' width='100%'>")
    for name, value in report.other_headers:
        parts.append(f"<tr><td class='k' width='22%'>{escape(name)}</td><td class='mono'>{_wrap(value)}</td></tr>")
    parts.append("</table>")
    return "".join(parts)


def _short_date(text: str) -> str:
    """'Fri, 29 Jun 2001 01:24:40 -0400' -> '29 Jun 2001' (the full date is in the tooltip)."""
    parts = text.replace(",", " ").split()
    for i, part in enumerate(parts):
        if part.isdigit() and i + 2 < len(parts) and parts[i + 2].isdigit():
            return " ".join(parts[i:i + 3])
    return text


class HeaderAnalysisPage(QWidget):
    """Mail list of a chosen mail CSV + header analysis of the selected mail."""

    COLUMNS = ["#", "Date", "From", "Subject", "Hops", "SPF", "DKIM", "DMARC", "File"]

    def __init__(self, window: Any) -> None:
        super().__init__()
        self.window = window
        self.setObjectName("contentContainer")
        self._extra_files: list[str] = []
        self._shown: str | None = None
        self._seen_session: ScanSession | None = None
        self._cache: tuple[tuple[str, float], ScanSession] | None = None
        self.mails: list[dict[str, Any]] = []
        self.report: HeaderReport | None = None
        self._report_mail: dict[str, Any] | None = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 20, 28, 20)
        layout.setSpacing(12)
        title = QLabel("Header Analysis")
        title.setObjectName("headerTitle")
        sub = QLabel("Delivery path, delays, authentication and every header of a mail")
        sub.setObjectName("headerSubtitle")
        layout.addWidget(title)
        layout.addWidget(sub)

        bar = QFrame()
        bar.setObjectName("tableContainer")
        bl = QHBoxLayout(bar)
        bl.setContentsMargins(16, 8, 16, 8)
        bl.setSpacing(10)
        lbl = QLabel("Mail file:")
        lbl.setStyleSheet("color: #cbd5e1; font-weight: 600; font-size: 12px;")
        bl.addWidget(lbl)
        self.file_combo = QComboBox()
        self.file_combo.setFixedHeight(30)
        self.file_combo.setToolTip("The scan on screen or a saved mail CSV (scan_data/mail). "
                                   "\"Browse...\" at the end opens any mail CSV.")
        self.file_combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.file_combo.setMinimumContentsLength(18)
        self.file_combo.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.file_combo.view().setMinimumWidth(440)
        self.file_combo.currentIndexChanged.connect(self.on_file_changed)
        bl.addWidget(self.file_combo, 3)
        self.search = QLineEdit()
        self.search.setFixedHeight(30)
        self.search.setPlaceholderText("Search sender, subject, file...")
        self.search.textChanged.connect(self.render_table)
        bl.addWidget(self.search, 2)
        self.count_label = QLabel("")
        self.count_label.setStyleSheet("color: #94a3b8; font-size: 11px;")
        bl.addWidget(self.count_label)
        layout.addWidget(bar)

        # mails on the left, the header report of the clicked mail on the right
        split = QSplitter(Qt.Orientation.Horizontal)
        split.setChildrenCollapsible(False)
        list_box = QFrame()
        list_box.setObjectName("tableContainer")
        ll = QVBoxLayout(list_box)
        ll.setContentsMargins(10, 8, 10, 10)
        ll.setSpacing(6)
        self.list_title = QLabel("MAILS")
        self.list_title.setStyleSheet("color: #94a3b8; font-size: 11px; font-weight: 800;")
        ll.addWidget(self.list_title)
        self.table = QTableWidget()
        self.table.setObjectName("iocTable")
        self.table.setColumnCount(len(self.COLUMNS))
        self.table.setHorizontalHeaderLabels(self.COLUMNS)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setShowGrid(False)
        self.table.setWordWrap(False)
        self.table.setSortingEnabled(True)
        self.table.verticalHeader().setVisible(False)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self.show_menu)
        self.table.itemSelectionChanged.connect(self.analyse_selected)      # click or arrow keys
        self.table.verticalHeader().setDefaultSectionSize(34)
        hdr = self.table.horizontalHeader()
        hdr.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        hdr.setStretchLastSection(False)
        hdr.moveSection(3, 1)                                  # Subject first: # | Subject | From | Date ...
        self.table.setStyleSheet("QTableWidget::item { padding: 2px 6px; }"
                                 "QHeaderView::section { padding: 6px 6px; font-size: 11px; }")
        for col, width in enumerate((38, 92, 150, 220, 44, 56, 56, 66, 120)):
            self.table.setColumnWidth(col, width)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        for col in (4, 8):                                     # hops and file: in the report and tooltip
            self.table.setColumnHidden(col, True)
        ll.addWidget(self.table, 1)
        split.addWidget(list_box)

        report_box = QFrame()
        report_box.setObjectName("tableContainer")
        rl = QVBoxLayout(report_box)
        rl.setContentsMargins(12, 8, 12, 8)
        top = QHBoxLayout()
        self.report_title = QLabel("HEADER ANALYSIS")
        self.report_title.setStyleSheet("color: #94a3b8; font-size: 11px; font-weight: 800;")
        top.addWidget(self.report_title, 1)
        self.copy_btn = QPushButton("📋 Copy all headers")
        self.copy_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self.copy_btn.setEnabled(False)
        self.copy_btn.clicked.connect(self.copy_headers)
        top.addWidget(self.copy_btn)
        rl.addLayout(top)
        self.view = QTextBrowser()
        self.view.setOpenLinks(False)
        self.view.setOpenExternalLinks(False)
        self.view.setStyleSheet("QTextBrowser { background: #15181e; border: none; color: #e2e8f0;"
                                " font-family: 'Segoe UI'; font-size: 10pt; }")
        self.view.setHtml(theme_translate(f"<p style='color:#64748b;font-size:11pt'>{HINT}</p>"))
        rl.addWidget(self.view)
        split.addWidget(report_box)
        split.setStretchFactor(0, 4)
        split.setStretchFactor(1, 5)
        split.setSizes([680, 640])
        layout.addWidget(split, 1)

    # ------------------------------------------------------------------ source
    def refresh(self) -> None:
        """Rebuild the file list and the mail table (called when the page is shown or a scan ends)."""
        self._fill_files()
        self.load_mails()

    def _fill_files(self) -> None:
        session = self.window.session
        previous = self.file_combo.currentData()
        if previous == BROWSE:
            previous = self._shown
        files = [str(p) for p in list_saved()[0]]
        files += [f for f in self._extra_files if f not in files]
        if session is not None and session.mail_csv and session.mail_csv in files:
            files.remove(session.mail_csv)                  # the scan on screen is "Current scan"
        self.file_combo.blockSignals(True)
        self.file_combo.clear()
        if session is not None:
            self.file_combo.addItem("Current scan", CURRENT_SCAN)
        for f in files:
            p = Path(f)
            self.file_combo.addItem(f"{stamp_label(p.stem.removeprefix('mails_'))}   -   {p.name}", f)
            self.file_combo.setItemData(self.file_combo.count() - 1, f, Qt.ItemDataRole.ToolTipRole)
        if self.file_combo.count() == 0:
            self.file_combo.addItem("(no scan and no saved mail file)", None)
        self.file_combo.addItem("📂  Browse for a mail file...", BROWSE)
        if session is not self._seen_session:
            previous = None
            self._seen_session = session
        index = self.file_combo.findData(previous) if previous else -1
        if index < 0:
            index = self.file_combo.findData(CURRENT_SCAN if session is not None else (files[0] if files else None))
        self.file_combo.setCurrentIndex(max(0, index))
        self.file_combo.blockSignals(False)
        self._shown = self.file_combo.currentData()

    def on_file_changed(self) -> None:
        if self.file_combo.currentData() == BROWSE:
            start = data_dir() / "mail"
            path, _ = QFileDialog.getOpenFileName(self, "Choose a mail CSV file",
                                                  str(start if start.is_dir() else data_dir()),
                                                  "Mail files (mails_*.csv);;CSV files (*.csv)")
            if not path:
                self.file_combo.blockSignals(True)
                self.file_combo.setCurrentIndex(max(0, self.file_combo.findData(self._shown)))
                self.file_combo.blockSignals(False)
                return
            path = str(Path(path))
            if path not in self._extra_files:
                self._extra_files.append(path)
            self._fill_files()
            self.file_combo.blockSignals(True)
            self.file_combo.setCurrentIndex(max(0, self.file_combo.findData(path)))
            self.file_combo.blockSignals(False)
        self._shown = self.file_combo.currentData()
        self.load_mails()

    def load_mails(self) -> None:
        source = self.file_combo.currentData()
        self.mails, error = [], ""
        if source == CURRENT_SCAN and self.window.session is not None:
            self.mails = list(self.window.session.mails)
        elif source and source != BROWSE:
            try:
                key = (source, Path(source).stat().st_mtime)
                if self._cache is None or self._cache[0] != key:
                    self._cache = (key, load_scan(source))
                self.mails = list(self._cache[1].mails)
            except (OSError, ValueError) as exc:
                error = f"Could not read {Path(source).name}: {exc}"
        self.render_table()
        if error:
            self.count_label.setText(error)
        self._clear_report()

    # ------------------------------------------------------------------ table
    def render_table(self) -> None:
        needle = self.search.text().strip().lower()
        rows = []
        for m in self.mails:
            h = _json(m.get("headers_json"), {})
            auth = _json(m.get("auth_json"), {})
            cells = [str(m.get("id", "")), str(h.get("date", "")), str(h.get("from_addr") or m.get("from_addr", "")),
                     str(h.get("subject") or m.get("subject", "")), str(len(_json(m.get("received_json"), []))),
                     str(auth.get("spf", "none")), str(auth.get("dkim", "none")), str(auth.get("dmarc", "none")),
                     str(m.get("filename", ""))]
            if needle and needle not in " ".join(cells).lower():
                continue
            rows.append((m, cells))
        self.table.setSortingEnabled(False)
        self.table.setRowCount(len(rows))
        for r, (m, cells) in enumerate(rows):
            tip = f"{cells[3]}\nFrom: {cells[2]}\nDate: {cells[1]}\nFile: {cells[8]}  ({cells[4]} hops)"
            for c, text in enumerate(cells):
                item = QTableWidgetItem(_short_date(text) if c == 1 else text)
                item.setToolTip(tip)
                if c in (0, 4):
                    item.setData(Qt.ItemDataRole.DisplayRole, int(text or 0))
                if c in (5, 6, 7):
                    col = {"pass": "#10b981", "fail": "#f43f5e", "softfail": "#f59e0b"}.get(text, "#64748b")
                    item.setForeground(theme_color(col))
                if c == 0:
                    item.setData(Qt.ItemDataRole.UserRole, int(m.get("id", 0)))
                self.table.setItem(r, c, item)
        self.table.setSortingEnabled(True)
        total = len(self.mails)
        self.list_title.setText(f"MAILS ({len(rows)})  -  click one to analyse its header")
        self.count_label.setText(f"{len(rows)} of {total} mails" if needle else f"{total} mails")

    def _mail_at_row(self, row: int) -> dict[str, Any] | None:
        item = self.table.item(row, 0)
        if item is None:
            return None
        mid = item.data(Qt.ItemDataRole.UserRole)
        return next((m for m in self.mails if int(m.get("id", -1)) == mid), None)

    def show_menu(self, pos) -> None:
        row = self.table.rowAt(pos.y())
        if row < 0:
            return
        self.table.selectRow(row)
        menu = QMenu(self)
        analyse = QAction("🔍  Analyse header", menu)
        analyse.triggered.connect(self.analyse_selected)
        copy = QAction("📋  Copy all headers", menu)
        copy.triggered.connect(self.copy_selected_headers)
        menu.addAction(analyse)
        menu.addAction(copy)
        menu.exec(self.table.viewport().mapToGlobal(pos))

    # ------------------------------------------------------------------ report
    def analyse_selected(self) -> None:
        rows = self.table.selectionModel().selectedRows()
        mail = self._mail_at_row(rows[0].row()) if rows else None
        if mail is None or (mail is self._report_mail and self.report is not None):
            return
        self.analyse(mail)

    def analyse(self, mail: dict[str, Any]) -> None:
        rows = self.table.selectionModel().selectedRows()
        if rows:
            self.table.scrollToItem(self.table.item(rows[0].row(), 0))
        self.report = analyze_mail(mail)
        active = load_config()
        self.report.checks = [c for c in self.report.checks if not c.finding or active.is_on(c.finding)]
        self._report_mail = mail
        h = _json(mail.get("headers_json"), {})
        subject = str(h.get("subject") or mail.get("subject") or "(no subject)")
        self.report_title.setText(f"HEADER ANALYSIS  -  {subject[:90]}")
        self.view.setHtml(theme_translate(report_html(self.report, f"File: {mail.get('filename', '')}")))
        self.copy_btn.setEnabled(bool(self.report.other_headers_all))

    def copy_selected_headers(self) -> None:
        self.analyse_selected()
        self.copy_headers()

    def copy_headers(self) -> None:
        if self.report is not None:
            QApplication.clipboard().setText(self.report.raw_text())

    def redraw(self) -> None:
        """Draw the table and the report again (after a switch between dark and light mode)."""
        mail = self._report_mail if self.report is not None else None
        self.load_mails()
        if mail is not None:
            self.analyse(mail)
        else:
            self._clear_report()

    def _clear_report(self) -> None:
        self.report = None
        self._report_mail = None
        self.copy_btn.setEnabled(False)
        self.report_title.setText("HEADER ANALYSIS")
        self.view.setHtml(theme_translate(f"<p style='color:#64748b;font-size:11pt'>{HINT}</p>"))
