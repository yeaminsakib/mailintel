"""
app/dashboard.py
MailIntel - Threat Intelligence & DFIR Dashboard

Wires the PyQt6 dashboard to real SQLite database data and core intelligence engines:
- Dash page: KPI cards from SQLite, IOC table with type filter, severity badges
  from risk score, details drawer showing score breakdown and enrichment results,
  and right-click "copy defanged IOC" and "re-enrich".
- Cases page: Real cases from SQLite with create, close, and analyst notes.
- Intel page: Real enrichment status (VirusTotal, AbuseIPDB, OTX, URLhaus, RDAP)
  and real ATT&CK techniques seen across the corpus.
- Config page: API keys management via keyring, live whitelist editor, and
  scoring weights editor.
"""
from __future__ import annotations

import json
import logging
import os
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml
from PyQt6.QtCore import QPoint, Qt
from PyQt6.QtGui import QColor, QCursor, QFont, QKeySequence, QShortcut
from PyQt6.QtWebEngineWidgets import QWebEngineView
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSplitter,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from app.graph_view import GraphPage
from app.workers import EnrichWorker
from core.correlation import (
    ENTITY_COLORS,
    Campaign,
    CampaignClusterer,
    ThreatGraphBuilder,
)
from core.correlation.flows import (
    COLORS as FLOW_COLORS,
)
from core.correlation.flows import (
    MORE_PREFIX,
    NO_RECIPIENT,
    RECIPIENT_PREFIX,
    SENDER_PREFIX,
    FlowSummary,
    build_flow_graph,
    build_flows,
    parse_recipient_node_id,
)
from core.enrichment.abusech import AbuseCHProvider
from core.enrichment.abuseipdb import AbuseIPDBProvider
from core.enrichment.keys import get_api_key, set_api_key
from core.enrichment.otx import OTXProvider
from core.enrichment.rdap import RDAPProvider
from core.enrichment.virustotal import VirusTotalProvider
from core.export import MispExporter, ReportExporter, StixExporter
from core.ioc.defang import defang
from core.ioc.flags import describe_flags
from core.mapping.mitre_attack import MitreMapper
from core.scoring.mail_score import score_emails, score_stored_email
from core.scoring.risk_score import RiskScorer
from core.storage.database import Database

logger = logging.getLogger(__name__)

# Paths resolved relative to project root
_PROJECT_ROOT: Path = Path(__file__).resolve().parent.parent
_DB_PATH: Path = _PROJECT_ROOT / "mailintel.db"
_DATA_DIR: Path = _PROJECT_ROOT / "data"
_WHITELIST_PATH: Path = _DATA_DIR / "whitelist.yaml"
_WEIGHTS_PATH: Path = _DATA_DIR / "scoring_weights.yaml"


#: A mail is "HIGH RISK" from this score on (same line as the HIGH / CRITICAL severities).
MAIL_HIGH_RISK_SCORE: float = 50.0

#: Rows shown in the Dashboard indicator table (the counters always cover the whole load).
DASH_TABLE_LIMIT: int = 300

NOTHING_LOADED_TEXT = "Nothing loaded - click \u201cSelect .eml Folder & Analyze\u201d to load mails"

MAIL_VIEW_HINT = (
    "Click an indicator in the table to open the mail it came from: headers, authentication, "
    "Received chain, why it scored as it did, its indicators, attachments and body text."
)

#: Mails read for the Graph page's mail-flow views (the most recent ones).
FLOW_MAX_EMAILS: int = 5000

#: Graph page views: (label, key).  "network" is the original entity graph.
GRAPH_VIEW_CHOICES: list[tuple[str, str]] = [
    ("IP  →  Recipients", "ip"),
    ("Domain  →  Recipients", "domain"),
    ("Full network (old view)", "network"),
]

#: Maximum mails shown in the mail list (the most recent matches; the label says how many exist).
MAIL_PAGE_SIZE: int = 500

#: Mail-list filter choices: (label, key of ``core.storage.database.MAIL_FLAG_FILTERS``)
MAIL_FILTER_CHOICES: list[tuple[str, str]] = [
    ("All mails", "all"),
    ("Reply-To differs from From", "reply_to_mismatch"),
    ("Return-Path differs from From", "return_path_mismatch"),
    ("Display name shows another address", "display_name_spoof"),
    ("SPF / DKIM / DMARC failed", "auth_failure"),
    ("Has attachment", "has_attachment"),
    ("Lure wording in subject", "lure_subject"),
]


def severity_from_score(score: float) -> str:
    """Map a 0-100 risk score to a qualitative severity badge."""
    if score >= 75.0:
        return "CRITICAL"
    if score >= 50.0:
        return "HIGH"
    if score >= 25.0:
        return "MEDIUM"
    return "LOW"


# =============================================================================
# REUSABLE UI BADGES & WIDGETS
# =============================================================================

class RiskBadge(QLabel):
    """Custom styled badge for IOC risk levels in dark DFIR theme."""

    def __init__(self, risk_level: str = "LOW", parent: QWidget | None = None) -> None:
        cleaned_risk = (risk_level or "LOW").upper()
        super().__init__(cleaned_risk, parent)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setFixedHeight(24)

        color_map = {
            "CRITICAL": ("#ef4444", "rgba(239, 68, 68, 0.15)", "rgba(239, 68, 68, 0.55)"),
            "HIGH":     ("#f97316", "rgba(249, 115, 22, 0.15)", "rgba(249, 115, 22, 0.55)"),
            "MEDIUM":   ("#eab308", "rgba(234, 179, 8, 0.15)", "rgba(234, 179, 8, 0.55)"),
            "LOW":      ("#10b981", "rgba(16, 185, 129, 0.15)", "rgba(16, 185, 129, 0.55)"),
        }
        text_col, bg_col, border_col = color_map.get(
            cleaned_risk, ("#38bdf8", "rgba(56, 189, 248, 0.15)", "rgba(56, 189, 248, 0.55)")
        )

        self.setStyleSheet(f"""
            QLabel {{
                background-color: {bg_col};
                color: {text_col};
                border: 1px solid {border_col};
                border-radius: 5px;
                font-weight: 800;
                font-size: 10px;
                padding: 2px 8px;
                letter-spacing: 0.6px;
            }}
        """)


class CreateCaseDialog(QDialog):
    """Modal dialog to create a new investigation case in SQLite."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Create Investigation Case")
        self.setFixedSize(480, 360)
        self.setStyleSheet("background-color: #1a1d24; color: #e2e8f0;")

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(14)

        form = QFormLayout()
        form.setSpacing(10)

        self.title_input = QLineEdit()
        self.title_input.setObjectName("searchBar")
        self.title_input.setPlaceholderText("e.g. Spear-phishing Campaign #2026-04")
        form.addRow("Case Title*:", self.title_input)

        self.priority_combo = QComboBox()
        self.priority_combo.addItems(["low", "medium", "high", "critical"])
        self.priority_combo.setCurrentText("high")
        form.addRow("Priority:", self.priority_combo)

        self.desc_input = QLineEdit()
        self.desc_input.setObjectName("searchBar")
        self.desc_input.setPlaceholderText("Brief scope or targeted department")
        form.addRow("Description:", self.desc_input)

        self.notes_input = QTextEdit()
        self.notes_input.setPlaceholderText("Initial analyst notes, indicators or hypothesis...")
        self.notes_input.setFixedHeight(100)
        form.addRow("Initial Notes:", self.notes_input)

        layout.addLayout(form)

        button_box = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        button_box.accepted.connect(self.validate_and_accept)
        button_box.rejected.connect(self.reject)
        layout.addWidget(button_box)

    def validate_and_accept(self) -> None:
        if not self.title_input.text().strip():
            QMessageBox.warning(self, "Validation Error", "Case title is required.")
            return
        self.accept()

    def get_data(self) -> dict[str, str]:
        return {
            "title": self.title_input.text().strip(),
            "priority": self.priority_combo.currentText(),
            "description": self.desc_input.text().strip(),
            "notes": self.notes_input.toPlainText().strip(),
        }


# =============================================================================
# MAIN DASHBOARD WINDOW
# =============================================================================

class DashboardWindow(QMainWindow):
    """Main MailIntel Threat Intelligence Dashboard."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        super().__init__()
        self.setWindowTitle("MailIntel - Email DFIR Threat Intelligence Dashboard")
        self.resize(1380, 860)
        self.setMinimumSize(1100, 720)

        self.db_path = str(db_path or _DB_PATH)
        self.scorer = RiskScorer()
        self.mitre_mapper = MitreMapper()
        self.clusterer = CampaignClusterer(risk_scorer=self.scorer)
        self.graph_builder = ThreatGraphBuilder(risk_scorer=self.scorer)
        self._current_campaigns: list[Campaign] = []
        # Files the last scan skipped or failed on (shown via "Files not ingested")
        self.last_scan_problems: list[dict[str, str]] = []
        self.last_scan_problems_total: int = 0
        # The Dashboard shows one folder load at a time (None = nothing loaded).
        self.current_load_id: int | None = None
        self._hidden_ioc_ids: set[int] = set()            # "Delete from this load"
        self._load_score_cache: dict[int, dict[str, Any]] | None = None
        # ioc_id -> {"max": riskiest mail score, "high": high-risk mails, "total": mails}
        self._mail_risk_cache: dict[int, dict[str, Any]] | None = None
        self._load_mail_scores: dict[int, float] = {}     # email_id -> mail score (current load)

        # Active worker references
        self._enrich_workers: list[EnrichWorker] = []

        # Central widget and root layout
        self.central_widget = QWidget()
        self.setCentralWidget(self.central_widget)
        self.main_layout = QHBoxLayout(self.central_widget)
        self.main_layout.setContentsMargins(0, 0, 0, 0)
        self.main_layout.setSpacing(0)

        # Build Sidebar and Stacked Pages
        self.init_left_sidebar()
        self.init_stacked_area()

        # Connect initial selection (Index 0: Dash)
        self.select_nav_button(0)

        # Do NOT pre-load DB data on startup.
        # Data will only show after the user selects an .eml folder and scans.
        self._clear_dash_to_empty_state()

    # -------------------------------------------------------------------------
    # DATABASE HELPER
    # -------------------------------------------------------------------------
    def get_db(self) -> Database:
        """Create a fresh Database connection instance."""
        return Database(self.db_path)

    # =========================================================================
    # LEFT SIDEBAR & NAVIGATION SYSTEM
    # =========================================================================
    def init_left_sidebar(self) -> None:
        self.sidebar_frame = QFrame()
        self.sidebar_frame.setObjectName("leftSidebar")
        self.sidebar_frame.setFixedWidth(82)
        self.sidebar_frame.setStyleSheet("""
            QFrame#leftSidebar {
                background-color: #1a1d24;
                border-right: 1px solid #282f3d;
            }
        """)

        sidebar_layout = QVBoxLayout(self.sidebar_frame)
        sidebar_layout.setContentsMargins(10, 20, 10, 20)
        sidebar_layout.setSpacing(14)
        sidebar_layout.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignHCenter)

        # Brand / Logo Icon
        logo_label = QLabel("MI")
        logo_label.setObjectName("brandLogo")
        logo_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        logo_label.setFixedSize(50, 50)
        sidebar_layout.addWidget(logo_label)

        divider = QFrame()
        divider.setFrameShape(QFrame.Shape.HLine)
        divider.setFixedHeight(1)
        divider.setStyleSheet("background-color: #2a3242; border: none;")
        sidebar_layout.addWidget(divider)

        # 5 Navigation tool-buttons: Dash, Cases, Graph, Intel, Config
        nav_definitions = [
            ("⚡", "Dash", 0),
            ("✉️", "Mails", 5),   # shown second; page index 5 keeps the others unchanged
            ("📁", "Cases", 1),
            ("🌐", "Graph", 2),
            ("🛡️", "Intel", 3),
            ("⚙️", "Config", 4),
        ]

        self.nav_buttons: list[QPushButton] = []
        for icon, label, idx in nav_definitions:
            btn = QPushButton(f"{icon}\n{label}")
            btn.setFixedSize(62, 58)
            btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
            btn.setProperty("page_index", idx)
            btn.clicked.connect(lambda _, index=idx: self.select_nav_button(index))
            sidebar_layout.addWidget(btn)
            self.nav_buttons.append(btn)

        sidebar_layout.addStretch()

        status_dot = QLabel("● Live")
        status_dot.setAlignment(Qt.AlignmentFlag.AlignCenter)
        status_dot.setStyleSheet("""
            color: #10b981;
            font-size: 11px;
            font-weight: 700;
            padding: 4px 8px;
            background-color: rgba(16, 185, 129, 0.12);
            border-radius: 10px;
        """)
        sidebar_layout.addWidget(status_dot)

        self.main_layout.addWidget(self.sidebar_frame)

    def select_nav_button(self, selected_index: int) -> None:
        self.stacked_widget.setCurrentIndex(selected_index)

        active_style = """
            QPushButton {
                background-color: rgba(0, 210, 255, 0.14);
                color: #00f0ff;
                border: 1px solid #00d2ff;
                border-radius: 8px;
                font-size: 11px;
                font-weight: 700;
                padding: 6px;
            }
        """
        inactive_style = """
            QPushButton {
                background-color: transparent;
                color: #94a3b8;
                border: 1px solid transparent;
                border-radius: 8px;
                font-size: 10px;
                font-weight: 600;
                padding: 6px;
            }
            QPushButton:hover {
                background-color: #222836;
                color: #38bdf8;
                border: 1px solid rgba(56, 189, 248, 0.35);
            }
        """

        for btn in self.nav_buttons:
            is_active = btn.property("page_index") == selected_index
            btn.setStyleSheet(active_style if is_active else inactive_style)

        # Trigger page-specific data refresh on tab switch
        if selected_index == 0:
            self.load_dash_data()
        elif selected_index == 1:
            self.load_cases_data()
        elif selected_index == 2:
            self.load_graph_data()
        elif selected_index == 3:
            self.load_intel_data()
        elif selected_index == 4:
            self.load_config_data()
        elif selected_index == 5:
            self.load_mails_data()

    # =========================================================================
    # CENTER STACKED WIDGET & PAGES
    # =========================================================================
    def init_stacked_area(self) -> None:
        self.stacked_widget = QStackedWidget()
        self.stacked_widget.setObjectName("mainStackedWidget")

        self.dash_page = self.create_dashboard_page()
        self.stacked_widget.addWidget(self.dash_page)

        self.cases_page = self.create_cases_page()
        self.stacked_widget.addWidget(self.cases_page)

        self.graph_page = self.create_graph_page()
        self.stacked_widget.addWidget(self.graph_page)

        self.intel_page = self.create_intel_page()
        self.stacked_widget.addWidget(self.intel_page)

        self.config_page = self.create_config_page()
        self.stacked_widget.addWidget(self.config_page)

        self.mails_page = self.create_mails_page()      # page index 5
        self.stacked_widget.addWidget(self.mails_page)

        self.main_layout.addWidget(self.stacked_widget)

    # -------------------------------------------------------------------------
    # PAGE 0: DASHBOARD PAGE
    # -------------------------------------------------------------------------
    def create_dashboard_page(self) -> QWidget:
        page = QWidget()
        page.setObjectName("contentContainer")

        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(16)

        # Header Row: Title & Action Controls
        header_row = QHBoxLayout()
        header_row.setSpacing(14)

        title_box = QVBoxLayout()
        title_box.setSpacing(2)
        self.header_title = QLabel("Indicator of Compromise Intelligence")
        self.header_title.setObjectName("headerTitle")
        self.load_info_label = QLabel(NOTHING_LOADED_TEXT)
        self.load_info_label.setObjectName("headerSubtitle")
        self.load_info_label.setTextFormat(Qt.TextFormat.PlainText)
        title_box.addWidget(self.header_title)
        title_box.addWidget(self.load_info_label)
        header_row.addLayout(title_box)

        header_row.addStretch()

        # Type Filter Dropdown
        self.type_filter = QComboBox()
        self.type_filter.setFixedHeight(38)
        self.type_filter.setMinimumWidth(150)
        self.type_filter.addItems([
            "All Types", "IPv4", "IPv6", "Domain", "URL", "Email",
            "Hash MD5", "Hash SHA1", "Hash SHA256"
        ])
        self.type_filter.currentIndexChanged.connect(self.on_ioc_filter_changed)
        header_row.addWidget(self.type_filter)

        # Search Bar
        self.search_bar = QLineEdit()
        self.search_bar.setObjectName("searchBar")
        self.search_bar.setPlaceholderText("Search IOC value, IP, domain, hash...")
        self.search_bar.setFixedWidth(280)
        self.search_bar.setFixedHeight(38)
        self.search_bar.textChanged.connect(self.on_ioc_filter_changed)
        header_row.addWidget(self.search_bar)

        layout.addLayout(header_row)

        # 1. TOP ROW: 4 KPI SUMMARY CARDS
        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(14)
        self.kpi_cards: dict[str, QLabel] = {}

        kpi_defs = [
            ("total_emails", "TOTAL EMAILS", "0", "Mails in this load", "#00f0ff"),
            ("unique_iocs", "UNIQUE IOCS", "0", "Indicators in this load", "#38bdf8"),
            ("high_risk", "HIGH-RISK MAILS", "0", "Mail score >= 50 in this load", "#ef4444"),
            ("active_cases", "ACTIVE CASES", "0", "Open cases (all)", "#f59e0b"),
        ]

        for key, title, def_val, subtext, accent in kpi_defs:
            card = QFrame()
            card.setObjectName("kpiCard")
            card.setStyleSheet(f"""
                QFrame#kpiCard {{
                    background-color: #202530;
                    border: 1px solid #2a3242;
                    border-top: 3px solid {accent};
                    border-radius: 8px;
                }}
            """)
            cl = QVBoxLayout(card)
            cl.setContentsMargins(14, 12, 14, 12)
            cl.setSpacing(4)

            t_lbl = QLabel(title)
            t_lbl.setObjectName("metricSubTitle")
            v_lbl = QLabel(def_val)
            v_lbl.setStyleSheet(f"""
                font-size: 22px; font-weight: 800; color: {accent};
                font-family: 'Consolas', 'Segoe UI', monospace;
            """)
            s_lbl = QLabel(subtext)
            s_lbl.setStyleSheet("font-size: 11px; color: #64748b; font-weight: 500;")

            cl.addWidget(t_lbl)
            cl.addWidget(v_lbl)
            cl.addWidget(s_lbl)
            kpi_row.addWidget(card, 1)
            self.kpi_cards[key] = v_lbl

        layout.addLayout(kpi_row)

        # 2. MAIN SPLITTER: IOC TABLE (LEFT) + DETAILS DRAWER (RIGHT)
        main_splitter = QSplitter(Qt.Orientation.Horizontal)
        main_splitter.setChildrenCollapsible(False)

        # Left Container: IOC Table
        table_container = QFrame()
        table_container.setObjectName("tableContainer")
        table_layout = QVBoxLayout(table_container)
        table_layout.setContentsMargins(16, 14, 16, 14)
        table_layout.setSpacing(10)

        tbl_header_box = QHBoxLayout()
        tbl_title = QLabel("Extracted Indicators of Compromise")
        tbl_title.setObjectName("sectionTitle")
        self.record_count_label = QLabel("No data — select an .eml folder to begin analysis")
        self.record_count_label.setObjectName("recordCountLabel")

        tbl_header_box.addWidget(tbl_title)
        tbl_header_box.addStretch()
        tbl_header_box.addWidget(self.record_count_label)
        table_layout.addLayout(tbl_header_box)

        self.ioc_table = QTableWidget()
        self.ioc_table.setObjectName("iocTable")
        self.ioc_table.setColumnCount(6)
        self.ioc_table.setHorizontalHeaderLabels([
            "Indicator Value", "Type", "IOC Risk", "Mail Risk", "Frequency", "Last Seen"
        ])
        for column, tip in (
            (2, "Risk of the indicator itself (lookalike domain, threat-intel lookups, how often it appears)."),
            (3, f"Risk of the mail(s) in this load that contain the indicator. HIGH RISK = at least one of "
                f"them scores {MAIL_HIGH_RISK_SCORE:.0f} or more out of 100. Click the row to see the mail."),
        ):
            self.ioc_table.horizontalHeaderItem(column).setToolTip(tip)
        self.ioc_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.ioc_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.ioc_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.ioc_table.setShowGrid(False)
        self.ioc_table.verticalHeader().setVisible(False)
        self.ioc_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.ioc_table.customContextMenuRequested.connect(self.on_ioc_context_menu)
        self.ioc_table.itemSelectionChanged.connect(self.on_ioc_table_selection_changed)
        self._delete_shortcut = QShortcut(QKeySequence(QKeySequence.StandardKey.Delete), self.ioc_table)
        self._delete_shortcut.activated.connect(self.delete_selected_ioc)

        hdr = self.ioc_table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)

        table_layout.addWidget(self.ioc_table)
        main_splitter.addWidget(table_container)

        # Right Container: Details Drawer
        self.drawer_frame = QFrame()
        self.drawer_frame.setObjectName("rightSidebar")
        self.drawer_frame.setMinimumWidth(400)
        self.drawer_frame.setMaximumWidth(620)

        drawer_layout = QVBoxLayout(self.drawer_frame)
        drawer_layout.setContentsMargins(16, 14, 16, 14)
        drawer_layout.setSpacing(12)

        drawer_header = QLabel("MAIL VIEW")
        drawer_header.setObjectName("rightSidebarTitle")
        drawer_layout.addWidget(drawer_header)

        # Scrollable Area inside drawer
        self.drawer_scroll = QScrollArea()
        self.drawer_scroll.setWidgetResizable(True)
        self.drawer_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.drawer_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.drawer_scroll.setStyleSheet("background: transparent;")

        self.drawer_content = QWidget()
        self.drawer_content_layout = QVBoxLayout(self.drawer_content)
        self.drawer_content_layout.setContentsMargins(0, 0, 0, 0)
        self.drawer_content_layout.setSpacing(12)

        # Default placeholder when nothing is selected
        self.drawer_empty_label = QLabel(MAIL_VIEW_HINT)
        self.drawer_empty_label.setStyleSheet("color: #64748b; font-size: 12px; line-height: 1.4;")
        self.drawer_empty_label.setWordWrap(True)
        self.drawer_content_layout.addWidget(self.drawer_empty_label)
        self.drawer_content_layout.addStretch()

        self.drawer_scroll.setWidget(self.drawer_content)
        drawer_layout.addWidget(self.drawer_scroll)

        main_splitter.addWidget(self.drawer_frame)
        main_splitter.setStretchFactor(0, 3)
        main_splitter.setStretchFactor(1, 2)
        layout.addWidget(main_splitter, 1)

        # 3. BOTTOM BUTTON ROW & PROGRESS
        btn_row = QHBoxLayout()
        btn_row.setSpacing(10)

        # "&&" shows a literal "&" (a single "&" marks a keyboard shortcut in Qt)
        self.analyze_button = QPushButton("Select .eml Folder && Analyze")
        self.analyze_button.setObjectName("analyzeButton")
        self.analyze_button.setFixedHeight(44)
        self.analyze_button.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        btn_row.addWidget(self.analyze_button, 1)

        # "Clean All" empties the Dashboard; stored mails stay in the database
        self.clean_all_btn = QPushButton("🧹 Clean All")
        self.clean_all_btn.setFixedHeight(44)
        self.clean_all_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self.clean_all_btn.setToolTip("Clear the Dashboard. Stored mails are kept (Mails and Graph pages).")
        self.clean_all_btn.setEnabled(False)
        self.clean_all_btn.setStyleSheet("""
            QPushButton {
                background: rgba(244, 63, 94, 0.12); color: #fb7185;
                border: 1px solid #f43f5e; border-radius: 6px;
                font-weight: 700; font-size: 12px; padding: 0 18px;
            }
            QPushButton:hover { background: #f43f5e; color: #0a0e17; }
            QPushButton:disabled { background: transparent; color: #475569; border-color: #334155; }
        """)
        self.clean_all_btn.clicked.connect(self.clean_dashboard)
        btn_row.addWidget(self.clean_all_btn)

        # "Add to Case" button — hidden until a scan completes
        self.add_to_case_btn = QPushButton("📁 Add Scan Results to Case")
        self.add_to_case_btn.setFixedHeight(44)
        self.add_to_case_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self.add_to_case_btn.setVisible(False)
        self.add_to_case_btn.setStyleSheet("""
            QPushButton {
                background: rgba(16, 185, 129, 0.15); color: #10b981;
                border: 1px solid #10b981; border-radius: 6px;
                font-weight: 700; font-size: 12px; padding: 0 16px;
            }
            QPushButton:hover { background: #10b981; color: #0a0e17; }
        """)
        self.add_to_case_btn.clicked.connect(self.handle_add_scan_to_case)
        btn_row.addWidget(self.add_to_case_btn)

        # "Scan issues" button - hidden unless the last scan skipped or failed files
        self.scan_issues_btn = QPushButton("⚠ Files not ingested")
        self.scan_issues_btn.setFixedHeight(44)
        self.scan_issues_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self.scan_issues_btn.setVisible(False)
        self.scan_issues_btn.setStyleSheet("""
            QPushButton {
                background: rgba(245, 158, 11, 0.15); color: #f59e0b;
                border: 1px solid #f59e0b; border-radius: 6px;
                font-weight: 700; font-size: 12px; padding: 0 16px;
            }
            QPushButton:hover { background: #f59e0b; color: #0a0e17; }
        """)
        self.scan_issues_btn.clicked.connect(self.show_scan_issues)
        btn_row.addWidget(self.scan_issues_btn)

        layout.addLayout(btn_row)

        # Progress bar frame
        self.progress_frame = QFrame()
        self.progress_frame.setObjectName("progressFrame")
        self.progress_frame.setStyleSheet("""
            QFrame#progressFrame {
                background-color: #202530; border: 1px solid #2a3242;
                border-radius: 8px; padding: 6px;
            }
        """)
        pf_layout = QHBoxLayout(self.progress_frame)
        pf_layout.setContentsMargins(12, 6, 12, 6)
        pf_layout.setSpacing(12)

        self.progress_bar = QProgressBar()
        self.progress_bar.setMinimum(0)
        self.progress_bar.setMaximum(100)
        self.progress_bar.setValue(0)
        self.progress_bar.setFixedHeight(24)
        pf_layout.addWidget(self.progress_bar, 1)

        self.progress_label = QLabel("Scanning...")
        self.progress_label.setStyleSheet("font-size: 11px; color: #94a3b8; font-weight: 600;")
        pf_layout.addWidget(self.progress_label)

        self.cancel_button = QPushButton("✕ Cancel")
        self.cancel_button.setFixedSize(90, 26)
        self.cancel_button.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self.cancel_button.setStyleSheet("""
            QPushButton {
                background-color: rgba(239, 68, 68, 0.15); color: #ef4444;
                border: 1px solid rgba(239, 68, 68, 0.5); border-radius: 5px; font-weight: 700;
            }
            QPushButton:hover { background-color: #ef4444; color: #ffffff; }
        """)
        pf_layout.addWidget(self.cancel_button)
        self.progress_frame.setVisible(False)
        layout.addWidget(self.progress_frame)

        return page

    # =========================================================================
    # DASH PAGE DATA LOGIC & CONTROLLER
    # =========================================================================
    def _clear_dash_to_empty_state(self) -> None:
        """Reset the Dash page to an empty state (nothing loaded)."""
        self.ioc_table.setRowCount(0)
        self._scored_iocs_cache = []
        self.record_count_label.setText("No data - select an .eml folder to begin analysis")
        self.load_info_label.setText(NOTHING_LOADED_TEXT)
        self.load_info_label.setToolTip("")
        for key in ("total_emails", "unique_iocs", "high_risk"):
            self.kpi_cards[key].setText("0")
        self.clean_all_btn.setEnabled(False)
        self.add_to_case_btn.setVisible(False)
        self._show_mail_placeholder()

    # ------------------------------------------------------------------
    # Current load: show / clean / remove one indicator
    # ------------------------------------------------------------------
    def show_load(self, load_id: int | None) -> None:
        """Show one folder load on the Dashboard (``None`` = empty Dashboard)."""
        self.current_load_id = load_id
        self._hidden_ioc_ids = set()
        self._load_score_cache = None
        self._mail_risk_cache = None
        self.load_dash_data()

    def clean_dashboard(self) -> None:
        """"Clean All": empty the Dashboard. The mails stay stored in the database."""
        had_load = self.current_load_id is not None
        self.show_load(None)
        if had_load:
            self.statusBar().showMessage(
                "Dashboard cleared. The mails are still stored (Mails and Graph pages).", 6000)

    def remove_ioc_from_load(self, ioc_id: int, value: str = "") -> None:
        """Right-click "Delete": hide one indicator from this load (it stays in the database)."""
        if self.current_load_id is None:
            return
        self._hidden_ioc_ids.add(int(ioc_id))
        self.load_dash_data()
        self._show_mail_placeholder()
        self.statusBar().showMessage(
            f"Removed {value or 'the indicator'} from this load (still stored in the database).", 6000)

    def restore_removed_iocs(self) -> None:
        count = len(self._hidden_ioc_ids)
        self._hidden_ioc_ids = set()
        self.load_dash_data()
        self.statusBar().showMessage(f"{count} removed indicator(s) shown again.", 4000)

    def delete_selected_ioc(self) -> None:
        """Delete key on the table = "Delete from this load" for the selected row."""
        model = self.ioc_table.selectionModel()
        rows = model.selectedRows() if model else []
        if rows:
            data = self.ioc_table.item(rows[0].row(), 0).data(Qt.ItemDataRole.UserRole)
            if data:
                self.remove_ioc_from_load(data["id"], data["value"])

    def _load_scores(self, db: Database) -> dict[int, dict[str, Any]]:
        """Score every indicator of the current load once (cached until the load changes)."""
        if self._load_score_cache is None:
            cache: dict[int, dict[str, Any]] = {}
            for row in db.get_load_iocs(self.current_load_id):
                enrichments = db.get_enrichments_for_ioc(row["id"])
                result = self.scorer.score_ioc(
                    ioc_type=row["type"], ioc_value=row["value"],
                    enrichment_results=enrichments, frequency=int(row["load_frequency"] or 1),
                )
                cache[int(row["id"])] = {
                    "score": result.score, "breakdown": result.breakdown,
                    "behaviour_tags": result.behaviour_tags, "enrichments": enrichments,
                }
            self._load_score_cache = cache
        return self._load_score_cache

    def _load_mail_risk(self, db: Database) -> dict[int, dict[str, Any]]:
        """Score every mail of the current load once; per indicator keep its riskiest mail."""
        if self._mail_risk_cache is None:
            mails = db.get_load_emails(self.current_load_id)
            mail_scores = {eid: result.score for eid, result in score_emails(self.scorer, db, mails).items()}
            self._load_mail_scores = mail_scores
            risk: dict[int, dict[str, Any]] = {}
            for ioc_id, email_ids in db.get_load_ioc_email_map(self.current_load_id).items():
                scores = [mail_scores.get(e, 0.0) for e in email_ids]
                risk[ioc_id] = {
                    "max": max(scores, default=0.0),
                    "high": sum(1 for x in scores if x >= MAIL_HIGH_RISK_SCORE),
                    "total": len(scores),
                }
            self._mail_risk_cache = risk
        return self._mail_risk_cache

    @staticmethod
    def _load_description(load: dict[str, Any], emails: int) -> str:
        try:
            when = datetime.fromisoformat(load["started_at"]).astimezone().strftime("%Y-%m-%d %H:%M")
        except (TypeError, ValueError):
            when = str(load.get("started_at", ""))[:16]
        folder = Path(str(load.get("folder") or "?")).name or str(load.get("folder"))
        text = (f"Loaded {when}  -  {emails:,} mail(s) from {folder}  "
                f"({load.get('emails_new', 0)} new, {load.get('emails_duplicate', 0)} already stored)")
        if load.get("cancelled"):
            text += "  -  scan was cancelled"
        return text

    def load_dash_data(self) -> None:
        """Fill the table and counters from the current load only (nothing loaded = empty)."""
        db = self.get_db()
        try:
            self.kpi_cards["active_cases"].setText(str(db.get_case_stats().get("open", 0)))
            load = db.get_load(self.current_load_id) if self.current_load_id is not None else None
            if load is None:
                self.current_load_id = None
                self._clear_dash_to_empty_state()
                return

            scores = self._load_scores(db)
            mail_risk = self._load_mail_risk(db)
            raw_type = self.type_filter.currentText()
            type_filter = "" if raw_type == "All Types" else raw_type.lower().replace(" ", "_")
            # "All Types" leaves URLs out of the table (they have their own filter)
            filters: dict[str, Any] = {
                "ioc_type": type_filter,
                "search": self.search_bar.text(),
                "exclude_types": ["url"] if not type_filter else None,
                "exclude_ids": self._hidden_ioc_ids,
            }
            rows = db.get_load_iocs(self.current_load_id, limit=DASH_TABLE_LIMIT, **filters)
            matching = len(db.get_load_iocs(self.current_load_id, **filters))
            self.populate_ioc_table(rows, scores, mail_risk)

            visible = [i for i in scores if i not in self._hidden_ioc_ids]
            emails = db.get_load_email_count(self.current_load_id)
            self.kpi_cards["total_emails"].setText(f"{emails:,}")
            self.kpi_cards["unique_iocs"].setText(f"{len(visible):,}")
            high_mails = sum(1 for x in self._load_mail_scores.values() if x >= MAIL_HIGH_RISK_SCORE)
            self.kpi_cards["high_risk"].setText(f"{high_mails:,}")

            label = f"Showing {len(rows):,} of {matching:,} IOCs in this load"
            if not type_filter:
                label += " (URLs: pick the URL filter)"
            if self._hidden_ioc_ids:
                label += f"  ({len(self._hidden_ioc_ids)} removed)"
            self.record_count_label.setText(label)
            self.load_info_label.setText(self._load_description(load, emails))
            self.load_info_label.setToolTip(str(load.get("folder") or ""))
            self.clean_all_btn.setEnabled(True)
            self.add_to_case_btn.setVisible(emails > 0)
        finally:
            db.close()

    def populate_ioc_table(
        self,
        iocs: list[dict[str, Any]],
        scores: dict[int, dict[str, Any]],
        mail_risk: dict[int, dict[str, Any]] | None = None,
    ) -> None:
        """Fill the indicator table (indicator scores from :meth:`_load_scores`,
        mail risk from :meth:`_load_mail_risk`)."""
        mail_risk = mail_risk or {}
        self.ioc_table.setRowCount(len(iocs))
        self._scored_iocs_cache = []

        for row_idx, ioc in enumerate(iocs):
            info = scores.get(int(ioc["id"])) or {"score": 0.0, "breakdown": [], "behaviour_tags": [],
                                                  "enrichments": []}
            freq = int(ioc.get("load_frequency") or ioc.get("frequency") or 1)
            last_seen = str(ioc.get("last_seen", ""))[:19]
            score = float(info["score"])
            risk = mail_risk.get(int(ioc["id"])) or {"max": 0.0, "high": 0, "total": 0}
            cached_item = {
                "id": ioc["id"], "type": ioc["type"], "value": ioc["value"],
                "frequency": freq, "last_seen": last_seen, "score": score,
                "breakdown": info["breakdown"], "behaviour_tags": info["behaviour_tags"],
                "enrichments": info["enrichments"], "mail_risk": risk,
            }
            self._scored_iocs_cache.append(cached_item)

            val_item = QTableWidgetItem(ioc["value"])
            val_item.setFont(QFont("Consolas", 10))
            val_item.setToolTip(ioc["value"])
            val_item.setData(Qt.ItemDataRole.UserRole, cached_item)
            self.ioc_table.setItem(row_idx, 0, val_item)

            type_item = QTableWidgetItem(ioc["type"])
            type_item.setFont(QFont("Segoe UI", 9))
            type_item.setForeground(QColor("#94a3b8"))
            self.ioc_table.setItem(row_idx, 1, type_item)

            badge_widget = QWidget()
            bw_layout = QHBoxLayout(badge_widget)
            bw_layout.setContentsMargins(4, 2, 4, 2)
            bw_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
            bw_layout.addWidget(RiskBadge(severity_from_score(score)))
            self.ioc_table.setCellWidget(row_idx, 2, badge_widget)

            high = risk["high"] > 0
            text = "HIGH RISK" if high else "LOW RISK"
            if high and risk["total"] > 1:
                text += f"  ({risk['high']} of {risk['total']} mails)"
            risk_item = QTableWidgetItem(text)
            risk_item.setFont(QFont("Segoe UI", 9, QFont.Weight.Bold))
            risk_item.setForeground(QColor("#ef4444" if high else "#10b981"))
            risk_item.setToolTip(
                f"Riskiest mail containing it scores {risk['max']:.0f}/100 "
                f"(HIGH RISK from {MAIL_HIGH_RISK_SCORE:.0f}). "
                f"{risk['high']} of {risk['total']} mail(s) in this load are high risk.")
            self.ioc_table.setItem(row_idx, 3, risk_item)

            freq_item = QTableWidgetItem(f"{freq}×")
            freq_item.setFont(QFont("Consolas", 9))
            freq_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            freq_item.setToolTip(f"Found in {freq} mail(s) of this load")
            self.ioc_table.setItem(row_idx, 4, freq_item)

            seen_item = QTableWidgetItem(last_seen.replace("T", " "))
            seen_item.setFont(QFont("Segoe UI", 9))
            seen_item.setForeground(QColor("#64748b"))
            self.ioc_table.setItem(row_idx, 5, seen_item)

            self.ioc_table.setRowHeight(row_idx, 38)

    def on_ioc_filter_changed(self) -> None:
        """Trigger reload of the IOC table on filter or search edit."""
        self.load_dash_data()

    # ------------------------------------------------------------------
    # Right side: the mail an indicator came from
    # ------------------------------------------------------------------
    def on_ioc_table_selection_changed(self) -> None:
        """Clicking an indicator opens the mail(s) of this load that contain it."""
        model = self.ioc_table.selectionModel()
        rows = model.selectedRows() if model else []
        if not rows:
            return
        item = self.ioc_table.item(rows[0].row(), 0)
        data = item.data(Qt.ItemDataRole.UserRole) if item else None
        if data:
            self.show_mails_for_ioc(data)

    def _clear_mail_view(self) -> None:
        while self.drawer_content_layout.count():
            child = self.drawer_content_layout.takeAt(0)
            if child.widget():
                child.widget().deleteLater()
            elif child.layout():
                self._delete_layout(child.layout())

    def _delete_layout(self, layout: Any) -> None:
        while layout.count():
            child = layout.takeAt(0)
            if child.widget():
                child.widget().deleteLater()
            elif child.layout():
                self._delete_layout(child.layout())

    def _show_mail_placeholder(self) -> None:
        self._clear_mail_view()
        self.drawer_empty_label = QLabel(MAIL_VIEW_HINT)
        self.drawer_empty_label.setStyleSheet("color: #64748b; font-size: 12px; line-height: 1.4;")
        self.drawer_empty_label.setWordWrap(True)
        self.drawer_content_layout.addWidget(self.drawer_empty_label)
        self.drawer_content_layout.addStretch()

    def _mail_label(self, text: str, style: str = "color: #cbd5e1; font-size: 12px;") -> QLabel:
        """Plain-text, selectable, wrapping label (mail content is attacker-controlled)."""
        label = QLabel(text)
        label.setTextFormat(Qt.TextFormat.PlainText)
        label.setWordWrap(True)
        label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        label.setStyleSheet(style)
        # a long unbroken value (Message-ID, hash, path) must not widen the panel
        label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        label.setMinimumWidth(0)
        label.setToolTip(text if len(text) > 40 else "")
        return label

    def _mail_heading(self, text: str) -> QLabel:
        label = QLabel(text)
        label.setTextFormat(Qt.TextFormat.PlainText)
        label.setStyleSheet("color: #94a3b8; font-size: 11px; font-weight: 800; margin-top: 6px;")
        return label

    def _plain_table(self, headers: list[str], rows: list[tuple[str, ...]], max_height: int = 240) -> QTableWidget:
        """Read-only table of plain-text cells (long values are shortened in the middle)."""
        table = QTableWidget(len(rows), len(headers))
        table.setHorizontalHeaderLabels(headers)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.verticalHeader().setVisible(False)
        table.setShowGrid(False)
        table.setWordWrap(False)
        table.setTextElideMode(Qt.TextElideMode.ElideMiddle)
        table.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        for r, row in enumerate(rows):
            for c, text in enumerate(row):
                cell = QTableWidgetItem(text)
                cell.setToolTip(text)
                table.setItem(r, c, cell)
        hdr = table.horizontalHeader()
        for c in range(len(headers)):
            hdr.setSectionResizeMode(c, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(len(headers) - 1 if len(headers) < 3 else 1, QHeaderView.ResizeMode.Stretch)
        table.setMinimumHeight(min(max_height, 34 + 28 * max(1, len(rows))))
        table.setMaximumHeight(max_height)
        return table

    def show_mails_for_ioc(self, ioc: dict[str, Any]) -> None:
        """Right side: the mail(s) of the current load that contain *ioc*."""
        if self.current_load_id is None:
            return
        db = self.get_db()
        try:
            mails = db.get_load_emails_for_ioc(self.current_load_id, int(ioc["id"]))
        finally:
            db.close()
        self._mail_view_ioc = ioc
        self._mail_view_mails = mails
        self._clear_mail_view()

        self.drawer_content_layout.addWidget(self._mail_label(
            f"{ioc['type'].upper()}   {ioc['value']}",
            "color: #00f0ff; font-size: 13px; font-weight: 700; font-family: Consolas, monospace;"))
        if not mails:
            self.drawer_content_layout.addWidget(self._mail_label("No mail of this load contains this indicator."))
            self.drawer_content_layout.addStretch()
            return
        self.drawer_content_layout.addWidget(self._mail_heading(
            f"FOUND IN {len(mails)} MAIL(S) OF THIS LOAD" + ("  -  pick one:" if len(mails) > 1 else "")))
        self.mail_selector = QComboBox()
        self.mail_selector.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.mail_selector.setMinimumContentsLength(12)
        for i, mail in enumerate(mails, start=1):
            self.mail_selector.addItem(f"{i}.  {(mail.get('subject') or mail.get('filename') or '(no subject)')[:70]}")
        self.mail_selector.setVisible(len(mails) > 1)
        self.mail_selector.currentIndexChanged.connect(lambda i: self._render_mail(self._mail_view_mails[i]))
        self.drawer_content_layout.addWidget(self.mail_selector)

        self.mail_body_widget = QWidget()
        self.mail_body_layout = QVBoxLayout(self.mail_body_widget)
        self.mail_body_layout.setContentsMargins(0, 0, 0, 0)
        self.mail_body_layout.setSpacing(8)
        self.drawer_content_layout.addWidget(self.mail_body_widget)
        self.drawer_content_layout.addStretch()
        self._render_mail(mails[0])

    def _render_mail(self, mail: dict[str, Any]) -> None:
        """Full view of one stored mail (all text shown as plain text)."""
        self._delete_layout(self.mail_body_layout)
        add = self.mail_body_layout.addWidget

        def loads(value: Any, default: Any) -> Any:
            try:
                parsed = json.loads(value or "null")
            except (TypeError, ValueError):
                return default
            return parsed if isinstance(parsed, type(default)) else default

        headers = loads(mail.get("headers_json"), {})
        auth = loads(mail.get("auth_json"), {})
        hops = loads(mail.get("received_json"), [])

        db = self.get_db()
        try:
            iocs = db.get_iocs_for_email(int(mail["id"]))
            attachments = db.get_attachments_for_email(int(mail["id"]))
            enrichments = {int(i["id"]): db.get_enrichments_for_ioc(int(i["id"])) for i in iocs}
        finally:
            db.close()
        result = score_stored_email(self.scorer, mail, iocs, attachments, enrichments)

        add(self._mail_label(mail.get("subject") or headers.get("subject") or "(no subject)",
                             "color: #f1f5f9; font-size: 15px; font-weight: 800;"))
        verdict = QHBoxLayout()
        verdict.addWidget(RiskBadge(severity_from_score(result.score)))
        verdict.addWidget(self._mail_label(f"Mail risk score {result.score:.0f}/100",
                                           "color: #e2e8f0; font-size: 12px; font-weight: 700;"), 1)
        self.mail_body_layout.addLayout(verdict)

        form = QFormLayout()
        form.setHorizontalSpacing(10)
        form.setVerticalSpacing(4)
        def short_list(value: str, keep: int = 8) -> str:
            parts = [p.strip() for p in str(value).split(",") if p.strip()]
            return value if len(parts) <= keep else ", ".join(parts[:keep]) + f"  ... and {len(parts) - keep} more"

        for name, value in (
            ("From", headers.get("from_addr") or mail.get("from_addr", "")),
            ("To", short_list(headers.get("to", ""))),
            ("Cc", short_list(headers.get("cc", ""))),
            ("Reply-To", headers.get("reply_to", "")),
            ("Return-Path", headers.get("return_path", "")),
            ("Date", headers.get("date", "")),
            ("Message-ID", headers.get("message_id", "")),
            ("File", mail.get("filepath") or mail.get("filename", "")),
            ("SHA-256", mail.get("file_sha256", "")),
        ):
            if value:
                form.addRow(self._mail_heading(name), self._mail_label(str(value)))
        self.mail_body_layout.addLayout(form)

        flags = describe_flags(mail)
        if flags:
            add(self._mail_heading("WARNING FLAGS"))
            add(self._mail_label("; ".join(flags), "color: #f59e0b; font-size: 12px;"))

        add(self._mail_heading("WHY THIS SCORE"))
        add(self._mail_label("\n".join(f"+{f.points:.1f}  {f.factor}: {f.reason}" for f in result.breakdown)
                             or "No risk factors found for this mail."))

        add(self._mail_heading("AUTHENTICATION"))
        add(self._mail_label("    ".join(f"{k.upper()}: {auth.get(k, 'none')}" for k in ("spf", "dkim", "dmarc"))))

        if hops:
            add(self._mail_heading(f"RECEIVED CHAIN ({len(hops)} hops, newest first)"))
            add(self._plain_table(["#", "From host", "IP", "External"], [
                (str(i), str(h.get("from_host") or ""), str(h.get("from_ip") or ""),
                 "yes" if h.get("is_external") else "no")
                for i, h in enumerate(hops, start=1)]))

        add(self._mail_heading(f"INDICATORS IN THIS MAIL ({len(iocs)})"))
        ioc_table = self._plain_table(["Type", "Value", "Where"], [
            (str(i["type"]), str(i["value"]), str(i.get("context") or "")) for i in iocs])
        selected_id = int(getattr(self, "_mail_view_ioc", {}).get("id", -1))
        for r, i in enumerate(iocs):
            if int(i["id"]) == selected_id:
                ioc_table.selectRow(r)
                break
        add(ioc_table)

        if attachments:
            add(self._mail_heading(f"ATTACHMENTS ({len(attachments)})"))
            add(self._plain_table(["Name", "Type", "Size", "SHA-256"], [
                (str(a["filename"]), str(a["mime_type"]), f"{int(a['size']):,} B", str(a["sha256"]))
                for a in attachments]))

        add(self._mail_heading("BODY (plain text)"))
        body = QPlainTextEdit()
        body.setReadOnly(True)
        body.setMinimumHeight(240)
        body.setPlainText(mail.get("body_text") or
                          "(No body text stored - this mail was loaded with an older version. "
                          "Scan its folder again to store it.)")
        add(body)

    # =========================================================================
    # CONTEXT MENU & DEFANG / RE-ENRICH ACTIONS
    # =========================================================================
    def on_ioc_context_menu(self, pos: QPoint) -> None:
        """Right-click menu on the IOC table."""
        item = self.ioc_table.itemAt(pos)
        if not item:
            return

        row = item.row()
        item_data = self.ioc_table.item(row, 0).data(Qt.ItemDataRole.UserRole)
        if not item_data:
            return

        ioc_id = item_data["id"]
        ioc_val = item_data["value"]
        ioc_type = item_data["type"]
        freq = item_data["frequency"]
        defanged_val = defang(ioc_val, ioc_type)

        menu = QMenu(self)

        copy_defanged_act = menu.addAction(f"🛡️ Copy Defanged ({defanged_val})")
        copy_raw_act = menu.addAction(f"📋 Copy Raw ({ioc_val})")
        menu.addSeparator()
        reenrich_act = menu.addAction("🔄 Re-enrich Indicator")
        menu.addSeparator()
        link_case_act = menu.addAction("📁 Add to Investigation Case...")
        menu.addSeparator()
        remove_act = menu.addAction("🗑 Delete from this load   (Del)")
        restore_act = (menu.addAction(f"↺ Show removed indicators again ({len(self._hidden_ioc_ids)})")
                       if self._hidden_ioc_ids else None)

        action = menu.exec(self.ioc_table.viewport().mapToGlobal(pos))
        if action == copy_defanged_act:
            self.copy_defanged_ioc(ioc_val, ioc_type)
        elif action == copy_raw_act:
            self.copy_raw_ioc(ioc_val)
        elif action == reenrich_act:
            self.re_enrich_ioc(ioc_id, ioc_type, ioc_val, freq)
        elif action == link_case_act:
            self.add_ioc_to_case_prompt(ioc_id, ioc_val)
        elif action == remove_act:
            self.remove_ioc_from_load(ioc_id, ioc_val)
        elif restore_act is not None and action == restore_act:
            self.restore_removed_iocs()

    def copy_defanged_ioc(self, val: str, ioc_type: str) -> None:
        """Copy defanged IOC representation to the system clipboard."""
        defanged = defang(val, ioc_type)
        clipboard = QApplication.clipboard()
        if clipboard:
            clipboard.setText(defanged)
        self.statusBar().showMessage(f"Copied defanged IOC to clipboard: {defanged}", 4000)

    def copy_raw_ioc(self, val: str) -> None:
        """Copy raw IOC string to clipboard."""
        clipboard = QApplication.clipboard()
        if clipboard:
            clipboard.setText(val)
        self.statusBar().showMessage(f"Copied raw IOC to clipboard: {val}", 4000)

    def re_enrich_ioc(self, ioc_id: int, ioc_type: str, val: str, freq: int) -> None:
        """Launch background thread to re-enrich the indicator."""
        self.statusBar().showMessage(f"⏳ Querying live intelligence for {val}...", 5000)

        worker = EnrichWorker(
            ioc_id=ioc_id,
            ioc_type=ioc_type,
            ioc_value=val,
            frequency=freq,
            db_path=self.db_path,
            force_refresh=True,
            parent=self,
        )

        def on_finished(result: dict) -> None:
            self.statusBar().showMessage(
                f"✓ Re-enrichment complete for {val} — new score: {result['score']:.0f}/100", 6000
            )
            # Scores may have changed: re-score the load and redraw the table
            self._load_score_cache = None
            self._mail_risk_cache = None
            self.load_dash_data()
            if worker in self._enrich_workers:
                self._enrich_workers.remove(worker)

        def on_error(err: str) -> None:
            self.statusBar().showMessage(f"✕ Enrichment failed: {err}", 6000)
            if worker in self._enrich_workers:
                self._enrich_workers.remove(worker)

        worker.finished.connect(on_finished)
        worker.error.connect(on_error)
        self._enrich_workers.append(worker)
        worker.start()

    def add_ioc_to_case_prompt(self, ioc_id: int, ioc_val: str) -> None:
        """Prompt user to add this IOC to an existing or new case."""
        from PyQt6.QtWidgets import QInputDialog
        db = self.get_db()
        try:
            cases = db.get_all_cases()
            if not cases:
                reply = QMessageBox.question(
                    self,
                    "No Cases Found",
                    "No investigation cases exist yet.\n\nWould you like to create a new case now?",
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                )
                if reply == QMessageBox.StandardButton.Yes:
                    db.close()
                    self.handle_create_case()
                return

            case_titles = [f"#{c['id']}: {c['title']} ({c['status']})" for c in cases]
            chosen, ok = QInputDialog.getItem(
                self, "Add IOC to Case",
                f"Select a case for indicator  '{ioc_val}':",
                case_titles, 0, False,
            )
            if ok and chosen:
                case_id = int(chosen.split(":")[0].replace("#", ""))
                case = db.get_case(case_id)
                if case:
                    existing = case.get("notes", "")
                    updated = f"{existing}\n• [IOC] {ioc_val}".strip()
                    db.update_case_notes(case_id, updated)
                    self.statusBar().showMessage(
                        f"✓ Added IOC '{ioc_val}' to Case #{case_id}", 4000
                    )
        finally:
            db.close()

    def handle_add_scan_to_case(self) -> None:
        """Link the mails of the current load to a chosen case (called from Dash page)."""
        from PyQt6.QtWidgets import QInputDialog
        db = self.get_db()
        try:
            cases = db.get_all_cases()
            if not cases:
                reply = QMessageBox.question(
                    self,
                    "No Cases Found",
                    "No investigation cases exist yet.\n\nWould you like to create a new case now?",
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                )
                if reply == QMessageBox.StandardButton.Yes:
                    db.close()
                    self.handle_create_case()
                return

            case_titles = [f"#{c['id']}: {c['title']} ({c['status']})" for c in cases]
            chosen, ok = QInputDialog.getItem(
                self, "Add Scan Results to Case",
                "Link the loaded emails to which case?",
                case_titles, 0, False,
            )
            if ok and chosen:
                case_id = int(chosen.split(":")[0].replace("#", ""))
                email_ids = db.get_load_email_ids(self.current_load_id) if self.current_load_id else []
                linked = 0
                for email_id in email_ids:
                    db.add_email_to_case(case_id, email_id)
                    linked += 1
                db.batch_commit()
                self.statusBar().showMessage(
                    f"✓ Linked {linked} email(s) to Case #{case_id}", 5000
                )
        finally:
            db.close()

    def handle_add_all_db_emails_to_case(self) -> None:
        """Add all emails in the DB to the currently selected case."""
        if not hasattr(self, "_active_case") or not self._active_case:
            return
        cid = self._active_case["id"]
        db = self.get_db()
        try:
            emails = db.get_all_emails()
            if not emails:
                QMessageBox.information(
                    self, "No Emails",
                    "No emails in the database yet.\nPlease scan an .eml folder first."
                )
                return
            confirm = QMessageBox.question(
                self,
                "Confirm",
                f"Add all {len(emails)} email(s) from the database to Case #{cid}?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if confirm != QMessageBox.StandardButton.Yes:
                return
            for email in emails:
                db.add_email_to_case(cid, email["id"])
            db.batch_commit()
            count = db.get_email_count_for_case(cid)
            self.case_email_count_label.setText(f"📧 {count} email(s) linked")
            linked_emails = db.get_emails_for_case(cid)
            lines = [
                f"{e.get('subject', '(no subject)')[:55]}  [{e.get('from_addr', '')}]"
                for e in linked_emails[:10]
            ]
            if count > 10:
                lines.append(f"... and {count - 10} more")
            self.case_emails_list.setPlainText("\n".join(lines))
            self.statusBar().showMessage(
                f"✓ Added {len(emails)} email(s) to Case #{cid}", 5000
            )
        finally:
            db.close()

    # =========================================================================
    # PAGE 1: CASES PAGE
    # =========================================================================
    def create_cases_page(self) -> QWidget:
        page = QWidget()
        page.setObjectName("contentContainer")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(28, 22, 28, 22)
        layout.setSpacing(16)

        # Header Row
        top_row = QHBoxLayout()
        title_box = QVBoxLayout()
        title_box.setSpacing(2)
        h = QLabel("Forensic Incident Cases")
        h.setObjectName("headerTitle")
        sub = QLabel("Analyst incident management, mailbox evidence dossiers, and notes")
        sub.setObjectName("headerSubtitle")
        title_box.addWidget(h)
        title_box.addWidget(sub)
        top_row.addLayout(title_box)

        top_row.addStretch()

        new_case_btn = QPushButton("➕ New Investigation Case")
        new_case_btn.setFixedHeight(38)
        new_case_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        new_case_btn.setStyleSheet("""
            QPushButton {
                background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #00f0ff, stop:1 #0284c7);
                color: #0a0e17; font-weight: 800; font-size: 12px;
                border-radius: 6px; padding: 0px 16px; border: 1px solid #00f0ff;
            }
            QPushButton:hover { background: #38bdf8; }
        """)
        new_case_btn.clicked.connect(self.handle_create_case)
        top_row.addWidget(new_case_btn)

        export_btn = QPushButton("📦 Export Case (STIX / MISP / Report)")
        export_btn.setFixedHeight(38)
        export_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        export_btn.setStyleSheet("""
            QPushButton {
                background-color: #202530; color: #00f0ff;
                border: 1px solid rgba(0, 240, 255, 0.4); border-radius: 6px;
                font-weight: 700; font-size: 12px; padding: 0px 16px;
            }
            QPushButton:hover { background-color: rgba(0, 240, 255, 0.15); color: #ffffff; }
        """)
        export_btn.clicked.connect(self.handle_export_dialog)
        top_row.addWidget(export_btn)

        layout.addLayout(top_row)

        # Metric Cards Row
        metrics_box = QHBoxLayout()
        metrics_box.setSpacing(14)
        self.case_metric_labels: dict[str, QLabel] = {}

        for key, title, col in [
            ("open", "OPEN INVESTIGATIONS", "#00f0ff"),
            ("high_priority", "HIGH PRIORITY", "#f97316"),
            ("closed", "RESOLVED CASES", "#10b981"),
            ("total", "TOTAL DOSSIERS", "#38bdf8"),
        ]:
            card = QFrame()
            card.setObjectName("metricCard")
            card.setStyleSheet(f"""
                QFrame#metricCard {{
                    background-color: #202530; border: 1px solid #2a3242;
                    border-top: 3px solid {col}; border-radius: 8px;
                }}
            """)
            cl = QVBoxLayout(card)
            cl.setContentsMargins(14, 10, 14, 10)
            t = QLabel(title)
            t.setObjectName("metricSubTitle")
            v = QLabel("0")
            v.setStyleSheet(f"font-size: 24px; font-weight: 800; color: {col}; font-family: 'Consolas';")
            cl.addWidget(t)
            cl.addWidget(v)
            metrics_box.addWidget(card)
            self.case_metric_labels[key] = v

        layout.addLayout(metrics_box)

        # Cases Splitter (Table Left, Dossier/Notes Right)
        cases_splitter = QSplitter(Qt.Orientation.Horizontal)
        cases_splitter.setChildrenCollapsible(False)

        # Table Container
        table_card = QFrame()
        table_card.setObjectName("tableContainer")
        tc_lay = QVBoxLayout(table_card)
        tc_lay.setContentsMargins(14, 12, 14, 12)
        tc_lay.setSpacing(8)

        t_lbl = QLabel("Active Case Dossiers")
        t_lbl.setObjectName("sectionTitle")
        tc_lay.addWidget(t_lbl)

        self.cases_table = QTableWidget()
        self.cases_table.setObjectName("iocTable")
        self.cases_table.setColumnCount(5)
        self.cases_table.setHorizontalHeaderLabels([
            "Case ID", "Title", "Priority", "Status", "Created At"
        ])
        self.cases_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.cases_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.cases_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.cases_table.setShowGrid(False)
        self.cases_table.verticalHeader().setVisible(False)
        self.cases_table.itemSelectionChanged.connect(self.on_case_table_selection_changed)

        chdr = self.cases_table.horizontalHeader()
        chdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        chdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        chdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        chdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        chdr.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)

        tc_lay.addWidget(self.cases_table)
        cases_splitter.addWidget(table_card)

        # Case Dossier Details & Notes Editor
        self.case_details_card = QFrame()
        self.case_details_card.setObjectName("rightSidebar")
        self.case_details_card.setMinimumWidth(380)
        cd_layout = QVBoxLayout(self.case_details_card)
        cd_layout.setContentsMargins(16, 14, 16, 14)
        cd_layout.setSpacing(10)

        cd_title = QLabel("CASE DOSSIER & ANALYST NOTES")
        cd_title.setObjectName("rightSidebarTitle")
        cd_layout.addWidget(cd_title)

        self.case_selected_title = QLabel("Select a case to view or edit notes")
        self.case_selected_title.setStyleSheet("font-size: 14px; font-weight: 700; color: #00f0ff;")
        self.case_selected_title.setWordWrap(True)
        cd_layout.addWidget(self.case_selected_title)

        self.case_status_btn = QPushButton("Toggle Case Status")
        self.case_status_btn.setEnabled(False)
        self.case_status_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self.case_status_btn.clicked.connect(self.handle_toggle_case_status)
        cd_layout.addWidget(self.case_status_btn)

        self.case_desc_label = QLabel("")
        self.case_desc_label.setStyleSheet("color: #94a3b8; font-size: 11px;")
        self.case_desc_label.setWordWrap(True)
        cd_layout.addWidget(self.case_desc_label)

        # --- Evidence counter + Add emails button ---
        evidence_row = QHBoxLayout()
        self.case_email_count_label = QLabel("📧 0 emails linked")
        self.case_email_count_label.setStyleSheet(
            "color: #38bdf8; font-size: 11px; font-weight: 700;"
        )
        evidence_row.addWidget(self.case_email_count_label)
        evidence_row.addStretch()

        self.add_db_emails_btn = QPushButton("+ Add All DB Emails")
        self.add_db_emails_btn.setEnabled(False)
        self.add_db_emails_btn.setFixedHeight(28)
        self.add_db_emails_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self.add_db_emails_btn.setStyleSheet("""
            QPushButton {
                background: rgba(16, 185, 129, 0.15); color: #10b981;
                border: 1px solid #10b981; border-radius: 5px;
                font-size: 11px; font-weight: 700; padding: 0 10px;
            }
            QPushButton:hover { background: #10b981; color: #0a0e17; }
            QPushButton:disabled { color: #4a5568; border-color: #2d3748; background: transparent; }
        """)
        self.add_db_emails_btn.clicked.connect(self.handle_add_all_db_emails_to_case)
        evidence_row.addWidget(self.add_db_emails_btn)
        cd_layout.addLayout(evidence_row)

        # Linked emails mini-list
        self.case_emails_list = QPlainTextEdit()
        self.case_emails_list.setReadOnly(True)
        self.case_emails_list.setMaximumHeight(90)
        self.case_emails_list.setPlaceholderText("No emails linked to this case yet.")
        self.case_emails_list.setStyleSheet(
            "background: #161920; color: #64748b; font-size: 10px; "
            "border: 1px solid #2a3242; border-radius: 5px; padding: 4px;"
        )
        cd_layout.addWidget(self.case_emails_list)

        notes_header = QLabel("Analyst Investigation Notes:")
        notes_header.setObjectName("metricSubTitle")
        cd_layout.addWidget(notes_header)

        self.case_notes_editor = QTextEdit()
        self.case_notes_editor.setPlaceholderText("Write investigation findings, IOC links, timeline...")
        cd_layout.addWidget(self.case_notes_editor, 1)

        notes_btn_row = QHBoxLayout()
        self.save_notes_btn = QPushButton("💾 Save Notes")
        self.save_notes_btn.setEnabled(False)
        self.save_notes_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self.save_notes_btn.setStyleSheet("""
            QPushButton {
                background: rgba(0, 240, 255, 0.15); color: #00f0ff; border: 1px solid #00f0ff;
                border-radius: 6px; padding: 6px 14px; font-weight: 700;
            }
            QPushButton:hover { background: #00f0ff; color: #0a0e17; }
        """)
        self.save_notes_btn.clicked.connect(self.handle_save_case_notes)
        notes_btn_row.addWidget(self.save_notes_btn)

        self.delete_case_btn = QPushButton("🗑 Delete Case")
        self.delete_case_btn.setEnabled(False)
        self.delete_case_btn.setStyleSheet("""
            QPushButton {
                background: rgba(239, 68, 68, 0.15); color: #ef4444; border: 1px solid #ef4444;
                border-radius: 6px; padding: 6px 14px; font-weight: 700;
            }
            QPushButton:hover { background: #ef4444; color: #ffffff; }
        """)
        self.delete_case_btn.clicked.connect(self.handle_delete_case)
        notes_btn_row.addWidget(self.delete_case_btn)

        cd_layout.addLayout(notes_btn_row)

        cases_splitter.addWidget(self.case_details_card)
        cases_splitter.setStretchFactor(0, 3)
        cases_splitter.setStretchFactor(1, 2)
        layout.addWidget(cases_splitter, 1)

        return page

    def load_cases_data(self) -> None:
        """Load cases and statistics from SQLite."""
        db = self.get_db()
        try:
            stats = db.get_case_stats()
            for k in ["open", "high_priority", "closed", "total"]:
                if k in self.case_metric_labels:
                    self.case_metric_labels[k].setText(str(stats.get(k, 0)))

            cases = db.get_all_cases()
            self.cases_table.setRowCount(len(cases))

            for row_idx, c in enumerate(cases):
                cid = c["id"]
                title = c["title"]
                priority = c.get("priority", "medium")
                status = c.get("status", "open")
                created = str(c.get("created_at", ""))[:19]

                id_item = QTableWidgetItem(f"#{cid}")
                id_item.setData(Qt.ItemDataRole.UserRole, c)
                id_item.setFont(QFont("Consolas", 10))
                self.cases_table.setItem(row_idx, 0, id_item)

                title_item = QTableWidgetItem(title)
                title_item.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))
                title_item.setForeground(QColor("#f1f5f9"))
                self.cases_table.setItem(row_idx, 1, title_item)

                p_item = QTableWidgetItem(priority.upper())
                p_item.setFont(QFont("Segoe UI", 9, QFont.Weight.Bold))
                p_col = "#ef4444" if priority in ("high", "critical") else "#eab308"
                p_item.setForeground(QColor(p_col))
                self.cases_table.setItem(row_idx, 2, p_item)

                s_item = QTableWidgetItem(status.upper())
                s_item.setFont(QFont("Segoe UI", 9, QFont.Weight.Bold))
                s_col = "#00f0ff" if status == "open" else "#10b981"
                s_item.setForeground(QColor(s_col))
                self.cases_table.setItem(row_idx, 3, s_item)

                dt_item = QTableWidgetItem(created.replace("T", " "))
                dt_item.setFont(QFont("Segoe UI", 9))
                dt_item.setForeground(QColor("#64748b"))
                self.cases_table.setItem(row_idx, 4, dt_item)

                self.cases_table.setRowHeight(row_idx, 38)

        finally:
            db.close()

    def on_case_table_selection_changed(self) -> None:
        selected = self.cases_table.selectedItems()
        if not selected:
            return

        row = selected[0].row()
        case_data = self.cases_table.item(row, 0).data(Qt.ItemDataRole.UserRole)
        if not case_data:
            return

        self._active_case = case_data
        cid = case_data["id"]
        status = case_data.get("status", "open")

        self.case_selected_title.setText(f"Case #{cid}: {case_data['title']}")
        self.case_desc_label.setText(case_data.get("description", "No description provided."))
        self.case_notes_editor.setPlainText(case_data.get("notes", ""))
        self.save_notes_btn.setEnabled(True)
        self.delete_case_btn.setEnabled(True)
        self.add_db_emails_btn.setEnabled(True)

        self.case_status_btn.setEnabled(True)
        if status == "open":
            self.case_status_btn.setText("🔒 Close Case")
            self.case_status_btn.setStyleSheet("background: #1e2432; color: #10b981; border: 1px solid #10b981;")
        else:
            self.case_status_btn.setText("🔓 Reopen Case")
            self.case_status_btn.setStyleSheet("background: #1e2432; color: #00f0ff; border: 1px solid #00f0ff;")

        # Show linked email count and list
        db = self.get_db()
        try:
            count = db.get_email_count_for_case(cid)
            self.case_email_count_label.setText(f"📧 {count} email(s) linked")
            linked_emails = db.get_emails_for_case(cid)
            if linked_emails:
                lines = [
                    f"{e.get('subject', '(no subject)')[:55]}  [{e.get('from_addr', '')}]"
                    for e in linked_emails[:10]
                ]
                if count > 10:
                    lines.append(f"... and {count - 10} more")
                self.case_emails_list.setPlainText("\n".join(lines))
            else:
                self.case_emails_list.clear()
        finally:
            db.close()

    def handle_create_case(self) -> None:
        dlg = CreateCaseDialog(self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            data = dlg.get_data()
            db = self.get_db()
            try:
                cid = db.create_case(
                    title=data["title"],
                    description=data["description"],
                    notes=data["notes"],
                    priority=data["priority"],
                )
                self.statusBar().showMessage(f"✓ Case #{cid} created successfully.", 4000)
                self.load_cases_data()
            finally:
                db.close()

    def handle_save_case_notes(self) -> None:
        if not hasattr(self, "_active_case") or not self._active_case:
            return

        cid = self._active_case["id"]
        notes = self.case_notes_editor.toPlainText()
        db = self.get_db()
        try:
            db.update_case_notes(cid, notes)
            self._active_case["notes"] = notes
            self.statusBar().showMessage(f"✓ Saved notes for Case #{cid}.", 3000)
        finally:
            db.close()

    def handle_toggle_case_status(self) -> None:
        if not hasattr(self, "_active_case") or not self._active_case:
            return

        cid = self._active_case["id"]
        cur_status = self._active_case.get("status", "open")
        new_status = "closed" if cur_status == "open" else "open"

        db = self.get_db()
        try:
            db.update_case_status(cid, new_status)
            self._active_case["status"] = new_status
            self.load_cases_data()
            self.statusBar().showMessage(f"✓ Case #{cid} is now {new_status.upper()}.", 4000)
        finally:
            db.close()

    def handle_delete_case(self) -> None:
        if not hasattr(self, "_active_case") or not self._active_case:
            return

        cid = self._active_case["id"]
        confirm = QMessageBox.question(
            self, "Confirm Delete", f"Are you sure you want to delete Case #{cid}?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        if confirm == QMessageBox.StandardButton.Yes:
            db = self.get_db()
            try:
                db.delete_case(cid)
                self.statusBar().showMessage(f"Deleted Case #{cid}.", 4000)
                self._active_case = None
                self.case_selected_title.setText("Select a case to view or edit notes")
                self.case_notes_editor.clear()
                self.save_notes_btn.setEnabled(False)
                self.delete_case_btn.setEnabled(False)
                self.case_status_btn.setEnabled(False)
                self.load_cases_data()
            finally:
                db.close()

    def handle_export_dialog(self) -> None:
        """Export case or full corpus to STIX 2.1, MISP, HTML, or PDF report."""
        db = self.get_db()
        try:
            if hasattr(self, "_active_case") and self._active_case:
                cid = self._active_case["id"]
                emails = db.get_emails_for_case(cid)
                title = f"Case #{cid} - {self._active_case.get('title', 'Investigation')}"
                case_info = self._active_case
            else:
                emails = db.get_recent_emails(limit=100)
                title = "MailIntel Incident Investigation"
                case_info = None

            eids = [e["id"] for e in emails]
            iocs_map = db.get_iocs_for_emails(eids)
            iocs = []
            seen = set()
            for ilist in iocs_map.values():
                for i in ilist:
                    k = f"{i['type']}:{i['value']}"
                    if k not in seen:
                        seen.add(k)
                        iocs.append(i)

            if not iocs and not emails:
                QMessageBox.information(self, "No Artifacts", "No emails or IOCs found to export.")
                return

            dest_folder = QFileDialog.getExistingDirectory(
                self, "Select Directory to Export Intelligence Packages", ""
            )
            if not dest_folder:
                return

            out_dir = Path(dest_folder)
            # 1. STIX 2.1
            stix_exp = StixExporter()
            stix_exp.export_to_file(out_dir / "mailintel_stix2.1_bundle.json", iocs=iocs, emails=emails)

            # 2. MISP Event
            misp_exp = MispExporter()
            misp_exp.export_to_file(out_dir / "mailintel_misp_event.json", iocs=iocs, emails=emails, event_info=title)

            # 3. HTML Incident Report
            rep_exp = ReportExporter()
            rep_exp.export_html(
                out_dir / "incident_report.html",
                incident_title=title,
                emails=emails,
                iocs=iocs,
                case_details=case_info,
            )

            # 4. PDF Incident Report
            rep_exp.export_pdf(
                out_dir / "incident_report.pdf",
                incident_title=title,
                emails=emails,
                iocs=iocs,
                case_details=case_info,
            )

            QMessageBox.information(
                self,
                "Export Complete",
                f"Successfully generated STIX 2.1 bundle, MISP JSON, HTML report, and PDF report in:\n{out_dir}",
            )
        except Exception as exc:
            QMessageBox.critical(self, "Export Error", f"Failed generating export packages: {exc}")
        finally:
            db.close()

    # =========================================================================
    # PAGE 2: GRAPH PAGE (PYVIS IN QWEBENGINEVIEW WITH INTERACTIVE CORRELATION)
    # =========================================================================
    def create_graph_page(self) -> QWidget:
        page = QWidget()
        page.setObjectName("contentContainer")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(28, 20, 28, 20)
        layout.setSpacing(14)

        # 1. Header with dynamic counts and refresh action
        header_layout = QHBoxLayout()
        header_vbox = QVBoxLayout()
        header_vbox.setSpacing(4)

        self.graph_title_label = QLabel("Mail Flow: who sent to whom")
        self.graph_title_label.setObjectName("headerTitle")
        header_vbox.addWidget(self.graph_title_label)

        # Real node/cluster counts in the header instead of hardcoded text
        self.graph_stats_label = QLabel("Initializing threat correlation engine...")
        self.graph_stats_label.setObjectName("headerSubtitle")
        self.graph_stats_label.setStyleSheet("color: #94a3b8; font-size: 13px; font-weight: 500;")
        header_vbox.addWidget(self.graph_stats_label)
        header_layout.addLayout(header_vbox, 1)

        self.graph_refresh_btn = QPushButton("↻ Refresh Correlation")
        self.graph_refresh_btn.setFixedHeight(36)
        self.graph_refresh_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self.graph_refresh_btn.setStyleSheet("""
            QPushButton {
                background-color: rgba(0, 240, 255, 0.12);
                color: #00f0ff;
                border: 1px solid #00f0ff;
                border-radius: 6px;
                font-size: 12px;
                font-weight: 700;
                padding: 6px 16px;
            }
            QPushButton:hover {
                background-color: #00f0ff;
                color: #0d1117;
            }
        """)
        self.graph_refresh_btn.clicked.connect(self.load_graph_data)
        header_layout.addWidget(self.graph_refresh_btn)

        self.graph_fullscreen_btn = QPushButton("⛶ Full Page Mode")
        self.graph_fullscreen_btn.setFixedHeight(36)
        self.graph_fullscreen_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self.graph_fullscreen_btn.setStyleSheet("""
            QPushButton {
                background-color: rgba(59, 130, 246, 0.12);
                color: #60a5fa;
                border: 1px solid #3b82f6;
                border-radius: 6px;
                font-size: 12px;
                font-weight: 700;
                padding: 6px 16px;
            }
            QPushButton:hover {
                background-color: #3b82f6;
                color: #ffffff;
            }
        """)
        self.graph_fullscreen_btn.clicked.connect(self.toggle_graph_full_page)
        header_layout.addWidget(self.graph_fullscreen_btn)
        layout.addLayout(header_layout)

        # 2. Filter & Legend Bar
        filter_bar = QFrame()
        filter_bar.setObjectName("tableContainer")
        filter_bar.setFixedHeight(50)
        fb_layout = QHBoxLayout(filter_bar)
        fb_layout.setContentsMargins(16, 8, 16, 8)
        fb_layout.setSpacing(14)

        view_lbl = QLabel("View:")
        view_lbl.setStyleSheet("color: #cbd5e1; font-weight: 600; font-size: 12px;")
        fb_layout.addWidget(view_lbl)

        self.graph_view_combo = QComboBox()
        for label, key in GRAPH_VIEW_CHOICES:
            self.graph_view_combo.addItem(label, key)
        self.graph_view_combo.setFixedHeight(30)
        self.graph_view_combo.setMinimumWidth(190)
        self.graph_view_combo.currentIndexChanged.connect(self.on_graph_view_changed)
        fb_layout.addWidget(self.graph_view_combo)

        self.graph_focus_label = QLabel("Sender:")
        self.graph_focus_label.setStyleSheet("color: #cbd5e1; font-weight: 600; font-size: 12px;")
        fb_layout.addWidget(self.graph_focus_label)

        self.graph_focus_combo = QComboBox()
        self.graph_focus_combo.addItem("All senders", None)
        self.graph_focus_combo.setFixedHeight(30)
        self.graph_focus_combo.setMinimumWidth(270)
        self.graph_focus_combo.setToolTip("Pick one IP / domain to see only its recipients")
        self.graph_focus_combo.currentIndexChanged.connect(self.on_graph_filter_changed)
        fb_layout.addWidget(self.graph_focus_combo)

        camp_lbl = QLabel("Campaign:")
        camp_lbl.setStyleSheet("color: #cbd5e1; font-weight: 600; font-size: 12px;")
        fb_layout.addWidget(camp_lbl)
        self.graph_campaign_label = camp_lbl

        self.graph_campaign_combo = QComboBox()
        self.graph_campaign_combo.addItem("All Campaigns (Corpus Wide)", "all")
        self.graph_campaign_combo.setFixedHeight(30)
        self.graph_campaign_combo.setMinimumWidth(220)
        self.graph_campaign_combo.currentIndexChanged.connect(self.on_graph_filter_changed)
        fb_layout.addWidget(self.graph_campaign_combo)

        limit_lbl = QLabel("Show:")
        limit_lbl.setStyleSheet("color: #cbd5e1; font-weight: 600; font-size: 12px;")
        fb_layout.addWidget(limit_lbl)

        # Top N senders in the mail-flow views; top N entities in the old network view
        self.graph_limit_combo = QComboBox()
        for n in (10, 20, 30, 50, 100):
            self.graph_limit_combo.addItem(f"Top {n}", n)
        self.graph_limit_combo.setCurrentIndex(1)
        self.graph_limit_combo.setFixedHeight(30)
        self.graph_limit_combo.currentIndexChanged.connect(self.on_graph_filter_changed)
        fb_layout.addWidget(self.graph_limit_combo)

        fb_layout.addSpacing(16)
        legend_lbl = QLabel("Legend:")
        legend_lbl.setStyleSheet("color: #64748b; font-size: 11px; font-weight: 700;")
        fb_layout.addWidget(legend_lbl)

        legends = [
            ("Email", ENTITY_COLORS["email"]),
            ("Sender", ENTITY_COLORS["sender"]),
            ("Domain", ENTITY_COLORS["domain"]),
            ("IP", ENTITY_COLORS["ip"]),
            ("Hash", ENTITY_COLORS["hash"]),
            ("URL", ENTITY_COLORS["url"]),
        ]
        self._graph_network_legend: list[QLabel] = []
        for name, col in legends:
            dot = QLabel(f"● {name}")
            dot.setStyleSheet(f"color: {col}; font-size: 11px; font-weight: 700; margin-right: 4px;")
            fb_layout.addWidget(dot)
            self._graph_network_legend.append(dot)

        self.graph_flow_sender_legend = QLabel("● Sending IP")
        self.graph_flow_sender_legend.setStyleSheet(
            f"color: {FLOW_COLORS['ip']}; font-size: 11px; font-weight: 700; margin-right: 4px;")
        flow_recipient_legend = QLabel("● Recipient (number = mails)")
        flow_recipient_legend.setStyleSheet(
            f"color: {FLOW_COLORS['recipient']}; font-size: 11px; font-weight: 700; margin-right: 4px;")
        self._graph_flow_legend: list[QLabel] = [self.graph_flow_sender_legend, flow_recipient_legend]
        for dot in self._graph_flow_legend:
            fb_layout.addWidget(dot)
        self.graph_legend_label = legend_lbl

        fb_layout.addStretch()
        layout.addWidget(filter_bar)

        # 3. Main Splitter: Pyvis Graph (Left) & Node Details Drawer (Right)
        self.graph_splitter = QSplitter(Qt.Orientation.Horizontal)
        self.graph_splitter.setObjectName("graphSplitter")
        self.graph_splitter.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

        # Left Container: QWebEngineView hosting the Pyvis interactive network
        self.graph_web_container = QFrame()
        self.graph_web_container.setObjectName("tableContainer")
        self.graph_web_container.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.graph_web_layout = QVBoxLayout(self.graph_web_container)
        self.graph_web_layout.setContentsMargins(0, 0, 0, 0)

        self.graph_web_view: QWebEngineView | None = None
        self._graph_page: GraphPage | None = None
        self.graph_splitter.addWidget(self.graph_web_container)

        # Right Container: Details Drawer
        self.graph_drawer = QFrame()
        self.graph_drawer.setObjectName("rightSidebar")
        self.graph_drawer.setMinimumWidth(360)
        self.graph_drawer.setMaximumWidth(460)

        gd_layout = QVBoxLayout(self.graph_drawer)
        gd_layout.setContentsMargins(18, 16, 18, 16)
        gd_layout.setSpacing(12)

        drawer_hdr_layout = QHBoxLayout()
        drawer_hdr = QLabel("ENTITY DETAILS & CORRELATION")
        drawer_hdr.setObjectName("rightSidebarTitle")
        drawer_hdr_layout.addWidget(drawer_hdr, 1)

        self.graph_drawer_close_btn = QPushButton("✕")
        self.graph_drawer_close_btn.setFixedSize(26, 26)
        self.graph_drawer_close_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self.graph_drawer_close_btn.setStyleSheet("""
            QPushButton {
                background: rgba(255, 255, 255, 0.06);
                color: #94a3b8;
                border: 1px solid #334155;
                border-radius: 4px;
                font-size: 13px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: rgba(244, 63, 94, 0.2);
                color: #f43f5e;
                border-color: #f43f5e;
            }
        """)
        self.graph_drawer_close_btn.clicked.connect(lambda: self.set_graph_drawer_visible(False))
        drawer_hdr_layout.addWidget(self.graph_drawer_close_btn)
        gd_layout.addLayout(drawer_hdr_layout)

        self.graph_drawer_scroll = QScrollArea()
        self.graph_drawer_scroll.setWidgetResizable(True)
        self.graph_drawer_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.graph_drawer_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.graph_drawer_scroll.setStyleSheet("background: transparent;")

        self.graph_drawer_content = QWidget()
        self.graph_drawer_vbox = QVBoxLayout(self.graph_drawer_content)
        self.graph_drawer_vbox.setContentsMargins(0, 0, 0, 0)
        self.graph_drawer_vbox.setSpacing(12)

        self.graph_drawer_empty = QLabel(
            "Click any node in the graph (email, sender, IP, domain, hash, or URL) "
            "to inspect risk scoring breakdown, multi-signal correlations, and linked infrastructure."
        )
        self.graph_drawer_empty.setStyleSheet("color: #64748b; font-size: 13px; line-height: 1.5;")
        self.graph_drawer_empty.setWordWrap(True)
        self.graph_drawer_vbox.addWidget(self.graph_drawer_empty)
        self.graph_drawer_vbox.addStretch()

        self.graph_drawer_scroll.setWidget(self.graph_drawer_content)
        gd_layout.addWidget(self.graph_drawer_scroll)

        self.graph_splitter.addWidget(self.graph_drawer)
        self.graph_splitter.setStretchFactor(0, 1)
        self.graph_splitter.setStretchFactor(1, 0)
        self.graph_splitter.setCollapsible(0, False)
        self.graph_splitter.setCollapsible(1, True)

        layout.addWidget(self.graph_splitter, 1)

        self._flow_summary: FlowSummary | None = None
        self._flow_mails_stored = 0
        self._apply_graph_view_controls(self.graph_view_combo.currentData() or "ip")
        return page

    def _graph_mode(self) -> str:
        return self.graph_view_combo.currentData() or "ip"

    def _apply_graph_view_controls(self, mode: str) -> None:
        """Show the controls and legend that belong to the selected view."""
        flow = mode != "network"
        for widget in (self.graph_focus_label, self.graph_focus_combo, *self._graph_flow_legend):
            widget.setVisible(flow)
        for widget in (self.graph_campaign_label, self.graph_campaign_combo, *self._graph_network_legend):
            widget.setVisible(not flow)
        if flow:
            what = "IP" if mode == "ip" else "domain"
            self.graph_title_label.setText(f"Mail Flow: sending {what} → recipients")
            self.graph_flow_sender_legend.setText(f"● Sending {what}")
            self.graph_flow_sender_legend.setStyleSheet(
                f"color: {FLOW_COLORS[mode]}; font-size: 11px; font-weight: 700; margin-right: 4px;")
            self.graph_refresh_btn.setText("↻ Refresh")
        else:
            self.graph_title_label.setText("Threat Entity Relationship Graph")
            self.graph_refresh_btn.setText("↻ Refresh Correlation")

    def on_graph_view_changed(self) -> None:
        """Switching between IP / Domain / network view rebuilds the graph."""
        self._apply_graph_view_controls(self._graph_mode())
        self.load_graph_data()

    def toggle_graph_full_page(self) -> None:
        """Toggle graph drawer visibility to allow full-width / full-page graph inspection."""
        is_visible = self.graph_drawer.isVisible()
        self.set_graph_drawer_visible(not is_visible)

    def set_graph_drawer_visible(self, visible: bool) -> None:
        """Show or hide the side drawer and update the toggle button state."""
        self.graph_drawer.setVisible(visible)
        if visible:
            self.graph_fullscreen_btn.setText("⛶ Full Page Mode")
            self.graph_fullscreen_btn.setToolTip("Expand graph to occupy full width")
        else:
            self.graph_fullscreen_btn.setText("◧ Show Details Panel")
            self.graph_fullscreen_btn.setToolTip("Show node details and correlation drawer")

        if self.graph_web_view is not None and os.environ.get("QT_QPA_PLATFORM") != "offscreen":
            self.graph_web_view.page().runJavaScript(
                "if (typeof network !== 'undefined' && network) { network.redraw(); network.fit(); }"
            )

    def _ensure_graph_web_view(self) -> None:
        """Lazily initialize QWebEngineView on first demand."""
        if self.graph_web_view is None:
            self.graph_web_view = QWebEngineView(self.graph_web_container)
            self.graph_web_view.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
            self.graph_web_view.setStyleSheet("background-color: #15181e;")
            self.graph_web_view.urlChanged.connect(self._on_web_url_changed)
            self.graph_web_layout.addWidget(self.graph_web_view)

    def _on_web_url_changed(self, qurl) -> None:
        """Handle URL navigation events emitted from Pyvis vis.js interactions."""
        url_str = qurl.toString()
        if "mailintel://node/" in url_str:
            raw_id = url_str.split("mailintel://node/")[-1]
            from urllib.parse import unquote
            node_id = unquote(raw_id)
            self.on_graph_node_clicked(node_id)
        elif "mailintel://deselect" in url_str:
            self.on_graph_node_deselected()

    def load_graph_data(self) -> None:
        """Load the data of the selected Graph view and draw it."""
        mode = self._graph_mode()
        self._apply_graph_view_controls(mode)
        if mode == "network":
            self._load_network_graph()
            return

        db = self.get_db()
        try:
            emails = db.search_emails(limit=FLOW_MAX_EMAILS)
            if not emails:
                self._flow_summary = None
                self.graph_stats_label.setText("No emails ingested in database yet.")
                return
            self._flow_summary = build_flows(emails, mode)
            self._flow_mails_stored = db.get_email_count()
        finally:
            db.close()
        self._fill_graph_focus_combo()
        self._render_active_graph()

    def _fill_graph_focus_combo(self) -> None:
        """List the busiest senders in the "Sender" box (keeps the current choice if possible)."""
        summary = self._flow_summary
        previous = self.graph_focus_combo.currentData()
        self.graph_focus_combo.blockSignals(True)
        self.graph_focus_combo.clear()
        what = "IPs" if summary is not None and summary.mode == "ip" else "domains"
        self.graph_focus_combo.addItem(f"All sending {what} (top N)", None)
        if summary is not None:
            for flow in summary.top(300):
                self.graph_focus_combo.addItem(
                    f"{flow.key}   ({flow.mail_count} mails → {flow.recipient_count} recipients)", flow.key)
        index = self.graph_focus_combo.findData(previous) if previous else 0
        self.graph_focus_combo.setCurrentIndex(max(0, index))
        self.graph_focus_combo.blockSignals(False)

    def _load_network_graph(self) -> None:
        """Fetch ingested email and IOC data from SQLite, cluster into campaigns, and render graph."""
        db = self.get_db()
        try:
            emails = db.get_recent_emails(limit=200)
            if not emails:
                self.graph_stats_label.setText("No emails ingested in database yet.")
                return

            email_ids = [e["id"] for e in emails]
            email_iocs_map = db.get_iocs_for_emails(email_ids)

            # Cluster emails into campaigns via shared IOCs, sender infrastructure, and TF-IDF
            self._current_campaigns = self.clusterer.cluster_emails(emails, email_iocs_map)

            # Populate campaign combo box
            self.graph_campaign_combo.blockSignals(True)
            self.graph_campaign_combo.clear()
            self.graph_campaign_combo.addItem("All Campaigns (Corpus Wide)", "all")
            for c in self._current_campaigns:
                self.graph_campaign_combo.addItem(
                    f"{c.campaign_id}: {c.name} ({len(c.email_ids)} emails)", c.campaign_id
                )
            self.graph_campaign_combo.blockSignals(False)

            self._cached_emails = emails
            self._cached_iocs_map = email_iocs_map
            self._cached_attachments_map = db.get_attachments_for_emails(email_ids)

            self._render_active_graph()
        finally:
            db.close()

    def _render_active_graph(self) -> None:
        """Draw the selected view (mail flow or the old entity network)."""
        if self._graph_mode() != "network":
            self._render_flow_graph()
            return
        if not hasattr(self, "_cached_emails"):
            return

        camp_filter = self.graph_campaign_combo.currentData() or "all"
        max_nodes = int(self.graph_limit_combo.currentData() or 150)

        if camp_filter != "all":
            selected_camp = next((c for c in self._current_campaigns if c.campaign_id == camp_filter), None)
            if selected_camp:
                filter_eids = set(selected_camp.email_ids)
                active_emails = [e for e in self._cached_emails if e["id"] in filter_eids]
            else:
                active_emails = self._cached_emails
        else:
            active_emails = self._cached_emails

        # Build NetworkX graph
        g = self.graph_builder.build_graph(
            emails=active_emails,
            email_iocs_map=self._cached_iocs_map,
            campaigns=self._current_campaigns,
            max_nodes=max_nodes,
            email_attachments_map=self._cached_attachments_map,
        )

        total_nodes = g.number_of_nodes()
        total_edges = g.number_of_edges()
        total_camps = len(self._current_campaigns)

        type_counts: dict[str, int] = defaultdict(int)
        for _, data in g.nodes(data=True):
            type_counts[data.get("entity_type", "other")] += 1

        # Real node/cluster counts in the header instead of hardcoded text
        self.graph_stats_label.setText(
            f"Active Graph: {total_nodes} Nodes • {total_edges} Edges • {total_camps} Campaigns Clustered "
            f"({type_counts['email']} Emails, {type_counts['sender']} Senders, "
            f"{type_counts['ip']} IPs, {type_counts['domain']} Domains, "
            f"{type_counts['hash']} Hashes, {type_counts['url']} URLs)"
        )

        self._show_graph_html(self.graph_builder.generate_html())

    def _render_flow_graph(self) -> None:
        """Senders (left) → recipients (right), arrow label = number of mails."""
        summary = self._flow_summary
        if summary is None:
            return
        focus = self.graph_focus_combo.currentData()
        top_n = int(self.graph_limit_combo.currentData() or 20)
        graph = build_flow_graph(summary, top_n=top_n, focus=focus)
        what = "sending IP" if summary.mode == "ip" else "From domain"

        if focus:
            flow = summary.sender(focus)
            text = (f"{focus}: {flow.mail_count} mails → {flow.recipient_count} recipients"
                    if flow else f"{focus}: no mails")
        else:
            mails = sum(f.mail_count for f in graph.senders)
            text = (f"Top {len(graph.senders)} of {len(summary.senders)} {what}s • "
                    f"{mails:,} mails • {graph.recipient_count} recipients shown")
        text += f"   |   {summary.mails_without_sender:,} of {summary.mails_total:,} mails have no {what}"
        if self._flow_mails_stored > summary.mails_total:
            text += f" (latest {summary.mails_total:,} of {self._flow_mails_stored:,} stored mails)"
        self.graph_stats_label.setText(text)

        self._show_graph_html(graph.to_html())

    def _show_graph_html(self, html: str) -> None:
        """Show graph HTML in the locked-down web page and reset the details panel."""
        self._ensure_graph_web_view()
        if self.graph_web_view is not None and os.environ.get("QT_QPA_PLATFORM") != "offscreen":
            # The graph HTML holds attacker-controlled text, so render it in a
            # locked-down page (no navigation, no remote/file access).  Created
            # here rather than with the view so no web page exists until needed.
            if self._graph_page is None:
                # Do not call view.page() first: that would build Qt's default
                # (unrestricted) page just to replace it.
                page = GraphPage(self.graph_web_view)
                page.nodeSelected.connect(self.on_graph_node_clicked)
                page.nodeDeselected.connect(self.on_graph_node_deselected)
                self.graph_web_view.setPage(page)
                self._graph_page = page
            self.graph_web_view.setHtml(html)

        self.on_graph_node_deselected()

    def on_graph_node_clicked(self, node_id: str) -> None:
        """Populate the details drawer when a user clicks any node in the pyvis graph."""
        if node_id.startswith((SENDER_PREFIX, RECIPIENT_PREFIX, MORE_PREFIX)):
            self._show_flow_details(node_id)
            return
        details = self.graph_builder.get_node_details(node_id)
        if not details:
            return

        if not self.graph_drawer.isVisible():
            self.set_graph_drawer_visible(True)

        while self.graph_drawer_vbox.count():
            item = self.graph_drawer_vbox.takeAt(0)
            widget = item.widget()
            if widget:
                widget.deleteLater()

        # 1. Type Badge & Risk Severity Badge
        top_row = QHBoxLayout()
        type_badge = QLabel(f" {details.entity_type.upper()} ")
        col = ENTITY_COLORS.get(details.entity_type, "#94a3b8")
        type_badge.setStyleSheet(f"""
            background-color: rgba(255, 255, 255, 0.08);
            color: {col};
            border: 1px solid {col};
            border-radius: 5px;
            font-size: 11px;
            font-weight: 800;
            padding: 3px 8px;
        """)
        top_row.addWidget(type_badge)
        top_row.addStretch()
        top_row.addWidget(RiskBadge(details.severity))
        self.graph_drawer_vbox.addLayout(top_row)

        # 2. Entity Value / Identifier with Copy Buttons
        val_box = QFrame()
        val_box.setStyleSheet("background-color: #1a1d24; border: 1px solid #2a3242; border-radius: 8px; padding: 10px;")
        vb_layout = QVBoxLayout(val_box)
        vb_layout.setContentsMargins(10, 8, 10, 8)
        vb_layout.setSpacing(6)

        val_title = QLabel(details.label)
        val_title.setStyleSheet("color: #f1f5f9; font-size: 14px; font-weight: 800;")
        val_title.setWordWrap(True)
        vb_layout.addWidget(val_title)

        if details.value and details.value != details.label:
            val_sub = QLabel(details.value)
            val_sub.setStyleSheet("color: #94a3b8; font-size: 11px; font-family: monospace;")
            val_sub.setWordWrap(True)
            vb_layout.addWidget(val_sub)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)

        copy_btn = QPushButton("📋 Copy Value")
        copy_btn.setFixedHeight(28)
        copy_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        copy_btn.setStyleSheet("""
            QPushButton {
                background-color: #202530; color: #94a3b8;
                border: 1px solid #2a3242; border-radius: 5px; font-size: 11px; font-weight: 600;
            }
            QPushButton:hover { background-color: #2a3242; color: #ffffff; }
        """)
        copy_btn.clicked.connect(lambda: QApplication.clipboard().setText(details.value))
        btn_row.addWidget(copy_btn)

        if details.entity_type in ("ip", "domain", "url", "hash"):
            defang_btn = QPushButton("🛡️ Copy Defanged")
            defang_btn.setFixedHeight(28)
            defang_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
            defang_btn.setStyleSheet("""
                QPushButton {
                    background-color: #202530; color: #00f0ff;
                    border: 1px solid rgba(0, 240, 255, 0.4); border-radius: 5px; font-size: 11px; font-weight: 600;
                }
                QPushButton:hover { background-color: rgba(0, 240, 255, 0.15); color: #ffffff; }
            """)
            defang_btn.clicked.connect(lambda: QApplication.clipboard().setText(defang(details.value)))
            btn_row.addWidget(defang_btn)

        vb_layout.addLayout(btn_row)
        self.graph_drawer_vbox.addWidget(val_box)

        # 3. Risk Assessment Section
        risk_frame = QFrame()
        risk_frame.setStyleSheet("background-color: #1a1d24; border: 1px solid #2a3242; border-radius: 8px; padding: 10px;")
        rf_layout = QVBoxLayout(risk_frame)
        rf_layout.setContentsMargins(10, 8, 10, 8)
        rf_layout.setSpacing(6)

        rf_hdr = QLabel(f"Risk Score: {details.risk_score:.1f} / 100")
        rf_hdr.setStyleSheet("color: #e2e8f0; font-size: 12px; font-weight: 700;")
        rf_layout.addWidget(rf_hdr)

        pbar = QProgressBar()
        pbar.setRange(0, 100)
        pbar.setValue(int(details.risk_score))
        pbar.setFixedHeight(8)
        pbar.setTextVisible(False)
        bar_col = "#ef4444" if details.risk_score >= 75 else "#f97316" if details.risk_score >= 50 else "#eab308" if details.risk_score >= 25 else "#10b981"
        pbar.setStyleSheet(f"""
            QProgressBar {{ background-color: #222836; border-radius: 4px; border: none; }}
            QProgressBar::chunk {{ background-color: {bar_col}; border-radius: 4px; }}
        """)
        rf_layout.addWidget(pbar)
        self.graph_drawer_vbox.addWidget(risk_frame)

        # 4. Associated Campaigns
        if details.campaign_ids:
            camp_frame = QFrame()
            camp_frame.setStyleSheet("background-color: #1a1d24; border: 1px solid #2a3242; border-radius: 8px; padding: 10px;")
            cf_layout = QVBoxLayout(camp_frame)
            cf_layout.setContentsMargins(10, 8, 10, 8)
            cf_layout.setSpacing(6)

            cf_hdr = QLabel("Associated Campaign(s)")
            cf_hdr.setStyleSheet("color: #94a3b8; font-size: 11px; font-weight: 700; text-transform: uppercase;")
            cf_layout.addWidget(cf_hdr)

            tags_layout = QHBoxLayout()
            tags_layout.setSpacing(6)
            for cid in details.campaign_ids:
                tag = QLabel(cid)
                tag.setStyleSheet("""
                    background-color: rgba(0, 240, 255, 0.15);
                    color: #00f0ff;
                    border: 1px solid rgba(0, 240, 255, 0.4);
                    border-radius: 4px;
                    font-size: 11px;
                    font-weight: 700;
                    padding: 2px 6px;
                """)
                tags_layout.addWidget(tag)
            tags_layout.addStretch()
            cf_layout.addLayout(tags_layout)
            self.graph_drawer_vbox.addWidget(camp_frame)

        # 5. Metadata Context
        if details.metadata:
            meta_frame = QFrame()
            meta_frame.setStyleSheet("background-color: #1a1d24; border: 1px solid #2a3242; border-radius: 8px; padding: 10px;")
            mf_layout = QVBoxLayout(meta_frame)
            mf_layout.setContentsMargins(10, 8, 10, 8)
            mf_layout.setSpacing(6)

            mf_hdr = QLabel("Entity Context")
            mf_hdr.setStyleSheet("color: #94a3b8; font-size: 11px; font-weight: 700; text-transform: uppercase;")
            mf_layout.addWidget(mf_hdr)

            for k, v in details.metadata.items():
                if v and not isinstance(v, (dict, list)):
                    row = QHBoxLayout()
                    lbl_k = QLabel(k.replace('_', ' ').capitalize() + ":")
                    lbl_k.setStyleSheet("color: #64748b; font-size: 11px;")
                    lbl_v = QLabel(str(v))
                    lbl_v.setStyleSheet("color: #cbd5e1; font-size: 11px; font-weight: 600;")
                    lbl_v.setWordWrap(True)
                    row.addWidget(lbl_k)
                    row.addWidget(lbl_v, 1)
                    mf_layout.addLayout(row)
            self.graph_drawer_vbox.addWidget(meta_frame)

        # 6. Connected Entities List
        conn_frame = QFrame()
        conn_frame.setStyleSheet("background-color: #1a1d24; border: 1px solid #2a3242; border-radius: 8px; padding: 10px;")
        con_layout = QVBoxLayout(conn_frame)
        con_layout.setContentsMargins(10, 8, 10, 8)
        con_layout.setSpacing(8)

        con_hdr = QLabel(f"Connected Entities ({details.degree})")
        con_hdr.setStyleSheet("color: #94a3b8; font-size: 11px; font-weight: 700; text-transform: uppercase;")
        con_layout.addWidget(con_hdr)

        for conn in details.connected_nodes[:15]:
            c_row = QHBoxLayout()
            c_row.setSpacing(6)
            c_type = conn["type"]
            c_col = ENTITY_COLORS.get(c_type, "#94a3b8")

            rel_lbl = QLabel(conn["relationship"])
            rel_lbl.setStyleSheet("color: #64748b; font-size: 10px; font-weight: 700;")
            c_row.addWidget(rel_lbl)

            lbl_node = QLabel(conn["label"])
            lbl_node.setStyleSheet(f"color: {c_col}; font-size: 11px; font-weight: 600;")
            lbl_node.setWordWrap(True)
            c_row.addWidget(lbl_node, 1)

            c_row.addWidget(RiskBadge(conn["severity"]))
            con_layout.addLayout(c_row)

        if len(details.connected_nodes) > 15:
            more_lbl = QLabel(f"+ {len(details.connected_nodes) - 15} additional connections")
            more_lbl.setStyleSheet("color: #64748b; font-size: 10px; font-style: italic;")
            con_layout.addWidget(more_lbl)

        self.graph_drawer_vbox.addWidget(conn_frame)
        self.graph_drawer_vbox.addStretch()

    def on_graph_node_deselected(self) -> None:
        """Reset drawer when no node is selected or on background click."""
        while self.graph_drawer_vbox.count():
            item = self.graph_drawer_vbox.takeAt(0)
            widget = item.widget()
            if widget:
                widget.deleteLater()

        if self._graph_mode() != "network":
            what = "IP" if self._graph_mode() == "ip" else "domain"
            hint = (f"Click a sending {what} (left) to see every address it mailed and how many mails each "
                    f"got, plus the mails themselves. Click a recipient (right) to see who mailed it.")
        else:
            hint = ("Click any node in the graph (email, sender, IP, domain, hash, or URL) "
                    "to inspect risk scoring breakdown, multi-signal correlations, and linked infrastructure.")
        self.graph_drawer_empty = QLabel(hint)
        self.graph_drawer_empty.setStyleSheet("color: #64748b; font-size: 13px; line-height: 1.5;")
        self.graph_drawer_empty.setWordWrap(True)
        self.graph_drawer_vbox.addWidget(self.graph_drawer_empty)
        self.graph_drawer_vbox.addStretch()

    def _clear_graph_drawer(self) -> None:
        while self.graph_drawer_vbox.count():
            item = self.graph_drawer_vbox.takeAt(0)
            widget = item.widget()
            if widget:
                widget.deleteLater()

    def _flow_table(self, headers: list[str], rows: list[tuple[str, str]], max_height: int = 320) -> QTableWidget:
        """Read-only two-column table (plain text cells, safe for mail-supplied text)."""
        table = QTableWidget(len(rows), len(headers))
        table.setHorizontalHeaderLabels(headers)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.verticalHeader().setVisible(False)
        table.setShowGrid(False)
        table.setWordWrap(False)
        table.setTextElideMode(Qt.TextElideMode.ElideMiddle)        # keep the domain part visible
        table.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        for r, (left, right) in enumerate(rows):
            item = QTableWidgetItem(left)
            item.setToolTip(left)
            table.setItem(r, 0, item)
            count = QTableWidgetItem(right)
            count.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            table.setItem(r, 1, count)
        hdr = table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        table.setMinimumHeight(min(max_height, 34 + 28 * max(1, len(rows))))
        table.setMaximumHeight(max_height)
        return table

    def _flow_heading(self, text: str) -> QLabel:
        label = QLabel(text)
        label.setTextFormat(Qt.TextFormat.PlainText)
        label.setStyleSheet("color: #94a3b8; font-size: 11px; font-weight: 700;")
        return label

    def _show_flow_details(self, node_id: str) -> None:
        """Details panel for a sender (recipients + mails) or a recipient (who mailed it)."""
        summary = self._flow_summary
        if summary is None:
            return
        if not self.graph_drawer.isVisible():
            self.set_graph_drawer_visible(True)
        self._clear_graph_drawer()
        what = "IP" if summary.mode == "ip" else "domain"

        if node_id.startswith(RECIPIENT_PREFIX):
            _sender, address = parse_recipient_node_id(node_id)
            pairs = summary.senders_for_recipient(address)
            total = sum(n for _, n in pairs)
            badge = self._flow_heading("RECIPIENT")
            badge.setStyleSheet(f"color: {FLOW_COLORS['recipient']}; font-size: 11px; font-weight: 800;")
            self.graph_drawer_vbox.addWidget(badge)
            value = QLabel(address)
            value.setTextFormat(Qt.TextFormat.PlainText)
            value.setWordWrap(True)
            value.setStyleSheet("color: #f1f5f9; font-size: 14px; font-weight: 800;")
            self.graph_drawer_vbox.addWidget(value)
            self.graph_drawer_vbox.addWidget(self._flow_heading(
                f"Received {total} mail(s) from {len(pairs)} sending {what}(s)"))
            self.graph_drawer_vbox.addWidget(self._flow_table(
                [f"Sending {what}", "Mails"], [(k, str(n)) for k, n in pairs]))
            self.graph_drawer_vbox.addStretch()
            return

        key = node_id.split(":", 1)[1]
        flow = summary.sender(key)
        if flow is None:
            return
        badge = self._flow_heading(f"SENDING {what.upper()}")
        badge.setStyleSheet(f"color: {FLOW_COLORS[summary.mode]}; font-size: 11px; font-weight: 800;")
        self.graph_drawer_vbox.addWidget(badge)
        value = QLabel(flow.key)
        value.setTextFormat(Qt.TextFormat.PlainText)
        value.setWordWrap(True)
        value.setStyleSheet("color: #f1f5f9; font-size: 15px; font-weight: 800; font-family: Consolas, monospace;")
        self.graph_drawer_vbox.addWidget(value)
        self.graph_drawer_vbox.addWidget(self._flow_heading(
            f"{flow.mail_count} mail(s) sent to {flow.recipient_count} recipient(s)"))

        buttons = QHBoxLayout()
        copy_btn = QPushButton("📋 Copy")
        copy_btn.clicked.connect(lambda: QApplication.clipboard().setText(flow.key))
        defang_btn = QPushButton("🛡️ Copy defanged")
        defang_btn.clicked.connect(lambda: QApplication.clipboard().setText(defang(flow.key)))
        buttons.addWidget(copy_btn)
        buttons.addWidget(defang_btn)
        self.graph_drawer_vbox.addLayout(buttons)
        if self.graph_focus_combo.currentData() != flow.key:
            only_btn = QPushButton(f"🔍 Show only this {what} and its recipients")
            only_btn.clicked.connect(
                lambda: self.graph_focus_combo.setCurrentIndex(max(0, self.graph_focus_combo.findData(flow.key))))
            self.graph_drawer_vbox.addWidget(only_btn)

        self.graph_drawer_vbox.addWidget(self._flow_heading("RECIPIENTS (most mails first)"))
        self.graph_drawer_vbox.addWidget(self._flow_table(
            ["Recipient address", "Mails"],
            [(addr, str(n)) for addr, n in flow.ranked_recipients()]))
        if flow.recipients.get(NO_RECIPIENT):
            note = QLabel(f"\"{NO_RECIPIENT}\" = mails whose To/Cc show no address (e.g. undisclosed recipients).")
            note.setTextFormat(Qt.TextFormat.PlainText)
            note.setWordWrap(True)
            note.setStyleSheet("color: #64748b; font-size: 10px;")
            self.graph_drawer_vbox.addWidget(note)

        self.graph_drawer_vbox.addWidget(self._flow_heading(f"MAILS ({flow.mail_count})"))
        self.graph_drawer_vbox.addWidget(self._flow_table(
            ["Subject", "Date"],
            [(m.subject or m.filename or "(no subject)", m.date[:31]) for m in flow.mails[:300]],
            max_height=360))
        self.graph_drawer_vbox.addStretch()

    def on_graph_filter_changed(self) -> None:
        """Re-render graph when campaign or entity limit filter changes."""
        self._render_active_graph()

    # =========================================================================
    # PAGE 3: INTEL PAGE (REAL ENRICHMENT STATUS & MITRE ATT&CK)
    # =========================================================================
    def create_intel_page(self) -> QWidget:
        page = QWidget()
        page.setObjectName("contentContainer")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(28, 22, 28, 22)
        layout.setSpacing(16)

        h = QLabel("Threat Intelligence Feeds & Tactics")
        h.setObjectName("headerTitle")
        sub = QLabel("Live reputation providers status and MITRE ATT&CK Enterprise Matrix behaviours")
        sub.setObjectName("headerSubtitle")
        layout.addWidget(h)
        layout.addWidget(sub)

        # 1. Real Provider Cards Grid
        feeds_title = QLabel("EXTERNAL INTEL PROVIDERS STATUS")
        feeds_title.setObjectName("metricSubTitle")
        layout.addWidget(feeds_title)

        self.feed_cards_grid = QGridLayout()
        self.feed_cards_grid.setSpacing(12)
        self.feed_status_widgets: dict[str, tuple[QLabel, QLabel]] = {}

        feed_specs = [
            ("virustotal", "VirusTotal v3", "Requires API Key"),
            ("abuseipdb",  "AbuseIPDB",    "Requires API Key"),
            ("otx",        "AlienVault OTX", "Requires API Key"),
            ("abusech",    "URLhaus / ThreatFox", "Requires Auth-Key"),
            ("rdap",       "RDAP / WHOIS", "Public Protocol (No Key)"),
        ]

        for idx, (slug, name, key_req) in enumerate(feed_specs):
            card = QFrame()
            card.setObjectName("metricCard")
            card.setStyleSheet("""
                QFrame#metricCard {
                    background-color: #202530; border: 1px solid #2a3242;
                    border-radius: 8px; padding: 10px;
                }
            """)
            cl = QVBoxLayout(card)
            cl.setContentsMargins(12, 10, 12, 10)
            cl.setSpacing(4)

            t = QLabel(name)
            t.setStyleSheet("font-size: 14px; font-weight: 700; color: #f1f5f9;")
            cl.addWidget(t)

            status_lbl = QLabel("Checking...")
            status_lbl.setStyleSheet("font-size: 11px; font-weight: 600; color: #94a3b8;")
            cl.addWidget(status_lbl)

            cache_lbl = QLabel("0 cached queries in DB")
            cache_lbl.setStyleSheet("font-size: 11px; color: #64748b;")
            cl.addWidget(cache_lbl)

            test_btn = QPushButton("⚡ Test Connectivity")
            test_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
            test_btn.setStyleSheet("""
                QPushButton {
                    background: #1e2432; color: #00f0ff; border: 1px solid #2d3748;
                    border-radius: 5px; font-size: 11px; font-weight: 600; padding: 4px;
                }
                QPushButton:hover { background: #283144; }
            """)
            test_btn.clicked.connect(lambda _, p=slug: self.handle_test_feed_connectivity(p))
            cl.addWidget(test_btn)

            self.feed_cards_grid.addWidget(card, idx // 3, idx % 3)
            self.feed_status_widgets[slug] = (status_lbl, cache_lbl)

        layout.addLayout(self.feed_cards_grid)

        # 2. Real MITRE ATT&CK Techniques Seen Table
        mitre_title = QLabel("OBSERVED MITRE ATT&CK TECHNIQUES")
        mitre_title.setObjectName("metricSubTitle")
        layout.addWidget(mitre_title)

        mitre_card = QFrame()
        mitre_card.setObjectName("tableContainer")
        mc_layout = QVBoxLayout(mitre_card)
        mc_layout.setContentsMargins(14, 12, 14, 12)
        mc_layout.setSpacing(8)

        self.mitre_table = QTableWidget()
        self.mitre_table.setObjectName("iocTable")
        self.mitre_table.setColumnCount(5)
        self.mitre_table.setHorizontalHeaderLabels([
            "Technique ID", "Technique Name", "Tactic", "Observed Trigger", "Corpus Status"
        ])
        self.mitre_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.mitre_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.mitre_table.setShowGrid(False)
        self.mitre_table.verticalHeader().setVisible(False)

        mhdr = self.mitre_table.horizontalHeader()
        mhdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        mhdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        mhdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        mhdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        mhdr.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)

        mc_layout.addWidget(self.mitre_table)
        layout.addWidget(mitre_card, 1)

        return page

    def load_intel_data(self) -> None:
        """Refresh real API status, DB cached counts, and observed ATT&CK techniques."""
        db = self.get_db()
        try:
            stats = db.get_enrichment_stats()

            for slug, (status_lbl, cache_lbl) in self.feed_status_widgets.items():
                p_stats = stats.get(slug, {})
                cached_cnt = p_stats.get("total", 0)
                mal_cnt = p_stats.get("malicious", 0)

                key = get_api_key(slug)
                if slug == "rdap":
                    status_lbl.setText("● Active (Public Feed)")
                    status_lbl.setStyleSheet("font-size: 11px; font-weight: 600; color: #10b981;")
                elif key:
                    status_lbl.setText("● Configured (Key in OS Keyring)")
                    status_lbl.setStyleSheet("font-size: 11px; font-weight: 600; color: #10b981;")
                else:
                    status_lbl.setText("○ Not Configured (API Key Missing)")
                    status_lbl.setStyleSheet("font-size: 11px; font-weight: 600; color: #f59e0b;")

                cache_lbl.setText(f"{cached_cnt:,} cached lookups ({mal_cnt:,} flagged malicious)")

            # Query real ATT&CK evidence in corpus
            all_techs = self.mitre_mapper.all_techniques()
            self.mitre_table.setRowCount(len(all_techs))

            email_with_urls = db._conn.execute("SELECT COUNT(*) FROM emails WHERE url_count > 0").fetchone()[0]
            email_with_att = db._conn.execute("SELECT COUNT(*) FROM emails WHERE attach_count > 0").fetchone()[0]

            for row_idx, tech in enumerate(all_techs):
                tid_item = QTableWidgetItem(tech.technique_id)
                tid_item.setFont(QFont("Consolas", 10, QFont.Weight.Bold))
                tid_item.setForeground(QColor("#00f0ff"))
                self.mitre_table.setItem(row_idx, 0, tid_item)

                name_item = QTableWidgetItem(tech.name)
                name_item.setFont(QFont("Segoe UI", 9, QFont.Weight.Bold))
                self.mitre_table.setItem(row_idx, 1, name_item)

                tactic_item = QTableWidgetItem(tech.tactic)
                tactic_item.setFont(QFont("Segoe UI", 9))
                tactic_item.setForeground(QColor("#a78bfa"))
                self.mitre_table.setItem(row_idx, 2, tactic_item)

                tag_item = QTableWidgetItem(tech.behaviour_tag)
                tag_item.setFont(QFont("Consolas", 9))
                tag_item.setForeground(QColor("#94a3b8"))
                self.mitre_table.setItem(row_idx, 3, tag_item)

                # Real observation verdict
                is_observed = False
                obs_detail = "0 detections"
                if "link" in tech.behaviour_tag and email_with_urls > 0:
                    is_observed = True
                    obs_detail = f"Observed ({email_with_urls:,} emails)"
                elif "attachment" in tech.behaviour_tag and email_with_att > 0:
                    is_observed = True
                    obs_detail = f"Observed ({email_with_att:,} emails)"

                st_item = QTableWidgetItem(obs_detail)
                st_item.setFont(QFont("Segoe UI", 9, QFont.Weight.Bold))
                st_item.setForeground(QColor("#10b981" if is_observed else "#64748b"))
                self.mitre_table.setItem(row_idx, 4, st_item)

                self.mitre_table.setRowHeight(row_idx, 34)

        finally:
            db.close()

    def handle_test_feed_connectivity(self, provider_slug: str) -> None:
        """Run connectivity check against the provider API."""
        self.statusBar().showMessage(f"Testing {provider_slug} connectivity...", 4000)
        ok = False
        msg = ""

        try:
            if provider_slug == "virustotal":
                key = get_api_key("virustotal")
                p = VirusTotalProvider(key)
                ok, msg = p.test_connectivity()
            elif provider_slug == "abuseipdb":
                key = get_api_key("abuseipdb")
                p = AbuseIPDBProvider(key)
                ok, msg = p.test_connectivity()
            elif provider_slug == "otx":
                key = get_api_key("otx")
                p = OTXProvider(key)
                ok, msg = p.test_connectivity()
            elif provider_slug == "abusech":
                key = get_api_key("abusech")
                p = AbuseCHProvider(key)
                ok, msg = p.test_connectivity()
            elif provider_slug == "rdap":
                p = RDAPProvider()
                ok, msg = p.test_connectivity()
        except Exception as exc:  # noqa: BLE001
            ok, msg = False, str(exc)

        icon = "✓" if ok else "✕"
        QMessageBox.information(
            self, f"{provider_slug.upper()} Connectivity", f"{icon} {provider_slug.upper()}: {msg}"
        )
        self.load_intel_data()

    # =========================================================================
    # PAGE 4: CONFIG PAGE (API KEYS, WHITELIST, SCORE WEIGHTS)
    # =========================================================================
    def create_config_page(self) -> QWidget:
        page = QWidget()
        page.setObjectName("contentContainer")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(28, 22, 28, 22)
        layout.setSpacing(14)

        h = QLabel("System Configuration & Heuristics")
        h.setObjectName("headerTitle")
        sub = QLabel("API keys via OS keyring, context-aware whitelist editor, and scoring model weights")
        sub.setObjectName("headerSubtitle")
        layout.addWidget(h)
        layout.addWidget(sub)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setStyleSheet("background: transparent;")

        container = QWidget()
        c_layout = QVBoxLayout(container)
        c_layout.setContentsMargins(0, 0, 0, 0)
        c_layout.setSpacing(16)

        # 1. API Keys Management Card
        api_card = QFrame()
        api_card.setObjectName("tableContainer")
        ac_layout = QVBoxLayout(api_card)
        ac_layout.setContentsMargins(18, 14, 18, 14)
        ac_layout.setSpacing(12)

        ac_title = QLabel("THREAT INTELLIGENCE API KEYS (SECURE OS KEYRING)")
        ac_title.setObjectName("sectionTitle")
        ac_layout.addWidget(ac_title)

        self.key_inputs: dict[str, QLineEdit] = {}
        self.key_status_labels: dict[str, QLabel] = {}

        for slug, label in [
            ("virustotal", "VirusTotal v3 API Key"),
            ("abuseipdb", "AbuseIPDB API Key"),
            ("otx", "AlienVault OTX API Key"),
            ("abusech", "abuse.ch Auth-Key (URLhaus / ThreatFox / MalwareBazaar)"),
        ]:
            row = QVBoxLayout()
            row.setSpacing(4)
            lbl = QLabel(label)
            lbl.setStyleSheet("font-size: 11px; font-weight: 700; color: #cbd5e1;")
            row.addWidget(lbl)

            input_row = QHBoxLayout()
            inp = QLineEdit()
            inp.setObjectName("searchBar")
            inp.setEchoMode(QLineEdit.EchoMode.Password)
            inp.setPlaceholderText(f"Paste your {label} here...")
            inp.setFixedHeight(36)
            input_row.addWidget(inp, 1)

            save_btn = QPushButton("Save Key")
            save_btn.setFixedHeight(36)
            save_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
            save_btn.setStyleSheet("""
                QPushButton {
                    background: rgba(0, 240, 255, 0.15); color: #00f0ff; border: 1px solid #00f0ff;
                    border-radius: 6px; font-weight: 700; font-size: 11px; padding: 0px 14px;
                }
                QPushButton:hover { background: #00f0ff; color: #0a0e17; }
            """)
            save_btn.clicked.connect(lambda _, p=slug: self.handle_save_api_key(p))
            input_row.addWidget(save_btn)

            test_btn = QPushButton("Test")
            test_btn.setFixedHeight(36)
            test_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
            test_btn.setStyleSheet("""
                QPushButton {
                    background: #1e2432; color: #94a3b8; border: 1px solid #2d3748;
                    border-radius: 6px; font-weight: 600; font-size: 11px; padding: 0px 12px;
                }
                QPushButton:hover { background: #283144; color: #f1f5f9; }
            """)
            test_btn.clicked.connect(lambda _, p=slug: self.handle_test_feed_connectivity(p))
            input_row.addWidget(test_btn)

            row.addLayout(input_row)

            st_lbl = QLabel("Status: Checking...")
            st_lbl.setStyleSheet("color: #64748b; font-size: 11px;")
            row.addWidget(st_lbl)

            ac_layout.addLayout(row)
            self.key_inputs[slug] = inp
            self.key_status_labels[slug] = st_lbl

        c_layout.addWidget(api_card)

        # 2. Whitelist YAML Editor Card
        wl_card = QFrame()
        wl_card.setObjectName("tableContainer")
        wc_layout = QVBoxLayout(wl_card)
        wc_layout.setContentsMargins(18, 14, 18, 14)
        wc_layout.setSpacing(10)

        wc_title = QLabel("CONTEXT-AWARE WHITELIST (data/whitelist.yaml)")
        wc_title.setObjectName("sectionTitle")
        wc_layout.addWidget(wc_title)

        wc_sub = QLabel("Edit allowed relay domains, body URL benign domains, and false-positive filter rules.")
        wc_sub.setStyleSheet("color: #94a3b8; font-size: 11px;")
        wc_layout.addWidget(wc_sub)

        self.whitelist_editor = QPlainTextEdit()
        self.whitelist_editor.setFixedHeight(220)
        wc_layout.addWidget(self.whitelist_editor)

        wl_btn_row = QHBoxLayout()
        save_wl_btn = QPushButton("💾 Save Whitelist YAML")
        save_wl_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        save_wl_btn.setStyleSheet("""
            QPushButton {
                background: rgba(0, 240, 255, 0.15); color: #00f0ff; border: 1px solid #00f0ff;
                border-radius: 6px; font-weight: 700; font-size: 11px; padding: 6px 14px;
            }
            QPushButton:hover { background: #00f0ff; color: #0a0e17; }
        """)
        save_wl_btn.clicked.connect(self.handle_save_whitelist)
        wl_btn_row.addWidget(save_wl_btn)

        reload_wl_btn = QPushButton("🔄 Reload Whitelist")
        reload_wl_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        reload_wl_btn.clicked.connect(self.handle_reload_whitelist)
        wl_btn_row.addWidget(reload_wl_btn)
        wl_btn_row.addStretch()

        wc_layout.addLayout(wl_btn_row)
        c_layout.addWidget(wl_card)

        # 3. Score Weights YAML Editor Card
        weights_card = QFrame()
        weights_card.setObjectName("tableContainer")
        wec_layout = QVBoxLayout(weights_card)
        wec_layout.setContentsMargins(18, 14, 18, 14)
        wec_layout.setSpacing(10)

        wec_title = QLabel("RISK SCORING WEIGHTS (data/scoring_weights.yaml)")
        wec_title.setObjectName("sectionTitle")
        wec_layout.addWidget(wec_title)

        wec_sub = QLabel("Retune point caps, thresholds, and penalty contributions without editing code.")
        wec_sub.setStyleSheet("color: #94a3b8; font-size: 11px;")
        wec_layout.addWidget(wec_sub)

        self.weights_editor = QPlainTextEdit()
        self.weights_editor.setFixedHeight(220)
        wec_layout.addWidget(self.weights_editor)

        w_btn_row = QHBoxLayout()
        save_w_btn = QPushButton("💾 Save Scoring Weights")
        save_w_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        save_w_btn.setStyleSheet("""
            QPushButton {
                background: rgba(0, 240, 255, 0.15); color: #00f0ff; border: 1px solid #00f0ff;
                border-radius: 6px; font-weight: 700; font-size: 11px; padding: 6px 14px;
            }
            QPushButton:hover { background: #00f0ff; color: #0a0e17; }
        """)
        save_w_btn.clicked.connect(self.handle_save_weights)
        w_btn_row.addWidget(save_w_btn)

        reload_w_btn = QPushButton("🔄 Reload Weights")
        reload_w_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        reload_w_btn.clicked.connect(self.handle_reload_weights)
        w_btn_row.addWidget(reload_w_btn)
        w_btn_row.addStretch()

        wec_layout.addLayout(w_btn_row)
        c_layout.addWidget(weights_card)

        scroll.setWidget(container)
        layout.addWidget(scroll, 1)

        return page

    def load_config_data(self) -> None:
        """Load API keys status and YAML files into editors."""
        for slug, st_lbl in self.key_status_labels.items():
            key = get_api_key(slug)
            if key:
                masked = key[:4] + "••••" + key[-4:] if len(key) > 8 else "••••••••"
                st_lbl.setText(f"✓ Configured in OS Keyring ({masked})")
                st_lbl.setStyleSheet("color: #10b981; font-size: 11px; font-weight: 600;")
            else:
                st_lbl.setText("✕ Not configured")
                st_lbl.setStyleSheet("color: #f59e0b; font-size: 11px;")

        self.handle_reload_whitelist()
        self.handle_reload_weights()

    def handle_save_api_key(self, slug: str) -> None:
        inp = self.key_inputs.get(slug)
        if not inp:
            return

        key = inp.text().strip()
        if not key:
            QMessageBox.warning(self, "Invalid Key", f"Please enter a valid key for {slug}.")
            return

        ok = set_api_key(slug, key)
        if ok:
            inp.clear()
            self.statusBar().showMessage(f"✓ Saved {slug} API key to OS Keyring.", 4000)
            self.load_config_data()
        else:
            QMessageBox.critical(self, "Keyring Error", f"Failed to store {slug} key in OS Keyring.")

    def handle_save_whitelist(self) -> None:
        text = self.whitelist_editor.toPlainText()
        try:
            yaml.safe_load(text)
            with open(_WHITELIST_PATH, "w", encoding="utf-8") as fh:
                fh.write(text)
            self.statusBar().showMessage("✓ Saved data/whitelist.yaml successfully.", 4000)
        except Exception as exc:  # noqa: BLE001
            QMessageBox.critical(self, "YAML Syntax Error", f"Cannot save invalid YAML:\n{exc}")

    def handle_reload_whitelist(self) -> None:
        if _WHITELIST_PATH.is_file():
            with open(_WHITELIST_PATH, encoding="utf-8") as fh:
                self.whitelist_editor.setPlainText(fh.read())

    def handle_save_weights(self) -> None:
        text = self.weights_editor.toPlainText()
        try:
            yaml.safe_load(text)
            with open(_WEIGHTS_PATH, "w", encoding="utf-8") as fh:
                fh.write(text)
            self.scorer = RiskScorer(weights_path=_WEIGHTS_PATH)
            self.statusBar().showMessage("✓ Saved scoring weights and re-initialized RiskScorer.", 4000)
            self.load_dash_data()
        except Exception as exc:  # noqa: BLE001
            QMessageBox.critical(self, "YAML Syntax Error", f"Cannot save invalid YAML:\n{exc}")

    def handle_reload_weights(self) -> None:
        if _WEIGHTS_PATH.is_file():
            with open(_WEIGHTS_PATH, encoding="utf-8") as fh:
                self.weights_editor.setPlainText(fh.read())

    # =========================================================================
    # GLOBAL REFRESH & PROGRESS HELPERS
    # =========================================================================
    def refresh_all_data(self, db: Database | None = None) -> None:
        """Global refresh called after a scan completes."""
        self.load_dash_data()
        self.load_cases_data()
        self.load_intel_data()
        if hasattr(self, "stacked_widget") and self.stacked_widget.currentIndex() == 2:
            self.load_graph_data()
        if hasattr(self, "stacked_widget") and self.stacked_widget.currentIndex() == 5:
            self.load_mails_data()

    def populate_table_from_db(self, db: Database) -> None:
        """Backward-compatibility hook for main.py."""
        self.load_dash_data()

    def update_kpi_from_db(self, db: Database) -> None:
        """Backward-compatibility hook for main.py."""
        self.refresh_all_data()

    # -------------------------------------------------------------------------
    # PAGE 5: MAILS (list of stored mails with risk score and flags)
    # -------------------------------------------------------------------------
    def create_mails_page(self) -> QWidget:
        page = QWidget()
        page.setObjectName("contentContainer")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(28, 22, 28, 22)
        layout.setSpacing(14)

        header_row = QHBoxLayout()
        title_box = QVBoxLayout()
        title_box.setSpacing(2)
        title = QLabel("Mails")
        title.setObjectName("headerTitle")
        subtitle = QLabel("Every stored mail with its risk score, authentication result and warning flags")
        subtitle.setObjectName("headerSubtitle")
        title_box.addWidget(title)
        title_box.addWidget(subtitle)
        header_row.addLayout(title_box)
        header_row.addStretch()

        self.mail_filter = QComboBox()
        self.mail_filter.setFixedHeight(38)
        self.mail_filter.setMinimumWidth(240)
        for label, key in MAIL_FILTER_CHOICES:
            self.mail_filter.addItem(label, key)
        self.mail_filter.currentIndexChanged.connect(self.load_mails_data)
        header_row.addWidget(self.mail_filter)

        self.mail_search = QLineEdit()
        self.mail_search.setObjectName("searchBar")
        self.mail_search.setPlaceholderText("Search subject, sender or file name...")
        self.mail_search.setFixedWidth(300)
        self.mail_search.setFixedHeight(38)
        self.mail_search.textChanged.connect(self.load_mails_data)
        header_row.addWidget(self.mail_search)
        layout.addLayout(header_row)

        self.mail_count_label = QLabel("No mails stored yet - scan a folder first")
        self.mail_count_label.setObjectName("recordCountLabel")
        layout.addWidget(self.mail_count_label)

        splitter = QSplitter(Qt.Orientation.Vertical)
        self.mail_table = QTableWidget()
        self.mail_table.setObjectName("iocTable")
        self.mail_table.setColumnCount(8)
        self.mail_table.setHorizontalHeaderLabels(
            ["Severity", "Score", "Subject", "From", "Date", "Flags", "Att.", "File"]
        )
        self.mail_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.mail_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.mail_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.mail_table.setShowGrid(False)
        self.mail_table.verticalHeader().setVisible(False)
        self.mail_table.itemSelectionChanged.connect(self.on_mail_selection_changed)
        hdr = self.mail_table.horizontalHeader()
        for col, mode in enumerate([
            QHeaderView.ResizeMode.ResizeToContents, QHeaderView.ResizeMode.ResizeToContents,
            QHeaderView.ResizeMode.Stretch, QHeaderView.ResizeMode.Stretch,
            QHeaderView.ResizeMode.ResizeToContents, QHeaderView.ResizeMode.Stretch,
            QHeaderView.ResizeMode.ResizeToContents, QHeaderView.ResizeMode.ResizeToContents,
        ]):
            hdr.setSectionResizeMode(col, mode)
        splitter.addWidget(self.mail_table)

        self.mail_summary = QPlainTextEdit()
        self.mail_summary.setReadOnly(True)
        self.mail_summary.setPlaceholderText("Select a mail to see why it received its score.")
        self.mail_summary.setMinimumHeight(120)
        splitter.addWidget(self.mail_summary)
        splitter.setStretchFactor(0, 4)
        splitter.setStretchFactor(1, 1)
        layout.addWidget(splitter, 1)

        self._mail_scores: dict[int, Any] = {}
        return page

    def load_mails_data(self, *_args: Any) -> None:
        """Fill the mail list from the database (filters + search + risk scores)."""
        db = self.get_db()
        try:
            stored = db.get_email_count()
            self.mail_table.setRowCount(0)
            self.mail_summary.clear()
            self._mail_scores = {}
            if stored == 0:
                self.mail_count_label.setText("No mails stored yet - scan a folder first")
                return

            query = self.mail_search.text()
            flag = self.mail_filter.currentData() or "all"
            matching = db.count_emails(query, flag)
            rows = db.search_emails(query, flag, limit=MAIL_PAGE_SIZE)
            scores = score_emails(self.scorer, db, rows)
            rows.sort(key=lambda r: (-scores[int(r["id"])].score, -int(r["id"])))
            self._mail_scores = scores
            self.populate_mail_table(rows, scores)

            shown = len(rows)
            suffix = f"  (showing the {shown} most recent)" if matching > shown else ""
            self.mail_count_label.setText(f"{matching:,} of {stored:,} mails match{suffix}")
        finally:
            db.close()

    def populate_mail_table(self, rows: list[dict[str, Any]], scores: dict[int, Any]) -> None:
        self.mail_table.setRowCount(len(rows))
        for r, mail in enumerate(rows):
            score = scores[int(mail["id"])].score
            try:
                headers = json.loads(mail.get("headers_json") or "{}")
            except ValueError:
                headers = {}
            subject = mail.get("subject") or headers.get("subject") or "(no subject)"
            sender = mail.get("from_addr") or headers.get("from_addr") or ""
            flags = describe_flags(mail)

            badge = QWidget()
            badge_layout = QHBoxLayout(badge)
            badge_layout.setContentsMargins(4, 2, 4, 2)
            badge_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
            badge_layout.addWidget(RiskBadge(severity_from_score(score)))
            self.mail_table.setCellWidget(r, 0, badge)

            score_item = QTableWidgetItem(f"{score:.0f}/100")
            score_item.setFont(QFont("Consolas", 9, QFont.Weight.Bold))
            score_item.setForeground(
                QColor("#ef4444" if score >= 50 else ("#eab308" if score >= 25 else "#10b981"))
            )
            self.mail_table.setItem(r, 1, score_item)

            for col, text in (
                (2, subject), (3, sender), (4, str(headers.get("date", ""))[:31]), (7, mail.get("filename", "")),
            ):
                item = QTableWidgetItem(text)
                item.setToolTip(text)
                self.mail_table.setItem(r, col, item)
            flags_item = QTableWidgetItem(" - ".join(flags))
            flags_item.setToolTip("\n".join(flags))
            flags_item.setForeground(QColor("#f59e0b"))
            self.mail_table.setItem(r, 5, flags_item)
            self.mail_table.setItem(r, 6, QTableWidgetItem(str(mail.get("attach_count", 0) or "")))
            self.mail_table.item(r, 2).setData(Qt.ItemDataRole.UserRole, mail)

    def on_mail_selection_changed(self) -> None:
        """Show the verdict and the score breakdown of the selected mail."""
        model = self.mail_table.selectionModel()
        rows = model.selectedRows() if model else []
        if not rows:
            self.mail_summary.clear()
            return
        mail = self.mail_table.item(rows[0].row(), 2).data(Qt.ItemDataRole.UserRole)
        result = self._mail_scores.get(int(mail["id"]))
        if result is None:
            return
        lines = [
            f"{mail.get('subject') or '(no subject)'}",
            f"From: {mail.get('from_addr', '')}    File: {mail.get('filename', '')}",
            f"Verdict: {severity_from_score(result.score)}  -  score {result.score:.0f}/100",
            "",
        ]
        flags = describe_flags(mail)
        if flags:
            lines.append("Flags: " + "; ".join(flags))
        if result.breakdown:
            lines.append("Why this score:")
            lines += [f"  +{f.points:.1f}  {f.factor}: {f.reason}" for f in result.breakdown]
        else:
            lines.append("No risk factors found for this mail.")
        if result.behaviour_tags:
            lines.append("Behaviour tags: " + ", ".join(result.behaviour_tags))
        self.mail_summary.setPlainText("\n".join(lines))

    def format_scan_problems(self) -> str:
        """Plain-text report of the files the last scan did not ingest."""
        lines = [f"{p.get('kind', '?'):<10} {p.get('name', '')}  -  {p.get('reason', '')}"
                 for p in self.last_scan_problems]
        hidden = self.last_scan_problems_total - len(self.last_scan_problems)
        if hidden > 0:
            lines.append(f"... and {hidden} more")
        return "\n".join(lines)

    def show_scan_issues(self) -> None:
        """Show which files of the last scan were skipped or failed, and why."""
        dialog = QDialog(self)
        dialog.setWindowTitle("Files not ingested")
        dialog.resize(760, 420)
        layout = QVBoxLayout(dialog)
        layout.addWidget(QLabel(
            f"{self.last_scan_problems_total} file(s) were not ingested. "
            "Skipped = empty or over the size limit; failed = unreadable or a parsing error."
        ))
        text = QPlainTextEdit()
        text.setReadOnly(True)
        text.setPlainText(self.format_scan_problems())
        layout.addWidget(text)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        dialog.exec()

    def show_scan_progress(self) -> None:
        self.progress_bar.setValue(0)
        self.progress_label.setText("Starting scan...")
        self.progress_frame.setVisible(True)
        self.analyze_button.setEnabled(False)
        self.analyze_button.setText("⏳ Scanning...")

    def update_scan_progress(self, current: int, total: int, filename: str) -> None:
        if total > 0:
            self.progress_bar.setValue(int((current / total) * 100))
        self.progress_label.setText(f"({current}/{total})  {filename}")

    def hide_scan_progress(self, result: dict | None = None) -> None:
        self.progress_frame.setVisible(False)
        self.analyze_button.setEnabled(True)
        self.analyze_button.setText("Select .eml Folder && Analyze")

        if result:
            scanned = result.get("emails_scanned", 0)
            new = result.get("emails_new", 0)
            duplicate = result.get("emails_duplicate", 0)
            skipped = result.get("files_skipped", 0)
            failed = result.get("files_failed", 0)
            iocs = result.get("iocs_found", 0)
            cancelled = result.get("cancelled", False)
            status = "Cancelled" if cancelled else "Complete"
            message = (
                f"Scan {status}: {scanned} emails read ({new} new, {duplicate} already stored), "
                f"{iocs} new IOCs."
            )
            if skipped or failed:
                message += f" {skipped} files skipped, {failed} failed - see 'Files not ingested'."
            self.statusBar().showMessage(message, 12000)
            self.last_scan_problems = list(result.get("problems", []))
            self.last_scan_problems_total = int(result.get("problems_total", len(self.last_scan_problems)))
            self.scan_issues_btn.setVisible(bool(self.last_scan_problems_total))
            self.scan_issues_btn.setText(f"⚠ {self.last_scan_problems_total} files not ingested")
            # The Dashboard switches to the mails of this load only
            load_id = result.get("load_id")
            if load_id is not None:
                self.current_load_id = int(load_id)
                self._hidden_ioc_ids = set()
                self._load_score_cache = None
                self._mail_risk_cache = None
            self.refresh_all_data()
