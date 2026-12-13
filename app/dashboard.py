"""
app/dashboard.py
MailIntel - Threat Intelligence & DFIR Dashboard

Shows one scan held in memory (:class:`core.scan.ScanSession`); a new scan
replaces it.  Every scan is also saved as a mail + IOC CSV file pair
(core.scan_csv), which the Graph page draws from.
- Dash page: KPI cards, IOC table with type filter, IOC / mail risk, the mail an
  indicator came from, and right-click "copy defanged IOC", "re-enrich" and
  "delete from this scan".
- Graph page: sending IP / domain -> recipients, or the older entity network.
- Intel page: Real enrichment status (VirusTotal, AbuseIPDB, OTX, URLhaus, RDAP)
  and ATT&CK techniques seen in the scanned mails.
- Config page: API keys, settings, risk scoring, detection rules, whitelist and blacklist.
"""
from __future__ import annotations

import html
import json
import logging
import os
from datetime import datetime
from pathlib import Path
from typing import Any

from PyQt6.QtCore import QPoint, Qt, QUrl
from PyQt6.QtGui import QCursor, QDesktopServices, QFont, QKeySequence, QShortcut
from PyQt6.QtWebEngineWidgets import QWebEngineView
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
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
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from app.config_page import ConfigPage, test_service
from app.graph_view import GraphPage
from app.header_page import HeaderAnalysisPage
from app.map_dialog import MapDialog
from app.theme import color as theme_color
from app.theme import translate as theme_translate
from app.workers import EnrichWorker, IpLookupWorker
from core.correlation import (
    Campaign,
    CampaignClusterer,
)
from core.correlation.campaign_map import (
    ALONE_ID,
    CAMPAIGN_PREFIX,
    KIND_COLORS,
    MAIL_COLOR,
    MAIL_PREFIX,
    SEVERITY_COLORS,
    SHARED_PREFIX,
    CampaignView,
    build_campaign_map,
    build_campaign_views,
    findings,
    mail_evidence,
    mail_sender,
    mail_subject,
    parse_shared_node_id,
)
from core.correlation.campaign_map import MORE_PREFIX as CMAP_MORE_PREFIX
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
from core.detection.engine import Detection
from core.detection.lists import BLACKLIST, CLASSIFICATIONS, NEUTRAL, WHITELIST
from core.enrichment.keys import get_api_key
from core.enrichment.manager import lookup_fields, result_from_row
from core.enrichment.models import EnrichmentResult
from core.enrichment.store import lookup_store
from core.ioc.defang import defang
from core.ioc.flags import describe_flags
from core.ipintel import (
    LOOKUP_SITES,
    IpRecord,
    IpSummary,
    coordinates,
    ips_from_ioc_file,
    ips_from_session,
    realness,
    summarize,
)
from core.mapping.mitre_attack import MitreMapper
from core.scan import ScanSession
from core.scan_csv import data_dir, list_saved, load_scan, matching_ioc_file, stamp_label
from core.scoring.mail_score import score_emails, score_session_mail
from core.scoring.risk_score import RiskScorer

logger = logging.getLogger(__name__)

# Paths resolved relative to project root
_PROJECT_ROOT: Path = Path(__file__).resolve().parent.parent
_DATA_DIR: Path = _PROJECT_ROOT / "data"


#: Text colour of the "Mail Risk" column.
MAIL_RISK_COLORS: dict[str, str] = {"HIGH": "#ef4444", "MEDIUM": "#eab308", "LOW": "#10b981"}

#: Text colour of a finding by severity.
FINDING_COLORS: dict[str, str] = {"High": "#ef4444", "Medium": "#eab308", "Low": "#94a3b8"}
#: Text colour of the "List" column.
LIST_COLORS: dict[str, str] = {"whitelist": "#10b981", "blacklist": "#ef4444", "neutral": "#64748b"}

#: Rows shown in the Dashboard indicator table (the counters always cover the whole scan).
DASH_TABLE_LIMIT: int = 300

NO_SCAN_TEXT = ("Nothing to draw yet - scan a folder on the Dashboard "
                "(it is saved as a mail + IOC CSV file), or pick a saved mail file above.")

NOTHING_LOADED_TEXT = "Nothing loaded - click \u201cSelect .eml Folder & Analyze\u201d to load mails"

MAIL_VIEW_HINT = (
    "Click an indicator in the table to open the mail it came from: headers, authentication, "
    "Received chain, why it scored as it did, its indicators, attachments and body text."
)

#: The old entity-network view stays small enough to read: newest mails and entities kept.
NETWORK_MAX_EMAILS: int = 200
NETWORK_MAX_NODES: int = 150

#: Graph "Mail file" value for a scan on screen that has no CSV file (saving failed).
CURRENT_SCAN = "__current__"
#: Last entry of the Graph "Mail file" / "IOC file" lists: pick a file from anywhere.
BROWSE = "__browse__"

#: IP page: providers that can be ticked (slug, label, needs a key).
IP_PROVIDERS: list[tuple[str, str, bool]] = [
    ("ipinfo", "Location (ipwho.is / IPinfo)", False),
    ("shodan", "Open ports && tags (Shodan)", False),
    ("abuseipdb", "Abuse reports (AbuseIPDB)", True),
    ("virustotal", "Detections (VirusTotal)", True),
    ("otx", "Threat pulses (OTX)", True),
]
IP_VERDICT_COLORS: dict[str, str] = {
    "malicious": "#f43f5e", "suspicious": "#f59e0b", "clean": "#10b981", "unknown": "#94a3b8",
}
#: IP page filter choices: (label, key).
IP_FILTERS: list[tuple[str, str]] = [
    ("All IPs", "all"),
    ("Real (public) IPs", "real"),
    ("Not real (private / reserved)", "fake"),
    ("Hidden sender (Tor / VPN / proxy)", "anon"),
    ("Flagged (malicious / suspicious)", "flagged"),
    ("Not looked up yet", "new"),
]

#: Page indexes of the navigation (order of the pages in the stacked widget).
PAGE_DASH, PAGE_GRAPH, PAGE_INTEL, PAGE_CONFIG, PAGE_HEADERS = 0, 1, 2, 3, 4

#: Graph page views: (label, key).  "network" is the campaign map.
GRAPH_VIEW_CHOICES: list[tuple[str, str]] = [
    ("IP  →  Recipients", "ip"),
    ("Domain  →  Recipients", "domain"),
    ("Campaigns  →  what they share", "network"),
]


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


# =============================================================================
# MAIN DASHBOARD WINDOW
# =============================================================================

class DashboardWindow(QMainWindow):
    """Main MailIntel Threat Intelligence Dashboard."""

    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("MailIntel - Email DFIR Threat Intelligence Dashboard")
        self.resize(1380, 860)
        self.setMinimumSize(1100, 720)

        self.scorer = RiskScorer()
        self.mitre_mapper = MitreMapper()
        self.clusterer = CampaignClusterer(risk_scorer=self.scorer)
        self._current_campaigns: list[Campaign] = []
        self._campaign_views: list[CampaignView] = []
        # Files the last scan skipped or failed on (shown via "Files not ingested")
        self.last_scan_problems: list[dict[str, str]] = []
        self.last_scan_problems_total: int = 0
        # The scan on screen, kept in memory only (None = nothing loaded).  Nothing is
        # stored on disk: a new scan replaces it and closing the app drops it.
        self.session: ScanSession | None = None
        self._hidden_ioc_ids: set[int] = set()            # "Delete from this scan"
        self._load_score_cache: dict[int, dict[str, Any]] | None = None
        # ioc_id -> {"max": riskiest mail score, "high": high-risk mails, "total": mails}
        self._mail_risk_cache: dict[int, dict[str, Any]] | None = None
        self._load_mail_scores: dict[int, float] = {}     # mail id -> mail score (current scan)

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

        # Data only shows after the user selects an .eml folder and scans.
        self._clear_dash_to_empty_state()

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

        # Navigation tool-buttons: Dash, Graph, Intel, Config
        nav_definitions = [
            ("⚡", "Dash", PAGE_DASH),
            ("📨", "Headers", PAGE_HEADERS),
            ("🌐", "Graph", PAGE_GRAPH),
            ("🛡️", "Intel", PAGE_INTEL),
            ("⚙️", "Config", PAGE_CONFIG),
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
        if selected_index == PAGE_DASH:
            self.load_dash_data()
        elif selected_index == PAGE_GRAPH:
            self.load_graph_data()
        elif selected_index == PAGE_INTEL:
            self.load_intel_data()
        elif selected_index == PAGE_CONFIG:
            self.load_config_data()
        elif selected_index == PAGE_HEADERS:
            self.header_page.refresh()

    # =========================================================================
    # CENTER STACKED WIDGET & PAGES
    # =========================================================================
    def init_stacked_area(self) -> None:
        self.stacked_widget = QStackedWidget()
        self.stacked_widget.setObjectName("mainStackedWidget")

        self.dash_page = self.create_dashboard_page()
        self.stacked_widget.addWidget(self.dash_page)

        self.graph_page = self.create_graph_page()
        self.stacked_widget.addWidget(self.graph_page)

        self.intel_page = self.create_intel_page()
        self.stacked_widget.addWidget(self.intel_page)

        self.config_page = self.create_config_page()
        self.stacked_widget.addWidget(self.config_page)

        self.header_page = HeaderAnalysisPage(self)          # PAGE_HEADERS
        self.stacked_widget.addWidget(self.header_page)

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
            ("total_emails", "TOTAL EMAILS", "0", "Mails in this scan", "#00f0ff"),
            ("unique_iocs", "UNIQUE IOCS", "0", "Indicators in this scan", "#38bdf8"),
            ("high_risk", "HIGH-RISK MAILS", "0", "", "#ef4444"),
            ("sending_ips", "SENDING IPS", "0", "Different first external hops", "#f59e0b"),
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
            if key == "high_risk":
                self.high_risk_note = s_lbl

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
        self.ioc_table.setColumnCount(7)
        self.ioc_table.setHorizontalHeaderLabels([
            "Indicator Value", "Type", "IOC Risk", "Mail Risk", "Frequency", "Last Seen", "List"
        ])
        self._show_risk_limits()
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
        hdr.setSectionResizeMode(6, QHeaderView.ResizeMode.ResizeToContents)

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

        # "Clean All" empties the Dashboard and drops the scan from memory
        self.clean_all_btn = QPushButton("🧹 Clean All")
        self.clean_all_btn.setFixedHeight(44)
        self.clean_all_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self.clean_all_btn.setToolTip("Clear the Dashboard. The saved CSV files of the scan stay in scan_data/.")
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

        # "Scan issues" button - hidden unless the last scan skipped or failed files
        self.scan_issues_btn = QPushButton("⚠ Files not read")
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
        self._scored_iocs_cache: list[dict[str, Any]] = []
        self.record_count_label.setText("No data - select an .eml folder to begin analysis")
        self.load_info_label.setText(NOTHING_LOADED_TEXT)
        self.load_info_label.setToolTip("")
        for key in ("total_emails", "unique_iocs", "high_risk", "sending_ips"):
            self.kpi_cards[key].setText("0")
        self.clean_all_btn.setEnabled(False)
        self._show_mail_placeholder()

    # ------------------------------------------------------------------
    # Current scan: show / clean / remove one indicator
    # ------------------------------------------------------------------
    def show_scan(self, session: ScanSession | None) -> None:
        """Show a finished scan (``None`` = empty Dashboard); it replaces the previous one."""
        self.session = session
        self._hidden_ioc_ids = set()
        self._load_score_cache = None
        self._mail_risk_cache = None
        self._load_mail_scores = {}
        if session is not None:
            self._use_saved_lookups(session)
            self.hide_scan_progress(session.report.to_dict())
            if session.mail_csv:
                self.statusBar().showMessage(
                    f"{self.statusBar().currentMessage()}  Saved: {Path(session.mail_csv).name} + "
                    f"{Path(session.ioc_csv).name} (in {Path(session.mail_csv).parent.parent}).", 15000)
            elif session.save_error:
                QMessageBox.warning(self, "Scan not saved",
                                    f"The scan is shown, but its CSV files could not be written:\n{session.save_error}")
        self.refresh_all_data()

    @staticmethod
    def _use_saved_lookups(session: ScanSession) -> None:
        """Give the IPs of a new scan what earlier lookups said about them (from the CSV file, not online)."""
        store = lookup_store()
        for ioc in list(session.iocs.values()):
            if ioc["type"] in ("ipv4", "ipv6"):
                known = {e["provider"] for e in session.enrichments_for(ioc["id"])}
                for name, result in store.all_for(ioc["value"]).items():
                    if name not in known:
                        session.add_enrichment(ioc["id"], **lookup_fields(result))

    def clean_dashboard(self) -> None:
        """"Clean All": empty the Dashboard; the scan's saved CSV files stay."""
        had_scan = self.session is not None
        self.show_scan(None)
        if had_scan:
            self.statusBar().showMessage("Cleared. The scan's CSV files stay in scan_data/ (Graph page).", 6000)

    def remove_ioc_from_load(self, ioc_id: int, value: str = "") -> None:
        """Right-click "Delete": hide one indicator from the table of this scan."""
        if self.session is None:
            return
        self._hidden_ioc_ids.add(int(ioc_id))
        self.load_dash_data()
        self._show_mail_placeholder()
        self.statusBar().showMessage(f"Removed {value or 'the indicator'} from this scan.", 6000)

    def restore_removed_iocs(self) -> None:
        count = len(self._hidden_ioc_ids)
        self._hidden_ioc_ids = set()
        self.load_dash_data()
        self.statusBar().showMessage(f"{count} removed indicator(s) shown again.", 4000)

    def delete_selected_ioc(self) -> None:
        """Delete key on the table = "Delete from this scan" for the selected row."""
        model = self.ioc_table.selectionModel()
        rows = model.selectedRows() if model else []
        if rows:
            data = self.ioc_table.item(rows[0].row(), 0).data(Qt.ItemDataRole.UserRole)
            if data:
                self.remove_ioc_from_load(data["id"], data["value"])

    def _show_risk_limits(self) -> None:
        """Texts of the Dash page that name the user's risk levels."""
        rules = self.scorer.rules
        levels = (f"Low 0-{rules.low_max}, Medium {rules.medium_min}-{rules.medium_max}, "
                  f"High {rules.high_min}-100 (change them in Config > Risk scoring).")
        self.high_risk_note.setText(f"Mail score >= {rules.high_min} in this scan")
        for column, tip in (
            (2, "Risk of the indicator itself (lookalike domain, threat-intel lookups, how often it appears). "
                + levels),
            (3, "Risk of the riskiest mail in this scan that contains the indicator. " + levels
                + " Click the row to see the mail."),
        ):
            header = self.ioc_table.horizontalHeaderItem(column)
            if header is not None:
                header.setToolTip(tip)

    def _load_scores(self, session: ScanSession) -> dict[int, dict[str, Any]]:
        """Score every indicator of the scan once (until the scan or a lookup changes)."""
        if self._load_score_cache is None:
            cache: dict[int, dict[str, Any]] = {}
            for row in session.iocs.values():
                enrichments = session.enrichments_for(row["id"])
                result = self.scorer.score_ioc(
                    ioc_type=row["type"], ioc_value=row["value"],
                    enrichment_results=enrichments, frequency=int(row["frequency"] or 1),
                )
                cache[int(row["id"])] = {
                    "score": result.score, "breakdown": result.breakdown,
                    "behaviour_tags": result.behaviour_tags, "enrichments": enrichments,
                    "classification": result.classification,
                }
            self._load_score_cache = cache
        return self._load_score_cache

    def _load_mail_risk(self, session: ScanSession) -> dict[int, dict[str, Any]]:
        """Score every mail of the scan once; per indicator keep its riskiest mail."""
        if self._mail_risk_cache is None:
            mail_scores = {eid: r.score for eid, r in score_emails(self.scorer, session, session.mails).items()}
            self._load_mail_scores = mail_scores
            risk: dict[int, dict[str, Any]] = {}
            for ioc_id, email_ids in session.ioc_mail_map().items():
                scores = [mail_scores.get(e, 0.0) for e in email_ids]
                risk[ioc_id] = {
                    "max": max(scores, default=0.0),
                    "high": sum(1 for x in scores if self.scorer.rules.is_high(x)),
                    "total": len(scores),
                }
            self._mail_risk_cache = risk
        return self._mail_risk_cache

    @staticmethod
    def _scan_description(session: ScanSession) -> str:
        try:
            when = datetime.fromisoformat(session.started_at).astimezone().strftime("%Y-%m-%d %H:%M")
        except (TypeError, ValueError):
            when = session.started_at[:16]
        folder = Path(session.folder or "?").name or session.folder
        report = session.report
        text = f"Scanned {when}  -  {session.mail_count:,} mail(s) from {folder}"
        if report.duplicates:
            text += f"  ({report.duplicates} duplicate file(s) skipped)"
        if report.cancelled:
            text += "  -  scan was cancelled"
        return text

    def load_dash_data(self) -> None:
        """Fill the table and counters from the scan in memory (nothing scanned = empty)."""
        session = self.session
        if session is None:
            self._clear_dash_to_empty_state()
            return

        scores = self._load_scores(session)
        mail_risk = self._load_mail_risk(session)
        raw_type = self.type_filter.currentText()
        type_filter = "" if raw_type == "All Types" else raw_type.lower().replace(" ", "_")
        # "All Types" leaves URLs out of the table (they have their own filter)
        matching = session.find_iocs(
            ioc_type=type_filter,
            search=self.search_bar.text(),
            exclude_types=["url"] if not type_filter else None,
            exclude_ids=self._hidden_ioc_ids,
        )
        rows = matching[:DASH_TABLE_LIMIT]
        self.populate_ioc_table(rows, scores, mail_risk)

        visible = [i for i in scores if i not in self._hidden_ioc_ids]
        self.kpi_cards["total_emails"].setText(f"{session.mail_count:,}")
        self.kpi_cards["unique_iocs"].setText(f"{len(visible):,}")
        high_mails = sum(1 for x in self._load_mail_scores.values() if self.scorer.rules.is_high(x))
        self.kpi_cards["high_risk"].setText(f"{high_mails:,}")
        sending = {m["first_hop_ip"] for m in session.mails if m.get("first_hop_ip")}
        self.kpi_cards["sending_ips"].setText(f"{len(sending):,}")

        label = f"Showing {len(rows):,} of {len(matching):,} IOCs in this scan"
        if not type_filter:
            label += " (URLs: pick the URL filter)"
        if self._hidden_ioc_ids:
            label += f"  ({len(self._hidden_ioc_ids)} removed)"
        self.record_count_label.setText(label)
        self.load_info_label.setText(self._scan_description(session))
        self.load_info_label.setToolTip(session.folder)
        self.clean_all_btn.setEnabled(True)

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
            freq = int(ioc.get("frequency") or 1)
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
            type_item.setForeground(theme_color("#94a3b8"))
            self.ioc_table.setItem(row_idx, 1, type_item)

            badge_widget = QWidget()
            bw_layout = QHBoxLayout(badge_widget)
            bw_layout.setContentsMargins(4, 2, 4, 2)
            bw_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
            bw_layout.addWidget(RiskBadge(self.scorer.rules.level(score)))
            self.ioc_table.setCellWidget(row_idx, 2, badge_widget)

            level = self.scorer.rules.level(risk["max"])
            high = level == "HIGH"
            text = f"{level} RISK"
            if high and risk["total"] > 1:
                text += f"  ({risk['high']} of {risk['total']} mails)"
            risk_item = QTableWidgetItem(text)
            risk_item.setFont(QFont("Segoe UI", 9, QFont.Weight.Bold))
            risk_item.setForeground(theme_color(MAIL_RISK_COLORS[level]))
            risk_item.setToolTip(
                f"Riskiest mail containing it scores {risk['max']:g}/100 "
                f"(high risk from {self.scorer.rules.high_min}). "
                f"{risk['high']} of {risk['total']} mail(s) in this scan are high risk.")
            self.ioc_table.setItem(row_idx, 3, risk_item)

            freq_item = QTableWidgetItem(f"{freq}×")
            freq_item.setFont(QFont("Consolas", 9))
            freq_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            freq_item.setToolTip(f"Found in {freq} mail(s) of this scan")
            self.ioc_table.setItem(row_idx, 4, freq_item)

            seen_item = QTableWidgetItem(last_seen.replace("T", " "))
            seen_item.setFont(QFont("Segoe UI", 9))
            seen_item.setForeground(theme_color("#64748b"))
            self.ioc_table.setItem(row_idx, 5, seen_item)

            listed = str(info.get("classification") or NEUTRAL)
            list_item = QTableWidgetItem(CLASSIFICATIONS[listed])
            list_item.setFont(QFont("Segoe UI", 9))
            list_item.setForeground(theme_color(LIST_COLORS[listed]))
            list_item.setToolTip("Your lists are in Config > Detection rules > Whitelist and Blacklist")
            self.ioc_table.setItem(row_idx, 6, list_item)

            self.ioc_table.setRowHeight(row_idx, 38)

    def on_ioc_filter_changed(self) -> None:
        """Trigger reload of the IOC table on filter or search edit."""
        self.load_dash_data()

    # ------------------------------------------------------------------
    # Right side: the mail an indicator came from
    # ------------------------------------------------------------------
    def on_ioc_table_selection_changed(self) -> None:
        """Clicking an indicator opens the mail(s) of this scan that contain it."""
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
                child.widget().hide()
                child.widget().deleteLater()
            elif child.layout():
                self._delete_layout(child.layout())

    def _delete_layout(self, layout: Any) -> None:
        while layout.count():
            child = layout.takeAt(0)
            if child.widget():
                child.widget().hide()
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
                cell.setToolTip(f"<span>{html.escape(text)}</span>")      # text of a mail, never HTML
                table.setItem(r, c, cell)
        hdr = table.horizontalHeader()
        for c in range(len(headers)):
            hdr.setSectionResizeMode(c, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(len(headers) - 1 if len(headers) < 3 else 1, QHeaderView.ResizeMode.Stretch)
        table.setMinimumHeight(min(max_height, 34 + 28 * max(1, len(rows))))
        table.setMaximumHeight(max_height)
        return table

    def show_mails_for_ioc(self, ioc: dict[str, Any]) -> None:
        """Right side: the mail(s) of the current scan that contain *ioc*."""
        if self.session is None:
            return
        mails = self.session.mails_for_ioc(int(ioc["id"]))
        self._mail_view_ioc = ioc
        self._mail_view_mails = mails
        self._clear_mail_view()

        self.drawer_content_layout.addWidget(self._mail_label(
            f"{ioc['type'].upper()}   {ioc['value']}",
            "color: #00f0ff; font-size: 13px; font-weight: 700; font-family: Consolas, monospace;"))
        if not mails:
            self.drawer_content_layout.addWidget(self._mail_label("No mail of this scan contains this indicator."))
            self.drawer_content_layout.addStretch()
            return
        self.drawer_content_layout.addWidget(self._mail_heading(
            f"FOUND IN {len(mails)} MAIL(S) OF THIS SCAN" + ("  -  pick one:" if len(mails) > 1 else "")))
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
        """Full view of one mail of the scan (all text shown as plain text)."""
        target = self.mail_body_layout
        self._delete_layout(target)
        add = target.addWidget

        def loads(value: Any, default: Any) -> Any:
            try:
                parsed = json.loads(value or "null")
            except (TypeError, ValueError):
                return default
            return parsed if isinstance(parsed, type(default)) else default

        headers = loads(mail.get("headers_json"), {})
        auth = loads(mail.get("auth_json"), {})
        hops = loads(mail.get("received_json"), [])

        session = self.session
        if session is None:
            return
        iocs = session.iocs_for_mail(int(mail["id"]))
        attachments = session.attachments_for(int(mail["id"]))
        result = score_session_mail(self.scorer, session, mail)

        add(self._mail_label(mail.get("subject") or headers.get("subject") or "(no subject)",
                             "color: #f1f5f9; font-size: 15px; font-weight: 800;"))
        verdict = QHBoxLayout()
        verdict.addWidget(RiskBadge(self.scorer.rules.level(result.score)))
        verdict.addWidget(self._mail_label(f"Mail risk score {result.score:g}/100",
                                           "color: #e2e8f0; font-size: 12px; font-weight: 700;"), 1)
        target.addLayout(verdict)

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
        target.addLayout(form)

        active = self.scorer.detect
        flags = describe_flags(mail, active.is_on)
        if flags:
            add(self._mail_heading("WARNING FLAGS"))
            add(self._mail_label("; ".join(flags), "color: #f59e0b; font-size: 12px;"))

        if result.detections:
            add(self._mail_heading(f"DETECTION RESULTS ({len(result.detections)})"))
            for d in result.detections:
                line = self._mail_label(f"{d.severity}  ·  {d.name}  ·  {self._detection_effect(d)}",
                                        f"color: {FINDING_COLORS.get(d.severity, '#94a3b8')}; font-size: 12px;"
                                        " font-weight: 700;")
                add(line)
                add(self._mail_label(d.evidence[:300] + (f"\n{d.note}" if d.note else ""),
                                     "color: #cbd5e1; font-size: 11px; margin-left: 10px;"))
            add(self._mail_label("Found by the rules that are on in Config > Detection rules. A finding changes the "
                                 "score only if it is ticked in Config > Risk scoring.",
                                 "color: #64748b; font-size: 11px;"))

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
        ioc_table = self._plain_table(["Type", "Value", "Where", "List"], [
            (str(i["type"]), str(i["value"]), str(i.get("context") or ""),
             CLASSIFICATIONS[self.scorer.engine.classify(i["type"], i["value"]).classification]) for i in iocs])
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
                          "(This mail has no readable text body.)")
        add(body)

    def _detection_effect(self, found: Detection) -> str:
        """What a finding does to the score, in a few words."""
        if not found.counted:
            return "whitelisted"
        rules = self.scorer.rules
        effect = "counts" if rules.is_on(found.finding) and rules.points(found.finding) else "no points"
        return f"BLACKLISTED, {effect}" if found.classification == BLACKLIST else effect

    # ------------------------------------------------------------------
    # Whitelist / blacklist
    # ------------------------------------------------------------------
    def add_list_actions(self, menu: QMenu, ioc_type: str, value: str) -> None:
        """Two separate ways to the two lists.  Neither of them changes a list by itself."""
        match = self.scorer.engine.classify(ioc_type, value)
        menu.addSeparator()
        state = menu.addAction(f"🏷  {match.reason() or CLASSIFICATIONS[match.classification]}")
        state.setEnabled(False)
        menu.addAction("☑  Select in the Whitelist…").triggered.connect(
            lambda: self.open_list(WHITELIST, ioc_type, value))
        menu.addAction("⛔  Enter in the Blacklist form…").triggered.connect(
            lambda: self.open_list(BLACKLIST, ioc_type, value))

    def open_list(self, which: str, ioc_type: str, value: str) -> None:
        """Open the Whitelist or Blacklist screen for an indicator; the user ticks or submits it there."""
        page = self.config_page
        self.select_nav_button(PAGE_CONFIG)
        page.tabs.setCurrentWidget(page.detection_panel)
        if which == WHITELIST:
            page.detection_panel.open_whitelist(ioc_type, value)
        else:
            page.detection_panel.open_blacklist(ioc_type, value)

    def scan_indicators(self) -> list[tuple[str, str, bool]]:
        """Type, value and "reported as malicious" of every indicator of the open scan."""
        if self.session is None:
            return []
        return [(i["type"], i["value"],
                 any(e.get("verdict") == "malicious" for e in self.session.enrichments_for(i["id"])))
                for i in self.session.iocs.values()]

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
        is_ip = ioc_type in ("ipv4", "ipv6")
        reenrich_act = menu.addAction("🔄 Re-enrich Indicator" + (" (saved results first)" if is_ip else ""))
        online_act = menu.addAction("🌐 Ask online again (uses API quota)") if is_ip else None
        self.add_list_actions(menu, ioc_type, ioc_val)
        menu.addSeparator()
        remove_act = menu.addAction("🗑 Delete from this scan   (Del)")
        restore_act = (menu.addAction(f"↺ Show removed indicators again ({len(self._hidden_ioc_ids)})")
                       if self._hidden_ioc_ids else None)

        action = menu.exec(self.ioc_table.viewport().mapToGlobal(pos))
        if action == copy_defanged_act:
            self.copy_defanged_ioc(ioc_val, ioc_type)
        elif action == copy_raw_act:
            self.copy_raw_ioc(ioc_val)
        elif action == reenrich_act:
            self.re_enrich_ioc(ioc_id, ioc_type, ioc_val, freq, refresh=not is_ip)
        elif online_act is not None and action == online_act:
            self.re_enrich_ioc(ioc_id, ioc_type, ioc_val, freq)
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

    def re_enrich_ioc(self, ioc_id: int, ioc_type: str, val: str, freq: int, refresh: bool = True) -> None:
        """Look the indicator up in the background; ``refresh=False`` uses the saved lookups of an IP first."""
        self.statusBar().showMessage(f"⏳ Looking up {val}...", 5000)

        worker = EnrichWorker(
            ioc_id=ioc_id,
            ioc_type=ioc_type,
            ioc_value=val,
            frequency=freq,
            parent=self,
            refresh=refresh,
        )
        session = self.session

        def on_finished(result: dict) -> None:
            self.statusBar().showMessage(
                f"✓ Re-enrichment complete for {val} — new score: {result['score']:.0f}/100", 6000
            )
            # Keep the lookups with the scan they belong to (if it is still on screen)
            if session is not None and session is self.session:
                for lookup in result.get("lookups", []):
                    session.add_enrichment(ioc_id, **lookup)
            # Scores may have changed: re-score the scan and redraw the table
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

    # =========================================================================
    # PAGE 1: GRAPH PAGE (PYVIS IN QWEBENGINEVIEW WITH INTERACTIVE CORRELATION)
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

        # 2. Which saved scan to draw: a mail file and an IOC file of the data folder
        data_bar = QFrame()
        data_bar.setObjectName("tableContainer")
        db_layout = QHBoxLayout(data_bar)
        db_layout.setContentsMargins(16, 8, 16, 8)
        db_layout.setSpacing(12)
        self._graph_newest_file: str | None = None
        self._graph_extra_files: list[str] = []          # mail files picked with "Browse..."
        self._graph_extra_iocs: list[str] = []           # IOC files picked with "Browse..."
        self._graph_mail_shown: str | None = None        # what the lists showed before "Browse..."
        self._graph_ioc_shown: str | None = None
        self._graph_loaded: tuple[tuple[str, float, str, float], ScanSession] | None = None
        self._graph_session: ScanSession | None = None
        self._graph_read_error = ""
        file_labels: list[QLabel] = []
        for text, attr, tip in (
            ("Mail file:", "graph_mail_combo",
             "Saved scans (mail/ folder), newest first. \"Browse...\" at the end picks a file from anywhere."),
            ("IOC file:", "graph_ioc_combo",
             "Indicators of a scan (ioc/ folder), needed for the network view. \"Browse...\" picks any file."),
        ):
            lbl = QLabel(text)
            lbl.setStyleSheet("color: #cbd5e1; font-weight: 600; font-size: 12px;")
            lbl.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Preferred)
            file_labels.append(lbl)
            combo = QComboBox()
            combo.setFixedHeight(30)
            combo.setToolTip(tip)
            combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
            combo.setMinimumContentsLength(16)
            combo.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
            combo.view().setMinimumWidth(460)
            setattr(self, attr, combo)
            db_layout.addWidget(lbl)
            db_layout.addWidget(combo, 1)
        self.graph_mail_combo.currentIndexChanged.connect(self.on_graph_mail_file_changed)
        self.graph_ioc_combo.currentIndexChanged.connect(self.on_graph_ioc_file_changed)
        layout.addWidget(data_bar)

        # 3. Filter & Legend Bar
        filter_bar = QFrame()
        filter_bar.setObjectName("tableContainer")
        # row 1: View / Sender (or Campaign); row 2: legend
        bar_rows = QVBoxLayout(filter_bar)
        bar_rows.setContentsMargins(16, 8, 16, 6)
        bar_rows.setSpacing(4)
        fb_layout = QHBoxLayout()
        fb_layout.setSpacing(14)
        bar_rows.addLayout(fb_layout)
        legend_row = QHBoxLayout()
        legend_row.setSpacing(14)
        bar_rows.addLayout(legend_row)

        view_lbl = QLabel("View:")
        view_lbl.setStyleSheet("color: #cbd5e1; font-weight: 600; font-size: 12px;")
        fb_layout.addWidget(view_lbl)

        self.graph_view_combo = QComboBox()
        for label, key in GRAPH_VIEW_CHOICES:
            self.graph_view_combo.addItem(label, key)
        self.graph_view_combo.setFixedHeight(30)
        self.graph_view_combo.currentIndexChanged.connect(self.on_graph_view_changed)
        fb_layout.addWidget(self.graph_view_combo, 2)

        self.graph_focus_label = QLabel("Sender:")
        self.graph_focus_label.setStyleSheet("color: #cbd5e1; font-weight: 600; font-size: 12px;")
        fb_layout.addWidget(self.graph_focus_label)

        self.graph_focus_combo = QComboBox()
        self.graph_focus_combo.setFixedHeight(30)
        self.graph_focus_combo.setToolTip("Senders of this scan, busiest first; the graph shows one")
        self.graph_focus_combo.currentIndexChanged.connect(self.on_graph_filter_changed)
        fb_layout.addWidget(self.graph_focus_combo, 3)

        camp_lbl = QLabel("Campaign:")
        camp_lbl.setStyleSheet("color: #cbd5e1; font-weight: 600; font-size: 12px;")
        fb_layout.addWidget(camp_lbl)
        self.graph_campaign_label = camp_lbl

        self.graph_campaign_combo = QComboBox()
        self.graph_campaign_combo.addItem("All campaigns", "all")
        self.graph_campaign_combo.setFixedHeight(30)
        self.graph_campaign_combo.currentIndexChanged.connect(self.on_graph_filter_changed)
        fb_layout.addWidget(self.graph_campaign_combo, 3)

        # Combos shrink to the room there is (a long sender / folder name must not push them
        # over the legend); the full text is in the drop-down list and the tooltip.
        for combo, chars in ((self.graph_view_combo, 16), (self.graph_focus_combo, 14),
                             (self.graph_campaign_combo, 14)):
            combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
            combo.setMinimumContentsLength(chars)
            combo.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
            combo.view().setMinimumWidth(420)
            combo.currentIndexChanged.connect(
                lambda _i, c=combo: c.setToolTip(c.currentText() or c.toolTip()))

        legend_lbl = QLabel("Legend:")
        legend_lbl.setStyleSheet("color: #64748b; font-size: 11px; font-weight: 700;")
        legend_row.addWidget(legend_lbl)

        # Indicator boxes name their kind inside the box; the legend only explains colours.
        legends = [
            ("High risk campaign", SEVERITY_COLORS["HIGH"]),
            ("Medium", SEVERITY_COLORS["MEDIUM"]),
            ("Low", SEVERITY_COLORS["LOW"]),
            ("Mail", MAIL_COLOR),
        ]
        self._graph_network_legend: list[QLabel] = []
        for name, col in legends:
            dot = QLabel(f"● {name}")
            dot.setStyleSheet(f"color: {col}; font-size: 11px; font-weight: 700; margin-right: 4px;")
            legend_row.addWidget(dot)
            self._graph_network_legend.append(dot)

        self.graph_flow_sender_legend = QLabel("● Sending IP")
        self.graph_flow_sender_legend.setStyleSheet(
            f"color: {FLOW_COLORS['ip']}; font-size: 11px; font-weight: 700; margin-right: 4px;")
        flow_recipient_legend = QLabel("● Recipient (number = mails)")
        flow_recipient_legend.setStyleSheet(
            f"color: {FLOW_COLORS['recipient']}; font-size: 11px; font-weight: 700; margin-right: 4px;")
        self._graph_flow_legend: list[QLabel] = [self.graph_flow_sender_legend, flow_recipient_legend]
        for dot in self._graph_flow_legend:
            legend_row.addWidget(dot)
        legend_row.addStretch()
        self.graph_legend_label = legend_lbl
        for label in (view_lbl, self.graph_focus_label, camp_lbl, legend_lbl,
                      *self._graph_network_legend, *self._graph_flow_legend):
            label.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Preferred)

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
            self.graph_title_label.setText("Campaigns: which mails belong together, and why")
            self.graph_refresh_btn.setText("↻ Refresh")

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

    # ---- which data the Graph draws: the chosen CSV files (or the scan on screen) ----
    def _fill_graph_file_combos(self) -> None:
        """List the saved mail / IOC files; a new scan's files are selected when they appear."""
        mails, iocs = list_saved()
        mail_paths = [str(p) for p in mails] + [f for f in self._graph_extra_files if f not in map(str, mails)]
        unsaved = self.session is not None and not self.session.mail_csv and self.session.mail_count > 0
        newest = CURRENT_SCAN if unsaved else (str(mails[0]) if mails else None)
        previous = self.graph_mail_combo.currentData()
        if previous == BROWSE:
            previous = self._graph_mail_shown
        if newest != self._graph_newest_file or previous is None:
            wanted = newest
        else:
            wanted = previous
        self._graph_newest_file = newest

        self.graph_mail_combo.blockSignals(True)
        self.graph_mail_combo.clear()
        if unsaved:
            self.graph_mail_combo.addItem("Current scan (not saved)", CURRENT_SCAN)
        for path in mail_paths:
            name = Path(path).name
            stamp = Path(path).stem.removeprefix("mails_")
            self.graph_mail_combo.addItem(f"{stamp_label(stamp)}   -   {name}", path)
            self.graph_mail_combo.setItemData(self.graph_mail_combo.count() - 1, path, Qt.ItemDataRole.ToolTipRole)
        if self.graph_mail_combo.count() == 0:
            self.graph_mail_combo.addItem("(no saved scan yet)", None)
        self.graph_mail_combo.addItem("📂  Browse for a mail file...", BROWSE)
        self.graph_mail_combo.setCurrentIndex(max(0, self.graph_mail_combo.findData(wanted)))
        self.graph_mail_combo.blockSignals(False)
        self._graph_mail_shown = self.graph_mail_combo.currentData()
        self._fill_graph_ioc_combo(iocs, keep=previous == wanted)

    def _fill_graph_ioc_combo(self, iocs: list[Path] | None = None, keep: bool = True) -> None:
        """IOC files to pick from; the one with the mail file's time stamp is chosen by default."""
        mail = self.graph_mail_combo.currentData()
        if iocs is None:
            iocs = list_saved()[1]
        candidates = list(iocs) + [Path(f) for f in self._graph_extra_iocs if Path(f) not in iocs]
        if mail and mail != CURRENT_SCAN:                     # a browsed file: look in its sibling ioc/ folder
            sibling = Path(mail).parent.parent / "ioc"
            if sibling.is_dir():
                candidates += [p for p in sibling.glob("iocs_*.csv") if p not in candidates]
        previous = self.graph_ioc_combo.currentData() if keep else None
        if previous == BROWSE:
            previous = self._graph_ioc_shown
        match = matching_ioc_file(Path(mail), candidates) if mail and mail != CURRENT_SCAN else None

        self.graph_ioc_combo.blockSignals(True)
        self.graph_ioc_combo.clear()
        self.graph_ioc_combo.addItem("(no IOC file)", "")
        if mail == CURRENT_SCAN:
            self.graph_ioc_combo.addItem("Current scan (not saved)", CURRENT_SCAN)
        for path in candidates:
            self.graph_ioc_combo.addItem(f"{stamp_label(path.stem.removeprefix('iocs_'))}   -   {path.name}", str(path))
            self.graph_ioc_combo.setItemData(self.graph_ioc_combo.count() - 1, str(path), Qt.ItemDataRole.ToolTipRole)
        self.graph_ioc_combo.addItem("📂  Browse for an IOC file...", BROWSE)
        wanted = previous if previous is not None and self.graph_ioc_combo.findData(previous) >= 0 else (
            CURRENT_SCAN if mail == CURRENT_SCAN else (str(match) if match else ""))
        self.graph_ioc_combo.setCurrentIndex(max(0, self.graph_ioc_combo.findData(wanted)))
        self.graph_ioc_combo.blockSignals(False)
        self._graph_ioc_shown = self.graph_ioc_combo.currentData()

    def on_graph_mail_file_changed(self) -> None:
        """Another mail file: pick its IOC file (same time stamp) and redraw.  "Browse..." asks for a file."""
        if self.graph_mail_combo.currentData() == BROWSE:
            self.browse_graph_mail_file()
            return
        self._graph_mail_shown = self.graph_mail_combo.currentData()
        self._fill_graph_ioc_combo(keep=False)
        self.load_graph_data(refill=False)

    def on_graph_ioc_file_changed(self) -> None:
        """Another IOC file: redraw.  "Browse..." asks for a file."""
        if self.graph_ioc_combo.currentData() == BROWSE:
            self.browse_graph_ioc_file()
            return
        self._graph_ioc_shown = self.graph_ioc_combo.currentData()
        self.load_graph_data(refill=False)

    @staticmethod
    def _select_data(combo: QComboBox, data: Any) -> None:
        """Select the entry holding *data* without firing the change handler."""
        combo.blockSignals(True)
        combo.setCurrentIndex(max(0, combo.findData(data)))
        combo.blockSignals(False)

    def _ask_csv(self, title: str, sub: str, pattern: str) -> str:
        """Open-file dialog starting in the data folder; ``""`` when cancelled."""
        start = data_dir() / sub
        path, _ = QFileDialog.getOpenFileName(self, title, str(start if start.is_dir() else data_dir()),
                                              f"{pattern};;CSV files (*.csv)")
        return str(Path(path)) if path else ""

    def browse_graph_mail_file(self) -> None:
        """"Browse..." in the mail list: pick a mail CSV from anywhere (cancel keeps the old choice)."""
        path = self._ask_csv("Choose a mail CSV file", "mail", "Mail files (mails_*.csv)")
        if not path:
            self._select_data(self.graph_mail_combo, self._graph_mail_shown)
            return
        if path not in self._graph_extra_files:
            self._graph_extra_files.append(path)
        self._fill_graph_file_combos()
        self._select_data(self.graph_mail_combo, path)
        self._graph_mail_shown = path
        self._fill_graph_ioc_combo(keep=False)
        self.load_graph_data(refill=False)

    def browse_graph_ioc_file(self) -> None:
        """"Browse..." in the IOC list: pick an IOC CSV from anywhere (cancel keeps the old choice)."""
        path = self._ask_csv("Choose an IOC CSV file", "ioc", "IOC files (iocs_*.csv)")
        if not path:
            self._select_data(self.graph_ioc_combo, self._graph_ioc_shown)
            return
        if path not in self._graph_extra_iocs:
            self._graph_extra_iocs.append(path)
        self._fill_graph_ioc_combo(keep=False)
        self._select_data(self.graph_ioc_combo, path)
        self._graph_ioc_shown = path
        self.load_graph_data(refill=False)

    def _graph_source(self) -> ScanSession | None:
        """The data to draw: the chosen files read back, or the scan on screen."""
        self._graph_read_error = ""
        mail = self.graph_mail_combo.currentData()
        ioc = self.graph_ioc_combo.currentData() or ""
        mail = None if mail == BROWSE else mail
        ioc = "" if ioc == BROWSE else ioc
        if mail == CURRENT_SCAN:
            return self.session
        if not mail:
            return None
        session = self.session
        if session is not None and session.mail_csv == mail and session.ioc_csv == ioc:
            return session                                    # the scan on screen (keeps its lookups)
        try:
            key = (mail, Path(mail).stat().st_mtime, ioc, Path(ioc).stat().st_mtime if ioc else 0.0)
            if self._graph_loaded is None or self._graph_loaded[0] != key:
                self._graph_loaded = (key, load_scan(mail, ioc or None))
            return self._graph_loaded[1]
        except (OSError, ValueError, UnicodeError) as exc:
            self._graph_read_error = f"Could not read {Path(mail).name}: {exc}"
            return None

    def load_graph_data(self, refill: bool = True) -> None:
        """Draw the selected Graph view from the chosen mail / IOC files."""
        mode = self._graph_mode()
        self._apply_graph_view_controls(mode)
        if refill:
            self._fill_graph_file_combos()
        self._graph_session = self._graph_source()
        if mode == "network":
            self._load_network_graph()
            return
        mails = self._graph_session.mails if self._graph_session is not None else []
        if not mails:
            self._flow_summary = None
            self._fill_graph_focus_combo()
            self.graph_stats_label.setText(self._graph_read_error or NO_SCAN_TEXT)
            self._show_graph_html("")
            return
        self._flow_summary = build_flows(mails, mode)
        self._fill_graph_focus_combo()
        self._render_active_graph()

    def _fill_graph_focus_combo(self) -> None:
        """Every sender of the chosen mails, busiest first (keeps the current choice if possible)."""
        summary = self._flow_summary
        previous = self.graph_focus_combo.currentData()
        self.graph_focus_combo.blockSignals(True)
        self.graph_focus_combo.clear()
        if summary is not None:
            for flow in summary.senders:
                self.graph_focus_combo.addItem(
                    f"{flow.key}   ({flow.mail_count} mails → {flow.recipient_count} recipients)", flow.key)
        if self.graph_focus_combo.count() == 0:
            self.graph_focus_combo.addItem("(no sender found)", None)
        index = self.graph_focus_combo.findData(previous) if previous else -1
        self.graph_focus_combo.setCurrentIndex(max(0, index))
        self.graph_focus_combo.blockSignals(False)

    def _load_network_graph(self) -> None:
        """Group the newest mails of the chosen file into campaigns and draw the campaign map."""
        session = self._graph_session
        emails = session.mails[-NETWORK_MAX_EMAILS:] if session is not None else []
        if session is None or not emails:
            self._current_campaigns = []
            self._campaign_views = []
            self._fill_campaign_combo()
            self.graph_stats_label.setText(self._graph_read_error or NO_SCAN_TEXT)
            self._show_graph_html("")
            return
        email_iocs_map = session.iocs_by_mail([int(e["id"]) for e in emails])
        # Campaigns = mails linked by the same sender, sending server, link, attachment or subject
        # A campaign is at least as risky as its riskiest mail (same score as the Dash page)
        mail_scores = {mid: s.score for mid, s in score_emails(self.scorer, session, emails).items()}
        self._current_campaigns = self.clusterer.cluster_emails(emails, email_iocs_map, mail_scores)
        self._campaign_views = build_campaign_views(self._current_campaigns, emails, email_iocs_map)
        self._campaign_evidence = {int(m["id"]): mail_evidence(m, email_iocs_map.get(int(m["id"]), []))
                                   for m in emails}
        self._fill_campaign_combo()
        self._render_active_graph()

    def _fill_campaign_combo(self) -> None:
        """"All campaigns" plus every campaign of two or more mails, biggest first."""
        previous = self.graph_campaign_combo.currentData()
        self.graph_campaign_combo.blockSignals(True)
        self.graph_campaign_combo.clear()
        self.graph_campaign_combo.addItem("All campaigns", "all")
        for view in self._campaign_views:
            if view.size > 1:
                c = view.campaign
                self.graph_campaign_combo.addItem(
                    f"{c.campaign_id}  ·  {view.size} mails  ·  {c.severity}  ·  {view.headline()}", c.campaign_id)
        index = self.graph_campaign_combo.findData(previous) if previous else -1
        self.graph_campaign_combo.setCurrentIndex(max(0, index))
        self.graph_campaign_combo.blockSignals(False)

    def _campaign_view(self, campaign_id: str) -> CampaignView | None:
        return next((v for v in self._campaign_views if v.campaign.campaign_id == campaign_id), None)

    def _render_active_graph(self) -> None:
        """Draw the selected view (mail flow or the campaign map)."""
        if self._graph_mode() != "network":
            self._render_flow_graph()
            return
        views = self._campaign_views
        if not views:
            return
        focus = self.graph_campaign_combo.currentData() or "all"
        groups = [v for v in views if v.size > 1]
        alone = sum(v.size for v in views if v.size == 1)
        total = sum(v.size for v in views)
        view = self._campaign_view(focus) if focus != "all" else None
        if view is not None:
            text = (f"{view.campaign.campaign_id}: {view.size} mails, {view.campaign.severity} risk  |  "
                    f"{view.headline()}  |  left: campaign, middle: what the mails share, right: the mails")
        else:
            text = (f"{len(groups)} campaigns  |  {total - alone} of {total} mails linked  |  "
                    f"{alone} stand alone  |  pick a campaign above to see its mails")
        self.graph_stats_label.setText(text)
        self._show_graph_html(build_campaign_map(views, focus).to_html())

    def _render_flow_graph(self) -> None:
        """The chosen sender (left) → its recipients (right), box label = number of mails."""
        summary = self._flow_summary
        if summary is None:
            return
        focus = self.graph_focus_combo.currentData() or ""
        graph = build_flow_graph(summary, focus)
        what = "sending IP" if summary.mode == "ip" else "From domain"
        mail = self.graph_mail_combo.currentData()
        scope = Path(mail).name if mail and mail != CURRENT_SCAN else "this scan"

        flow = summary.sender(focus) if focus else None
        text = (f"{focus}: {flow.mail_count} mails → {flow.recipient_count} recipients"
                if flow else f"No {what} found")
        text += f"   |   {len(summary.senders)} {what}s in {scope}"
        text += f"   |   {summary.mails_without_sender:,} of {summary.mails_total:,} mails have no {what}"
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
            self.graph_web_view.setHtml(theme_translate(html))

        self.on_graph_node_deselected()

    def on_graph_node_clicked(self, node_id: str) -> None:
        """Fill the details panel for the clicked box."""
        if node_id.startswith((SENDER_PREFIX, RECIPIENT_PREFIX, MORE_PREFIX)):
            self._show_flow_details(node_id)
            return
        if node_id.startswith(("cmap-", )):
            self._show_campaign_details(node_id)

    def _drawer_badge(self, text: str, color: str) -> None:
        badge = self._flow_heading(text)
        badge.setStyleSheet(f"color: {color}; font-size: 11px; font-weight: 800;")
        self.graph_drawer_vbox.addWidget(badge)

    def _drawer_value(self, text: str, mono: bool = False) -> None:
        value = QLabel(text)
        value.setTextFormat(Qt.TextFormat.PlainText)
        value.setWordWrap(True)
        face = " font-family: Consolas, monospace;" if mono else ""
        value.setStyleSheet(f"color: #f1f5f9; font-size: 14px; font-weight: 800;{face}")
        self.graph_drawer_vbox.addWidget(value)

    def _drawer_mail_table(self, mails: list[dict[str, Any]], title: str) -> None:
        self.graph_drawer_vbox.addWidget(self._flow_heading(title))
        self.graph_drawer_vbox.addWidget(self._flow_table(
            ["Subject", "From"],
            [(mail_subject(m) or str(m.get("filename") or "(no subject)"),
              (s if len(s := mail_sender(m)) <= 28 else s[:27] + "…")) for m in mails[:300]],
            max_height=360))

    def _show_campaign_details(self, node_id: str) -> None:
        """Details panel for a campaign, a shared indicator, a mail or the stand-alone box."""
        if not self.graph_drawer.isVisible():
            self.set_graph_drawer_visible(True)
        self._clear_graph_drawer()
        box = self.graph_drawer_vbox

        if node_id == ALONE_ID:
            alone = [v.mails[0] for v in self._campaign_views if v.size == 1]
            self._drawer_badge("STAND-ALONE MAILS", "#94a3b8")
            self._drawer_value(f"{len(alone)} mails share nothing with any other mail")
            self._drawer_mail_table(alone, f"MAILS ({len(alone)})")
        elif node_id.startswith(CAMPAIGN_PREFIX) or node_id.startswith(CMAP_MORE_PREFIX):
            cid = node_id.split(":", 1)[1]
            view = self._campaign_view(cid)
            if view is None:
                return
            c = view.campaign
            self._drawer_badge(f"CAMPAIGN  ·  {c.severity} RISK ({c.risk_score:g})",
                               SEVERITY_COLORS.get(c.severity, "#94a3b8"))
            self._drawer_value(f"{c.campaign_id}: {view.size} mails")
            reason = QLabel(view.headline())
            reason.setTextFormat(Qt.TextFormat.PlainText)
            reason.setWordWrap(True)
            reason.setStyleSheet("color: #cbd5e1; font-size: 12px;")
            box.addWidget(reason)
            if view.shared:
                box.addWidget(self._flow_heading("WHY THESE MAILS BELONG TOGETHER (shared by ≥ 2 mails)"))
                box.addWidget(self._flow_table(
                    ["Shared indicator", "Mails"],
                    [(f"{ev.kind}: {ev.value}", f"{len(ev.mail_ids)} / {view.size}") for ev in view.shared]))
            else:
                box.addWidget(self._flow_heading("Linked only by a look-alike subject"))
            if focus_btn := self._focus_campaign_button(c.campaign_id):
                box.addWidget(focus_btn)
            self._drawer_mail_table(view.mails, f"MAILS ({view.size})")
        elif node_id.startswith(SHARED_PREFIX):
            cid, key = parse_shared_node_id(node_id)
            view = self._campaign_view(cid)
            if view is None:
                return
            kind, _, _value = key.partition("|")
            ev = next((e for e in view.shared if e.key == key), None)
            mails = view.mails_with(key) if ev else view.mails
            value = ev.value if ev else (mail_subject(view.mails[0]) or "(no subject)")
            self._drawer_badge(kind.upper() or "SHARED", KIND_COLORS.get(kind, "#94a3b8"))
            self._drawer_value(value, mono=True)
            box.addWidget(self._flow_heading(f"In {len(mails)} of the {view.size} mails of {cid}"))
            if ev:
                buttons = QHBoxLayout()
                copy_btn = QPushButton("📋 Copy")
                copy_btn.clicked.connect(lambda: QApplication.clipboard().setText(value))
                defang_btn = QPushButton("🛡️ Copy defanged")
                defang_btn.clicked.connect(lambda: QApplication.clipboard().setText(defang(value)))
                buttons.addWidget(copy_btn)
                buttons.addWidget(defang_btn)
                box.addLayout(buttons)
            self._drawer_mail_table(mails, f"MAILS WITH IT ({len(mails)})")
        elif node_id.startswith(MAIL_PREFIX):
            mid = int(node_id[len(MAIL_PREFIX):])
            mail = next((m for v in self._campaign_views for m in v.mails if int(m["id"]) == mid), None)
            if mail is None:
                return
            self._drawer_badge("MAIL", MAIL_COLOR)
            self._drawer_value(mail_subject(mail) or "(no subject)")
            box.addWidget(self._flow_table(["Field", "Value"], [
                ("From", mail_sender(mail)), ("File", str(mail.get("filename") or "")),
                ("Sending IP", str(mail.get("first_hop_ip") or "-"))]))
            ev = getattr(self, "_campaign_evidence", {}).get(mid, {})
            box.addWidget(self._flow_heading("WHAT THIS MAIL CONTAINS"))
            box.addWidget(self._flow_table(["Kind", "Value"], [(k, v) for k, v in ev.values()], max_height=300))
        box.addStretch()

    def _focus_campaign_button(self, campaign_id: str) -> QPushButton | None:
        """"Show only this campaign" (when the map shows all campaigns)."""
        if self.graph_campaign_combo.currentData() == campaign_id:
            return None
        index = self.graph_campaign_combo.findData(campaign_id)
        if index < 0:
            return None
        btn = QPushButton("🔍 Show only this campaign and its mails")
        btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        btn.clicked.connect(lambda: self.graph_campaign_combo.setCurrentIndex(index))
        return btn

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
            lines = findings(self._campaign_views)
            if lines:
                self.graph_drawer_vbox.addWidget(self._flow_heading("WHAT THIS GRAPH TELLS YOU"))
                for line in lines:
                    item = QLabel("•  " + line)
                    item.setTextFormat(Qt.TextFormat.PlainText)
                    item.setWordWrap(True)
                    item.setStyleSheet("color: #e2e8f0; font-size: 12px; line-height: 1.4;")
                    self.graph_drawer_vbox.addWidget(item)
            hint = ("Click a campaign (left) for its mails and the reasons they belong together, "
                    "a shared indicator (middle) for the mails that carry it, or a mail (right) for its details.")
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
        """Re-render the graph when the sender or campaign choice changes."""
        self._render_active_graph()

    # =========================================================================
    # PAGE 2: INTEL PAGE (REAL ENRICHMENT STATUS & MITRE ATT&CK)
    # =========================================================================
    def create_intel_page(self) -> QWidget:
        page = QWidget()
        page.setObjectName("contentContainer")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(28, 22, 28, 22)
        layout.setSpacing(16)

        h = QLabel("IP Intelligence")
        h.setObjectName("headerTitle")
        sub = QLabel("Every IP of a scan: is it real, where is it, and what do the threat-intel services say")
        sub.setObjectName("headerSubtitle")
        layout.addWidget(h)
        layout.addWidget(sub)

        self.intel_tabs = QTabWidget()
        self.intel_tabs.setDocumentMode(True)
        self.intel_tabs.setStyleSheet("""
            QTabBar::tab { background: transparent; color: #94a3b8; padding: 8px 18px;
                           font-weight: 700; border-bottom: 2px solid transparent; }
            QTabBar::tab:selected { color: #00f0ff; border-bottom: 2px solid #00f0ff; }
            QTabWidget::pane { border: none; }
        """)
        layout.addWidget(self.intel_tabs, 1)
        self.intel_tabs.addTab(self._create_ip_tab(), "🌐  IP Analysis")

        providers_tab = QWidget()
        layout = QVBoxLayout(providers_tab)
        layout.setContentsMargins(0, 14, 0, 0)
        layout.setSpacing(14)
        self.intel_tabs.addTab(providers_tab, "Services && API keys")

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
            ("ipinfo",     "IP location (ipwho.is / IPinfo)", "No key needed (IPinfo token optional)"),
            ("shodan",     "Shodan InternetDB", "No key needed"),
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
        keys_hint = QLabel("API keys are entered on the Config page and kept in the Windows Credential Manager. "
                           "Only IP addresses, domains, URLs and hashes are ever sent to these services.")
        keys_hint.setWordWrap(True)
        keys_hint.setStyleSheet("color: #64748b; font-size: 11px;")
        layout.addWidget(keys_hint)
        layout.addStretch()

        mitre_tab = QWidget()
        layout = QVBoxLayout(mitre_tab)
        layout.setContentsMargins(0, 14, 0, 0)
        layout.setSpacing(14)
        self.intel_tabs.addTab(mitre_tab, "MITRE ATT&&CK")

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

    # ------------------------------------------------------------------ IP analysis tab
    def _create_ip_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(0, 14, 0, 0)
        layout.setSpacing(10)
        label_style = "color: #cbd5e1; font-weight: 600; font-size: 12px;"

        self._ip_records: list[IpRecord] = []
        self._ip_lookups: dict[str, dict[str, EnrichmentResult]] = {}
        self._ip_source_session: ScanSession | None = None
        self._ip_seen_session: ScanSession | None = None     # scan the source list was last built for
        self._ip_extra_files: list[str] = []
        self._ip_source_shown: str | None = None
        self._ip_worker: IpLookupWorker | None = None
        self._map_dialog: MapDialog | None = None
        self._map_load = True              # False in tests: no map page is fetched

        # row 1: where the IPs come from + filter + search
        bar = QFrame()
        bar.setObjectName("tableContainer")
        rows = QVBoxLayout(bar)
        rows.setContentsMargins(16, 10, 16, 10)
        rows.setSpacing(8)
        top = QHBoxLayout()
        top.setSpacing(10)
        src_lbl = QLabel("IPs from:")
        src_lbl.setStyleSheet(label_style)
        top.addWidget(src_lbl)
        self.ip_source_combo = QComboBox()
        self.ip_source_combo.setFixedHeight(30)
        self.ip_source_combo.setToolTip("The scan in memory, or a saved IOC file (scan_data/ioc). "
                                        "\"Browse...\" at the end opens any IOC file.")
        self.ip_source_combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.ip_source_combo.setMinimumContentsLength(18)
        self.ip_source_combo.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.ip_source_combo.view().setMinimumWidth(440)
        self.ip_source_combo.currentIndexChanged.connect(self.on_ip_source_changed)
        top.addWidget(self.ip_source_combo, 3)
        show_lbl = QLabel("Show:")
        show_lbl.setStyleSheet(label_style)
        top.addWidget(show_lbl)
        self.ip_filter_combo = QComboBox()
        self.ip_filter_combo.setFixedHeight(30)
        for text, key in IP_FILTERS:
            self.ip_filter_combo.addItem(text, key)
        self.ip_filter_combo.currentIndexChanged.connect(self._render_ip_table)
        top.addWidget(self.ip_filter_combo, 2)
        self.ip_search = QLineEdit()
        self.ip_search.setFixedHeight(30)
        self.ip_search.setPlaceholderText("Search IP, country, network...")
        self.ip_search.textChanged.connect(self._render_ip_table)
        top.addWidget(self.ip_search, 2)
        rows.addLayout(top)

        # row 2: which services to ask + buttons
        tools = QHBoxLayout()
        tools.setSpacing(12)
        ask_lbl = QLabel("Look up with:")
        ask_lbl.setStyleSheet(label_style)
        tools.addWidget(ask_lbl)
        self.ip_provider_boxes: dict[str, QCheckBox] = {}
        for slug, text, _needs_key in IP_PROVIDERS:
            box = QCheckBox(text)
            box.setStyleSheet("color: #e2e8f0; font-size: 11px;")
            self.ip_provider_boxes[slug] = box
            tools.addWidget(box)
        tools.addStretch()
        rows.addLayout(tools)

        actions = QHBoxLayout()
        actions.setSpacing(10)
        self.ip_analyse_all_btn = QPushButton("🔎 Analyse all real IPs")
        self.ip_analyse_all_btn.clicked.connect(lambda: self.analyse_ips(selected_only=False))
        self.ip_analyse_sel_btn = QPushButton("Analyse selected")
        self.ip_analyse_sel_btn.clicked.connect(lambda: self.analyse_ips(selected_only=True))
        self.ip_refresh_btn = QPushButton("🌐 Ask online again")
        self.ip_refresh_btn.setToolTip("Looks the selected IPs up at the services again and replaces the saved "
                                       "results. This uses your API quota.")
        self.ip_refresh_btn.clicked.connect(lambda: self.analyse_ips(selected_only=True, refresh=True))
        tip = "Saved results are used first; only what is not saved yet is looked up online."
        self.ip_analyse_all_btn.setToolTip(tip)
        self.ip_analyse_sel_btn.setToolTip(tip)
        self.ip_stop_btn = QPushButton("■ Stop")
        self.ip_stop_btn.setEnabled(False)
        self.ip_stop_btn.clicked.connect(self.stop_ip_lookups)
        for btn in (self.ip_analyse_all_btn, self.ip_analyse_sel_btn, self.ip_refresh_btn, self.ip_stop_btn):
            btn.setFixedHeight(32)
            btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
            actions.addWidget(btn)
        self.ip_analyse_all_btn.setStyleSheet("""
            QPushButton { background-color: rgba(0, 240, 255, 0.12); color: #00f0ff; border: 1px solid #00f0ff;
                          border-radius: 6px; font-size: 12px; font-weight: 700; padding: 4px 14px; }
            QPushButton:hover { background-color: #00f0ff; color: #0d1117; }
            QPushButton:disabled { color: #475569; border-color: #334155; background: transparent; }
        """)
        self.ip_progress_label = QLabel("")
        self.ip_progress_label.setStyleSheet("color: #94a3b8; font-size: 11px;")
        actions.addWidget(self.ip_progress_label, 1)
        rows.addLayout(actions)
        layout.addWidget(bar)

        self.ip_summary_label = QLabel(NO_SCAN_TEXT)
        self.ip_summary_label.setStyleSheet("color: #94a3b8; font-size: 12px; font-weight: 600;")
        layout.addWidget(self.ip_summary_label)

        # table (left) + details (right)
        split = QSplitter(Qt.Orientation.Horizontal)
        self.ip_table = QTableWidget()
        self.ip_table.setObjectName("iocTable")
        headers = ["IP address", "Real?", "Found in", "Mails", "Location", "Network / ISP",
                   "Abuse", "VirusTotal", "Shodan", "Verdict"]
        self.ip_table.setColumnCount(len(headers))
        self.ip_table.setHorizontalHeaderLabels(headers)
        self.ip_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.ip_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.ip_table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.ip_table.setShowGrid(False)
        self.ip_table.setSortingEnabled(True)
        self.ip_table.verticalHeader().setVisible(False)
        self.ip_table.setWordWrap(False)
        hdr = self.ip_table.horizontalHeader()
        hdr.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        hdr.setStretchLastSection(True)
        for col, width in enumerate((140, 150, 170, 64, 170, 180, 120, 116, 150, 90)):
            self.ip_table.setColumnWidth(col, width)
        self.ip_table.itemSelectionChanged.connect(self.on_ip_selected)
        self.ip_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.ip_table.customContextMenuRequested.connect(self.show_ip_menu)
        split.addWidget(self.ip_table)

        panel = QFrame()
        panel.setObjectName("rightSidebar")
        panel.setMinimumWidth(330)
        panel.setMaximumWidth(440)
        pl = QVBoxLayout(panel)
        pl.setContentsMargins(16, 14, 16, 14)
        title = QLabel("IP DETAILS")
        title.setObjectName("rightSidebarTitle")
        pl.addWidget(title)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setStyleSheet("background: transparent;")
        content = QWidget()
        self.ip_detail_box = QVBoxLayout(content)
        self.ip_detail_box.setContentsMargins(0, 0, 0, 0)
        self.ip_detail_box.setSpacing(10)
        scroll.setWidget(content)
        pl.addWidget(scroll)
        split.addWidget(panel)
        split.setStretchFactor(0, 1)
        split.setStretchFactor(1, 0)
        split.setCollapsible(0, False)
        split.setSizes([1100, 380])
        layout.addWidget(split, 1)
        self._show_ip_details(None)
        return tab

    def _refresh_ip_provider_boxes(self) -> None:
        """Services that need a key can only be ticked once the key is set (Config page)."""
        for slug, _text, needs_key in IP_PROVIDERS:
            box = self.ip_provider_boxes[slug]
            has_key = (not needs_key) or bool(get_api_key(slug))
            box.setEnabled(has_key)
            if not has_key:
                box.setChecked(False)
                box.setToolTip("Add the API key on the Config page first")
            else:
                box.setToolTip("")
                if not box.property("touched"):
                    box.setChecked(True)
                    box.setProperty("touched", True)

    def _fill_ip_source_combo(self) -> None:
        """The scan in memory, every saved IOC file (newest first) and "Browse..."."""
        previous = self.ip_source_combo.currentData()
        if previous == BROWSE:
            previous = self._ip_source_shown
        files = [str(p) for p in list_saved()[1]]
        files += [f for f in self._ip_extra_files if f not in files]
        self.ip_source_combo.blockSignals(True)
        self.ip_source_combo.clear()
        if self.session is not None:
            self.ip_source_combo.addItem("Current scan", CURRENT_SCAN)
        for f in files:
            path = Path(f)
            self.ip_source_combo.addItem(f"{stamp_label(path.stem.removeprefix('iocs_'))}   -   {path.name}", f)
            self.ip_source_combo.setItemData(self.ip_source_combo.count() - 1, f, Qt.ItemDataRole.ToolTipRole)
        if self.ip_source_combo.count() == 0:
            self.ip_source_combo.addItem("(no scan and no saved IOC file)", None)
        self.ip_source_combo.addItem("📂  Browse for an IOC file...", BROWSE)
        default = CURRENT_SCAN if self.session is not None else (files[0] if files else None)
        if self.session is not self._ip_seen_session:
            previous = None                                  # a new scan (or none any more): show it
            self._ip_seen_session = self.session
        index = self.ip_source_combo.findData(previous) if previous else -1
        if index < 0:
            index = self.ip_source_combo.findData(default) if default else 0
        self.ip_source_combo.setCurrentIndex(max(0, index))
        self.ip_source_combo.blockSignals(False)
        self._ip_source_shown = self.ip_source_combo.currentData()

    def on_ip_source_changed(self) -> None:
        if self.ip_source_combo.currentData() == BROWSE:
            path = self._ask_csv("Choose an IOC CSV file", "ioc", "IOC files (iocs_*.csv)")
            if not path:
                self._select_data(self.ip_source_combo, self._ip_source_shown)
                return
            if path not in self._ip_extra_files:
                self._ip_extra_files.append(path)
            self._fill_ip_source_combo()
            self._select_data(self.ip_source_combo, path)
        self._ip_source_shown = self.ip_source_combo.currentData()
        self.load_ip_data(refill=False)

    def load_ip_data(self, refill: bool = True) -> None:
        """Collect the IPs of the chosen source and redraw the table."""
        if refill:
            self._fill_ip_source_combo()
        source = self.ip_source_combo.currentData()
        self._ip_source_session = None
        error = ""
        if source == CURRENT_SCAN and self.session is not None:
            self._ip_source_session = self.session
            self._ip_records = ips_from_session(self.session)
            for rec in self._ip_records:                     # lookups already made on the Dash page
                if rec.ioc_id is None:
                    continue
                for row in self.session.enrichments_for(rec.ioc_id):
                    self._ip_lookups.setdefault(rec.ip, {}).setdefault(
                        row["provider"], result_from_row(row, rec.ioc_type, rec.ip))
        elif source and source != BROWSE:
            try:
                self._ip_records = ips_from_ioc_file(source)
            except (OSError, ValueError) as exc:
                self._ip_records = []
                error = f"Could not read {Path(source).name}: {exc}"
        else:
            self._ip_records = []
        store = lookup_store()
        for rec in self._ip_records:                         # lookups of earlier days, from the CSV file
            if rec.kind.real:
                for name, result in store.all_for(rec.ip).items():
                    known = self._ip_lookups.setdefault(rec.ip, {})
                    if name not in known or not known[name].success or known[name].looked_up_at < result.looked_up_at:
                        known[name] = result
        self._render_ip_table()
        if error:
            self.ip_summary_label.setText(error)

    def _ip_matches(self, rec: IpRecord, info: IpSummary, mode: str, needle: str) -> bool:
        if mode == "anon" and (not rec.kind.real or realness(rec.kind, info)[1] != "warn"):
            return False
        if mode == "real" and not rec.kind.real:
            return False
        if mode == "fake" and rec.kind.real:
            return False
        if mode == "flagged" and info.verdict not in ("malicious", "suspicious"):
            return False
        if mode == "new" and (rec.ip in self._ip_lookups or not rec.kind.real):
            return False
        if needle:
            hay = " ".join([rec.ip, rec.kind.label, info.location, info.network, " ".join(info.flags)]).lower()
            return needle in hay
        return True

    def _render_ip_table(self) -> None:
        records = self._ip_records
        mode = self.ip_filter_combo.currentData() or "all"
        needle = self.ip_search.text().strip().lower()
        summaries = {r.ip: summarize(self._ip_lookups.get(r.ip, {})) for r in records}
        shown = [r for r in records if self._ip_matches(r, summaries[r.ip], mode, needle)]

        selected = {self.ip_table.item(i.row(), 0).text() for i in self.ip_table.selectionModel().selectedRows()
                    if self.ip_table.item(i.row(), 0)} if self.ip_table.rowCount() else set()
        self.ip_table.setSortingEnabled(False)
        self.ip_table.blockSignals(True)
        self.ip_table.setRowCount(len(shown))
        mono = QFont("Consolas", 10)
        for row, rec in enumerate(shown):
            info = summaries[rec.ip]
            real = rec.kind
            real_text, real_level, real_note = realness(real, info)
            verdict = "not real" if not real.real else info.verdict
            if rec.ip not in self._ip_lookups and real.real:
                verdict = "not checked"
            cells = [rec.ip, real_text, rec.found_text, str(rec.mail_count),
                     info.location, info.network, info.abuse, info.virustotal, info.shodan, verdict]
            for col, text in enumerate(cells):
                item = QTableWidgetItem(text)
                item.setToolTip(text if col != 1 else real_note)
                if col == 0:
                    item.setFont(mono)
                    item.setForeground(theme_color("#f1f5f9" if real.real else "#64748b"))
                elif col == 1:
                    item.setForeground(theme_color("#10b981" if real_level == "ok" else "#f59e0b"))
                elif col == 3:
                    item.setData(Qt.ItemDataRole.DisplayRole, rec.mail_count)
                elif col == 9:
                    item.setForeground(theme_color(IP_VERDICT_COLORS.get(info.verdict, "#64748b")
                                              if real.real and rec.ip in self._ip_lookups else "#64748b"))
                    item.setFont(QFont("Segoe UI", 9, QFont.Weight.Bold))
                self.ip_table.setItem(row, col, item)
            if rec.ip in selected:
                self.ip_table.selectRow(row)
        self.ip_table.blockSignals(False)
        self.ip_table.setSortingEnabled(True)

        real_count = sum(1 for r in records if r.kind.real)
        checked = sum(1 for r in records if r.ip in self._ip_lookups)
        flagged = sum(1 for r in records if summaries[r.ip].verdict in ("malicious", "suspicious"))
        countries = {summaries[r.ip].location.rsplit(", ", 1)[-1] for r in records if summaries[r.ip].location}
        if records:
            self.ip_summary_label.setText(
                f"{len(records)} IPs  |  {real_count} real (public)  |  {len(records) - real_count} not real "
                f"(private / reserved)  |  {checked} looked up  |  {len(countries)} countries  |  "
                f"{flagged} flagged  |  showing {len(shown)}")
        else:
            self.ip_summary_label.setText(NO_SCAN_TEXT if self.ip_source_combo.currentData() in (None, CURRENT_SCAN)
                                          else "This IOC file has no IP addresses.")
        self.ip_analyse_all_btn.setEnabled(real_count > 0 and self._ip_worker is None)
        self.ip_analyse_sel_btn.setEnabled(bool(records) and self._ip_worker is None)
        self.ip_refresh_btn.setEnabled(bool(records) and self._ip_worker is None)

    def _selected_ips(self) -> list[str]:
        return [self.ip_table.item(i.row(), 0).text() for i in self.ip_table.selectionModel().selectedRows()
                if self.ip_table.item(i.row(), 0)]

    def analyse_ips(self, selected_only: bool = False, refresh: bool = False) -> None:
        """Look the (selected or all) real IPs up at the ticked services, in the background.

        Saved results are used first; ``refresh`` asks the services again.
        """
        if self._ip_worker is not None:
            return
        providers = [slug for slug, box in self.ip_provider_boxes.items() if box.isChecked() and box.isEnabled()]
        if not providers:
            QMessageBox.information(self, "IP Analysis", "Tick at least one service under \"Look up with\".")
            return
        wanted = set(self._selected_ips()) if selected_only else None
        targets = [(r.ip, r.ioc_type) for r in self._ip_records
                   if r.kind.real and (wanted is None or r.ip in wanted)]
        skipped = len(wanted) - len(targets) if wanted is not None else 0
        if not targets:
            QMessageBox.information(self, "IP Analysis", "Select at least one real (public) IP. Private and "
                                    "reserved IPs are never sent to an online service.")
            return
        worker = IpLookupWorker(targets, providers, parent=self, refresh=refresh)
        worker.looked_up.connect(self.on_ip_looked_up)
        worker.progress.connect(lambda done, total, ip: self.ip_progress_label.setText(
            f"Looking up {done + 1} of {total}: {ip}" if ip else f"Done: {total} IPs looked up"))
        worker.finished_all.connect(self.on_ip_lookups_finished)
        self._ip_worker = worker
        self.ip_stop_btn.setEnabled(True)
        self.ip_analyse_all_btn.setEnabled(False)
        self.ip_analyse_sel_btn.setEnabled(False)
        self.ip_refresh_btn.setEnabled(False)
        if skipped:
            self.statusBar().showMessage(f"{skipped} private / reserved IP(s) skipped: never sent online", 6000)
        worker.start()

    def stop_ip_lookups(self) -> None:
        if self._ip_worker is not None:
            self._ip_worker.cancel()
            self.ip_progress_label.setText("Stopping after the current IP...")

    def on_ip_looked_up(self, ip: str, results: dict[str, EnrichmentResult]) -> None:
        known = self._ip_lookups.setdefault(ip, {})
        for name, result in results.items():             # a failed try never replaces an earlier answer
            if result.success or name not in known or not known[name].success:
                known[name] = result
        session = self._ip_source_session
        rec = next((r for r in self._ip_records if r.ip == ip), None)
        if session is not None and rec is not None and rec.ioc_id is not None:
            for result in results.values():              # the Dash page scores use them too
                if result.success:
                    session.add_enrichment(rec.ioc_id, **lookup_fields(result))
            self._load_score_cache = None
            self._mail_risk_cache = None
        self._render_ip_table()
        if ip in self._selected_ips():
            self._show_ip_details(ip)

    def on_ip_lookups_finished(self, cancelled: bool) -> None:
        worker, self._ip_worker = self._ip_worker, None
        self.ip_stop_btn.setEnabled(False)
        text = "Stopped." if cancelled else "Done."
        if worker is not None:
            text += f" {worker.from_file} answers from the saved file, {worker.online} online"
            text += f", {worker.failed} failed." if worker.failed else "."
            if worker.problem:
                text += f" {worker.problem}"
        self.ip_progress_label.setText(text)
        self._render_ip_table()

    def on_ip_selected(self) -> None:
        ips = self._selected_ips()
        self._show_ip_details(ips[0] if ips else None)

    def show_ip_menu(self, pos) -> None:
        """Right-click on the IP table: map, copy, look up."""
        row = self.ip_table.rowAt(pos.y())
        if row < 0 or self.ip_table.item(row, 0) is None:
            return
        ip = self.ip_table.item(row, 0).text()
        if ip not in self._selected_ips():
            self.ip_table.clearSelection()
            self.ip_table.selectRow(row)
        self.ip_menu(ip).exec(self.ip_table.viewport().mapToGlobal(pos))

    def ip_menu(self, ip: str) -> QMenu:
        """The right-click menu of one IP (map, copy, look up)."""
        menu = QMenu(self)
        on_map = menu.addAction("🗺️  Show location on map")
        on_map.triggered.connect(lambda: self.show_ip_on_map(ip))
        if coordinates(self._ip_lookups.get(ip, {})) is None:
            on_map.setEnabled(False)
            on_map.setText("🗺️  Show location on map  (look the IP up first)")
        menu.addSeparator()
        menu.addAction("📋  Copy IP").triggered.connect(lambda: QApplication.clipboard().setText(ip))
        menu.addAction("🛡️  Copy defanged").triggered.connect(lambda: QApplication.clipboard().setText(defang(ip)))
        again = menu.addAction("🌐  Ask online again (uses API quota)")
        again.triggered.connect(lambda: self.analyse_ips(selected_only=True, refresh=True))
        again.setEnabled(self._ip_worker is None)
        look = menu.addAction("🔍  Look up selected IPs")
        look.triggered.connect(lambda: self.analyse_ips(selected_only=True))
        look.setEnabled(self._ip_worker is None)
        self.add_list_actions(menu, "ipv6" if ":" in ip else "ipv4", ip)
        return menu

    def show_ip_on_map(self, ip: str) -> MapDialog | None:
        """Open the map window for one looked-up IP."""
        results = self._ip_lookups.get(ip, {})
        point = coordinates(results)
        if point is None:
            self.statusBar().showMessage(f"No location for {ip} yet: tick Location and analyse the IP first.", 6000)
            return None
        if self._map_dialog is not None:
            self._map_dialog.close()
        self._map_dialog = MapDialog(ip, point[0], point[1], summarize(results).location, parent=self,
                                     load=self._map_load)
        self._map_dialog.show()
        return self._map_dialog

    def _show_ip_details(self, ip: str | None) -> None:
        box = self.ip_detail_box
        while box.count():
            item = box.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
            elif item.layout():
                lay = item.layout()
                while lay.count():
                    w = lay.takeAt(0).widget()
                    if w:
                        w.deleteLater()
        rec = next((r for r in self._ip_records if r.ip == ip), None) if ip else None
        if rec is None:
            hint = QLabel("Select an IP to see whether it is real, where it is, what each service says about it "
                          "and which mails contain it.\n\nTick the services under \"Look up with\" and press "
                          "\"Analyse all real IPs\". Only public IPs are sent; private and reserved IPs never "
                          "leave this computer.")
            hint.setWordWrap(True)
            hint.setStyleSheet("color: #64748b; font-size: 13px;")
            box.addWidget(hint)
            box.addStretch()
            return

        def text(value: str, style: str) -> None:
            lbl = QLabel(value)
            lbl.setTextFormat(Qt.TextFormat.PlainText)
            lbl.setWordWrap(True)
            lbl.setStyleSheet(style)
            box.addWidget(lbl)

        results = self._ip_lookups.get(rec.ip, {})
        info = summarize(results)
        kind = rec.kind
        text(rec.ip, "color: #f1f5f9; font-size: 17px; font-weight: 800; font-family: Consolas, monospace;")
        real_text, real_level, real_note = realness(kind, info)
        text(("✓ REAL INTERNET ADDRESS" if kind.real else f"✕ NOT A REAL INTERNET ADDRESS ({kind.label})")
             + ("" if real_level == "ok" or not kind.real else f"  -  {real_text.lstrip('⚠ ').upper()}"),
             f"color: {'#10b981' if real_level == 'ok' else '#f59e0b'}; font-size: 11px; font-weight: 800;")
        text(real_note, "color: #94a3b8; font-size: 12px;")
        if kind.real and results:
            text(f"Verdict: {info.verdict.upper()}",
                 f"color: {IP_VERDICT_COLORS.get(info.verdict, '#94a3b8')}; font-size: 13px; font-weight: 800;")

        facts = [("Found in", rec.found_text), ("Mails", str(rec.mail_count))]
        if info.location:
            facts.append(("Location", info.location))
        ipinfo = results.get("ipinfo")
        if ipinfo is not None and ipinfo.success:
            raw = ipinfo.raw
            for key, label in (("loc", "Coordinates"), ("hostname", "Host name"), ("timezone", "Time zone")):
                if raw.get(key):
                    facts.append((label, str(raw[key])))
        if info.network:
            facts.append(("Network / ISP", info.network))
        if info.abuse:
            facts.append(("AbuseIPDB", info.abuse))
        if info.virustotal:
            facts.append(("VirusTotal", info.virustotal))
        if info.shodan:
            facts.append(("Shodan", info.shodan))
        if info.flags:
            facts.append(("Tags", ", ".join(info.flags)))
        facts_table = self._flow_table(["", ""], facts, max_height=6 + 28 * len(facts))
        facts_table.horizontalHeader().setVisible(False)
        facts_table.setMinimumHeight(6 + 28 * len(facts))
        box.addWidget(facts_table)
        dates = [f"{name} {r.looked_up_at[:10]}" for name, r in results.items() if r.success and r.looked_up_at]
        if dates:
            text("Looked up: " + ", ".join(dates) + ". Saved in ip_lookups.csv; \"Ask online again\" renews it.",
                 "color: #64748b; font-size: 11px;")
        for err in info.errors:
            text("⚠ " + err, "color: #f59e0b; font-size: 11px;")

        buttons = QHBoxLayout()
        copy_btn = QPushButton("📋 Copy")
        copy_btn.clicked.connect(lambda: QApplication.clipboard().setText(rec.ip))
        defang_btn = QPushButton("🛡️ Copy defanged")
        defang_btn.clicked.connect(lambda: QApplication.clipboard().setText(defang(rec.ip)))
        buttons.addWidget(copy_btn)
        buttons.addWidget(defang_btn)
        box.addLayout(buttons)
        if coordinates(results) is not None:
            map_btn = QPushButton("🗺️ Show location on map")
            map_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
            map_btn.setToolTip("Open a map with a pin at this IP's location (only the coordinates are sent)")
            map_btn.clicked.connect(lambda: self.show_ip_on_map(rec.ip))
            box.addWidget(map_btn)

        if kind.real:
            box.addWidget(self._flow_heading("OPEN IN YOUR BROWSER (only the IP is sent)"))
            for i in range(0, len(LOOKUP_SITES), 3):
                line = QHBoxLayout()
                for name, url in LOOKUP_SITES[i:i + 3]:
                    btn = QPushButton(name)
                    btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
                    btn.clicked.connect(lambda _c=False, u=url: QDesktopServices.openUrl(QUrl(u.format(ip=rec.ip))))
                    line.addWidget(btn)
                box.addLayout(line)

        session = self._ip_source_session
        if session is not None and rec.mail_ids:
            mails = [m for m in (session.mail(i) for i in sorted(rec.mail_ids)) if m]
            self._drawer_mail_table_into(box, mails, f"MAILS WITH THIS IP ({len(mails)})")
        elif rec.mail_files:
            box.addWidget(self._flow_heading(f"MAIL FILES ({len(rec.mail_files)})"))
            box.addWidget(self._flow_table(["File", ""], [(f, "") for f in sorted(rec.mail_files)]))
        box.addStretch()

    def _drawer_mail_table_into(self, box: QVBoxLayout, mails: list[dict[str, Any]], title: str) -> None:
        box.addWidget(self._flow_heading(title))
        box.addWidget(self._flow_table(
            ["Subject", "From"],
            [(mail_subject(m) or str(m.get("filename") or "(no subject)"),
              (s if len(s := mail_sender(m)) <= 28 else s[:27] + "…")) for m in mails[:300]],
            max_height=300))

    def load_intel_data(self) -> None:
        """Refresh API status, this scan's lookups, and observed ATT&CK techniques."""
        session = self.session
        stats = session.enrichment_stats() if session is not None else {}

        for slug, (status_lbl, cache_lbl) in self.feed_status_widgets.items():
            p_stats = stats.get(slug, {})
            cached_cnt = p_stats.get("total", 0)
            mal_cnt = p_stats.get("malicious", 0)

            key = get_api_key(slug)
            if slug in ("rdap", "shodan") or (slug == "ipinfo" and not key):
                status_lbl.setText("● Active (Public Feed)")
                status_lbl.setStyleSheet("font-size: 11px; font-weight: 600; color: #10b981;")
            elif key:
                status_lbl.setText("● Configured (Key in OS Keyring)")
                status_lbl.setStyleSheet("font-size: 11px; font-weight: 600; color: #10b981;")
            else:
                status_lbl.setText("○ Not Configured (API Key Missing)")
                status_lbl.setStyleSheet("font-size: 11px; font-weight: 600; color: #f59e0b;")

            cache_lbl.setText(f"{cached_cnt:,} lookups in this scan ({mal_cnt:,} flagged malicious)")

        # ATT&CK evidence in the scanned mails
        all_techs = self.mitre_mapper.all_techniques()
        self.mitre_table.setRowCount(len(all_techs))

        mails = session.mails if session is not None else []
        email_with_urls = sum(1 for m in mails if m.get("url_count"))
        email_with_att = sum(1 for m in mails if m.get("attach_count"))

        for row_idx, tech in enumerate(all_techs):
            tid_item = QTableWidgetItem(tech.technique_id)
            tid_item.setFont(QFont("Consolas", 10, QFont.Weight.Bold))
            tid_item.setForeground(theme_color("#00f0ff"))
            self.mitre_table.setItem(row_idx, 0, tid_item)

            name_item = QTableWidgetItem(tech.name)
            name_item.setFont(QFont("Segoe UI", 9, QFont.Weight.Bold))
            self.mitre_table.setItem(row_idx, 1, name_item)

            tactic_item = QTableWidgetItem(tech.tactic)
            tactic_item.setFont(QFont("Segoe UI", 9))
            tactic_item.setForeground(theme_color("#a78bfa"))
            self.mitre_table.setItem(row_idx, 2, tactic_item)

            tag_item = QTableWidgetItem(tech.behaviour_tag)
            tag_item.setFont(QFont("Consolas", 9))
            tag_item.setForeground(theme_color("#94a3b8"))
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
            st_item.setForeground(theme_color("#10b981" if is_observed else "#64748b"))
            self.mitre_table.setItem(row_idx, 4, st_item)

            self.mitre_table.setRowHeight(row_idx, 34)

        self._refresh_ip_provider_boxes()
        self.load_ip_data()

    def handle_test_feed_connectivity(self, provider_slug: str) -> None:
        """Run connectivity check against the provider API."""
        self.statusBar().showMessage(f"Testing {provider_slug} connectivity...", 4000)
        key = get_api_key(provider_slug) if provider_slug not in ("rdap", "shodan") else None
        ok, msg = test_service(provider_slug, key)

        icon = "✓" if ok else "✕"
        QMessageBox.information(
            self, f"{provider_slug.upper()} Connectivity", f"{icon} {provider_slug.upper()}: {msg}"
        )
        self.load_intel_data()

    # =========================================================================
    # PAGE 3: CONFIG PAGE (app/config_page.py)
    # =========================================================================
    def create_config_page(self) -> ConfigPage:
        page = ConfigPage(self)
        page.keys_changed.connect(self.load_intel_data)
        page.rules_changed.connect(self.on_rules_changed)
        page.detection_panel.scan_indicators = self.scan_indicators
        page.theme_changed.connect(self.on_theme_changed)
        return page

    def load_config_data(self) -> None:
        self.config_page.refresh()

    def on_rules_changed(self) -> None:
        """The scoring rules or the whitelist were saved: score the scan again, on every page."""
        self.scorer = RiskScorer()
        self.clusterer.scorer = self.scorer
        self._load_score_cache = None
        self._mail_risk_cache = None
        self._show_risk_limits()
        self.load_dash_data()
        self._show_mail_placeholder()                 # an open mail still shows its old score
        if self._current_campaigns:
            self.load_graph_data()
        self.statusBar().showMessage("✓ Rules saved; scores worked out again.", 4000)

    def on_theme_changed(self, _name: str) -> None:
        """Redraw what is drawn with colours of its own (tables, graph, header report)."""
        self.select_nav_button(self.stacked_widget.currentIndex())
        self.load_dash_data()
        self.load_intel_data()
        self.header_page.redraw()

    # =========================================================================
    # GLOBAL REFRESH & PROGRESS HELPERS
    # =========================================================================
    def refresh_all_data(self) -> None:
        """Redraw every page from the scan in memory (after a scan or Clean All)."""
        self.load_dash_data()
        self.load_intel_data()
        if hasattr(self, "stacked_widget") and self.stacked_widget.currentIndex() == PAGE_GRAPH:
            self.load_graph_data()
        if hasattr(self, "stacked_widget") and self.stacked_widget.currentIndex() == PAGE_HEADERS:
            self.header_page.refresh()

    def format_scan_problems(self) -> str:
        """Plain-text report of the files the last scan could not read."""
        lines = [f"{p.get('kind', '?'):<10} {p.get('name', '')}  -  {p.get('reason', '')}"
                 for p in self.last_scan_problems]
        hidden = self.last_scan_problems_total - len(self.last_scan_problems)
        if hidden > 0:
            lines.append(f"... and {hidden} more")
        return "\n".join(lines)

    def show_scan_issues(self) -> None:
        """Show which files of the last scan were skipped or failed, and why."""
        dialog = QDialog(self)
        dialog.setWindowTitle("Files not read")
        dialog.resize(760, 420)
        layout = QVBoxLayout(dialog)
        layout.addWidget(QLabel(
            f"{self.last_scan_problems_total} file(s) were not read. "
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
            new = result.get("emails_new", 0)
            duplicate = result.get("emails_duplicate", 0)
            skipped = result.get("files_skipped", 0)
            failed = result.get("files_failed", 0)
            cancelled = result.get("cancelled", False)
            status = "Cancelled" if cancelled else "Complete"
            message = f"Scan {status}: {new} emails read"
            if duplicate:
                message += f" ({duplicate} duplicate files skipped)"
            message += "."
            if skipped or failed:
                message += f" {skipped} files skipped, {failed} failed - see 'Files not read'."
            self.statusBar().showMessage(message, 12000)
            self.last_scan_problems = list(result.get("problems", []))
            self.last_scan_problems_total = int(result.get("problems_total", len(self.last_scan_problems)))
            self.scan_issues_btn.setVisible(bool(self.last_scan_problems_total))
            self.scan_issues_btn.setText(f"⚠ {self.last_scan_problems_total} files not read")
