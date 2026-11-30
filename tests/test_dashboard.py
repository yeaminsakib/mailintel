"""
tests/test_dashboard.py
Unit and integration tests for app/dashboard.py.

The window shows one scan held in memory (``show_scan``); nothing is stored.
Runs in headless / offscreen Qt mode.
"""
from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest

os.environ["QT_QPA_PLATFORM"] = "offscreen"
os.environ["QTWEBENGINE_CHROMIUM_FLAGS"] = "--disable-gpu --no-sandbox"

from PyQt6.QtWidgets import QApplication, QLabel

from app.dashboard import (
    PAGE_CONFIG,
    PAGE_GRAPH,
    PAGE_INTEL,
    DashboardWindow,
    RiskBadge,
    severity_from_score,
)
from core.correlation.campaign_map import ALONE_ID
from core.scan import ScanSession, scan_folder

_FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="session")
def qapp() -> QApplication:
    """Ensure QApplication instance exists for PyQt6 tests."""
    app = QApplication.instance()
    if app is None:
        # argv must not be empty: Qt WebEngine (Chromium) needs a program name
        app = QApplication(["mailintel-tests"])
    return app


@pytest.fixture
def session(tmp_path: Path) -> ScanSession:
    """One scanned fixture mail (1 URL, 2 domains, 1 address) plus a VirusTotal lookup."""
    folder = tmp_path / "mail"
    folder.mkdir()
    shutil.copy(_FIXTURES / "01_phishing_link.eml", folder)
    scanned = scan_folder(folder)
    domain = next(i for i in scanned.iocs.values() if i["value"] == "malicious-credential-harvest.com")
    scanned.add_enrichment(
        domain["id"], "virustotal",
        {"data": {"attributes": {"last_analysis_stats": {"malicious": 14, "suspicious": 2,
                                                         "harmless": 50, "undetected": 2}}}},
        verdict="malicious", score=75.0,
    )
    return scanned


@pytest.fixture
def window(qapp, session: ScanSession) -> DashboardWindow:
    w = DashboardWindow()
    w.show_scan(session)
    return w


def _row_of(window: DashboardWindow, value: str) -> int:
    return next(r for r in range(window.ioc_table.rowCount()) if window.ioc_table.item(r, 0).text() == value)


def test_severity_from_score():
    assert severity_from_score(90.0) == "CRITICAL"
    assert severity_from_score(75.0) == "CRITICAL"
    assert severity_from_score(60.0) == "HIGH"
    assert severity_from_score(50.0) == "HIGH"
    assert severity_from_score(35.0) == "MEDIUM"
    assert severity_from_score(25.0) == "MEDIUM"
    assert severity_from_score(15.0) == "LOW"
    assert severity_from_score(0.0) == "LOW"


def test_dashboard_starts_empty(qapp):
    window = DashboardWindow()
    assert window.session is None
    assert window.ioc_table.rowCount() == 0
    assert window.kpi_cards["unique_iocs"].text() == "0"
    assert not window.clean_all_btn.isEnabled()


def test_navigation_has_only_the_remaining_pages(qapp):
    window = DashboardWindow()
    assert [b.text().split("\n")[1] for b in window.nav_buttons] == ["Dash", "Headers", "Graph", "Intel", "Config"]
    assert window.stacked_widget.count() == 5
    for name in ("cases_table", "mails_page", "scans_table", "add_to_case_btn", "get_db"):
        assert not hasattr(window, name), name


def test_dashboard_shows_the_scan(window, session):
    # "All Types" hides URLs; the KPI still counts every IOC
    assert window.ioc_table.rowCount() == 3
    assert window.kpi_cards["unique_iocs"].text() == "4"
    assert window.kpi_cards["total_emails"].text() == "1"
    assert "1 mail(s) from mail" in window.load_info_label.text()
    assert window.clean_all_btn.isEnabled()


def test_lookup_kept_in_the_session_raises_the_score(window):
    row = _row_of(window, "malicious-credential-harvest.com")
    data = window.ioc_table.item(row, 0).data(0x0100)
    assert data["enrichments"] and data["enrichments"][0]["provider"] == "virustotal"
    assert data["score"] > 0


def test_dashboard_type_filter(window):
    window.type_filter.setCurrentIndex(window.type_filter.findText("Email"))
    assert window.ioc_table.rowCount() == 1
    assert window.ioc_table.item(0, 0).text() == "security@alert-service.com"

    # URLs are still reachable through their own filter
    window.type_filter.setCurrentIndex(window.type_filter.findText("URL"))
    assert window.ioc_table.rowCount() == 1

    window.type_filter.setCurrentIndex(0)                   # "All Types" excludes URLs
    assert window.ioc_table.rowCount() == 3
    window.search_bar.setText("ALERT-service")
    assert window.ioc_table.rowCount() == 2


def test_clicking_an_ioc_opens_its_mail_on_the_right(window):
    window.ioc_table.selectRow(_row_of(window, "security@alert-service.com"))
    texts = " | ".join(label.text() for label in window.drawer_content.findChildren(QLabel))
    assert "Urgent Security Verification" in texts     # subject of the fixture mail
    assert "WHY THIS SCORE" in texts and "AUTHENTICATION" in texts
    assert window.drawer_content.findChildren(RiskBadge)      # mail verdict badge


def test_remove_and_restore_an_indicator(window):
    row = _row_of(window, "alert-service.com")
    ioc_id = window.ioc_table.item(row, 0).data(0x0100)["id"]
    window.ioc_table.selectRow(row)
    window.delete_selected_ioc()                       # the Delete key
    assert "alert-service.com" not in {window.ioc_table.item(r, 0).text()
                                       for r in range(window.ioc_table.rowCount())}
    assert window.kpi_cards["unique_iocs"].text() == "3"
    assert "(1 removed)" in window.record_count_label.text()
    assert ioc_id in window.session.iocs                # only hidden from the table
    window.restore_removed_iocs()
    assert window.ioc_table.rowCount() == 3


def test_clean_all_drops_the_scan(window):
    window.clean_dashboard()
    assert window.session is None
    assert window.ioc_table.rowCount() == 0 and window.kpi_cards["total_emails"].text() == "0"
    assert not window.clean_all_btn.isEnabled()


def test_a_new_scan_replaces_the_old_one(window, tmp_path):
    other = tmp_path / "other"
    other.mkdir()
    shutil.copy(_FIXTURES / "07_reply_to_mismatch.eml", other)
    window.show_scan(scan_folder(other))
    values = {window.ioc_table.item(r, 0).text() for r in range(window.ioc_table.rowCount())}
    assert "security@alert-service.com" not in values
    assert window.kpi_cards["total_emails"].text() == "1"


def test_copy_defanged_ioc(qapp):
    window = DashboardWindow()
    window.copy_defanged_ioc("http://malware.com/path", "url")
    clipboard = QApplication.clipboard()
    assert clipboard.text() == "hXXp[://]malware[.]com/path"


def test_intel_page_counts_lookups_of_this_scan(window):
    window.select_nav_button(PAGE_INTEL)
    assert window.mitre_table.rowCount() > 0
    _status, lookups = window.feed_status_widgets["virustotal"]
    assert lookups.text().startswith("1 lookups in this scan (1 flagged malicious)")


def test_config_page_yaml(qapp):
    window = DashboardWindow()
    window.select_nav_button(PAGE_CONFIG)
    page = window.config_page
    assert len(page.whitelist_editor.toPlainText()) > 0
    assert len(page.weights_editor.toPlainText()) > 0


def test_graph_page_network_view_and_drawer(window):
    window.graph_view_combo.setCurrentIndex(window.graph_view_combo.findData("network"))
    window.select_nav_button(PAGE_GRAPH)

    # one mail: no campaign, it stands alone
    assert window.graph_stats_label.text().startswith("0 campaigns")
    assert "1 stand alone" in window.graph_stats_label.text()
    assert window.graph_web_view is not None
    assert len(window._campaign_views) == 1

    window.on_graph_node_clicked(ALONE_ID)
    assert window.graph_drawer_vbox.count() > 2
    window.on_graph_node_deselected()                       # findings + hint
    labels = [window.graph_drawer_vbox.itemAt(i).widget() for i in range(window.graph_drawer_vbox.count())]
    texts = " ".join(w.text() for w in labels if w is not None)
    assert "WHAT THIS GRAPH TELLS YOU" in texts and "no campaigns" in texts


def test_graph_page_without_a_scan(qapp):
    window = DashboardWindow()
    window.select_nav_button(PAGE_GRAPH)
    assert "Nothing to draw yet" in window.graph_stats_label.text()


def test_scan_issues_button_and_report(qapp):
    """Skipped/failed files from a scan must be visible to the analyst."""
    window = DashboardWindow()
    assert window.scan_issues_btn.isHidden()

    window.hide_scan_progress({
        "emails_new": 2, "emails_duplicate": 1,
        "files_skipped": 1, "files_failed": 1, "cancelled": False,
        "problems": [
            {"kind": "empty", "name": "e.eml", "reason": "file is empty (0 bytes)"},
            {"kind": "error", "name": "b.eml", "reason": "RuntimeError: boom"},
        ],
        "problems_total": 4,
    })
    assert not window.scan_issues_btn.isHidden()
    assert "4 files not read" in window.scan_issues_btn.text()
    report = window.format_scan_problems()
    assert "e.eml" in report and "boom" in report and "and 2 more" in report
    message = window.statusBar().currentMessage()
    assert "2 emails read" in message and "1 duplicate" in message and "1 failed" in message

    # a clean scan hides the button again
    window.hide_scan_progress({
        "emails_new": 1, "emails_duplicate": 0,
        "files_skipped": 0, "files_failed": 0, "cancelled": False, "problems": [], "problems_total": 0,
    })
    assert window.scan_issues_btn.isHidden()
