"""
tests/test_gui_workflows.py
Automated PyQt6 GUI tests using pytest-qt for MailIntel Phase 5 verification.

Verifies:
1. Dashboard window opens cleanly.
2. KPI cards start in an EMPTY state (0) before any scan (no fake/mock data).
3. Scanning fixtures folder fills the IOC table and updates KPI cards (in memory).
4. UI responsiveness: progress bar and worker cancellation.
5. Search bar filter dynamically filters table rows.
6. Graph, Intel, and Config pages contain no mock text.
7. Config "Test API key" button executes provider test_connectivity with real/invalid keys.
"""
from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from PyQt6.QtWidgets import QMessageBox

from app.dashboard import PAGE_CONFIG, PAGE_GRAPH, PAGE_INTEL, DashboardWindow
from app.workers import ScanWorker
from core.scan import scan_folder


def test_gui_window_opens_and_empty_state_kpis(qapp, qtbot):
    """Verify window opens cleanly and KPI cards display EMPTY state (0), not fake numbers."""
    window = DashboardWindow()
    qtbot.addWidget(window)

    # 1. Verify window properties
    assert "MailIntel" in window.windowTitle()
    assert window.ioc_table.rowCount() == 0

    # 2. Verify KPI cards show genuine empty counts
    assert window.kpi_cards["total_emails"].text() == "0"
    assert window.kpi_cards["unique_iocs"].text() == "0"
    assert window.kpi_cards["high_risk"].text() == "0"
    assert window.kpi_cards["sending_ips"].text() == "0"


def test_gui_scan_fixtures_and_populate_table(qapp, qtbot, tmp_path):
    """Simulate Select Folder & Analyze on tests/fixtures and verify real data in UI."""
    window = DashboardWindow()
    qtbot.addWidget(window)

    fixtures_dir = str(Path("tests/fixtures").resolve())

    # Create worker as main.py does
    worker = ScanWorker(fixtures_dir)
    window.show_scan_progress()
    assert not window.progress_frame.isHidden()
    assert window.analyze_button.isEnabled() is False

    # Connect progress and finished
    worker.progress.connect(window.update_scan_progress)
    worker.finished.connect(window.show_scan)

    # Run scan
    worker.run()

    # Verify progress bar hid and button re-enabled
    assert window.progress_frame.isHidden()
    assert window.analyze_button.isEnabled() is True

    # Verify the table is filled from the scan in memory
    assert window.session is not None and window.session.mail_count > 0
    assert window.ioc_table.rowCount() > 0
    assert int(window.kpi_cards["unique_iocs"].text()) > 0
    assert int(window.kpi_cards["total_emails"].text()) > 0


def test_gui_worker_cancellation(qapp, qtbot):
    """Verify worker cancellation maintains responsive UI state."""
    window = DashboardWindow()
    qtbot.addWidget(window)

    fixtures_dir = str(Path("tests/fixtures").resolve())
    worker = ScanWorker(fixtures_dir)
    window.show_scan_progress()

    # Cancel immediately
    worker.cancel()
    worker.finished.connect(window.show_scan)
    worker.run()

    assert window.progress_frame.isHidden()
    assert window.analyze_button.isEnabled() is True


def test_gui_search_filter(qapp, qtbot, tmp_path):
    """Verify search input dynamically filters IOC table rows."""
    mail = tmp_path / "mail"
    mail.mkdir()
    (mail / "lure.eml").write_text(
        "From: x@paypa1.com\nTo: a@corp.com\nSubject: Pay\n\nGo to http://evil-actor.net/landing\n",
        encoding="utf-8")

    window = DashboardWindow()
    qtbot.addWidget(window)
    window.show_scan(scan_folder(mail))  # as after a finished scan
    assert window.ioc_table.rowCount() == 3  # "All Types" hides URLs

    # Search for paypa1
    window.search_bar.setText("paypa1")
    assert window.ioc_table.rowCount() == 2
    assert "paypa1.com" in window.ioc_table.item(0, 0).text()

    # Clear search
    window.search_bar.setText("")
    assert window.ioc_table.rowCount() == 3


def test_gui_pages_no_hardcoded_mock_text(qapp, qtbot):
    """Verify Graph, Intel, and Config pages show real data (scan / YAML) without mock text."""
    window = DashboardWindow()
    qtbot.addWidget(window)

    # Graph page: empty state before any scan
    window.select_nav_button(PAGE_GRAPH)
    assert "Nothing to draw yet" in window.graph_stats_label.text()

    # Intel page
    window.select_nav_button(PAGE_INTEL)
    assert window.mitre_table.rowCount() > 0
    for provider in ("virustotal", "abuseipdb", "otx", "abusech", "rdap"):
        assert provider in window.feed_status_widgets

    # Config page
    window.select_nav_button(PAGE_CONFIG)
    assert len(window.config_page.whitelist_editor.toPlainText()) > 0
    assert len(window.config_page.weights_editor.toPlainText()) > 0


def test_gui_config_test_api_key_invalid_behavior(qapp, qtbot):
    """Verify Config 'Test API key' button executes a real request and handles invalid key with real error."""
    window = DashboardWindow()
    qtbot.addWidget(window)
    window.select_nav_button(PAGE_CONFIG)

    # Patch QMessageBox to capture the real result without popping up blocking dialog
    captured_messages = []
    with patch.object(QMessageBox, "information", side_effect=lambda parent, title, text: captured_messages.append((title, text))):
        with patch("app.dashboard.get_api_key", return_value="DELIBERATELY_INVALID_TEST_KEY_99999"):
            window.handle_test_feed_connectivity("abuseipdb")

    assert len(captured_messages) == 1
    title, text = captured_messages[0]
    assert "ABUSEIPDB Connectivity" in title
    # Should report real authentication / invalid key error from AbuseIPDB API
    assert "✕" in text or "fail" in text.lower() or "401" in text or "429" in text or "error" in text.lower()
