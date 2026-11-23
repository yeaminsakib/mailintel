"""
tests/test_dashboard.py
Unit and integration tests for app/dashboard.py.

Runs in headless / offscreen Qt mode.
"""
from __future__ import annotations

import os
from pathlib import Path

import pytest

os.environ["QT_QPA_PLATFORM"] = "offscreen"
os.environ["QTWEBENGINE_CHROMIUM_FLAGS"] = "--disable-gpu --no-sandbox"

from PyQt6.QtWidgets import QApplication, QLabel

from app.dashboard import DashboardWindow, RiskBadge, severity_from_score
from core.parser.eml_parser import parse_eml_file
from core.storage.database import Database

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
def test_db_path(tmp_path: Path) -> Path:
    """Create a temporary SQLite database with seed emails and IOCs."""
    db_file = tmp_path / "test_mailintel.db"
    db = Database(db_file)

    # One stored email with three indicators, recorded as one folder load
    eid = db.upsert_email(parse_eml_file(_FIXTURES / "01_phishing_link.eml"))

    i1 = db.upsert_ioc("ipv4", "198.51.100.22")
    i2 = db.upsert_ioc("domain", "paypal-secure-verify.com")
    i3 = db.upsert_ioc("url", "http://evil.com/payload.exe")
    for ioc_id in (i1, i2, i3):
        db.link_email_ioc(eid, ioc_id, context="body")
    load_id = db.create_load("fixtures", started_at="2026-11-23T10:00:00+00:00", emails_new=1)
    db.add_emails_to_load(load_id, [eid])

    # Insert enrichment for i1
    db.upsert_enrichment(
        ioc_id=i1,
        provider="virustotal",
        raw_json='{"data": {"attributes": {"last_analysis_stats": {"malicious": 14, "suspicious": 2, "harmless": 50, "undetected": 2}}}}',
        verdict="malicious",
        score=75.0,
    )

    db.close()
    return db_file


def test_severity_from_score():
    assert severity_from_score(90.0) == "CRITICAL"
    assert severity_from_score(75.0) == "CRITICAL"
    assert severity_from_score(60.0) == "HIGH"
    assert severity_from_score(50.0) == "HIGH"
    assert severity_from_score(35.0) == "MEDIUM"
    assert severity_from_score(25.0) == "MEDIUM"
    assert severity_from_score(15.0) == "LOW"
    assert severity_from_score(0.0) == "LOW"


def _loaded_window(db_path: Path) -> DashboardWindow:
    """Open the dashboard and show the latest load, as happens after a scan finishes."""
    window = DashboardWindow(db_path=db_path)
    db = Database(db_path)
    latest = db.get_loads()[0]["id"]
    db.close()
    window.show_load(latest)
    return window


def test_dashboard_starts_empty_even_with_data(qapp, test_db_path):
    window = DashboardWindow(db_path=test_db_path)
    assert window.ioc_table.rowCount() == 0
    assert window.kpi_cards["unique_iocs"].text() == "0"


def test_dashboard_initialization(qapp, test_db_path):
    window = _loaded_window(test_db_path)
    # "All Types" hides URLs; the KPI still counts every IOC
    assert window.ioc_table.rowCount() == 2
    assert window.kpi_cards["unique_iocs"].text() == "3"
    assert window.kpi_cards["total_emails"].text() == "1"


def test_dashboard_type_filter(qapp, test_db_path):
    window = _loaded_window(test_db_path)

    # Filter to IPv4
    idx = window.type_filter.findText("IPv4")
    window.type_filter.setCurrentIndex(idx)
    assert window.ioc_table.rowCount() == 1
    assert window.ioc_table.item(0, 0).text() == "198.51.100.22"

    # URLs are still reachable through their own filter
    window.type_filter.setCurrentIndex(window.type_filter.findText("URL"))
    assert window.ioc_table.rowCount() == 1

    # Reset filter ("All Types" excludes URLs)
    window.type_filter.setCurrentIndex(0)
    assert window.ioc_table.rowCount() == 2


def test_clicking_an_ioc_opens_its_mail_on_the_right(qapp, test_db_path):
    window = _loaded_window(test_db_path)
    window.ioc_table.selectRow(0)                      # 198.51.100.22
    texts = " | ".join(label.text() for label in window.drawer_content.findChildren(QLabel))
    assert "Urgent Security Verification" in texts     # subject of the fixture mail
    assert "WHY THIS SCORE" in texts and "AUTHENTICATION" in texts
    assert window.drawer_content.findChildren(RiskBadge)      # mail verdict badge


def test_copy_defanged_ioc(qapp, test_db_path):
    window = DashboardWindow(db_path=test_db_path)
    window.copy_defanged_ioc("http://malware.com/path", "url")
    clipboard = QApplication.clipboard()
    assert clipboard.text() == "hXXp[://]malware[.]com/path"


def test_cases_page_crud(qapp, test_db_path):
    window = DashboardWindow(db_path=test_db_path)
    window.select_nav_button(1)  # Cases tab

    db = window.get_db()
    cid = db.create_case(
        title="Test Spearphish",
        description="Targeting Finance",
        notes="Initial note",
        priority="high",
    )
    window.load_cases_data()
    assert window.cases_table.rowCount() == 1
    assert window.case_metric_labels["open"].text() == "1"

    # Select case
    window.cases_table.selectRow(0)
    assert "CASE-0001" in window.case_selected_title.text()
    assert window.case_notes_editor.toPlainText() == "Initial note"

    # Update notes
    window.case_notes_editor.setPlainText("Updated analyst note")
    window.handle_save_case_notes()
    assert db.get_case(cid)["notes"] == "Updated analyst note"

    # Toggle status to closed
    window.handle_toggle_case_status()
    assert db.get_case(cid)["status"] == "closed"
    assert window.case_metric_labels["closed"].text() == "1"

    db.delete_case(cid)
    db.close()


def test_intel_page(qapp, test_db_path):
    window = DashboardWindow(db_path=test_db_path)
    window.select_nav_button(3)  # Intel tab
    assert window.mitre_table.rowCount() > 0
    assert "virustotal" in window.feed_status_widgets


def test_config_page_yaml(qapp, test_db_path):
    window = DashboardWindow(db_path=test_db_path)
    window.select_nav_button(4)  # Config tab
    assert len(window.whitelist_editor.toPlainText()) > 0
    assert len(window.weights_editor.toPlainText()) > 0


def test_graph_page_correlation_and_drawer(qapp, test_db_path):
    db = Database(test_db_path)
    # Seed sample email records in the test database
    import json
    parsed_email_data = {
        "headers_json": json.dumps({
            "subject": "Wire Transfer Request #99",
            "from_addr": "cfo@fakecorp.com",
            "reply_to": "attacker@darkweb.org",
        }),
        "first_hop_ip": "198.51.100.22",
    }
    cur = db._conn.execute(
        """
        INSERT INTO emails (file_sha256, filename, filepath, headers_json, auth_json, received_json, first_hop_ip, first_seen, last_seen)
        VALUES ('f'*64, 'email1.eml', 'path1', ?, '{}', '[]', ?, datetime('now'), datetime('now'))
        RETURNING id
        """,
        (parsed_email_data["headers_json"], parsed_email_data["first_hop_ip"]),
    )
    eid = cur.fetchone()[0]
    # Link email to the seeded IOC (198.51.100.22)
    db.link_email_ioc(email_id=eid, ioc_id=1, context="first_hop")
    db.batch_commit()
    db.close()

    window = DashboardWindow(db_path=test_db_path)
    # Switch to Graph tab
    # these checks are about the old entity-network view (no longer the default)
    window.graph_view_combo.setCurrentIndex(window.graph_view_combo.findData("network"))
    window.select_nav_button(2)

    # Header stats label must show real active graph counts (not hardcoded static text)
    assert "Active Graph:" in window.graph_stats_label.text()
    assert "Nodes" in window.graph_stats_label.text()
    assert "Campaigns Clustered" in window.graph_stats_label.text()

    # Web view must be initialized
    assert window.graph_web_view is not None

    # Graph builder must have built entities
    assert window.graph_builder.graph.number_of_nodes() > 0

    # Test clicking a node in the graph
    node_id = f"email_{eid}"
    window.on_graph_node_clicked(node_id)
    # Drawer must be populated with details (not empty placeholder)
    assert window.graph_drawer_vbox.count() > 1

    # Test deselecting node resets drawer
    window.on_graph_node_deselected()
    assert window.graph_drawer_vbox.count() == 2

    # Test filtering by campaign
    if window.graph_campaign_combo.count() > 1:
        window.graph_campaign_combo.setCurrentIndex(1)
        assert window.graph_builder.graph.number_of_nodes() > 0


def test_case_view_lists_subject_and_sender(qapp, test_db_path):
    """Linked mails must show their real subject/sender, not '(no subject)  []'."""
    window = DashboardWindow(db_path=test_db_path)
    db = window.get_db()
    email = db.get_all_emails()[0]
    cid = db.create_case(title="Subjects", description="", notes="", priority="low")
    db.add_email_to_case(cid, email["id"])
    window.load_cases_data()
    window.cases_table.selectRow(0)
    text = window.case_saved_data.toPlainText()
    assert email["subject"] and email["subject"][:20] in text
    assert "(no subject)" not in text
    assert email["from_addr"] in text
    db.close()


def test_scan_issues_button_and_report(qapp, test_db_path):
    """Skipped/failed files from a scan must be visible to the analyst."""
    window = DashboardWindow(db_path=test_db_path)
    assert window.scan_issues_btn.isHidden()

    window.hide_scan_progress({
        "emails_scanned": 3, "emails_new": 2, "emails_duplicate": 1, "iocs_found": 5,
        "files_skipped": 1, "files_failed": 1, "cancelled": False,
        "problems": [
            {"kind": "empty", "name": "e.eml", "reason": "file is empty (0 bytes)"},
            {"kind": "error", "name": "b.eml", "reason": "RuntimeError: boom"},
        ],
        "problems_total": 4,
    })
    assert not window.scan_issues_btn.isHidden()
    assert "4" in window.scan_issues_btn.text()
    report = window.format_scan_problems()
    assert "e.eml" in report and "boom" in report and "and 2 more" in report
    message = window.statusBar().currentMessage()
    assert "2 new" in message and "1 already stored" in message and "1 failed" in message

    # a clean scan hides the button again
    window.hide_scan_progress({
        "emails_scanned": 1, "emails_new": 0, "emails_duplicate": 1, "iocs_found": 0,
        "files_skipped": 0, "files_failed": 0, "cancelled": False, "problems": [], "problems_total": 0,
    })
    assert window.scan_issues_btn.isHidden()
