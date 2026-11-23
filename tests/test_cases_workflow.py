"""
tests/test_cases_workflow.py
Cases workflow: open a (high-risk) mail on the Dashboard and create a case from
it, edit / update / delete cases, see the mails and everything saved in a case,
and see every scan by date.
"""
from __future__ import annotations

from pathlib import Path

import pytest
from PyQt6.QtWidgets import QDialog, QInputDialog, QLabel, QMessageBox

from app.dashboard import CreateCaseDialog, DashboardWindow, local_time
from core.storage.database import Database, case_code
from core.storage.scan import scan_folder
from tests.test_dashboard_mail_risk import ORDINARY, OTHER, PHISH


def _scan(window: DashboardWindow, folder: Path) -> dict:
    db = Database(window.db_path)
    result = {**scan_folder(folder, db).to_dict(), "iocs_found": 0}
    db.close()
    window.hide_scan_progress(result)
    return result


@pytest.fixture
def window(tmp_path: Path, qtbot) -> DashboardWindow:
    folder = tmp_path / "mail"
    folder.mkdir()
    (folder / "phish.eml").write_text(PHISH, encoding="utf-8")
    (folder / "ordinary.eml").write_text(ORDINARY, encoding="utf-8")
    w = DashboardWindow(db_path=tmp_path / "cases.db")
    qtbot.addWidget(w)
    _scan(w, folder)
    w.type_filter.setCurrentIndex(w.type_filter.findText("All Types"))
    return w


def _open_mail_of(window: DashboardWindow, value: str) -> None:
    row = next(r for r in range(window.ioc_table.rowCount()) if window.ioc_table.item(r, 0).text() == value)
    window.ioc_table.selectRow(row)


def _accept(monkeypatch, edit=None) -> None:
    def fake_exec(dialog: CreateCaseDialog) -> QDialog.DialogCode:
        if edit:
            edit(dialog)
        return QDialog.DialogCode.Accepted
    monkeypatch.setattr(CreateCaseDialog, "exec", fake_exec)


def _db(window: DashboardWindow) -> Database:
    return Database(window.db_path)


def _create_case_from_phish(window, monkeypatch) -> int:
    _open_mail_of(window, "billing@evil-pay.org")
    _accept(monkeypatch)
    window.mail_create_case_btn.click()
    db = _db(window)
    try:
        return int(db.get_all_cases()[0]["id"])
    finally:
        db.close()


def _labels(widget) -> str:
    return " | ".join(lbl.text() for lbl in widget.findChildren(QLabel))


# --------------------------------------------------------------- from the mail
def test_create_case_from_a_high_risk_mail(window, monkeypatch) -> None:
    _open_mail_of(window, "billing@evil-pay.org")
    assert "#ef4444" in window.mail_create_case_btn.styleSheet()       # red: the mail is HIGH RISK
    cid = _create_case_from_phish(window, monkeypatch)

    db = _db(window)
    case = db.get_case(cid)
    mails = db.get_emails_for_case(cid)
    db.close()
    assert case["title"].startswith("Phishing: URGENT: invoice overdue")
    assert case["priority"] == "high" and case["status"] == "open"
    assert "HIGH RISK" in case["notes"] and "billing@evil-pay.org" in case["notes"]
    assert [m["subject"] for m in mails] == ["URGENT: invoice overdue - verify your account"]
    assert window.kpi_cards["active_cases"].text() == "1"
    assert f"Already in case: {case_code(cid)}" in _labels(window.drawer_content)


def test_add_an_opened_mail_to_an_existing_case(window, monkeypatch) -> None:
    db = _db(window)
    cid = db.create_case(title="Newsletter abuse", priority="low")
    db.close()
    _open_mail_of(window, "news@shop-example.com")
    monkeypatch.setattr(QInputDialog, "getItem",
                        staticmethod(lambda parent, title, label, items, *a, **k: (items[0], True)))
    window.mail_add_case_btn.click()
    db = _db(window)
    assert [m["subject"] for m in db.get_emails_for_case(cid)] == ["Weekly offers"]
    db.close()


def test_cancelled_dialog_creates_nothing(window, monkeypatch) -> None:
    _open_mail_of(window, "billing@evil-pay.org")
    monkeypatch.setattr(CreateCaseDialog, "exec", lambda self: QDialog.DialogCode.Rejected)
    window.mail_create_case_btn.click()
    db = _db(window)
    assert db.get_all_cases() == []
    db.close()


# --------------------------------------------------------------- the Cases page
def test_case_list_shows_id_name_status_created(window, monkeypatch) -> None:
    cid = _create_case_from_phish(window, monkeypatch)
    window.load_cases_data()
    headers = [window.cases_table.horizontalHeaderItem(c).text() for c in range(window.cases_table.columnCount())]
    assert headers == ["Case ID", "Case Name", "Status", "Priority", "Mails", "Created At"]
    row = [window.cases_table.item(0, c).text() for c in range(6)]
    assert row[0] == case_code(cid) == "CASE-0001"
    assert row[2] == "OPEN" and row[3] == "HIGH" and row[4] == "1"
    assert row[5][:4].isdigit()


def test_clicking_a_case_shows_its_mails_and_the_mail(window, monkeypatch) -> None:
    _create_case_from_phish(window, monkeypatch)
    window.select_nav_button(1)
    window.cases_table.selectRow(0)
    assert window.case_detail_tabs.tabText(0) == "Mails (1)"
    assert window.case_mails_table.rowCount() == 1
    assert window.case_mails_table.item(0, 0).text().startswith("URGENT: invoice overdue")
    assert window.case_mails_table.item(0, 2).text().startswith("HIGH RISK")
    assert window.case_mails_table.item(0, 3).text() != "-"                 # scan date is known
    view = _labels(window.case_mail_scroll.widget())
    assert "URGENT: invoice overdue - verify your account" in view
    assert "Mail risk score" in view
    assert not hasattr(window.case_mail_scroll.widget(), "mail_create_case_btn")


def test_saved_data_lists_everything_in_the_case(window, monkeypatch) -> None:
    cid = _create_case_from_phish(window, monkeypatch)
    window.load_cases_data(select_id=cid)
    text = window.case_saved_data.toPlainText()
    for expected in ("Case ID:       CASE-0001", "Status:        Open", "Created At:", "MAILS IN THIS CASE (1)",
                     "From: \"support@paypal.com\" <billing@evil-pay.org>", "Scanned:", "scan #1",
                     "INDICATORS FROM THESE MAILS", "evil-pay.org", "ANALYST NOTES"):
        assert expected in text, expected


def test_edit_updates_every_field(window, monkeypatch) -> None:
    cid = _create_case_from_phish(window, monkeypatch)
    window.load_cases_data(select_id=cid)

    def change(dialog: CreateCaseDialog) -> None:
        assert dialog.case_id_label.text() == "CASE-0001"
        assert dialog.created_label.text() == local_time(dialog.case["created_at"])
        dialog.title_input.setText("PayPal lure - finance team")
        dialog.status_combo.setCurrentIndex(dialog.status_combo.findData("in_progress"))
        dialog.priority_combo.setCurrentText("critical")
        dialog.desc_input.setText("Finance mailbox")
        dialog.notes_input.setPlainText("Blocked the sender domain.")
    _accept(monkeypatch, change)
    window.handle_edit_case()

    db = _db(window)
    case = db.get_case(cid)
    db.close()
    assert (case["title"], case["status"], case["priority"], case["description"], case["notes"]) == (
        "PayPal lure - finance team", "in_progress", "critical", "Finance mailbox", "Blocked the sender domain.")
    assert window.cases_table.item(0, 2).text() == "IN PROGRESS"
    assert window.case_metric_labels["open"].text() == "1"                  # in progress still counts as active
    assert "PayPal lure - finance team" in window.case_selected_title.text()


def test_close_reopen_and_notes(window, monkeypatch) -> None:
    cid = _create_case_from_phish(window, monkeypatch)
    window.load_cases_data(select_id=cid)
    window.handle_toggle_case_status()
    assert window.case_metric_labels["closed"].text() == "1" and window.kpi_cards["active_cases"].text() == "0"
    window.handle_toggle_case_status()
    assert window.case_metric_labels["open"].text() == "1"
    window.case_notes_editor.setPlainText("New finding")
    window.handle_save_case_notes()
    db = _db(window)
    assert db.get_case(cid)["notes"] == "New finding"
    db.close()


def test_remove_mail_and_delete_case_keep_the_mail(window, monkeypatch) -> None:
    cid = _create_case_from_phish(window, monkeypatch)
    window.load_cases_data(select_id=cid)
    window.case_mails_table.selectRow(0)
    window.handle_remove_case_mail()
    assert window.case_mails_table.rowCount() == 0
    db = _db(window)
    mail_id = db.get_load_email_ids(window.current_load_id)[0]
    db.add_email_to_case(cid, mail_id)
    db.close()

    monkeypatch.setattr(QMessageBox, "question", staticmethod(lambda *a, **k: QMessageBox.StandardButton.Yes))
    window.load_cases_data(select_id=cid)
    window.handle_delete_case()
    db = _db(window)
    assert db.get_case(cid) is None
    assert db._conn.execute("SELECT COUNT(*) FROM case_emails").fetchone()[0] == 0
    assert db.count_emails() == 2                                         # mails stay stored
    db.close()
    assert window.cases_table.rowCount() == 0 and not window.edit_case_btn.isEnabled()


def test_cases_are_saved_for_the_next_start(window, monkeypatch, qtbot) -> None:
    cid = _create_case_from_phish(window, monkeypatch)
    again = DashboardWindow(db_path=window.db_path)
    qtbot.addWidget(again)
    again.load_cases_data()
    assert again.cases_table.rowCount() == 1
    assert again.cases_table.item(0, 0).text() == case_code(cid)


# --------------------------------------------------------------- scan history
def test_scan_history_by_date(window, tmp_path: Path) -> None:
    second = tmp_path / "second"
    second.mkdir()
    (second / "other.eml").write_text(OTHER, encoding="utf-8")
    (second / "phish.eml").write_text(PHISH, encoding="utf-8")            # already stored
    _scan(window, second)
    window.load_cases_data()

    today = window.scan_date_combo.itemData(1)
    assert window.scan_date_combo.itemText(0) == "All dates  (2 scans)"
    assert window.scan_date_combo.itemText(1) == f"{today}  (2 scans)"
    assert window.scans_table.rowCount() == 2
    assert window.scans_table.item(0, 0).text() == "#2"                   # newest first
    assert window.scans_table.item(0, 1).text() == today
    assert [window.scans_table.item(0, c).text() for c in (5, 6, 7)] == ["2", "1", "1"]

    window.scans_table.selectRow(1)                                       # the first scan
    assert window.scan_mails_table.rowCount() == 2
    assert window.scan_mails_table.item(0, 2).text().startswith("HIGH RISK")   # riskiest first
    assert "HIGH-RISK mails: 1" in window.scan_detail_label.text()

    window.scan_date_combo.addItem("1999-01-01  (0 scans)", "1999-01-01")
    window.scan_date_combo.setCurrentIndex(window.scan_date_combo.count() - 1)
    assert window.scans_table.rowCount() == 0


def test_show_a_scan_on_the_dashboard(window, tmp_path: Path) -> None:
    first_load = window.current_load_id
    second = tmp_path / "second"
    second.mkdir()
    (second / "other.eml").write_text(OTHER, encoding="utf-8")
    _scan(window, second)
    window.load_cases_data()
    window.scans_table.selectRow(1)
    window.handle_show_scan_on_dashboard()
    assert window.current_load_id == first_load
    assert window.stacked_widget.currentIndex() == 0
    assert window.kpi_cards["total_emails"].text() == "2"


# --------------------------------------------------------------- storage
def test_update_case_validates_and_case_code() -> None:
    db = Database(":memory:")
    cid = db.create_case(title="x")
    with pytest.raises(ValueError):
        db.update_case(cid, status="done")
    with pytest.raises(ValueError):
        db.update_case(cid, title="  ")
    db.update_case(cid, status="archived")
    assert db.get_case(cid)["status"] == "archived"
    assert case_code(7) == "CASE-0007" and case_code(12345) == "CASE-12345"
    db.close()
