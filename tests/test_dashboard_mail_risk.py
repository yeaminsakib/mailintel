"""
tests/test_dashboard_mail_risk.py
Dashboard "Mail Risk" column: for each indicator, is a mail of this load that
contains it HIGH RISK (mail score >= 50) or LOW RISK?
"""
from __future__ import annotations

from pathlib import Path

import pytest

from app.dashboard import MAIL_HIGH_RISK_SCORE, DashboardWindow
from core.storage.database import Database
from core.storage.scan import scan_folder

PHISH = """Received: from relay.bad.example ([185.220.101.50]) by mx.corp.com; Mon, 2 Nov 2026 10:00:00 +0000
Authentication-Results: mx.corp.com; spf=fail smtp.mailfrom=evil-pay.org; dkim=fail; dmarc=fail
From: "support@paypal.com" <billing@evil-pay.org>
Reply-To: collect@other-domain.net
Return-Path: <bounce@third-party.io>
To: alice@corp.com
Subject: URGENT: invoice overdue - verify your account
Date: Mon, 2 Nov 2026 10:00:00 +0000
Message-ID: <phish1@evil-pay.org>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary=XX

--XX
Content-Type: text/plain

Pay now at http://evil-pay.org/pay
--XX
Content-Type: application/octet-stream
Content-Disposition: attachment; filename="invoice.pdf.exe"

TVqQAAMAAAAEAAAA
--XX--
"""

ORDINARY = """Received: from relay.bad.example ([185.220.101.50]) by mx.corp.com; Mon, 2 Nov 2026 11:00:00 +0000
From: Newsletter <news@shop-example.com>
To: bob@corp.com
Subject: Weekly offers
Date: Mon, 2 Nov 2026 11:00:00 +0000
Message-ID: <news1@shop-example.com>

See http://shop-example.com/offers
"""

OTHER = """Received: from mail.friendly.example ([45.33.32.99]) by mx.corp.com; Mon, 2 Nov 2026 12:00:00 +0000
From: Carol <carol@partner-example.com>
To: dave@corp.com
Subject: Meeting notes
Date: Mon, 2 Nov 2026 12:00:00 +0000
Message-ID: <notes1@partner-example.com>

Notes are at http://partner-example.com/notes
"""


@pytest.fixture
def window(tmp_path: Path, qtbot) -> DashboardWindow:
    folder = tmp_path / "mail"
    folder.mkdir()
    (folder / "phish.eml").write_text(PHISH, encoding="utf-8")
    (folder / "ordinary.eml").write_text(ORDINARY, encoding="utf-8")
    (folder / "other.eml").write_text(OTHER, encoding="utf-8")
    db_path = tmp_path / "risk.db"
    db = Database(db_path)
    result = {**scan_folder(folder, db).to_dict(), "iocs_found": 0}
    db.close()
    w = DashboardWindow(db_path=db_path)
    qtbot.addWidget(w)
    w.hide_scan_progress(result)
    w.type_filter.setCurrentIndex(w.type_filter.findText("All Types"))
    return w


def _risk_by_value(window: DashboardWindow) -> dict[str, str]:
    return {window.ioc_table.item(r, 0).text(): window.ioc_table.item(r, 3).text()
            for r in range(window.ioc_table.rowCount())}


def test_column_headers_name_both_risks(window) -> None:
    headers = [window.ioc_table.horizontalHeaderItem(c).text() for c in range(window.ioc_table.columnCount())]
    assert headers[2:4] == ["IOC Risk", "Mail Risk"]
    assert "50" in window.ioc_table.horizontalHeaderItem(3).toolTip()


def test_indicators_of_the_phishing_mail_are_high_risk(window) -> None:
    risk = _risk_by_value(window)
    assert risk["billing@evil-pay.org"] == "HIGH RISK"
    assert risk["evil-pay.org"] == "HIGH RISK"


def test_indicators_of_ordinary_mails_are_low_risk(window) -> None:
    risk = _risk_by_value(window)
    assert risk["news@shop-example.com"] == "LOW RISK"
    assert risk["carol@partner-example.com"] == "LOW RISK"
    assert risk["45.33.32.99"] == "LOW RISK"


def test_shared_indicator_says_how_many_mails_are_high_risk(window) -> None:
    # the same sending IP delivered the phishing mail and the newsletter
    assert _risk_by_value(window)["185.220.101.50"] == "HIGH RISK  (1 of 2 mails)"


def test_tooltip_and_row_data_explain_the_verdict(window) -> None:
    row = next(r for r in range(window.ioc_table.rowCount())
               if window.ioc_table.item(r, 0).text() == "185.220.101.50")
    tip = window.ioc_table.item(row, 3).toolTip()
    assert "1 of 2 mail(s) in this load are high risk" in tip
    data = window.ioc_table.item(row, 0).data(0x0100)
    assert data["mail_risk"]["high"] == 1 and data["mail_risk"]["total"] == 2
    assert data["mail_risk"]["max"] >= MAIL_HIGH_RISK_SCORE


def test_same_score_as_the_mail_view(window) -> None:
    """The column and the mail opened on the right agree."""
    row = next(r for r in range(window.ioc_table.rowCount())
               if window.ioc_table.item(r, 0).text() == "billing@evil-pay.org")
    window.ioc_table.selectRow(row)
    from PyQt6.QtWidgets import QLabel
    texts = " | ".join(lbl.text() for lbl in window.drawer_content.findChildren(QLabel))
    max_score = window.ioc_table.item(row, 0).data(0x0100)["mail_risk"]["max"]
    assert f"Mail risk score {max_score:.0f}/100" in texts


def test_mail_risk_is_recomputed_for_a_new_load(window, tmp_path: Path) -> None:
    assert window._mail_risk_cache is not None
    folder = tmp_path / "second"
    folder.mkdir()
    (folder / "other.eml").write_text(OTHER, encoding="utf-8")
    db = Database(window.db_path)
    result = {**scan_folder(folder, db).to_dict(), "iocs_found": 0}
    db.close()
    window.hide_scan_progress(result)
    risk = _risk_by_value(window)
    assert "billing@evil-pay.org" not in risk
    assert risk["carol@partner-example.com"] == "LOW RISK"


def test_reply_to_check_uses_the_real_sender_not_the_display_name() -> None:
    """Regression: the fake address in the display name used to be taken as the From domain."""
    from core.scoring import RiskScorer

    scorer = RiskScorer()
    spoof = scorer.score_email(from_addr='"ceo@corp.com" <x@evil.org>', reply_to="y@corp.com")
    factor = next(f for f in spoof.breakdown if f.factor == "reply_to_mismatch")
    assert "From domain (evil.org)" in factor.reason and "Reply-To domain (corp.com)" in factor.reason
    same = scorer.score_email(from_addr='"Bob" <bob@corp.com>', reply_to="Bob B <bob@corp.com>")
    assert not any(f.factor == "reply_to_mismatch" for f in same.breakdown)


def test_top_card_counts_high_risk_mails(window) -> None:
    """The red card counts mails, matching the Mail Risk column (only the phishing mail is high)."""
    assert window.kpi_cards["total_emails"].text() == "3"
    assert window.kpi_cards["high_risk"].text() == "1"
