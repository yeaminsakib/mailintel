"""Header analysis: hops, delays, authentication, checks, CSV round trip and the Headers page."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from core.header_analysis import analyze_mail, human_delay, parse_hops
from core.scan import scan_folder
from core.scan_csv import load_scan, save_scan

# Built like a classic advance-fee spam: forged first hop, SPF softfail, DMARC fail, Reply-To to Gmail.
SPAM = """\
Delivered-To: analyst@corp.example
Received: by 10.28.145.132 with SMTP id t4csp1; Mon, 15 Aug 2016 15:20:14 -0700 (PDT)
Received: from smtp-out0178-sv2.telkom.net (smtp-out0178-sv2.telkom.net. [118.98.81.178])
        by mx.google.com with ESMTPS id x1si1; Mon, 15 Aug 2016 15:20:14 -0700 (PDT)
Received: from [222.124.18.76] (helo=fm1.smtp.telkom.net)
        by smtp-out0178-sv2.telkom.net. with esmtps (TLSv1:AES256-SHA:256); Tue, 16 Aug 2016 05:19:35 +0700
Received: from User (out-mta1.plasa.com [202.134.0.44] (may be forged))
        by fm1.smtp.telkom.net with SMTP; Tue, 16 Aug 2016 05:18:38 +0700
Return-Path: <NO_REPLY@independent.co.uk>
Received-SPF: softfail (google.com: domain of transitioning no_reply@independent.co.uk does not designate 118.98.81.178 as permitted sender) client-ip=118.98.81.178;
Authentication-Results: mx.google.com; spf=softfail smtp.mailfrom=NO_REPLY@independent.co.uk; dmarc=fail (p=NONE dis=NONE) header.from=independent.co.uk
Message-ID: <20160815.u7FM@fm1.smtp.telkom.net>
Reply-To: <phillipnde@gmail.com>
From: "ELDER NDEGWA PHILLIP"<NO_REPLY@independent.co.uk>
Subject: INVESTMENT NOTICE <script>alert(1)</script>
Date: Tue, 16 Aug 2016 01:18:59 +0300
MIME-Version: 1.0
Content-Type: text/html; charset="Windows-1251"
X-Mailer: Microsoft Outlook Express 6.00.2600.0000
To: victim@corp.example

<p>Investment offer</p>
"""


@pytest.fixture
def spam_scan(tmp_path: Path):
    folder = tmp_path / "mails"
    folder.mkdir()
    (folder / "spam.eml").write_text(SPAM, encoding="utf-8")
    return scan_folder(folder)


def test_hops_in_sending_order_with_delays(spam_scan):
    report = analyze_mail(spam_scan.mails[0])
    hops = report.hops
    assert [h.number for h in hops] == [1, 2, 3, 4]
    assert hops[0].by == "fm1.smtp.telkom.net" and hops[0].with_ == "SMTP"
    assert hops[0].ip == "202.134.0.44" and "may be forged" in hops[0].note
    assert hops[1].with_.startswith("esmtps (TLSv1")
    assert [h.delay for h in hops] == [None, 57.0, 39.0, 0.0]
    assert report.total_delay == 96.0 and human_delay(report.total_delay) == "1 min, 36 sec"
    assert hops[0].sending_server                                  # first public hop


def test_authentication_and_checks(spam_scan):
    report = analyze_mail(spam_scan.mails[0])
    assert ("SPF", "softfail", "warn") in report.auth and ("DMARC", "fail", "bad") in report.auth
    titles = [c.title for c in report.checks]
    assert titles[0] == "DMARC failed (fail)"                     # most serious first
    assert "Reply-To goes to another domain" in titles
    assert "Hop 1 may be forged" in titles
    assert "Mail program" in titles and "No DKIM result" in titles
    others = dict(report.other_headers)
    assert others["X-Mailer"] == "Microsoft Outlook Express 6.00.2600.0000"
    assert "Received" not in others


def test_negative_delay_is_flagged():
    hops = parse_hops(["from b.example ([8.8.4.4]) by c.example; Mon, 1 Jan 2024 10:00:00 +0000",
                       "from a.example ([8.8.8.8]) by b.example; Mon, 1 Jan 2024 10:05:00 +0000"])
    assert hops[1].delay == -300.0 and human_delay(hops[1].delay) == "-5 min, 0 sec"


def test_raw_headers_survive_the_csv_round_trip(spam_scan, tmp_path):
    saved = save_scan(spam_scan, root=tmp_path / "data")
    mail = load_scan(saved.mail_csv).mails[0]
    report = analyze_mail(mail)
    assert report.source == "scan" and len(report.hops) == 4
    assert dict(report.other_headers)["Content-Type"].startswith("text/html")


def test_older_csv_falls_back_to_the_eml_file_then_to_main_fields(spam_scan, tmp_path):
    mail = dict(spam_scan.mails[0], raw_headers_json="[]")      # saved by an older version
    report = analyze_mail(mail)
    assert report.source == "file" and report.headers_complete and len(report.hops) == 4
    mail["filepath"] = str(tmp_path / "gone.eml")
    report = analyze_mail(mail)
    assert not report.headers_complete and len(report.hops) == 4      # from received_json
    assert dict(report.summary)["Reply-To"] == "phillipnde@gmail.com"     # stored main field


def test_report_html_escapes_mail_text(spam_scan):
    from app.header_page import report_html

    html = report_html(analyze_mail(spam_scan.mails[0]))
    assert "<script>" not in html and "&lt;script&gt;" in html


def test_headers_page_lists_mails_and_analyses_one(spam_scan, qtbot, tmp_path):
    from app.dashboard import PAGE_HEADERS, DashboardWindow

    save_scan(spam_scan)
    window = DashboardWindow()
    qtbot.addWidget(window)
    window.select_nav_button(PAGE_HEADERS)
    page = window.header_page
    assert page.file_combo.currentText().endswith(".csv")         # newest saved file, no scan yet
    assert page.table.rowCount() == 1
    assert page.file_combo.itemText(page.file_combo.count() - 1).endswith("Browse for a mail file...")

    window.show_scan(spam_scan)
    window.select_nav_button(PAGE_HEADERS)
    assert page.file_combo.currentText() == "Current scan"
    assert page.table.item(0, 5).text() == "softfail"
    assert page.report is None
    page.table.selectRow(0)                                       # one click opens the report
    assert page.report is not None
    assert page.table.isColumnHidden(8) and page.table.item(0, 1).text() == "16 Aug 2016"
    page.analyse_selected()
    assert page.report is not None and len(page.report.hops) == 4
    assert "Delivery path (4 hops, total delay 1 min, 36 sec)" in page.view.toPlainText()
    page.copy_headers()
    from PyQt6.QtWidgets import QApplication
    assert "X-Mailer: Microsoft Outlook Express" in QApplication.clipboard().text()
    page.search.setText("nothing matches")
    assert page.table.rowCount() == 0
    assert json.loads(spam_scan.mails[0]["raw_headers_json"])[0][0] == "Delivered-To"
