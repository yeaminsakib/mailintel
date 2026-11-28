"""
tests/test_scan_csv.py
Every scan is saved as a mail CSV and an IOC CSV (same date-time stamp) in the
central data folder, and the Graph page draws from the files you pick.
"""
from __future__ import annotations

import csv
import shutil
from datetime import datetime
from pathlib import Path

import pytest
from PyQt6.QtWidgets import QFileDialog

from app.dashboard import BROWSE, CURRENT_SCAN, PAGE_GRAPH, DashboardWindow
from app.workers import ScanWorker
from core.correlation.flows import SENDER_PREFIX
from core.scan import scan_folder
from core.scan_csv import (
    IOC_COLUMNS,
    MAIL_COLUMNS,
    data_dir,
    list_saved,
    load_scan,
    matching_ioc_file,
    save_scan,
    stamp_label,
)

FIXTURES = Path(__file__).parent / "fixtures"


def _mail(folder: Path, name: str, ip: str, frm: str, to: str, subject: str, body: str = "hi") -> None:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / name).write_text(
        f"Received: from relay.example.net ([{ip}]) by mx.corp.com; Mon, 2 Nov 2026 10:00:00 +0000\n"
        f"From: {frm}\nTo: {to}\nSubject: {subject}\nMessage-ID: <{name}@x>\n\n{body}\n",
        encoding="utf-8")


@pytest.fixture
def scanned(tmp_path: Path):
    folder = tmp_path / "mail_in"
    for f in FIXTURES.glob("*.eml"):
        shutil.copy(f, folder / f.name) if folder.exists() else (folder.mkdir(), shutil.copy(f, folder / f.name))
    _mail(folder, "formula.eml", "185.220.101.5", "x@evil.org", "a@corp.com",
          '=HYPERLINK("http://evil.org","click")', body="-- first line\n=cmd|calc\nhttp://evil.org/pay")
    return scan_folder(folder)


# ---------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------

class TestSaveAndLoad:
    def test_default_folder_comes_from_the_environment(self, _scan_data_in_tmp: Path) -> None:
        assert data_dir() == _scan_data_in_tmp

    def test_two_files_with_the_same_stamp(self, scanned, tmp_path: Path) -> None:
        saved = save_scan(scanned, tmp_path / "data", when=datetime(2026, 11, 28, 19, 45, 3))
        assert saved.stamp == "2026-11-28_19-45-03"
        assert saved.mail_csv == tmp_path / "data" / "mail" / "mails_2026-11-28_19-45-03.csv"
        assert saved.ioc_csv == tmp_path / "data" / "ioc" / "iocs_2026-11-28_19-45-03.csv"
        assert (scanned.mail_csv, scanned.ioc_csv) == (str(saved.mail_csv), str(saved.ioc_csv))

    def test_one_row_per_mail_with_header_and_full_body(self, scanned, tmp_path: Path) -> None:
        saved = save_scan(scanned, tmp_path / "data")
        with saved.mail_csv.open(encoding="utf-8-sig", newline="") as fh:
            rows = list(csv.DictReader(fh))
        assert list(rows[0]) == MAIL_COLUMNS
        assert len(rows) == scanned.mail_count
        phish = next(r for r in rows if r["file_name"] == "01_phishing_link.eml")
        assert phish["subject"] == "Urgent Security Verification Required"
        assert "security@alert-service.com" in phish["from"] and "\"subject\"" in phish["headers_json"]
        assert phish["body"] == scanned.mail(int(phish["mail_id"]))["body_text"]
        with saved.ioc_csv.open(encoding="utf-8-sig", newline="") as fh:
            ioc_rows = list(csv.DictReader(fh))
        assert list(ioc_rows[0]) == IOC_COLUMNS
        assert {"type": "url", "value": "http://malicious-credential-harvest.com/login.php"}.items() <= next(
            r for r in ioc_rows if r["type"] == "url" and r["mail_file"] == "01_phishing_link.eml").items()

    def test_cells_that_look_like_formulas_are_neutralised(self, scanned, tmp_path: Path) -> None:
        saved = save_scan(scanned, tmp_path / "data")
        raw = saved.mail_csv.read_text(encoding="utf-8-sig")
        assert "'=HYPERLINK" in raw and ",=HYPERLINK" not in raw
        loaded = load_scan(saved.mail_csv, saved.ioc_csv)
        mail = next(m for m in loaded.mails if m["filename"] == "formula.eml")
        assert mail["subject"] == '=HYPERLINK("http://evil.org","click")'          # unchanged after loading
        assert mail["body_text"].startswith("-- first line\n=cmd|calc")

    def test_round_trip_gives_the_same_scan(self, scanned, tmp_path: Path) -> None:
        saved = save_scan(scanned, tmp_path / "data")
        loaded = load_scan(saved.mail_csv, saved.ioc_csv)
        keys = ["id", "file_sha256", "filename", "headers_json", "auth_json", "received_json", "first_hop_ip",
                "subject", "from_addr", "body_text", "flags_json", "reply_to_mismatch", "return_path_mismatch",
                "url_count", "attach_count"]
        assert [{k: m[k] for k in keys} for m in loaded.mails] == [{k: m[k] for k in keys} for m in scanned.mails]

        def iocs(session):
            return sorted((i["type"], i["value"], i["frequency"]) for i in session.iocs.values())

        def links(session):
            return {m: sorted((session.iocs[i]["value"], c) for i, c in v) for m, v in session.links.items()}

        assert iocs(loaded) == iocs(scanned) and links(loaded) == links(scanned)
        assert [[a["sha256"] for a in loaded.attachments_for(m["id"])] for m in loaded.mails] == \
               [[a["sha256"] for a in scanned.attachments_for(m["id"])] for m in scanned.mails]

    def test_mail_file_alone_loads_without_indicators(self, scanned, tmp_path: Path) -> None:
        loaded = load_scan(save_scan(scanned, tmp_path / "data").mail_csv)
        assert loaded.mail_count == scanned.mail_count and not loaded.iocs

    def test_scans_in_the_same_second_do_not_overwrite(self, scanned, tmp_path: Path) -> None:
        when = datetime(2026, 11, 28, 19, 45, 3)
        first = save_scan(scanned, tmp_path / "data", when=when)
        second = save_scan(scanned, tmp_path / "data", when=when)
        assert (first.stamp, second.stamp) == ("2026-11-28_19-45-03", "2026-11-28_19-45-03_2")
        assert stamp_label(second.stamp) == "2026-11-28 19:45:03 (2)"

    def test_listing_newest_first_and_matching(self, scanned, tmp_path: Path) -> None:
        root = tmp_path / "data"
        old = save_scan(scanned, root, when=datetime(2026, 11, 1, 8, 0, 0))
        new = save_scan(scanned, root, when=datetime(2026, 11, 28, 9, 0, 0))
        mails, iocs = list_saved(root)
        assert mails == [new.mail_csv, old.mail_csv] and iocs == [new.ioc_csv, old.ioc_csv]
        assert matching_ioc_file(old.mail_csv, iocs) == old.ioc_csv
        assert list_saved(tmp_path / "nothing") == ([], [])

    def test_a_foreign_csv_is_refused(self, tmp_path: Path) -> None:
        other = tmp_path / "other.csv"
        other.write_text("name,age\nbob,3\n", encoding="utf-8")
        with pytest.raises(ValueError):
            load_scan(other)


class TestSavingAfterAScan:
    def test_worker_saves_both_files(self, tmp_path: Path, _scan_data_in_tmp: Path) -> None:
        folder = tmp_path / "in"
        _mail(folder, "a.eml", "185.220.101.5", "x@evil.org", "a@corp.com", "Pay")
        worker = ScanWorker(str(folder))
        results: list = []
        worker.finished.connect(results.append)
        worker.run()
        session = results[0]
        assert Path(session.mail_csv).parent == _scan_data_in_tmp / "mail"
        assert Path(session.ioc_csv).parent == _scan_data_in_tmp / "ioc"
        assert Path(session.mail_csv).stem[6:] == Path(session.ioc_csv).stem[5:]      # same stamp

    def test_empty_scan_and_no_save_write_nothing(self, tmp_path: Path, _scan_data_in_tmp: Path) -> None:
        (tmp_path / "empty").mkdir()
        for folder, kw in ((tmp_path / "empty", {}), (FIXTURES, {"save": False})):
            worker = ScanWorker(str(folder), **kw)
            worker.finished.connect(lambda s: None)
            worker.run()
        assert not _scan_data_in_tmp.exists()

    def test_a_failed_save_is_reported_not_raised(self, tmp_path: Path) -> None:
        blocker = tmp_path / "not_a_folder"
        blocker.write_text("x", encoding="utf-8")
        folder = tmp_path / "in"
        _mail(folder, "a.eml", "185.220.101.5", "x@evil.org", "a@corp.com", "Pay")
        worker = ScanWorker(str(folder), data_dir=str(blocker))
        results: list = []
        worker.finished.connect(results.append)
        worker.run()
        assert results[0].mail_count == 1 and results[0].save_error and not results[0].mail_csv


# ---------------------------------------------------------------------------
# Graph page: pick the files
# ---------------------------------------------------------------------------

def _saved_scan(tmp_path: Path, name: str, ip: str, frm: str, when: datetime):
    folder = tmp_path / name
    _mail(folder, "1.eml", ip, frm, "alice@corp.com", f"{name} one", body="http://evil-one.org/x")
    _mail(folder, "2.eml", ip, frm, "bob@corp.com", f"{name} two")
    session = scan_folder(folder)
    save_scan(session, when=when)
    return session


class TestGraphFiles:
    def _window(self, qtbot) -> DashboardWindow:
        window = DashboardWindow()
        qtbot.addWidget(window)
        return window

    def test_newest_saved_scan_is_drawn_and_older_can_be_picked(self, tmp_path: Path, qtbot) -> None:
        _saved_scan(tmp_path, "monday", "185.220.101.5", "x@evil.org", datetime(2026, 11, 23, 9, 0, 0))
        _saved_scan(tmp_path, "tuesday", "45.33.32.9", "y@spam.net", datetime(2026, 11, 24, 9, 0, 0))
        window = self._window(qtbot)
        window.select_nav_button(PAGE_GRAPH)                                  # app just opened: no scan
        texts = [window.graph_mail_combo.itemText(i) for i in range(window.graph_mail_combo.count())]
        assert texts[0].startswith("2026-11-24 09:00:00") and texts[1].startswith("2026-11-23 09:00:00")
        assert window.graph_ioc_combo.currentText().endswith("iocs_2026-11-24_09-00-00.csv")   # same stamp
        assert window.graph_stats_label.text().startswith("45.33.32.9: 2 mails → 2 recipients")
        assert "mails_2026-11-24_09-00-00.csv" in window.graph_stats_label.text()

        window.graph_mail_combo.setCurrentIndex(1)
        assert window.graph_ioc_combo.currentText().endswith("iocs_2026-11-23_09-00-00.csv")
        assert window.graph_stats_label.text().startswith("185.220.101.5: 2 mails")
        window.on_graph_node_clicked(SENDER_PREFIX + "185.220.101.5")       # details from the file
        assert window.graph_drawer_vbox.count() > 2

    def test_network_view_uses_the_ioc_file(self, tmp_path: Path, qtbot) -> None:
        _saved_scan(tmp_path, "monday", "185.220.101.5", "x@evil.org", datetime(2026, 11, 23, 9, 0, 0))
        window = self._window(qtbot)
        window.graph_view_combo.setCurrentIndex(window.graph_view_combo.findData("network"))
        window.select_nav_button(PAGE_GRAPH)
        (view,) = window._campaign_views                                     # both mails: one campaign
        kinds = {ev.kind for ev in view.shared}
        assert {"Sending IP", "Sender address", "Sender domain"} <= kinds     # indicators came from the file
        window.graph_ioc_combo.setCurrentIndex(window.graph_ioc_combo.findData(""))   # "(no IOC file)"
        (view,) = window._campaign_views
        assert {ev.kind for ev in view.shared} == {"Sending IP"}             # only what the mail file has

    def test_a_new_scan_is_selected_and_uses_the_scan_in_memory(self, tmp_path: Path, qtbot) -> None:
        _saved_scan(tmp_path, "monday", "185.220.101.5", "x@evil.org", datetime(2026, 11, 23, 9, 0, 0))
        window = self._window(qtbot)
        window.select_nav_button(PAGE_GRAPH)
        fresh = _saved_scan(tmp_path, "today", "45.33.32.9", "y@spam.net", datetime(2026, 11, 28, 9, 0, 0))
        window.show_scan(fresh)
        assert window.graph_mail_combo.currentData() == fresh.mail_csv
        assert window._graph_session is fresh                                 # no re-reading of its own file

    def test_unsaved_scan_is_offered_as_current(self, tmp_path: Path, qtbot) -> None:
        folder = tmp_path / "in"
        _mail(folder, "a.eml", "185.220.101.5", "x@evil.org", "a@corp.com", "Pay")
        window = self._window(qtbot)
        window.show_scan(scan_folder(folder))                                 # never saved
        window.select_nav_button(PAGE_GRAPH)
        assert window.graph_mail_combo.currentData() == CURRENT_SCAN
        assert window.graph_stats_label.text().startswith("185.220.101.5: 1 mails")

    def test_nothing_saved_and_nothing_scanned(self, qtbot) -> None:
        window = self._window(qtbot)
        window.select_nav_button(PAGE_GRAPH)
        assert window.graph_mail_combo.currentText() == "(no saved scan yet)"
        assert "Nothing to draw yet" in window.graph_stats_label.text()

    def test_unreadable_file_is_reported(self, tmp_path: Path, qtbot, monkeypatch) -> None:
        bad = tmp_path / "mails_bad.csv"
        bad.write_text("name,age\nbob,3\n", encoding="utf-8")
        window = self._window(qtbot)
        window.select_nav_button(PAGE_GRAPH)
        monkeypatch.setattr(QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: (str(bad), "")))
        window.browse_graph_mail_file()
        assert window.graph_mail_combo.currentData() == str(bad)
        assert window.graph_stats_label.text().startswith("Could not read mails_bad.csv")


class TestBrowseInsideTheLists:
    """Each list ends with its own "Browse..." entry; there are no separate buttons."""

    def _graph(self, tmp_path: Path, qtbot) -> DashboardWindow:
        _saved_scan(tmp_path, "monday", "185.220.101.5", "x@evil.org", datetime(2026, 11, 23, 9, 0, 0))
        _saved_scan(tmp_path, "tuesday", "45.33.32.9", "y@spam.net", datetime(2026, 11, 24, 9, 0, 0))
        window = DashboardWindow()
        qtbot.addWidget(window)
        window.select_nav_button(PAGE_GRAPH)
        return window

    def test_lists_hold_every_file_and_end_with_browse(self, tmp_path: Path, qtbot) -> None:
        window = self._graph(tmp_path, qtbot)
        mail, ioc = window.graph_mail_combo, window.graph_ioc_combo
        assert [mail.itemData(i) for i in range(mail.count())][-1] == BROWSE
        assert mail.count() == 3 and "Browse for a mail file" in mail.itemText(mail.count() - 1)
        assert [ioc.itemData(i) for i in range(ioc.count())][-1] == BROWSE
        assert ioc.count() == 4 and "Browse for an IOC file" in ioc.itemText(ioc.count() - 1)  # none + 2 + browse
        assert not hasattr(window, "graph_browse_btn") and not hasattr(window, "graph_folder_btn")

    def test_cancelled_browse_keeps_the_old_choice(self, tmp_path: Path, qtbot, monkeypatch) -> None:
        window = self._graph(tmp_path, qtbot)
        before_mail, before_ioc = window.graph_mail_combo.currentData(), window.graph_ioc_combo.currentData()
        monkeypatch.setattr(QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: ("", "")))
        window.graph_mail_combo.setCurrentIndex(window.graph_mail_combo.findData(BROWSE))
        window.graph_ioc_combo.setCurrentIndex(window.graph_ioc_combo.findData(BROWSE))
        assert window.graph_mail_combo.currentData() == before_mail
        assert window.graph_ioc_combo.currentData() == before_ioc
        assert window.graph_stats_label.text().startswith("45.33.32.9: 2 mails")

    def test_browse_mail_and_ioc_files_from_anywhere(self, tmp_path: Path, qtbot, monkeypatch) -> None:
        window = self._graph(tmp_path, qtbot)
        elsewhere = tmp_path / "copies"
        elsewhere.mkdir()
        monday_mail, = (p for p in list_saved()[0] if "11-23" in p.name)
        monday_ioc, = (p for p in list_saved()[1] if "11-23" in p.name)
        mail_copy = Path(shutil.copy(monday_mail, elsewhere / "mails_copy.csv"))
        ioc_copy = Path(shutil.copy(monday_ioc, elsewhere / "iocs_copy.csv"))

        picked = iter([str(mail_copy), str(ioc_copy)])
        monkeypatch.setattr(QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: (next(picked), "")))
        window.graph_mail_combo.setCurrentIndex(window.graph_mail_combo.findData(BROWSE))
        assert window.graph_mail_combo.currentData() == str(mail_copy)
        assert window.graph_stats_label.text().startswith("185.220.101.5: 2 mails")
        assert "mails_copy.csv" in window.graph_stats_label.text()
        assert window.graph_ioc_combo.currentData() == ""                     # no file with its stamp

        window.graph_ioc_combo.setCurrentIndex(window.graph_ioc_combo.findData(BROWSE))
        assert window.graph_ioc_combo.currentData() == str(ioc_copy)
        assert window._graph_session is not None and window._graph_session.iocs   # indicators loaded
        window.load_graph_data()                                              # a refresh keeps both choices
        assert window.graph_mail_combo.currentData() == str(mail_copy)
        assert window.graph_ioc_combo.currentData() == str(ioc_copy)
