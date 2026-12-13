"""Saved IP lookups: a known IP is answered from the CSV file, not online."""
from __future__ import annotations

import csv
from email.message import EmailMessage
from pathlib import Path

import pytest
from PyQt6.QtWidgets import QLabel

from app.workers import IpLookupWorker
from core.enrichment.manager import EnrichmentManager
from core.enrichment.models import EnrichmentResult
from core.enrichment.store import COLUMNS, LookupStore, lookup_store, store_path
from core.parser.eml_parser import parse_eml_bytes
from core.scan import ScanSession

IP = "45.33.32.9"


def answer(ip: str = IP, service: str = "abuseipdb", score: float = 90.0, **more) -> EnrichmentResult:
    return EnrichmentResult(service, "ipv4", ip, verdict="malicious", score=score, tags=["=tag"],
                            raw={"data": {"totalReports": 3, "countryCode": "US", "isp": "=Evil Host"}}, **more)


@pytest.fixture
def online(monkeypatch):
    """Counts the questions that would go to the Internet; ``fail`` makes them fail."""
    asked: list[tuple[str, str]] = []
    state = {"fail": False, "score": 90.0}

    class Fake:
        SUPPORTED_IOC_TYPES = frozenset({"ipv4", "ipv6", "domain"})

        def __init__(self, name: str) -> None:
            self.name = name

        def enrich(self, ioc_type: str, value: str) -> EnrichmentResult:
            asked.append((self.name, value))
            if state["fail"]:
                return EnrichmentResult(self.name, ioc_type, value, error="timeout")
            return answer(value, self.name, state["score"])

    monkeypatch.setattr(EnrichmentManager, "_init_provider",
                        lambda self, name: self._providers.__setitem__(name, Fake(name)))
    return asked, state


def ask(**kwargs) -> EnrichmentResult:
    """One lookup like after a new start of the program (the file is read again)."""
    manager = EnrichmentManager(providers=["abuseipdb"], store=LookupStore(store_path()))
    return manager.enrich_ioc(0, kwargs.pop("kind", "ipv4"), kwargs.pop("value", IP), **kwargs)[0]


def test_second_lookup_comes_from_the_file(online) -> None:
    asked, _ = online
    first, second = ask(), ask()
    assert len(asked) == 1 and not first.cached and second.cached
    assert (second.verdict, second.score, second.tags, second.raw) == (first.verdict, first.score, first.tags, first.raw)
    assert second.looked_up_at == first.looked_up_at != ""
    ask(value="8.8.4.4")                                         # another IP is asked
    assert len(asked) == 2


def test_ask_again_replaces_the_row_and_a_failure_keeps_it(online) -> None:
    asked, state = online
    ask()
    state["score"] = 10.0
    assert ask(force_refresh=True).score == 10.0 and ask().score == 10.0 and len(asked) == 2
    state["fail"] = True
    assert not ask(force_refresh=True).success
    assert ask().score == 10.0
    assert len(list(csv.DictReader(store_path().open(encoding="utf-8-sig")))) == 1


def test_errors_and_other_indicators_are_not_saved(online) -> None:
    asked, state = online
    ask(kind="domain", value="evil-site.com")
    state["fail"] = True
    ask()
    ask()
    assert len(asked) == 3 and not store_path().exists()


def test_file_is_readable_and_safe_in_a_spreadsheet() -> None:
    store = lookup_store()
    result = EnrichmentResult("virustotal", "ipv4", IP, verdict="malicious", raw={"data": {"attributes": {
        "last_analysis_stats": {"malicious": 5, "harmless": 60}, "country": "US", "as_owner": "=cmd()",
        "last_analysis_results": {"EngineA": {"result": "bad"}}}}})
    store.put(result)
    row = next(csv.DictReader(store.path.open(encoding="utf-8-sig")))
    assert list(row) == COLUMNS and (row["ip"], row["location"], row["details"]) == (IP, "US", "5 / 65 engines")
    assert row["network"] == "'=cmd()" and "EngineA" not in row["result_json"]
    assert "last_analysis_results" in result.raw["data"]["attributes"]          # the answer itself is unchanged


def test_damaged_deleted_and_locked_file(monkeypatch) -> None:
    store = lookup_store()
    store.put(answer())
    store.path.write_text(store.path.read_text(encoding="utf-8").replace('{""tags', "{broken"), encoding="utf-8")
    assert store.get(IP, "abuseipdb") is None
    store.path.unlink()
    assert store.all_for(IP) == {}
    real_open = Path.open

    def locked(self, mode="r", *a, **k):
        if "r" not in mode:
            raise PermissionError("open in Excel")
        return real_open(self, mode, *a, **k)

    monkeypatch.setattr(Path, "open", locked)
    store.put(answer())
    assert "Excel" in store.problem and store.get(IP, "abuseipdb") is not None  # kept in memory
    monkeypatch.setattr(Path, "open", real_open)
    assert store.flush() and not store.problem and LookupStore(store.path).get(IP, "abuseipdb") is not None


def test_unreadable_file_is_set_aside() -> None:
    path = store_path()
    path.parent.mkdir(parents=True)
    path.write_bytes(b"ip;service\r\n\xff\xfe;x\r\n")
    LookupStore(path).put(answer())
    assert path.with_name("ip_lookups.old.csv").is_file() and LookupStore(path).get(IP, "abuseipdb") is not None


def test_worker_counts_saved_and_online_answers(online) -> None:
    asked, _ = online
    lookup_store().put(answer())
    worker = IpLookupWorker([(IP, "ipv4"), ("8.8.4.4", "ipv4")], ["abuseipdb"])
    worker.run()
    assert (worker.from_file, worker.online, worker.failed) == (1, 1, 0) and asked == [("abuseipdb", "8.8.4.4")]
    IpLookupWorker([(IP, "ipv4")], ["abuseipdb"], refresh=True).run()
    assert asked[-1] == ("abuseipdb", IP)


def test_pages_show_saved_lookups_without_asking(qtbot, online) -> None:
    from app.dashboard import PAGE_INTEL, DashboardWindow

    asked, _ = online
    lookup_store().put(answer(looked_up_at="2026-12-01T10:00:00"))
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = "a@corp-a.com", "b@corp-b.com", "Hi"
    msg.set_content(f"Server {IP}")
    session = ScanSession(folder="t")
    session.add_mail(parse_eml_bytes(msg.as_bytes()))
    window = DashboardWindow()
    qtbot.addWidget(window)
    window.show_scan(session)
    ioc = next(i for i in session.iocs.values() if i["value"] == IP)
    assert session.enrichments_for(ioc["id"])[0]["verdict"] == "malicious"      # counts in the scores too
    window.select_nav_button(PAGE_INTEL)
    assert window.ip_table.item(0, 6).text() == "90% (3 reports)"
    window.ip_table.selectRow(0)
    texts = [w.text() for w in window.ip_detail_box.parentWidget().findChildren(QLabel)]
    assert any("2026-12-01" in t for t in texts) and asked == []
    window.on_ip_looked_up(IP, {"abuseipdb": EnrichmentResult("abuseipdb", "ipv4", IP, error="timeout")})
    assert window.ip_table.item(0, 6).text() == "90% (3 reports)"               # a failed try changes nothing
