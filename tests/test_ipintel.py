"""IP page: real / not real, collecting IPs, location + Shodan lookups, the page itself."""
from __future__ import annotations

from pathlib import Path

import pytest
import responses

from core.enrichment.ipinfo import IPinfoProvider
from core.enrichment.models import EnrichmentResult
from core.enrichment.shodan import ShodanInternetDBProvider
from core.ipintel import (
    SENDING_SERVER,
    IpSummary,
    classify_ip,
    ips_from_ioc_file,
    ips_from_session,
    realness,
    summarize,
)
from core.scan import scan_folder
from core.scan_csv import save_scan


@pytest.mark.parametrize("ip, real, label", [
    ("8.8.8.8", True, "Public"),
    ("2606:4700::1111", True, "Public"),
    ("10.1.2.3", False, "Private (LAN)"),
    ("192.168.0.10", False, "Private (LAN)"),
    ("127.0.0.1", False, "Loopback"),
    ("169.254.1.1", False, "Link-local"),
    ("100.64.3.4", False, "Carrier NAT"),
    ("203.0.113.45", False, "Documentation (fake)"),
    ("2001:db8::1", False, "Documentation (fake)"),
    ("224.0.0.1", False, "Multicast"),
    ("::ffff:10.0.0.1", False, "Private (LAN)"),
    ("not-an-ip", False, "Invalid"),
])
def test_classify_ip(ip, real, label):
    kind = classify_ip(ip)
    assert (kind.real, kind.label) == (real, label)
    assert kind.note


def _mail(folder: Path, name: str, hop_ip: str, body: str) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / name).write_text(
        f"Received: from mx.evil.org ([{hop_ip}]) by mx.corp.example; Mon, 23 Nov 2026 09:00:00 +0000\n"
        f"From: x@evil.org\nTo: a@corp.com\nSubject: {name}\nMessage-ID: <{name}@evil.org>\n\n{body}\n",
        encoding="utf-8")


@pytest.fixture
def ip_scan(tmp_path: Path):
    folder = tmp_path / "mails"
    _mail(folder, "1.eml", "45.33.32.9", "call 8.8.4.4 and 10.0.0.5")      # private body IPs are dropped
    _mail(folder, "2.eml", "45.33.32.9", "nothing")
    return scan_folder(folder)


def test_ips_from_session(ip_scan):
    records = {r.ip: r for r in ips_from_session(ip_scan)}
    assert set(records) == {"45.33.32.9", "8.8.4.4"}
    hop = records["45.33.32.9"]
    assert hop.mail_count == 2 and SENDING_SERVER in hop.found_in and hop.ioc_id
    assert records["8.8.4.4"].found_in == {"Mail body"}


def test_ips_from_ioc_file(ip_scan, tmp_path):
    saved = save_scan(ip_scan, root=tmp_path / "data")
    records = {r.ip: r for r in ips_from_ioc_file(saved.ioc_csv)}
    assert records["45.33.32.9"].mail_count == 2
    assert records["45.33.32.9"].found_in == {"Mail server (Received)"}
    with pytest.raises(ValueError):
        ips_from_ioc_file(saved.mail_csv)


def test_ioc_file_from_elsewhere_can_hold_not_real_ips(tmp_path):
    path = tmp_path / "iocs_other.csv"
    path.write_text("mail_id,mail_file,mail_sha256,type,value,context\n"
                    "1,a.eml,,ipv4,10.0.0.5,body_ipv4\n2,b.eml,,ipv4,8.8.8.8,header_ip\n", encoding="utf-8")
    records = ips_from_ioc_file(path)
    assert [r.ip for r in records] == ["8.8.8.8", "10.0.0.5"]                # not-real IPs last
    assert not records[1].kind.real


def test_realness_uses_the_lookup_tags():
    public = classify_ip("8.8.8.8")
    assert realness(public, IpSummary())[0] == "✓ Public"
    assert realness(public, IpSummary(flags=["Tor exit node"]))[:2] == ("⚠ Tor exit node", "warn")
    assert realness(public, IpSummary(flags=["vpn"]))[0] == "⚠ VPN / proxy"
    assert realness(public, IpSummary(flags=["cloud"]))[0] == "✓ Public · cloud / hosting"
    assert realness(classify_ip("10.0.0.1"), IpSummary())[0] == "✕ Private (LAN)"


@responses.activate
def test_location_without_a_key_uses_ipwhois():
    responses.get("https://ipwho.is/8.8.8.8", json={
        "ip": "8.8.8.8", "success": True, "country": "United States", "country_code": "US", "region": "California",
        "city": "San Jose", "latitude": 37.3, "longitude": -121.9, "connection": {"asn": 15169, "org": "Google LLC"},
        "timezone": {"id": "America/Los_Angeles"}})
    result = IPinfoProvider().enrich("ipv4", "8.8.8.8")
    assert result.success and result.raw["source"] == "ipwho.is"
    assert result.raw["org"] == "AS15169 Google LLC" and result.raw["loc"] == "37.3,-121.9"
    info = summarize({"ipinfo": result})
    assert info.location == "San Jose, California, US" and info.network == "AS15169 Google LLC"


@responses.activate
def test_location_with_a_token_uses_ipinfo():
    responses.get("https://ipinfo.io/1.1.1.1/json", json={"ip": "1.1.1.1", "city": "Sydney", "country": "AU",
                                                          "org": "AS13335 Cloudflare"})
    result = IPinfoProvider(api_key="tok").enrich("ipv4", "1.1.1.1")
    assert responses.calls[0].request.headers["Authorization"] == "Bearer tok"
    assert summarize({"ipinfo": result}).location == "Sydney, AU"


@responses.activate
def test_ipwhois_error_answer():
    responses.get("https://ipwho.is/8.8.8.8", json={"success": False, "message": "Reserved range"})
    assert "Reserved range" in (IPinfoProvider().enrich("ipv4", "8.8.8.8").error or "")


@responses.activate
def test_shodan_tags_and_unknown_ip():
    responses.get("https://internetdb.shodan.io/5.5.5.5", json={
        "ip": "5.5.5.5", "ports": [22, 443], "tags": ["tor"], "vulns": ["CVE-2023-1"], "hostnames": []})
    responses.get("https://internetdb.shodan.io/6.6.6.6", status=404, json={"detail": "No information available"})
    seen = ShodanInternetDBProvider().enrich("ipv4", "5.5.5.5")
    assert seen.verdict == "suspicious" and "port:22" in seen.tags
    info = summarize({"shodan": seen})
    assert info.shodan == "ports 22, 443; 1 CVEs" and "tor" in info.flags
    never = ShodanInternetDBProvider().enrich("ipv4", "6.6.6.6")
    assert never.success and summarize({"shodan": never}).shodan == "nothing open"


def test_summary_takes_the_worst_verdict_and_lists_errors():
    info = summarize({
        "abuseipdb": EnrichmentResult("abuseipdb", verdict="malicious", score=88.0,
                                      raw={"data": {"totalReports": 7, "countryCode": "RU", "isTor": True,
                                                    "usageType": "Data Center/Web Hosting/Transit"}}),
        "virustotal": EnrichmentResult("virustotal", verdict="clean", raw={"data": {"attributes": {
            "last_analysis_stats": {"malicious": 2, "suspicious": 1, "harmless": 60, "undetected": 10}}}}),
        "otx": EnrichmentResult("otx", error="HTTP 403: Forbidden"),
    })
    assert info.verdict == "malicious" and info.abuse == "88% (7 reports)" and info.location == "RU"
    assert info.virustotal == "3 / 73 engines"
    assert "Tor exit node" in info.flags and info.errors == ["otx: HTTP 403: Forbidden"]


# ---------------------------------------------------------------------------
# The page
# ---------------------------------------------------------------------------

def test_ip_page_lists_and_filters(ip_scan, qtbot, monkeypatch):
    from app.dashboard import PAGE_INTEL, DashboardWindow

    monkeypatch.setattr("app.dashboard.get_api_key", lambda _slug: None)
    save_scan(ip_scan)                                     # an older saved IOC file exists
    window = DashboardWindow()
    qtbot.addWidget(window)
    window.select_nav_button(PAGE_INTEL)
    assert window.ip_source_combo.currentText().endswith(".csv")
    window.show_scan(ip_scan)                              # a new scan is shown at once
    window.select_nav_button(PAGE_INTEL)
    assert window.ip_source_combo.currentText() == "Current scan"
    ips = [window.ip_table.item(r, 0).text() for r in range(window.ip_table.rowCount())]
    assert ips == ["45.33.32.9", "8.8.4.4"]                                  # most mails first
    assert "2 real (public)" in window.ip_summary_label.text()
    # services that need a key cannot be ticked without one; the free ones are ticked
    assert window.ip_provider_boxes["ipinfo"].isChecked() and window.ip_provider_boxes["shodan"].isChecked()
    assert not window.ip_provider_boxes["abuseipdb"].isEnabled()

    window.ip_filter_combo.setCurrentIndex(window.ip_filter_combo.findData("fake"))
    assert window.ip_table.rowCount() == 0
    window.ip_filter_combo.setCurrentIndex(window.ip_filter_combo.findData("all"))
    window.ip_search.setText("45.33")
    assert window.ip_table.rowCount() == 1
    window.ip_table.selectRow(0)
    texts = [w.text() for w in window.ip_detail_box.parentWidget().findChildren(type(window.ip_summary_label))]
    assert any("REAL INTERNET ADDRESS" in t for t in texts)

    # a lookup result lands in the table and in the scan (the Dash page uses it)
    window.on_ip_looked_up("45.33.32.9", {"abuseipdb": EnrichmentResult(
        "abuseipdb", "ipv4", "45.33.32.9", verdict="malicious", score=90.0, raw={"data": {"totalReports": 3}})})
    row = 0
    assert window.ip_table.item(row, 6).text() == "90% (3 reports)"
    assert window.ip_table.item(row, 9).text() == "malicious"
    window.on_ip_looked_up("8.8.4.4", {"shodan": EnrichmentResult("shodan", raw={"tags": ["tor"], "ports": []})})
    window.ip_filter_combo.setCurrentIndex(window.ip_filter_combo.findData("anon"))
    window.ip_search.setText("")
    assert [window.ip_table.item(r, 0).text() for r in range(window.ip_table.rowCount())] == ["8.8.4.4"]
    assert window.ip_table.item(0, 1).text() == "⚠ Tor exit node"
    rec = next(r for r in window._ip_records if r.ip == "45.33.32.9")
    assert ip_scan.enrichments_for(rec.ioc_id)[0]["provider"] == "abuseipdb"


def test_private_ips_are_never_looked_up(ip_scan, qtbot, monkeypatch):
    from app.dashboard import PAGE_INTEL, DashboardWindow

    started: list = []
    monkeypatch.setattr("app.dashboard.IpLookupWorker.start", lambda self: started.append(list(self._ips)))
    window = DashboardWindow()
    qtbot.addWidget(window)
    window.show_scan(ip_scan)
    window.select_nav_button(PAGE_INTEL)
    window.analyse_ips(selected_only=False)
    assert started and {ip for ip, _t in started[0]} == {"45.33.32.9", "8.8.4.4"}
    window._ip_records.append(type(window._ip_records[0])("10.0.0.9", "ipv4"))   # e.g. from another IOC file
    window._ip_worker = None
    window.ip_table.selectAll()
    window.analyse_ips(selected_only=True)
    assert "10.0.0.9" not in {ip for ip, _t in started[-1]}                    # never sent online
