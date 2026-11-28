"""Campaign map: campaigns -> what their mails share -> the mails."""
from __future__ import annotations

from core.correlation import CampaignClusterer
from core.correlation.campaign_map import (
    ALONE_ID,
    CAMPAIGN_PREFIX,
    MAIL_PREFIX,
    SHARED_PREFIX,
    build_campaign_map,
    build_campaign_views,
    findings,
    mail_evidence,
    parse_shared_node_id,
    shared_node_id,
)


def _mail(mid: int, ip: str, frm: str, subject: str) -> dict:
    return {"id": mid, "first_hop_ip": ip, "from_addr": frm, "subject": subject, "filename": f"{mid}.eml",
            "headers_json": "{}"}


def _ioc(t: str, v: str, ctx: str) -> dict:
    return {"type": t, "value": v, "context": ctx, "frequency": 1}


RELAY = _ioc("ipv4", "213.105.180.140", "header_ip")          # the mailbox's own relay, in every mail


def _scan():
    mails = [
        _mail(1, "45.33.32.9", "a@spam.net", "Cheap pills now"),
        _mail(2, "45.33.32.9", "b@spam.net", "Win a car today"),
        _mail(3, "185.220.101.5", "c@evil.org", "Invoice overdue"),
        _mail(4, "203.0.113.77", "d@other.biz", "Lunch on friday"),
    ]
    iocs = {
        1: [RELAY, _ioc("domain", "spam.net", "sender_domain"), _ioc("domain", "pills.top", "url_domain")],
        2: [RELAY, _ioc("domain", "spam.net", "sender_domain"), _ioc("domain", "pills.top", "url_domain")],
        3: [RELAY, _ioc("hash_sha256", "a" * 64, "attachment_hash"), _ioc("hash_md5", "b" * 32, "attachment_hash")],
        4: [RELAY],
    }
    camps = CampaignClusterer().cluster_emails(mails, iocs)
    return mails, iocs, build_campaign_views(camps, mails, iocs)


def test_relays_of_the_mailbox_do_not_merge_unrelated_mails():
    _mails, _iocs, views = _scan()
    sizes = sorted(v.size for v in views)
    assert sizes == [1, 1, 2]                                  # not one big 4-mail campaign


def test_shared_evidence_and_headline():
    _mails, _iocs, views = _scan()
    big = views[0]
    assert big.size == 2
    kinds = [ev.kind for ev in big.shared]
    assert kinds[0] == "Sending IP"                            # most telling first
    assert {"Sender domain", "Link domain"} <= set(kinds)
    assert "Sending IP" in big.headline() and "both mails" in big.headline()
    assert all(ev.value != "213.105.180.140" for ev in big.shared)


def test_evidence_keeps_only_sender_side_data():
    ev = mail_evidence(_mail(1, "1.2.3.4", "x@y.z", "s"), [
        RELAY, _ioc("domain", "relay.example", "received_host"),
        _ioc("hash_md5", "b" * 32, "attachment_hash"), _ioc("hash_sha256", "a" * 64, "attachment_hash")])
    assert sorted(k for k, _ in ev.values()) == ["Attachment", "Sending IP"]


def test_findings_are_plain_sentences():
    _mails, _iocs, views = _scan()
    lines = findings(views)
    assert lines[0].startswith("2 of 4 mails belong to 1 campaign")
    assert "45.33.32.9" in lines[1]


def test_map_all_and_focused():
    _mails, _iocs, views = _scan()
    everything = build_campaign_map(views)
    ids = {n["id"] for n in everything.nodes}
    cid = views[0].campaign.campaign_id
    assert CAMPAIGN_PREFIX + cid in ids and ALONE_ID in ids
    assert not any(i.startswith(MAIL_PREFIX) for i in ids)     # mails only in the focused view
    focused = build_campaign_map(views, cid)
    ids = {n["id"] for n in focused.nodes}
    assert {MAIL_PREFIX + "1", MAIL_PREFIX + "2"} <= ids and ALONE_ID not in ids
    assert any(i.startswith(SHARED_PREFIX) for i in ids)
    assert "<script>" not in focused.nodes[0]["title"]
    assert "vis.Network" in focused.to_html()


def test_attacker_text_is_escaped():
    mails = [_mail(1, "9.9.9.9", "a@x.y", "<script>alert(1)</script>"),
             _mail(2, "9.9.9.9", "b@x.y", "<script>alert(1)</script>")]
    camps = CampaignClusterer().cluster_emails(mails, {})
    views = build_campaign_views(camps, mails, {})
    graph = build_campaign_map(views, views[0].campaign.campaign_id)
    assert all("<script>" not in n["title"] for n in graph.nodes)


def test_shared_node_id_round_trip():
    node = shared_node_id("CMP-001", "Link|http://a.b/c")
    assert parse_shared_node_id(node) == ("CMP-001", "Link|http://a.b/c")


def test_campaign_is_as_risky_as_its_riskiest_mail_and_listed_first():
    mails, iocs, _views = _scan()
    mails += [_mail(5, "9.9.9.9", "e@z.io", "Alpha"), _mail(6, "9.9.9.9", "f@z.io", "Beta"),
              _mail(7, "9.9.9.9", "g@z.io", "Gamma")]
    camps = CampaignClusterer().cluster_emails(mails, iocs, {1: 62.0, 2: 10.0})
    views = build_campaign_views(camps, mails, iocs)
    assert views[0].campaign.severity == "HIGH" and views[0].campaign.risk_score == 62.0
    assert views[0].size == 2 and views[1].size == 3            # risk before size
    assert views[1].campaign.severity == "LOW"
