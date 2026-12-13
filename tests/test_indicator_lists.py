"""Whitelist and blacklist: entries, conflicts, precedence, and their effect on a scan."""
from __future__ import annotations

import json
from dataclasses import replace
from email.message import EmailMessage
from pathlib import Path

import pytest

from core import audit
from core.detection.config import DetectionConfig
from core.detection.engine import DetectionEngine
from core.detection.lists import (
    BLACKLIST,
    NEUTRAL,
    WHITELIST,
    ConflictError,
    DuplicateError,
    Entry,
    IndicatorLists,
    ListError,
    add_entry,
    broad_warning,
    change_entry,
    clean_value,
    guess_kind,
    lists_path,
    load_lists,
    make_entry,
    remove_entry,
    save_selection,
)
from core.parser.eml_parser import parse_eml_bytes
from core.scan import ScanSession
from core.scoring import RiskScorer
from core.scoring.mail_score import score_session_mail

SHA = "ab" * 32


def black(kind: str, value: str, below: bool = False) -> Entry:
    return make_entry(kind, value, BLACKLIST, below)


def white(kind: str, value: str, below: bool = False) -> Entry:
    """A whitelist entry that is ticked and saved."""
    return replace(make_entry(kind, value, WHITELIST, below), checked=True)


def mail(text: str) -> bytes:
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = "Ann <ann@corp-a.com>", "bob@corp-b.com", "Hi"
    msg["Message-ID"] = "<1@corp-a.com>"
    msg.set_content(text)
    return msg.as_bytes()


def result(text: str, lists: IndicatorLists, config: DetectionConfig | None = None, lookups: dict | None = None):
    engine = DetectionEngine(config or DetectionConfig(), lists)
    session = ScanSession(folder="t")
    session.add_mail(parse_eml_bytes(mail(text)), engine=engine)
    for ioc in session.iocs.values():
        if lookups and ioc["value"] in lookups:
            session.enrichments[ioc["id"]] = [lookups[ioc["value"]]]
    return score_session_mail(RiskScorer(engine=engine), session, session.mails[0])


class TestValues:
    @pytest.mark.parametrize(("typed", "kind", "stored"), [
        ("hxxps://Evil-Site[.]com/a", "url", "evil-site.com/a"), ("Evil-Site.com", "domain", "evil-site.com"),
        ("evil-site.com/login", "url", "evil-site.com/login"), ("8.8.8.8", "ip", "8.8.8.8"),
        ("8.8.8.9/24", "ip", "8.8.8.0/24"), ("2001:4860::8888", "ip", "2001:4860::8888"),
        (SHA.upper(), "hash", SHA), ("D" * 32, "hash", "d" * 32), ("Bob@Evil-Site.com", "email", "bob@evil-site.com")])
    def test_kind_and_stored_form(self, typed: str, kind: str, stored: str) -> None:
        assert guess_kind(typed) == kind
        assert clean_value(kind, typed) == stored

    @pytest.mark.parametrize(("kind", "value"), [
        ("domain", ""), ("domain", "com"), ("domain", "co.uk"), ("domain", "a b.com"), ("ip", "300.1.1.1"),
        ("ip", "0.0.0.0/0"), ("hash", "xyz"), ("email", "nobody"), ("url", "http://"), ("other", "x"),
        ("qr", "x" * 2001)])
    def test_wrong_values_are_refused(self, kind: str, value: str) -> None:
        with pytest.raises(ListError):
            clean_value(kind, value)


class TestLists:
    def test_add_change_remove_are_kept_and_logged(self) -> None:
        entry = black("domain", "evil-site.com")
        add_entry(entry)
        assert load_lists().entries == (entry,)
        change_entry(entry, black("domain", "evil-site.com", below=True))
        assert load_lists().entries[0].below
        remove_entry(load_lists().entries[0])
        assert load_lists().entries == ()
        assert len(audit.read()) == 3 and "removed" in audit.read()[0]["change"]

    def test_duplicate_and_conflict(self) -> None:
        add_entry(black("domain", "evil-site.com"))
        with pytest.raises(DuplicateError):
            add_entry(black("domain", "EVIL-site.com"))
        with pytest.raises(ConflictError) as caught:
            add_entry(white("domain", "evil-site.com"))
        assert caught.value.entry.classification == BLACKLIST
        assert load_lists().classify("domain", "evil-site.com").classification == BLACKLIST
        add_entry(white("domain", "evil-site.com"), replace_other=True)
        assert [e.classification for e in load_lists().entries] == [WHITELIST]
        add_entry(black("ip", "8.8.8.8"))
        with pytest.raises(DuplicateError):
            change_entry(load_lists().entries[1], white("domain", "evil-site.com"))

    def test_every_user_has_own_lists(self, tmp_path: Path, monkeypatch) -> None:
        for user, value in (("ann", "a-site.com"), ("bob", "b-site.com")):
            monkeypatch.setenv("MAILINTEL_SETTINGS", str(tmp_path / user / "settings.json"))
            add_entry(black("domain", value))
        assert [e.value for e in load_lists().entries] == ["b-site.com"]

    def test_damaged_file_and_wrong_rows(self) -> None:
        lists_path().write_text("{broken", encoding="utf-8")
        assert load_lists().entries == ()
        lists_path().write_text('{"entries": [5, {"kind": "domain", "value": "??", "classification": "blacklist"},'
                                '{"kind": "domain", "value": "a-site.com", "classification": "blacklist"},'
                                '{"kind": "domain", "value": "a-site.com", "classification": "whitelist"}]}',
                                encoding="utf-8")
        assert [(e.value, e.classification) for e in load_lists().entries] == [("a-site.com", BLACKLIST)]

    @pytest.mark.parametrize(("entry", "warns"), [
        (white("domain", "google.com"), True), (white("domain", "corp-a.com", True), True),
        (white("ip", "10.0.0.0/8"), True), (white("domain", "corp-a.com"), False), (white("ip", "8.8.8.8"), False),
        (black("domain", "google.com", True), False), (white("domain", "windows.net", True), True)])
    def test_broad_whitelist_entries_warn(self, entry: Entry, warns: bool) -> None:
        assert bool(broad_warning(entry)) is warns

    def test_new_whitelist_entry_is_not_ticked_and_has_no_effect(self) -> None:
        add_entry(make_entry("domain", "site-a.com", WHITELIST))
        lists = load_lists()
        assert [e.checked for e in lists.entries] == [False]
        assert lists.classify("domain", "site-a.com").classification == NEUTRAL

    def test_only_ticked_entries_are_whitelisted_and_it_is_kept(self) -> None:
        for name in ("a", "b", "c", "d"):
            add_entry(make_entry("domain", f"site-{name}.com", WHITELIST))
        save_selection({("domain", "site-a.com"): True, ("domain", "site-c.com"): True})     # several at once
        listed = {n: load_lists().classify("domain", f"site-{n}.com").classification for n in "abcd"}
        assert listed == {"a": WHITELIST, "b": NEUTRAL, "c": WHITELIST, "d": NEUTRAL}
        save_selection({("domain", "site-a.com"): False})
        assert load_lists().classify("domain", "site-a.com").classification == NEUTRAL
        assert len(load_lists().entries) == 4                                                # still in the list
        assert "no longer whitelisted: site-a.com" in audit.read()[0]["change"]

    def test_ticked_indicator_of_a_scan_is_added(self) -> None:
        save_selection({}, [make_entry("ip", "8.8.8.8", WHITELIST)])
        assert load_lists().classify("ipv4", "8.8.8.8").classification == WHITELIST
        add_entry(black("ip", "9.9.9.9"))
        with pytest.raises(ConflictError):
            save_selection({}, [make_entry("ip", "9.9.9.9", WHITELIST)])
        save_selection({("ip", "9.9.9.9"): True})                                           # no tick boxes there
        assert load_lists().classify("ipv4", "9.9.9.9").classification == BLACKLIST

    def test_edited_entry_has_to_be_ticked_again(self) -> None:
        save_selection({}, [make_entry("domain", "site-a.com", WHITELIST)])
        change_entry(load_lists().entries[0], make_entry("domain", "site-a.com", WHITELIST, note="partner"))
        assert load_lists().entries[0].checked                                              # only the note changed
        change_entry(load_lists().entries[0], make_entry("domain", "site-a.com", WHITELIST, below=True))
        assert not load_lists().entries[0].checked

    def test_unticked_entry_does_not_stop_the_blacklist(self) -> None:
        add_entry(make_entry("domain", "site-a.com", WHITELIST))
        add_entry(black("domain", "site-a.com"))
        assert [e.classification for e in load_lists().entries] == [BLACKLIST]

    def test_file_of_the_first_version_keeps_its_trust(self) -> None:
        row = {"kind": "domain", "value": "site-a.com", "classification": "whitelist"}
        lists_path().write_text(json.dumps({"version": 1, "entries": [row]}), encoding="utf-8")
        assert load_lists().classify("domain", "site-a.com").classification == WHITELIST
        lists_path().write_text(json.dumps({"version": 2, "entries": [row]}), encoding="utf-8")
        assert load_lists().classify("domain", "site-a.com").classification == NEUTRAL


class TestPrecedence:
    @pytest.mark.parametrize(("entries", "ioc", "wanted"), [
        # the more exact entry decides
        ([black("domain", "site-a.com", True), white("domain", "good.site-a.com")], ("domain", "good.site-a.com"),
         WHITELIST),
        ([black("domain", "site-a.com", True), white("domain", "good.site-a.com")], ("domain", "x.site-a.com"),
         BLACKLIST),
        ([white("domain", "site-a.com", True), black("url", "http://site-a.com/bad")], ("url", "https://site-a.com/bad"),
         BLACKLIST),
        ([white("domain", "site-a.com", True), black("url", "http://site-a.com/bad")], ("url", "http://site-a.com/ok"),
         WHITELIST),
        ([white("url", "site-a.com/app", True), black("domain", "site-a.com")], ("url", "http://site-a.com/app/x"),
         WHITELIST),
        ([white("url", "site-a.com/app", True), black("domain", "site-a.com")], ("url", "http://site-a.com/apple"),
         BLACKLIST),
        ([white("ip", "8.8.0.0/16"), black("ip", "8.8.8.8")], ("ipv4", "8.8.8.8"), BLACKLIST),
        ([black("ip", "8.8.0.0/16"), white("ip", "8.8.8.0/24")], ("ipv4", "8.8.8.8"), WHITELIST),
        ([black("domain", "site-a.com"), white("email", "ann@site-a.com")], ("email", "ann@site-a.com"), WHITELIST),
        ([black("domain", "site-a.com"), white("email", "ann@site-a.com")], ("email", "bob@site-a.com"), BLACKLIST),
        # without "below" only the exact domain
        ([black("domain", "site-a.com")], ("domain", "x.site-a.com"), NEUTRAL),
        ([black("domain", "site-a.com", True)], ("domain", "notsite-a.com"), NEUTRAL),
        ([black("ip", "8.8.8.8")], ("url", "http://8.8.8.8/x"), BLACKLIST),
        ([black("hash", SHA)], ("hash_sha256", SHA), BLACKLIST),
        ([black("domain", "site-a.com")], ("qr", "https://site-a.com/x"), BLACKLIST),
        # equally exact (only in a file edited by hand): the blacklist
        ([white("domain", "site-a.com"), black("domain", "site-a.com")], ("domain", "site-a.com"), BLACKLIST)])
    def test_most_exact_entry_decides(self, entries: list[Entry], ioc: tuple[str, str], wanted: str) -> None:
        assert IndicatorLists(entries).classify(*ioc).classification == wanted

    def test_reason_names_the_entry_that_lost(self) -> None:
        match = IndicatorLists([black("domain", "site-a.com", True), white("domain", "good.site-a.com")]).classify(
            "domain", "good.site-a.com")
        assert "good.site-a.com" in match.reason() and "blacklist entry site-a.com" in match.reason()


class TestEffectOnAScan:
    BAD = "See http://paypa1.com/x now"                    # a look-alike domain

    def test_blacklisted_indicator_is_marked_and_scores(self) -> None:
        plain = result("See http://site-a.com/ now", IndicatorLists())
        marked = result("See http://site-a.com/ now", IndicatorLists([black("domain", "site-a.com")]))
        assert "blacklisted" in {d.rule for d in marked.detections} and plain.score + 50 <= marked.score
        assert marked.ioc_scores["site-a.com"].classification == BLACKLIST

    def test_whitelisted_indicator_stays_visible_but_gives_no_points(self) -> None:
        plain = result(self.BAD, IndicatorLists())
        trusted = result(self.BAD, IndicatorLists([white("domain", "paypa1.com")]))
        assert plain.score > 0 and trusted.score == 0
        shown = [d for d in trusted.detections if d.rule == "homoglyph_domain"]
        assert shown and not any(d.counted for d in shown) and shown[0].classification == WHITELIST

    def test_unticked_entry_changes_nothing_in_a_scan(self) -> None:
        plain = result(self.BAD, IndicatorLists())
        listed = result(self.BAD, IndicatorLists([make_entry("domain", "paypa1.com", WHITELIST)]))
        assert (listed.score, listed.detections) == (plain.score, plain.detections) and plain.score > 0

    def test_trusted_site_does_not_hide_an_attack_in_its_link(self) -> None:
        text = "See http://site-a.com/setup.exe now"
        wide = result(text, IndicatorLists([white("domain", "site-a.com")]))
        hit = next(d for d in wide.detections if d.rule == "url_download")
        assert hit.counted and hit.classification == WHITELIST and "still counts" in hit.note
        exact = result(text, IndicatorLists([white("url", "site-a.com/setup.exe")]))
        assert not next(d for d in exact.detections if d.rule == "url_download").counted

    def test_scan_never_fills_a_list(self) -> None:
        result(self.BAD, load_lists())
        assert load_lists().entries == () and not lists_path().exists()

    def test_label_only_policy_keeps_the_points(self) -> None:
        lists = IndicatorLists([white("domain", "paypa1.com")])
        assert result(self.BAD, lists, DetectionConfig(whitelist_policy="label")).score == \
            result(self.BAD, IndicatorLists()).score

    def test_whitelist_does_not_hide_other_findings(self) -> None:
        text = self.BAD + " or http://paypall.com/"
        trusted = result(text, IndicatorLists([white("domain", "paypa1.com")]))
        assert trusted.score > 0
        assert any(d.rule == "typosquat_domain" and d.counted for d in trusted.detections)

    def test_whitelist_does_not_hide_a_lookup_report(self) -> None:
        report = {"provider": "virustotal", "verdict": "malicious", "score": 50.0, "raw": {"data": {"attributes": {
            "last_analysis_stats": {"malicious": 30, "suspicious": 0, "harmless": 30, "undetected": 0}}}}}
        trusted = result("See http://site-a.com/ now", IndicatorLists([white("domain", "site-a.com")]),
                         lookups={"site-a.com": report})
        shown = next(d for d in trusted.detections if d.rule == "virustotal")
        assert shown.counted and "Whitelisted, but reported" in shown.note and trusted.score > 0

    def test_blacklist_beats_the_noise_filter(self) -> None:
        """A blacklisted host is collected even where the noise filter leaves it out."""
        raw = (b"Received: from mail.google.com (mail.google.com [93.184.216.34]) by mx.corp-b.com; "
               b"Mon, 02 Nov 2026 10:00:00 +0000\r\n" + mail("Hello"))

        def values(lists: IndicatorLists) -> set[str]:
            session = ScanSession(folder="t")
            session.add_mail(parse_eml_bytes(raw), engine=DetectionEngine(DetectionConfig(), lists))
            return {i["value"] for i in session.iocs.values()}

        assert "mail.google.com" not in values(IndicatorLists())
        assert "mail.google.com" in values(IndicatorLists([black("domain", "mail.google.com")]))

    def test_noise_filter_change_needs_no_restart(self) -> None:
        from core import settings
        from core.ioc.whitelist import current_whitelist

        assert not current_whitelist().is_whitelisted("corp-a.com", context="sender")
        own = settings.user_rule_file("whitelist.yaml")
        own.write_text((settings.rule_file("whitelist.yaml")).read_text(encoding="utf-8").replace(
            "google.com", "corp-a.com"), encoding="utf-8")
        assert current_whitelist().is_whitelisted("corp-a.com", context="infrastructure")
