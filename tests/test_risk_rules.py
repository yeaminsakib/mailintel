"""
tests/test_risk_rules.py
The user's own risk scoring rules: points, switches and Low / Medium / High limits,
from the settings screen to every place that shows a score or a level.
"""
from __future__ import annotations

import json
import shutil
from dataclasses import replace
from pathlib import Path

import pytest
from PyQt6.QtWidgets import QLabel, QMessageBox
from typer.testing import CliRunner

from core import header_analysis
from core.correlation.campaign_clustering import CampaignClusterer
from core.enrichment.manager import _PROVIDER_CLASSES
from core.ioc.flags import SUBJECT_PATTERNS
from core.scan import scan_folder
from core.scoring import RiskScorer, score_emails
from core.scoring.rules import (
    FINDING_BY_KEY,
    FINDINGS,
    LIMITS,
    RulesError,
    default_rules,
    load_rules,
    reset_rules,
    rules_path,
    save_rules,
)
from tests.test_dashboard_mail_risk import ORDINARY, PHISH


def changed(weights=None, on=None, limits=None, **levels):
    base = default_rules()
    return replace(base, weights={**base.weights, **(weights or {})}, enabled={**base.enabled, **(on or {})},
                   limits={**base.limits, **(limits or {})}, **levels)


def points(result) -> dict[str, float]:
    return {f.factor: f.points for f in result.breakdown}


#: a VirusTotal answer in which every engine flags the indicator
VT_ALL = {"provider": "virustotal",
          "raw": {"data": {"attributes": {"last_analysis_stats": {"malicious": 70}}}}}

#: one input per finding of a mail / of an indicator that makes the program detect it
MAIL_CASES = {
    "spf_fail": {"auth_results": {"spf": "softfail"}},
    "dkim_fail": {"auth_results": {"dkim": "fail"}},
    "dmarc_fail": {"auth_results": {"dmarc": "fail"}},
    "reply_to_mismatch": {"from_addr": "a@corp.com", "reply_to": "b@evil.net"},
    "return_path_mismatch": {"return_path_mismatch": True},
    "display_name_spoof": {"display_name_spoof": True},
    "dangerous_attachment": {"attachments": [{"filename": "run.exe"}]},
    "macro_attachment": {"attachments": [{"filename": "a.docm"}]},
    **{f"subject_{name}": {"subject_patterns": [name]} for name in SUBJECT_PATTERNS},
}
IOC_CASES = {
    "homoglyph_domain": ("domain", "paypa1.com", [], 1),
    "typosquat_domain": ("domain", "paypall.com", [], 1),
    "ioc_frequency": ("ipv4", "8.8.8.8", [], 20),
    "virustotal": ("ipv4", "8.8.8.8", [VT_ALL], 1),
    "abuseipdb": ("ipv4", "8.8.8.8", [{"provider": "abuseipdb", "score": 100}], 1),
    "domain_age": ("domain", "zzqqxxyy.org", [{"provider": "rdap", "raw": {"_tags": ["age:2d"]}}], 1),
    "abusech": ("url", "http://zzqqxxyy.org/a", [{"provider": "abusech", "verdict": "malicious"}], 1),
    "otx": ("ipv4", "8.8.8.8", [{"provider": "otx", "verdict": "malicious"}], 1),
    "shodan": ("ipv4", "8.8.8.8", [{"provider": "shodan", "verdict": "malicious"}], 1),
    "hidden_sender": ("ipv4", "8.8.8.8", [{"provider": "shodan", "verdict": "unknown", "raw": {"tags": ["tor"]}}], 1),
}


class TestEveryFindingIsConfigurable:
    def test_detectors_and_list_agree(self) -> None:
        assert len(FINDING_BY_KEY) == len(FINDINGS)
        for name in SUBJECT_PATTERNS:
            assert f"subject_{name}" in FINDING_BY_KEY
        for service in set(_PROVIDER_CLASSES) - {"ipinfo", "rdap"}:      # ipinfo only gives a place
            assert service in FINDING_BY_KEY
        assert all(f.name and f.description for f in FINDINGS)

    def test_every_header_warning_has_a_rule(self) -> None:
        """A bad / warning check on the Headers page can always be given points."""
        raw = [("From", '"ceo@corp.com" <x@evil.org>'), ("Reply-To", "y@other.net"), ("Return-Path", "<b@third.io>"),
               ("Date", "Mon, 1 Jan 2024 10:00:00 +0000"),
               ("Authentication-Results", "mx; spf=softfail; dkim=permerror; dmarc=fail"),
               ("Received", "from a ([8.8.8.8]) by b; Mon, 8 Jan 2024 09:00:00 +0000"),
               ("Received", "from c ([1.1.1.1]) (may be forged) by d; Mon, 8 Jan 2024 10:00:00 +0000")]
        seen = set()
        for lines in (raw, [("From", "a@b.com")]):
            for check in header_analysis.analyze_mail({"raw_headers_json": json.dumps(lines)}).checks:
                if check.level in ("bad", "warn"):
                    assert check.finding in FINDING_BY_KEY, check.title
                seen.add(check.finding)
        assert {"auth_weak", "hop_forged", "hop_time_reversed", "date_far_off", "message_id_missing",
                "no_received", "auth_missing"} <= seen

    @pytest.mark.parametrize("key", MAIL_CASES)
    def test_mail_finding_follows_weight_and_switch(self, key: str) -> None:
        def score(rules):
            return RiskScorer(rules=rules).score_email(**MAIL_CASES[key]).score
        before = score(default_rules())
        assert before == default_rules().weights[key] > 0
        limits = {x.key: 100.0 for x in LIMITS}
        assert score(changed({key: 37}, limits=limits)) == 37
        assert score(changed(on={key: False})) == 0

    @pytest.mark.parametrize("key", IOC_CASES)
    def test_indicator_finding_follows_weight_and_switch(self, key: str) -> None:
        kind, value, lookups, frequency = IOC_CASES[key]

        def score(**kw):
            others = {k: False for k in IOC_CASES if k != key}
            rules = changed(kw.get("weights"), {**others, key: kw.get("on", True)})
            return RiskScorer(rules=rules).score_ioc(kind, value, lookups, frequency).score
        assert score(weights={key: 37}) == 37
        assert score(weights={key: 8}) == 8
        assert score(on=False) == 0


class TestCalculation:
    def test_switching_a_finding_off_keeps_the_detection(self) -> None:
        result = RiskScorer(rules=changed(on={"spf_fail": False, "dangerous_attachment": False})).score_email(
            auth_results={"spf": "fail"}, attachments=[{"filename": "a.js"}])
        assert result.score == 0 and result.breakdown == []
        assert {"spf_failure", "script_execution"} <= set(result.behaviour_tags)

    def test_shared_limit(self) -> None:
        bad = {"auth_results": {"spf": "fail", "dkim": "fail", "dmarc": "fail"}}
        assert RiskScorer(rules=default_rules()).score_email(**bad).score == 15
        assert RiskScorer(rules=changed(limits={"auth": 40})).score_email(**bad).score == 19

    @pytest.mark.parametrize(("weight", "expected"), [(35, 35), (20, 20), (50, 50), (80, 80), (100, 100)])
    def test_weight_of_the_riskiest_indicator_always_has_an_effect(self, weight, expected) -> None:
        rules = changed({"virustotal": 100, "ioc_intelligence": weight})
        scorer = RiskScorer(rules=rules)
        ioc = scorer.score_ioc("ipv4", "8.8.8.8", [VT_ALL])
        assert scorer.score_email(ioc_scores={"8.8.8.8": ioc}).score == expected

    @pytest.mark.parametrize(("days", "expected"), [(2, 15), (12, 10.5), (60, 6), (900, 0)])
    def test_domain_age_kept_with_a_scan_is_used(self, days, expected) -> None:
        """Regression: the age was looked for in a place where a scan does not keep it."""
        rows = [{"provider": "rdap", "verdict": "suspicious", "score": 70, "raw": {"_tags": [f"age:{days}d"]}}]
        assert RiskScorer().score_ioc("domain", "zzqqxxyy.org", rows).score == expected

    def test_optional_findings_are_off_until_switched_on(self, tmp_path: Path) -> None:
        (tmp_path / "a.eml").write_text(ORDINARY, encoding="utf-8")
        session = scan_folder(tmp_path)
        before = score_emails(RiskScorer(rules=default_rules()), session, session.mails)[1]
        rules = changed({"auth_missing": 7, "link_in_mail": 4}, {"auth_missing": True, "link_in_mail": True})
        after = score_emails(RiskScorer(rules=rules), session, session.mails)[1]
        assert "auth_missing" not in points(before)
        assert points(after)["auth_missing"] == 7 and points(after)["link_in_mail"] == 4
        assert after.score == before.score + 11

    def test_everything_off_gives_zero_everywhere(self, tmp_path: Path) -> None:
        (tmp_path / "a.eml").write_text(PHISH, encoding="utf-8")
        (tmp_path / "b.eml").write_text(PHISH.replace("phish1", "phish2"), encoding="utf-8")
        session = scan_folder(tmp_path)
        scorer = RiskScorer(rules=changed(on={f.key: False for f in FINDINGS}))
        scores = {k: v.score for k, v in score_emails(scorer, session, session.mails).items()}
        assert set(scores.values()) == {0}
        camps = CampaignClusterer(risk_scorer=scorer).cluster_emails(session.mails, session.iocs_by_mail(), scores)
        assert [(c.risk_score, c.severity) for c in camps] == [(0, "LOW")]


class TestLevels:
    def test_defaults_keep_the_old_limits(self) -> None:
        rules = default_rules()
        assert [rules.level(x) for x in (0, 24.9, 25, 49.9, 50, 100)] == \
            ["LOW", "LOW", "MEDIUM", "MEDIUM", "HIGH", "HIGH"]

    def test_every_score_has_exactly_one_level(self) -> None:
        rules = changed(low_max=30, high_min=80)
        levels = [rules.level(x / 10) for x in range(1001)]
        assert levels == ["LOW"] * 310 + ["MEDIUM"] * 490 + ["HIGH"] * 201

    @pytest.mark.parametrize(("low", "high", "words"), [
        (60, 40, "overlap"), (50, 50, "overlap"), (49, 50, "Medium"), (-1, 50, "whole numbers"),
        (20, 101, "whole numbers"), (20.5, 50, "whole numbers")])
    def test_conflicting_limits_are_not_saved(self, low, high, words) -> None:
        with pytest.raises(RulesError, match=words):
            save_rules(changed(low_max=low, high_min=high))
        assert not rules_path().exists()

    def test_bad_points_are_not_saved(self) -> None:
        with pytest.raises(RulesError, match="SPF failed: the points"):
            save_rules(changed({"spf_fail": 101}))
        with pytest.raises(RulesError, match="Raise the limit"):
            save_rules(changed({"spf_fail": 30}))


class TestFile:
    def test_saved_rules_are_used_by_every_new_scorer(self) -> None:
        save_rules(changed({"reply_to_mismatch": 44}, low_max=30, high_min=40))
        scorer = RiskScorer()                                       # as after a restart
        result = scorer.score_email(from_addr="a@corp.com", reply_to="b@evil.net")
        assert result.score == 44 and scorer.rules.level(result.score) == "HIGH"
        assert reset_rules() == default_rules() == load_rules()

    def test_each_user_has_their_own_rules(self, monkeypatch, tmp_path) -> None:
        for user, weight in (("ann", 11), ("bob", 22)):
            monkeypatch.setenv("MAILINTEL_SETTINGS", str(tmp_path / user / "settings.json"))
            save_rules(changed({"reply_to_mismatch": weight}))
        assert load_rules().weights["reply_to_mismatch"] == 22
        monkeypatch.setenv("MAILINTEL_SETTINGS", str(tmp_path / "ann" / "settings.json"))
        assert load_rules().weights["reply_to_mismatch"] == 11
        monkeypatch.setenv("MAILINTEL_SETTINGS", str(tmp_path / "new" / "settings.json"))
        assert load_rules() == default_rules()

    @pytest.mark.parametrize("text", ["{broken", "[]", "null", '{"findings": 3, "thresholds": []}',
                                      '{"thresholds": {"low_max": 90, "high_min": 10}}',
                                      '{"findings": {"spf_fail": {"weight": "x", "enabled": 1}, "gone": {}}}'])
    def test_a_broken_file_gives_the_defaults(self, text: str) -> None:
        rules_path().write_text(text, encoding="utf-8")
        assert load_rules() == default_rules()

    def test_older_file_without_a_new_finding(self) -> None:
        rules_path().write_text('{"findings": {"dkim_fail": {"enabled": false, "weight": 9}}}', encoding="utf-8")
        rules = load_rules()
        assert not rules.is_on("dkim_fail") and rules.weights["dkim_fail"] == 9
        assert rules.is_on("spf_fail") and rules.weights["spf_fail"] == 6


@pytest.fixture
def window(qtbot, tmp_path, monkeypatch):
    import app.config_page as cp
    from app.dashboard import DashboardWindow

    for name in ("get_api_key", "set_api_key"):
        monkeypatch.setattr(cp, name, lambda *a: None)
    folder = tmp_path / "m"
    folder.mkdir()
    (folder / "p.eml").write_text(PHISH, encoding="utf-8")
    (folder / "o.eml").write_text(ORDINARY, encoding="utf-8")
    w = DashboardWindow()
    qtbot.addWidget(w)
    w.show_scan(scan_folder(folder))
    w.type_filter.setCurrentIndex(w.type_filter.findText("All Types"))
    return w


def mail_risk(window, value: str) -> str:
    return next(window.ioc_table.item(r, 3).text() for r in range(window.ioc_table.rowCount())
                if window.ioc_table.item(r, 0).text() == value)


class TestScreen:
    def test_one_row_per_finding(self, window) -> None:
        panel = window.config_page.risk_panel
        assert list(panel.checks) == list(panel.weights) == [f.key for f in FINDINGS]
        texts = [x.text() for x in panel.findChildren(QLabel)]
        assert "Custom Risk Scoring Rules" in texts
        assert panel.default_labels["spf_fail"].text() == "6"
        assert not panel.weights["otx"].isEnabled() and "off" in panel.default_labels["otx"].text()

    def test_ranges_move_together(self, window) -> None:
        panel = window.config_page.risk_panel
        panel.high_min.setValue(80)
        assert panel.medium_max.value() == 79
        panel.medium_min.setValue(31)
        assert panel.low_max.value() == 30
        assert "Low 0-30" in panel.level_note.text() and "High 80-100" in panel.level_note.text()

    def test_save_changes_every_screen(self, window, qtbot) -> None:
        panel = window.config_page.risk_panel
        assert mail_risk(window, "evil-pay.org") == "HIGH RISK" and window.kpi_cards["high_risk"].text() == "1"
        score = window._load_mail_scores[2 if window.session.mails[1]["filename"] == "p.eml" else 1]
        panel.high_min.setValue(int(score) + 5)
        assert panel.has_unsaved_changes() and mail_risk(window, "evil-pay.org") == "HIGH RISK"   # not before Save
        with qtbot.waitSignal(panel.saved):
            panel.save_button.click()
        assert "Saved" in panel.status.text()
        assert mail_risk(window, "evil-pay.org") == "MEDIUM RISK" and window.kpi_cards["high_risk"].text() == "0"
        assert str(int(score) + 5) in window.high_risk_note.text()
        assert f"High {int(score) + 5}-100" in window.ioc_table.horizontalHeaderItem(3).toolTip()
        window.load_graph_data()
        assert all(c.severity == window.scorer.rules.level(c.risk_score) for c in window._current_campaigns)

        for check in panel.checks.values():
            check.setChecked(False)
        panel.save_button.click()
        assert set(window._load_mail_scores.values()) == {0.0}
        assert mail_risk(window, "evil-pay.org") == "LOW RISK"

    def test_weight_above_its_shared_limit_raises_the_limit(self, window) -> None:
        panel = window.config_page.risk_panel
        panel.weights["spf_fail"].setValue(40)
        assert panel.limits["auth"].value() == 40
        assert panel.save()

    def test_conflict_is_explained_and_not_saved(self, window, monkeypatch) -> None:
        shown = []
        monkeypatch.setattr(QMessageBox, "warning", lambda *a, **k: shown.append(a[-1]))
        panel = window.config_page.risk_panel
        panel.low_max.setValue(70)
        assert not panel.save()
        assert "overlap" in shown[0] and "Not saved" in panel.status.text() and not rules_path().exists()

    def test_reset_asks_and_restores(self, window, monkeypatch) -> None:
        panel = window.config_page.risk_panel
        panel.weights["reply_to_mismatch"].setValue(1)
        panel.save()
        monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: QMessageBox.StandardButton.No)
        panel.reset()
        assert load_rules().weights["reply_to_mismatch"] == 1
        monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: QMessageBox.StandardButton.Yes)
        panel.reset()
        assert panel.rules() == load_rules() == default_rules() == window.scorer.rules

    def test_reopened_window_and_other_pages_keep_the_rules(self, window, qtbot) -> None:
        from app.config_page import ConfigPage

        panel = window.config_page.risk_panel
        panel.weights["dmarc_fail"].setValue(3)
        window.select_nav_button(0)
        window.select_nav_button(3)
        assert panel.weights["dmarc_fail"].value() == 3                # unsaved edits survive navigation
        panel.save()
        again = ConfigPage()
        qtbot.addWidget(again)
        assert again.risk_panel.weights["dmarc_fail"].value() == 3
        assert not again.risk_panel.has_unsaved_changes()


def test_command_line_uses_the_same_rules(tmp_path: Path) -> None:
    from cli.main import app

    shutil.copy(Path(__file__).parent / "fixtures" / "01_phishing_link.eml", tmp_path)
    save_rules(changed(low_max=0, high_min=2))
    out = CliRunner().invoke(app, ["scan", str(tmp_path), "--no-save"]).output
    out = " ".join(out.split())                     # the console wraps long lines
    assert "score >= 2)" in out and "1 high-risk mails" in out
