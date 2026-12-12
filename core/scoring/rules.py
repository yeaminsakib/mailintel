"""
core/scoring/rules.py
The user's risk scoring rules: which findings count, how many points each one
gives, and which scores are Low, Medium and High risk.

``FINDINGS`` lists every finding the program can detect.  The Config page draws
one row per entry and the scorer reads every weight from here.  Every detection rule
of ``core.detection.catalog`` has a finding with the same key; rules that are not
named here are added by ``_from_rules`` (switched off, because a detection only
gives points if the user wants it to).

The default points come from ``data/scoring_weights.yaml`` (``Finding.source``).
The user's own choices are kept in ``scoring_rules.json`` next to their settings
file (``~/.mailintel/``), so every user account of the computer has its own rules.
A missing, unreadable or partly wrong file never stops the program: whatever is
not usable falls back to its default.
"""
from __future__ import annotations

import json
import logging
import math
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from core import audit, settings
from core.detection.catalog import CATEGORIES, RULES
from core.detection.catalog import SENDER as _SENDER_RULES
from core.ioc.flags import SUBJECT_PATTERN_LABELS

logger = logging.getLogger(__name__)

WEIGHTS_PATH: Path = Path(__file__).resolve().parent.parent.parent / "data" / "scoring_weights.yaml"

LEVELS = ("LOW", "MEDIUM", "HIGH")

MAX_WEIGHT = 100
DEFAULT_LOW_MAX = 24
DEFAULT_HIGH_MIN = 50

# groups, in the order of the settings screen
SENDER = "Sender and sign-in checks"
SUBJECT = "Subject wording"
CONTENT = "Links and attachments"
INDICATOR = "Indicators (domains, IPs, links, files)"
HEADERS = "Header and delivery checks"
OWN = "Your blacklist and custom rules"
SUMMARY = "Combined findings"


class RulesError(ValueError):
    """The rules contradict each other; ``problems`` says what to change."""

    def __init__(self, problems: list[str]) -> None:
        super().__init__("\n".join(problems))
        self.problems = problems


@dataclass(frozen=True)
class Finding:
    """One thing the program can detect and the user can give points to."""

    key: str
    name: str
    description: str
    group: str
    weight: float                             # default points if the YAML file has none
    source: tuple[str, str] | None = None     # (section, key) in scoring_weights.yaml
    enabled: bool = True                      # counts by default
    limit: str = ""                           # key of the shared limit it falls under


@dataclass(frozen=True)
class Limit:
    """Most points that findings of the same kind can give together."""

    key: str
    name: str
    description: str
    points: float
    source: tuple[str, str]


LIMITS: tuple[Limit, ...] = (
    Limit("auth", "SPF, DKIM and DMARC together",
          "The three checks often fail together, so their points are added only up to this number.",
          15, ("auth_failure", "max_points")),
    Limit("subject", "Subject wording together",
          "A subject can match several kinds of wording; their points are added only up to this number.",
          6, ("subject_lure", "max_points")),
)


def subject_finding(pattern: str) -> str:
    """Finding key of a subject pattern of ``core.ioc.flags``."""
    return f"subject_{pattern}"


_SUBJECT_EXAMPLES = {
    "urgency": "Words such as urgent, action required or expires today.",
    "payment_invoice": "Words such as invoice, payment, refund or overdue.",
    "account_security": "Words such as verify, suspended, password or account locked.",
    "prize_gift": "Words such as winner, gift card, lottery or bitcoin.",
    "shipping": "Words such as parcel, delivery or tracking number.",
}

_BASE: tuple[Finding, ...] = (
    Finding("spf_fail", "SPF failed", "The sending server is not allowed to send for this domain (fail or softfail).",
            SENDER, 6, ("auth_failure", "spf_fail"), limit="auth"),
    Finding("dkim_fail", "DKIM failed", "The signature of the mail is not valid.",
            SENDER, 5, ("auth_failure", "dkim_fail"), limit="auth"),
    Finding("dmarc_fail", "DMARC failed", "The mail breaks the policy of the sender domain.",
            SENDER, 8, ("auth_failure", "dmarc_fail"), limit="auth"),
    Finding("auth_weak", "Sign-in check gave a weak result or an error",
            "SPF, DKIM or DMARC answered neutral, temperror or permerror.", SENDER, 5, enabled=False),
    Finding("auth_missing", "No sign-in check result",
            "The receiving server recorded no result for SPF, DKIM or DMARC.", SENDER, 5, enabled=False),
    Finding("reply_to_mismatch", "Reply-To goes to another domain",
            "Answers go to a different domain than the sender's.",
            SENDER, 10, ("reply_to_mismatch", "max_points")),
    Finding("return_path_mismatch", "Return-Path on another domain",
            "Bounces go to a different domain. Also normal for mailing services.",
            SENDER, 5, ("return_path_mismatch", "max_points")),
    Finding("display_name_spoof", "Display name shows another address",
            "The sender's name contains an address of a different domain.",
            SENDER, 10, ("display_name_spoof", "max_points")),

    *(Finding(subject_finding(name), label[:1].upper() + label[1:],
              _SUBJECT_EXAMPLES.get(name, "Wording found in the subject."),
              SUBJECT, 2, ("subject_lure", "points_per_category"), limit="subject")
      for name, label in SUBJECT_PATTERN_LABELS.items()),

    Finding("dangerous_attachment", "Dangerous attachment type",
            "A program, script or disk image, e.g. .exe, .js, .iso.",
            CONTENT, 15, ("dangerous_attachment", "max_points")),
    Finding("double_extension", "Attachment with a double extension",
            "A dangerous file that looks harmless, e.g. invoice.pdf.exe.",
            CONTENT, 15, ("dangerous_attachment", "max_points")),
    Finding("macro_attachment", "Office file with macros", "e.g. .docm, .xlsm, .pptm.",
            CONTENT, 12, ("dangerous_attachment", "macro_points")),
    Finding("any_attachment", "Any attachment", "The mail has at least one attached file, whatever its type.",
            CONTENT, 5, enabled=False),
    Finding("link_in_mail", "Link in the mail", "The mail contains at least one web link.",
            CONTENT, 5, enabled=False),
    Finding("ip_in_body", "IP address in the mail text", "A public IP address is written in the text.",
            CONTENT, 5, enabled=False),

    Finding("homoglyph_domain", "Look-alike characters in a domain",
            "Letters swapped for similar ones to copy a known brand, e.g. paypa1.com.",
            INDICATOR, 15, ("lookalike", "homoglyph_points")),
    Finding("typosquat_domain", "Misspelled brand domain",
            "One or two letters away from a known brand, e.g. paypall.com.",
            INDICATOR, 12, ("lookalike", "levenshtein_points")),
    Finding("ioc_frequency", "Seen in many mails",
            "Grows with the number of mails that contain the indicator.",
            INDICATOR, 10, ("ioc_frequency", "max_points")),
    Finding("virustotal", "VirusTotal detections",
            "Grows with the share of engines that flag it. Needs a lookup.",
            INDICATOR, 30, ("virustotal", "max_points")),
    Finding("abuseipdb", "AbuseIPDB reports",
            "Grows with the abuse confidence of the IP. Needs a lookup.",
            INDICATOR, 20, ("abuseipdb", "max_points")),
    Finding("domain_age", "New domain", "Full points in the first days, fewer later. Needs an RDAP lookup.",
            INDICATOR, 15, ("domain_age", "max_points")),
    Finding("abusech", "Known malware (abuse.ch)",
            "Listed by URLhaus, ThreatFox or MalwareBazaar. Needs a lookup.", INDICATOR, 30, enabled=False),
    Finding("otx", "AlienVault OTX threat reports",
            "Grows with the number of community reports. Needs a lookup.", INDICATOR, 20, enabled=False),
    Finding("shodan", "Risky server (Shodan)",
            "The IP has malicious or suspicious tags, or known weaknesses. Needs a lookup.",
            INDICATOR, 10, enabled=False),
    Finding("hidden_sender", "Tor, VPN or proxy address",
            "The IP hides who is really behind it. Needs a lookup.", INDICATOR, 10, enabled=False),

    Finding("message_id_missing", "No Message-ID", "Every normal mail program adds one.",
            HEADERS, 5, enabled=False),
    Finding("message_id_mismatch", "Message-ID from another domain",
            "The Message-ID was created by a different domain than the sender's.", HEADERS, 5, enabled=False),
    Finding("no_received", "No Received headers", "The delivery path is unknown.", HEADERS, 5, enabled=False),
    Finding("hop_forged", "Server name may be forged",
            "A receiving server could not confirm the name the sender gave.", HEADERS, 5, enabled=False),
    Finding("hop_time_reversed", "Delivery times run backwards",
            "A server has a time before the previous one: a wrong clock or a forged line.",
            HEADERS, 5, enabled=False),
    Finding("date_far_off", "Date far from the first delivery",
            "The Date header is more than a day away from the first server's time.", HEADERS, 5, enabled=False),

    Finding("blacklisted", "Indicator on your blacklist", "The mail contains something you put on the blacklist.",
            OWN, 50),
    Finding("custom_high", "Custom rule with high severity", "Counted once, also if several of these rules match.",
            OWN, 20, enabled=False),
    Finding("custom_medium", "Custom rule with medium severity", "Counted once, also if several of these rules match.",
            OWN, 10, enabled=False),
    Finding("custom_low", "Custom rule with low severity", "Counted once, also if several of these rules match.",
            OWN, 5, enabled=False),

    Finding("ioc_intelligence", "Riskiest indicator in the mail",
            "Half the score of the mail's riskiest indicator, up to this number (above 50: a larger share).",
            SUMMARY, 35, ("ioc_intelligence", "max_points")),
    Finding("campaign_size", "Size of the campaign",
            "Only for campaigns on the Graph page: grows with the number of mails.",
            SUMMARY, 15, ("campaign_size", "max_points")),
)

_POINTS = {"Low": 5, "Medium": 10, "High": 15}
_SPECIAL_POINTS = {"file_test_virus": 30, "qr_known_bad": 30}


def _from_rules() -> list[Finding]:
    """Findings of the detection rules that are not in the list above."""
    known = {f.key for f in _BASE}
    return [Finding(r.key, r.name, r.description, SENDER if r.category == _SENDER_RULES else r.category,
                    _SPECIAL_POINTS.get(r.key, _POINTS[r.severity]), enabled=False)
            for r in RULES if r.key not in known]


_GROUP_ORDER = (SENDER, SUBJECT, CONTENT, INDICATOR, HEADERS, *CATEGORIES, OWN, SUMMARY)
FINDINGS: tuple[Finding, ...] = tuple(
    sorted((*_BASE, *_from_rules()), key=lambda f: _GROUP_ORDER.index(f.group)))      # keeps the order in a group

FINDING_BY_KEY: dict[str, Finding] = {f.key: f for f in FINDINGS}
LIMIT_BY_KEY: dict[str, Limit] = {x.key: x for x in LIMITS}


def finding_keys(group: str) -> list[str]:
    """Keys of the findings of one group."""
    return [f.key for f in FINDINGS if f.group == group]


def _number(value: Any) -> float | None:
    """``value`` as a usable number of points (0-100), else None."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value) if math.isfinite(value) and 0 <= value <= MAX_WEIGHT else None


def _whole(value: Any) -> int | None:
    """``value`` as a whole score between 0 and 100, else None."""
    number = _number(value)
    return int(number) if number is not None and number == int(number) else None


@dataclass(frozen=True)
class RiskRules:
    """A complete set of rules.  Missing findings count as switched off."""

    weights: dict[str, float] = field(default_factory=dict)
    enabled: dict[str, bool] = field(default_factory=dict)
    limits: dict[str, float] = field(default_factory=dict)
    low_max: int = DEFAULT_LOW_MAX
    high_min: int = DEFAULT_HIGH_MIN

    # ------------------------------------------------------------------ used by the scorer
    def is_on(self, key: str) -> bool:
        return self.enabled.get(key, False)

    def points(self, key: str) -> float:
        """Points of a finding; 0 if it is switched off."""
        return self.weights.get(key, 0.0) if self.is_on(key) else 0.0

    def limit(self, key: str) -> float:
        return self.limits.get(key, float(MAX_WEIGHT))

    # ------------------------------------------------------------------ used wherever a level is shown
    @property
    def medium_min(self) -> int:
        return self.low_max + 1

    @property
    def medium_max(self) -> int:
        return self.high_min - 1

    def level(self, score: float) -> str:
        """``LOW``, ``MEDIUM`` or ``HIGH``.

        A score between two whole numbers (24.6 with Low up to 24) belongs to the
        lower level, so every score has exactly one level.
        """
        if score >= self.high_min:
            return "HIGH"
        return "MEDIUM" if score >= self.medium_min else "LOW"

    def is_high(self, score: float) -> bool:
        return self.level(score) == "HIGH"

    # ------------------------------------------------------------------ checks, file format
    def problems(self) -> list[str]:
        """What is wrong with these rules, in plain words (empty = fine)."""
        out: list[str] = []
        for f in FINDINGS:
            if _number(self.weights.get(f.key)) is None:
                out.append(f"{f.name}: the points must be a number from 0 to {MAX_WEIGHT}.")
        for x in LIMITS:
            limit = _number(self.limits.get(x.key))
            if limit is None:
                out.append(f"{x.name}: the limit must be a number from 0 to {MAX_WEIGHT}.")
                continue
            over = [f for f in FINDINGS if f.limit == x.key and self.points(f.key) > limit]
            if over:
                top = max(over, key=lambda f: self.points(f.key))
                out.append(f"{top.name} gives {self.points(top.key):g} points, but {x.name} may give at most "
                           f"{limit:g}. Raise the limit or lower the points.")
        low, high = _whole(self.low_max), _whole(self.high_min)
        if low is None or high is None:
            out.append(f"The Low and High risk limits must be whole numbers from 0 to {MAX_WEIGHT}.")
        elif high <= low:
            out.append(f"High risk starts at {high}, but Low risk goes up to {low}: the ranges overlap. "
                       "High risk must start above the Low range.")
        elif high == low + 1:
            out.append(f"Low risk ends at {low} and High risk starts at {high}, so no score is left for Medium risk. "
                       "Leave at least one score between them.")
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": 1,
            "findings": {f.key: {"enabled": self.is_on(f.key), "weight": self.weights.get(f.key, 0.0)}
                         for f in FINDINGS},
            "limits": {x.key: self.limit(x.key) for x in LIMITS},
            "thresholds": {"low_max": self.low_max, "high_min": self.high_min},
        }


# ---------------------------------------------------------------------------
# Defaults, loading and saving
# ---------------------------------------------------------------------------

def load_weights_file(path: Path | None = None) -> dict[str, Any]:
    """The scoring file (default points, file types, day limits) as a dict; ``{}`` if unusable."""
    path = path or settings.rule_file(WEIGHTS_PATH.name)
    if not path.is_file():
        logger.warning("Scoring weights file not found: %s - using defaults", path)
        return {}
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, yaml.YAMLError) as exc:
        logger.warning("Scoring weights file %s not read: %s", path, exc)
        return {}
    if not isinstance(data, dict):
        return {}
    return {name: section for name, section in data.items() if isinstance(section, dict)}


def default_rules(weights_file: dict[str, Any] | None = None) -> RiskRules:
    """The original scoring rules."""
    data = load_weights_file() if weights_file is None else weights_file

    def from_file(source: tuple[str, str] | None, fallback: float) -> float:
        value = _number(data.get(source[0], {}).get(source[1])) if source else None
        return fallback if value is None else value

    limits = {x.key: from_file(x.source, x.points) for x in LIMITS}
    weights: dict[str, float] = {}
    for f in FINDINGS:
        points = from_file(f.source, f.weight)
        if f.source:                              # a factor never gives more than its max_points
            points = min(points, from_file((f.source[0], "max_points"), MAX_WEIGHT))
        weights[f.key] = points
    return RiskRules(weights=weights, enabled={f.key: f.enabled for f in FINDINGS}, limits=limits)


def rules_path() -> Path:
    return settings.settings_path().with_name("scoring_rules.json")


def load_rules(weights_file: dict[str, Any] | None = None) -> RiskRules:
    """The user's rules; everything they did not set (or that is not usable) is the default."""
    default = default_rules(weights_file)
    path = rules_path()
    try:
        stored = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    except (OSError, ValueError) as exc:
        logger.warning("Scoring rules %s not read: %s", path, exc)
        stored = {}

    def section(name: str) -> dict[str, Any]:
        value = stored.get(name) if isinstance(stored, dict) else None
        return value if isinstance(value, dict) else {}

    weights, enabled, limits = dict(default.weights), dict(default.enabled), dict(default.limits)
    for key, row in section("findings").items():
        if key not in FINDING_BY_KEY or not isinstance(row, dict):
            continue
        weight = _number(row.get("weight"))
        if weight is not None:
            weights[key] = weight
        if isinstance(row.get("enabled"), bool):
            enabled[key] = row["enabled"]
    for key, value in section("limits").items():
        number = _number(value)
        if key in LIMIT_BY_KEY and number is not None:
            limits[key] = number
    for key in limits:                            # a file edited by hand: keep every weight effective
        limits[key] = max([limits[key]] + [weights[f.key] for f in FINDINGS if f.limit == key and enabled[f.key]])

    low, high = _whole(section("thresholds").get("low_max")), _whole(section("thresholds").get("high_min"))
    if low is None or high is None or high < low + 2:
        low, high = default.low_max, default.high_min
    return RiskRules(weights, enabled, limits, low, high)


def _changes(old: RiskRules, new: RiskRules) -> list[str]:
    """What was changed, one line each, for the history."""
    out = []
    for f in FINDINGS:
        a, b = old.points(f.key), new.points(f.key)
        if old.is_on(f.key) != new.is_on(f.key) or a != b:
            out.append(f"\"{f.name}\": {a:g} -> {b:g} points" + ("" if new.is_on(f.key) else " (off)"))
    if (old.low_max, old.high_min) != (new.low_max, new.high_min):
        out.append(f"levels: Low to {old.low_max}, High from {old.high_min} -> "
                   f"Low to {new.low_max}, High from {new.high_min}")
    out += [f"limit \"{x.name}\": {old.limit(x.key):g} -> {new.limit(x.key):g}"
            for x in LIMITS if old.limit(x.key) != new.limit(x.key)]
    return out


def save_rules(rules: RiskRules) -> None:
    """Store the user's rules.  Raises :class:`RulesError` if they contradict each other."""
    problems = rules.problems()
    if problems:
        raise RulesError(problems)
    path = rules_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    old = load_rules()
    tmp.write_text(json.dumps(rules.to_dict(), indent=2), encoding="utf-8")
    os.replace(tmp, path)
    for line in _changes(old, rules):
        audit.record("Risk scoring", line)


def reset_rules() -> RiskRules:
    """Forget the user's rules; returns the defaults."""
    rules_path().unlink(missing_ok=True)
    audit.record("Risk scoring", "back to the default rules")
    return default_rules()
