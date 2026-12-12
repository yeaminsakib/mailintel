"""
core/scoring/risk_score.py
Explainable risk-scoring engine.

Computes a 0–100 risk score for individual IOCs and for whole emails by
combining threat-intel enrichment results, email authentication verdicts,
content analysis, typosquat detection, and frequency signals.  Every
point contribution is recorded as a ``(factor, points, reason)`` triple
so the UI can explain *why* a particular score was assigned.

Weights are loaded from ``data/scoring_weights.yaml`` — change that file
to retune the model with zero code edits.

Public API
----------
RiskScorer
    Stateless scorer initialised once with the YAML weights and brand list.
ScoreFactor
    Dataclass representing one factor's contribution.
IocScore / EmailScore
    Dataclasses holding the final clamped score plus the breakdown list.
"""
from __future__ import annotations

import logging
import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from email.utils import getaddresses
from pathlib import Path
from typing import Any

from core.detection.catalog import RULE_BY_KEY
from core.detection.engine import BLACKLIST_RULE, Detection, DetectionEngine, Hit, flag_words
from core.detection.lists import BLACKLIST, NEUTRAL, WHITELIST
from core.ioc.flags import SUBJECT_PATTERN_LABELS, related_domains

from .rules import FINDING_BY_KEY, RiskRules, load_rules, load_weights_file, subject_finding

logger = logging.getLogger(__name__)

#: How much of a finding's points a verdict is worth when the service gives no number.
_VERDICT_STRENGTH = {"malicious": 1.0, "suspicious": 0.5}

#: Upper bound on remembered lookalike results (cleared when reached).
_LOOKALIKE_CACHE_MAX = 100_000

# ---------------------------------------------------------------------------
# Data directory resolution
# ---------------------------------------------------------------------------

_DATA_DIR: Path = Path(__file__).resolve().parent.parent.parent / "data"


# ---------------------------------------------------------------------------
# Result data models
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ScoreFactor:
    """One factor's contribution to the overall risk score.

    Attributes
    ----------
    factor : str
        Short machine-readable identifier (e.g. ``'virustotal'``).
    points : float
        Points awarded (already clamped to the factor's max).
    reason : str
        Human-readable explanation for the UI.
    finding : str
        Key of the finding in :mod:`core.scoring.rules` whose rule gave the points.
    """

    factor: str
    points: float
    reason: str
    finding: str = field(default="", compare=False)


@dataclass
class IocScore:
    """Risk score for a single IOC.

    Attributes
    ----------
    score : float
        Final risk score clamped to [0, 100].
    breakdown : list[ScoreFactor]
        Every factor that contributed to the score.
    behaviour_tags : list[str]
        Tags for MITRE ATT&CK mapping.
    """

    score: float = 0.0
    breakdown: list[ScoreFactor] = field(default_factory=list)
    behaviour_tags: list[str] = field(default_factory=list)
    detections: list[Detection] = field(default_factory=list)     # rules that matched, also those without points
    classification: str = NEUTRAL                                 # whitelist, blacklist or neutral


@dataclass
class EmailScore:
    """Risk score for a whole email.

    Attributes
    ----------
    score : float
        Final risk score clamped to [0, 100].
    breakdown : list[ScoreFactor]
        Every factor that contributed to the score.
    behaviour_tags : list[str]
        Tags for MITRE ATT&CK mapping.
    ioc_scores : dict[str, IocScore]
        Per-IOC scores keyed by IOC value.
    """

    score: float = 0.0
    breakdown: list[ScoreFactor] = field(default_factory=list)
    behaviour_tags: list[str] = field(default_factory=list)
    ioc_scores: dict[str, IocScore] = field(default_factory=dict)
    detections: list[Detection] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Homoglyph table — visually similar character substitutions
# ---------------------------------------------------------------------------

# Maps Unicode look-alikes to their ASCII originals.  The detector
# normalises a domain through this table and compares against the brand
# list to find homoglyph attacks.
_HOMOGLYPH_MAP: dict[str, str] = {
    # Cyrillic
    "\u0430": "a",  # а → a
    "\u0435": "e",  # е → e
    "\u043e": "o",  # о → o
    "\u0440": "p",  # р → p
    "\u0441": "c",  # с → c
    "\u0445": "x",  # х → x
    "\u0443": "y",  # у → y
    "\u043d": "h",  # н → h
    "\u043a": "k",  # к → k
    "\u0456": "i",  # і → i
    # Greek
    "\u03b1": "a",  # α → a
    "\u03bf": "o",  # ο → o
    "\u03b5": "e",  # ε → e
    "\u03c1": "p",  # ρ → p
    # Common substitutions
    "\u0131": "i",  # ı (dotless i) → i
    "\u1d00": "a",  # ᴀ → a
    "\u026a": "i",  # ɪ → i
    "\u1e37": "l",  # ḷ → l
    "1":      "l",  # numeral 1 → l
    "0":      "o",  # numeral 0 → o
}


def _normalize_homoglyphs(s: str) -> str:
    """Replace homoglyph characters with their ASCII equivalents."""
    return "".join(_HOMOGLYPH_MAP.get(ch, ch) for ch in s)


def _has_homoglyphs(domain: str) -> bool:
    """Return True if *domain* contains any known homoglyph characters."""
    return any(ch in _HOMOGLYPH_MAP for ch in domain)


# ---------------------------------------------------------------------------
# Levenshtein distance (pure-Python, no external dependency)
# ---------------------------------------------------------------------------

def levenshtein(s: str, t: str) -> int:
    """Compute the Levenshtein edit distance between *s* and *t*."""
    if len(s) < len(t):
        return levenshtein(t, s)
    if len(t) == 0:
        return len(s)
    prev_row = list(range(len(t) + 1))
    for i, c1 in enumerate(s):
        curr_row = [i + 1]
        for j, c2 in enumerate(t):
            insertions = prev_row[j + 1] + 1
            deletions = curr_row[j] + 1
            substitutions = prev_row[j] + (c1 != c2)
            curr_row.append(min(insertions, deletions, substitutions))
        prev_row = curr_row
    return prev_row[-1]


def levenshtein_bounded(s: str, t: str, max_dist: int) -> int:
    """Edit distance between *s* and *t* if it is ``<= max_dist``, else ``max_dist + 1``.

    Same result as ``min(levenshtein(s, t), max_dist + 1)`` but stops as soon as no
    alignment can stay within *max_dist* (the smallest value of a row never
    decreases), which makes comparing unrelated strings almost free.
    """
    if len(s) < len(t):
        s, t = t, s
    if len(s) - len(t) > max_dist:
        return max_dist + 1
    prev_row = list(range(len(t) + 1))
    for i, c1 in enumerate(s, start=1):
        curr_row = [i]
        row_min = i
        for j, c2 in enumerate(t, start=1):
            value = min(prev_row[j] + 1, curr_row[j - 1] + 1, prev_row[j - 1] + (c1 != c2))
            curr_row.append(value)
            if value < row_min:
                row_min = value
        if row_min > max_dist:
            return max_dist + 1
        prev_row = curr_row
    return min(prev_row[-1], max_dist + 1)


# ---------------------------------------------------------------------------
# Brand list loader
# ---------------------------------------------------------------------------

def _load_brands(path: Path | None = None) -> list[str]:
    """Load brand domains from ``data/brands.txt``.

    Lines starting with ``#`` are comments; blank lines are skipped.
    Returns lowercase domain strings.
    """
    if path is None:
        path = _DATA_DIR / "brands.txt"
    if not path.is_file():
        logger.warning("Brand list not found: %s", path)
        return []
    brands: list[str] = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                brands.append(stripped.lower())
    return brands


# ---------------------------------------------------------------------------
# Domain extraction helper
# ---------------------------------------------------------------------------

_RE_EMAIL_DOMAIN = re.compile(r"@([a-zA-Z0-9._-]+\.[a-zA-Z]{2,})")


def _header_address_domain(value: str) -> str:
    """Domain of the *real* address in an address header.

    ``getaddresses`` separates display name and address, so
    ``"support@paypal.com" <x@evil.org>`` gives ``evil.org`` (a regex over the
    whole header would pick the fake ``paypal.com`` from the display name).
    """
    for _name, addr in getaddresses([value or ""]):
        if "@" in addr:
            return addr.rsplit("@", 1)[1].strip().strip("<>").lower()
    return _extract_domain(value)


def _extract_domain(addr: str) -> str:
    """Extract the domain part from an email address string."""
    match = _RE_EMAIL_DOMAIN.search(addr)
    if match:
        return match.group(1).lower()
    # Might already be a bare domain
    return addr.lower().strip()


# ---------------------------------------------------------------------------
# Main scorer
# ---------------------------------------------------------------------------

class RiskScorer:
    """Explainable risk scorer.

    Parameters
    ----------
    weights_path : Path or None
        Override path to the YAML weights file.
    brands_path : Path or None
        Override path to the brands list file.
    rules : RiskRules or None
        Points, switches and risk levels to use.  Default: the user's saved rules
        (Config > Risk scoring), which start as the values of the weights file.

    engine : DetectionEngine or None
        The detection rules and the whitelist / blacklist.  Default: the user's
        saved ones (Config > Detection rules).

    Detection and scoring are separate: a finding without points is still reported
    (``detections``, MITRE ATT&CK tag).  A *detection rule* that is switched off is
    not looked for at all, so it can give neither.
    """

    def __init__(
        self,
        weights_path: Path | None = None,
        brands_path: Path | None = None,
        rules: RiskRules | None = None,
        engine: DetectionEngine | None = None,
    ) -> None:
        self._weights = load_weights_file(weights_path)
        self.rules = rules if rules is not None else load_rules(self._weights)
        self.engine = engine if engine is not None else DetectionEngine(brands=_load_brands(brands_path))
        self.detect = self.engine.config               # which rules run, and their options
        self._brands = self.engine.brands
        # domain -> lookalike result.  The same domain shows up in many mails and the
        # brand comparison is the most expensive part of scoring, so remember it.
        self._lookalike_cache: dict[str, ScoreFactor | None] = {}

    def _w_section(self, section: str) -> dict[str, Any]:
        """Technical details of a factor (file types, day limits, ...)."""
        return self._weights.get(section, {})

    # -- the one place where a finding becomes points -----------------------

    def _factor(self, factor: str, finding: str, reason: str, strength: float = 1.0) -> ScoreFactor:
        """Points = the user's weight x how strong the finding is (0-1)."""
        points = self.rules.points(finding) * min(1.0, max(0.0, strength))
        return ScoreFactor(factor=factor, points=round(points, 1), reason=reason, finding=finding)

    def _add(self, breakdown: list[ScoreFactor], factor: ScoreFactor | None) -> None:
        """Count a factor unless the user switched its finding off."""
        if factor is not None and self.rules.is_on(factor.finding):
            breakdown.append(factor)

    def _limit(self, rule: str, option: str) -> int:
        """A limit of a detection rule; its default is in the weights file of this scorer."""
        section, key = RULE_BY_KEY[rule].option(option).from_file.split(".")
        value = self._w_section(section).get(key)
        if option not in self.detect.options.get(rule, {}) and isinstance(value, int):
            return value
        return self.detect.number(rule, option)

    def lookalike_reason(self, domain: str) -> str:
        """Why a domain looks like a protected brand, or ``""``."""
        factor = self._score_lookalike(domain)
        return factor.reason if factor else ""

    # ======================================================================
    # IOC-level scoring
    # ======================================================================

    def score_ioc(
        self,
        ioc_type: str,
        ioc_value: str,
        enrichment_results: list[dict[str, Any]] | None = None,
        frequency: int = 1,
    ) -> IocScore:
        """Compute the risk score for a single IOC.

        Parameters
        ----------
        ioc_type : str
            IOC type (``'ipv4'``, ``'domain'``, ``'url'``, ``'hash_*'``).
        ioc_value : str
            The IOC value.
        enrichment_results : list[dict]
            List of enrichment result dicts (with keys ``provider``,
            ``verdict``, ``score``, ``tags``, ``raw``).  May be empty.
        frequency : int
            How many times this IOC has been seen across all emails.

        Returns
        -------
        IocScore
        """
        result = IocScore()
        breakdown, tags = result.breakdown, result.behaviour_tags
        lookups = enrichment_results or []
        match = self.engine.classify(ioc_type, ioc_value)
        result.classification = match.classification
        trusted = match.classification == WHITELIST and self.detect.whitelist_policy == "trust"

        def found(factor: ScoreFactor, tag: str = "", always: bool = False, show: bool = True) -> None:
            """Report a finding; it gives points unless the whitelist trusts the indicator.

            Reports of lookup services count *always*: a whitelist entry must not hide
            that an indicator is known to be bad.
            """
            if show:
                result.detections.append(self.engine.detection(factor.finding, Hit(factor.reason, ioc_type, ioc_value)))
                if always and trusted:
                    result.detections[-1] = replace(result.detections[-1], counted=True,
                                                    note="Whitelisted, but reported by a lookup service")
            if always or not trusted:
                self._add(breakdown, factor)
                if tag:
                    tags.append(tag)

        # 0. The user's lists
        if match.classification == BLACKLIST:
            self._add(breakdown, self._factor(BLACKLIST_RULE, BLACKLIST_RULE, match.reason()))
            result.detections.append(Detection(BLACKLIST_RULE, "On your blacklist", "Blacklist", "High",
                                               f"{ioc_value} is blacklisted", ioc_type, ioc_value, BLACKLIST, True,
                                               match.reason()))
        elif match.classification == WHITELIST:
            breakdown.append(ScoreFactor("whitelisted", 0.0, match.reason()))

        # 1. Lookup services
        vt = self._detect_virustotal(lookups) if self.detect.is_on("virustotal") else None
        if vt:
            found(self._factor("virustotal", "virustotal", vt[1], vt[0]), "malware_delivery" if vt[0] > 0 else "",
                  always=True, show=vt[0] > 0)
        abuse = self._detect_abuseipdb(lookups) if self.detect.is_on("abuseipdb") else None
        if abuse:
            found(self._factor("abuseipdb", "abuseipdb", abuse[1], abuse[0]), always=True, show=abuse[0] > 0)
        for slug, label in (("abusech", "abuse.ch"), ("otx", "AlienVault OTX"), ("shodan", "Shodan")):
            report = self._detect_by_verdict(lookups, slug, label) if self.detect.is_on(slug) else None
            if report:
                found(self._factor(slug, slug, report[1], report[0]), always=True)
        if ioc_type in ("ipv4", "ipv6") and lookups and self.detect.is_on("hidden_sender"):
            hidden = self._detect_hidden_sender(ioc_type, ioc_value, lookups)
            if hidden:
                found(self._factor("hidden_sender", "hidden_sender", hidden))

        # 2. Domain age
        if ioc_type == "domain" and self.detect.is_on("domain_age"):
            age = self._detect_domain_age(lookups)
            if age:
                found(self._factor("domain_age", "domain_age", age[1], age[0]),
                      "newly_registered_domain" if age[0] >= 0.9 else "", show=age[0] > 0)

        # 3. Lookalike / typosquat (domain IOCs or domain in URL)
        check_domain = None
        if ioc_type == "domain":
            check_domain = ioc_value
        elif ioc_type == "url":
            rest = ioc_value.split("://", 1)[1] if "://" in ioc_value else ioc_value
            check_domain = rest.split("/")[0].split("?")[0].split("#")[0].split(":")[0].lower()
        if check_domain:
            lookalike = self._score_lookalike(check_domain)
            if lookalike:
                found(lookalike, "masquerading")

        # 4. Frequency
        often = self._score_frequency(frequency)
        if often:
            found(often)

        result.score = min(100.0, max(0.0, round(sum(f.points for f in breakdown), 1)))
        return result

    # ======================================================================
    # Email-level scoring
    # ======================================================================

    def score_email(
        self,
        *,
        auth_results: dict[str, str] | None = None,
        from_addr: str = "",
        reply_to: str = "",
        attachments: list[dict[str, str]] | None = None,
        ioc_scores: dict[str, IocScore] | None = None,
        urls: list[str] | None = None,
        return_path_mismatch: bool = False,
        display_name_spoof: bool = False,
        subject_patterns: list[str] | None = None,
        subject: str = "",
        other_findings: dict[str, str] | None = None,
    ) -> EmailScore:
        """Compute the risk score for a whole email.

        Parameters
        ----------
        auth_results : dict
            Keys: ``spf``, ``dkim``, ``dmarc`` with string verdicts.
        from_addr : str
            The ``From`` header value.
        reply_to : str
            The ``Reply-To`` header value.
        attachments : list[dict]
            List of dicts with ``filename`` and ``mime_type`` keys.
        ioc_scores : dict[str, IocScore]
            Pre-computed per-IOC scores keyed by IOC value.
        urls : list[str]
            URLs extracted from the email body.
        return_path_mismatch : bool
            The Return-Path (envelope sender) domain differs from the From domain.
        display_name_spoof : bool
            The From display name shows an address on a different domain.
        subject_patterns : list[str]
            Lure categories matched in the subject (see ``core.ioc.flags``).
        subject : str
            The subject itself, for the user's own words.
        other_findings : dict[str, str]
            Any further findings of :mod:`core.scoring.rules`: ``key -> reason``.

        Returns
        -------
        EmailScore
        """
        breakdown: list[ScoreFactor] = []
        tags: list[str] = []
        seen: list[Detection] = []

        def note(finding: str, reason: str) -> None:
            seen.append(self.engine.detection(finding, Hit(reason)))

        if auth_results is None:
            auth_results = {}
        if attachments is None:
            attachments = []
        if ioc_scores is None:
            ioc_scores = {}
        if urls is None:
            urls = []

        # 1. Authentication failures
        auth_factor, auth_tags = self._score_auth(auth_results, note)
        self._add_group(breakdown, auth_factor)
        tags.extend(auth_tags)

        # 2. Reply-To mismatch
        mismatch_factor = self._score_reply_to_mismatch(from_addr, reply_to)
        if mismatch_factor and self.detect.is_on("reply_to_mismatch"):
            note("reply_to_mismatch", mismatch_factor.reason)
            self._add(breakdown, mismatch_factor)
            tags.append("masquerading")

        # 2b. Envelope-sender, display-name and subject-wording signals
        if return_path_mismatch and self.detect.is_on("return_path_mismatch"):
            reason = "Return-Path (envelope sender) domain differs from the From domain"
            note("return_path_mismatch", reason)
            self._add(breakdown, self._factor("return_path_mismatch", "return_path_mismatch", reason))
            tags.append("masquerading")
        if display_name_spoof and self.detect.is_on("display_name_spoof"):
            reason = "The sender's display name shows an address on a different domain"
            note("display_name_spoof", reason)
            self._add(breakdown, self._factor("display_name_spoof", "display_name_spoof", reason))
            tags.append("masquerading")
        lures = flag_words(self.detect, subject, subject_patterns or [])
        for name in lures:
            if subject_finding(name) in FINDING_BY_KEY:
                note(subject_finding(name), f"Subject: {subject[:100]}" if subject else "Found in the subject")
        self._add_group(breakdown, self._score_subject_lure(lures))

        # 3. Dangerous attachments
        attach_factor, attach_tags = self._score_attachments(attachments, note)
        self._add_group(breakdown, attach_factor)
        tags.extend(attach_tags)

        # 3b. Further findings (header checks, plain link / attachment, ...)
        for key, reason in (other_findings or {}).items():
            self._add(breakdown, self._factor(key, key, reason))

        # 4. Aggregate IOC scores (take the max contributing IOC score)
        if ioc_scores:
            max_ioc = max(ioc_scores.values(), key=lambda s: s.score)
            most = self.rules.points("ioc_intelligence")
            # half the indicator's score; a weight above 50 passes a larger share on
            share = max(0.5, most / 100.0)
            ioc_contribution = min(max_ioc.score * share, most)
            if ioc_contribution > 0:
                breakdown.append(ScoreFactor(
                    factor="ioc_intelligence",
                    points=round(ioc_contribution, 1),
                    reason=f"Highest IOC risk score: {max_ioc.score:.0f}/100",
                    finding="ioc_intelligence",
                ))
            # Merge behaviour tags from IOCs
            for ioc_s in ioc_scores.values():
                tags.extend(ioc_s.behaviour_tags)

        # 5. URL-based signals
        if urls:
            tags.append("phishing_link")
            tags.append("user_execution_link")

        # Determine attachment-related tags
        if attachments:
            tags.append("phishing_attachment")
            tags.append("user_execution_attachment")

        total = sum(f.points for f in breakdown)
        clamped = min(100.0, max(0.0, round(total, 1)))

        # Deduplicate tags
        unique_tags = list(dict.fromkeys(tags))

        return EmailScore(
            score=clamped,
            breakdown=breakdown,
            behaviour_tags=unique_tags,
            ioc_scores=ioc_scores,
            detections=seen,
        )

    # ======================================================================
    # Per-factor scoring helpers
    # ======================================================================

    @staticmethod
    def _add_group(breakdown: list[ScoreFactor], factor: ScoreFactor | None) -> None:
        """Count a factor that already left out the findings that are switched off."""
        if factor is not None:
            breakdown.append(factor)

    @staticmethod
    def _answers(enrichments: list[dict[str, Any]], provider: str) -> list[dict[str, Any]]:
        """Successful lookups of one service."""
        return [er for er in enrichments
                if er.get("provider") == provider and er.get("success", er.get("error") is None)]

    def _detect_virustotal(self, enrichments: list[dict[str, Any]]) -> tuple[float, str] | None:
        """``(strength 0-1, reason)`` from the VirusTotal detections."""
        section = self._w_section("virustotal")
        file_max = float(section.get("max_points", 30)) or 30.0
        least = min(1.0, float(section.get("min_hit_points", 5)) / file_max)     # one detection counts at least this

        for er in self._answers(enrichments, "virustotal"):
            stats = er.get("raw", {}).get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            total = malicious + suspicious + stats.get("harmless", 0) + stats.get("undetected", 0)
            if total == 0:
                return 0.0, "VT: no analysis results available"
            strength = (malicious + suspicious * 0.5) / total
            if malicious >= 1:
                strength = max(strength, least)
            if malicious + suspicious < self.detect.number("virustotal", "least"):
                strength = 0.0
            return strength, (f"VT: {malicious}/{total} engines flagged malicious"
                              + (f", {suspicious} suspicious" if suspicious else ""))

        # Fallback: check normalized verdict/score
        for er in enrichments:
            if er.get("provider") != "virustotal":
                continue
            verdict = er.get("verdict", "unknown")
            score = er.get("score")
            if verdict == "unknown" and score is None:
                continue
            strength = score / 100.0 if score is not None else _VERDICT_STRENGTH.get(verdict, 0.0)
            return strength, f"VT verdict: {verdict}" + (f" (score: {score})" if score else "")

        return None

    def _detect_abuseipdb(self, enrichments: list[dict[str, Any]]) -> tuple[float, str] | None:
        """``(strength 0-1, reason)`` from the AbuseIPDB confidence."""
        for er in self._answers(enrichments, "abuseipdb"):
            confidence = er.get("raw", {}).get("data", {}).get("abuseConfidenceScore")
            if confidence is None:
                confidence = er.get("score", 0)          # the normalized score
            confidence = float(confidence or 0)
            strength = confidence / 100.0 if confidence >= self.detect.number("abuseipdb", "least") else 0.0
            return strength, f"AbuseIPDB confidence: {confidence:.0f}%"
        return None

    def _detect_by_verdict(self, enrichments: list[dict[str, Any]], provider: str,
                           label: str) -> tuple[float, str] | None:
        """``(strength 0-1, reason)`` of a service that answers with a verdict (None = nothing bad)."""
        for er in self._answers(enrichments, provider):
            verdict = er.get("verdict", "unknown")
            if verdict not in _VERDICT_STRENGTH:
                return None
            score = er.get("score")
            return (score / 100.0 if score is not None else _VERDICT_STRENGTH[verdict]), f"{label}: {verdict}"
        return None

    @staticmethod
    def _detect_hidden_sender(ioc_type: str, ioc_value: str, enrichments: list[dict[str, Any]]) -> str:
        """Why the IP hides its user (same test as "Real?" on the Intel page), or ``""``."""
        from core.enrichment.manager import result_from_row
        from core.ipintel import classify_ip, realness, summarize

        kind = classify_ip(ioc_value)
        if not kind.real:
            return ""
        lookups = {er["provider"]: result_from_row(er, ioc_type, ioc_value)
                   for er in enrichments if er.get("provider") and not er.get("error")}
        label, level, _note = realness(kind, summarize(lookups))
        return f"The IP is a {label.lstrip('⚠ ')}" if level == "warn" else ""

    def _detect_domain_age(self, enrichments: list[dict[str, Any]]) -> tuple[float, str] | None:
        """``(strength 0-1, reason)`` from the domain registration age (RDAP)."""
        section = self._w_section("domain_age")
        newly = int(section.get("newly_registered_days", 7))
        recently = int(section.get("recently_registered_days", 30))
        young = self._limit("domain_age", "days")

        for er in self._answers(enrichments, "rdap"):
            # Extract age from tags (format: "age:NNd"); a lookup kept in a scan has them in raw["_tags"]
            tags = er.get("tags") or er.get("raw", {}).get("_tags") or []
            age_days: int | None = None
            for tag in tags:
                if tag.startswith("age:") and tag.endswith("d"):
                    try:
                        age_days = int(tag[4:-1])
                    except ValueError:
                        pass

            if age_days is None:
                # Try verdict-based fallback
                if er.get("verdict", "unknown") == "malicious":
                    return 1.0, "RDAP: newly registered domain (verdict: malicious)"
                continue

            if age_days >= young:
                return 0.0, f"Domain registered {age_days}d ago (established)"
            if age_days < newly:
                return 1.0, f"Domain registered {age_days}d ago (< {newly}d — newly registered)"
            if age_days < recently:
                return 0.7, f"Domain registered {age_days}d ago (< {recently}d — recently registered)"
            return 0.4, f"Domain registered {age_days}d ago (< {young}d — young domain)"

        return None

    def _score_auth(self, auth_results: dict[str, str],
                    note: Callable[[str, str], None]) -> tuple[ScoreFactor | None, list[str]]:
        """Score SPF/DKIM/DMARC failures: ``(factor, behaviour tags)``."""
        tags: list[str] = []
        points = 0.0
        reasons: list[str] = []
        for method in ("spf", "dkim", "dmarc"):
            verdict = auth_results.get(method, "none").lower()
            if not self.detect.is_on(f"{method}_fail") or verdict not in self.detect.items(f"{method}_fail", "results"):
                continue
            note(f"{method}_fail", f"{method.upper()} {verdict}")
            tags.append(f"{method}_failure")
            if self.rules.is_on(f"{method}_fail"):
                points += self.rules.points(f"{method}_fail")
                reasons.append(f"{method.upper()} {verdict}")

        if points == 0:
            return None, tags
        return ScoreFactor(
            factor="auth_failure",
            points=round(min(points, self.rules.limit("auth")), 1),
            reason="Auth failures: " + ", ".join(reasons),
        ), tags

    def _score_reply_to_mismatch(
        self, from_addr: str, reply_to: str
    ) -> ScoreFactor | None:
        """Score Reply-To / From domain mismatch."""
        if not from_addr or not reply_to:
            return None

        from_domain = _header_address_domain(from_addr)
        reply_domain = _header_address_domain(reply_to)

        if not from_domain or not reply_domain:
            return None
        if related_domains(from_domain, reply_domain):      # the same test as the warning flag
            return None

        return self._factor("reply_to_mismatch", "reply_to_mismatch",
                            f"Reply-To domain ({reply_domain}) ≠ From domain ({from_domain})")

    def _score_subject_lure(self, patterns: list[str]) -> ScoreFactor | None:
        """Score phishing-style wording in the subject (a small, capped signal)."""
        # a pattern without a rule of its own (data of another version) counts like the others do by default
        fallback = float(self._w_section("subject_lure").get("points_per_category", 2))
        points = 0.0
        counted: list[str] = []
        for name in patterns:
            key = subject_finding(name)
            if key not in FINDING_BY_KEY:
                points += fallback
            elif self.rules.is_on(key):
                points += self.rules.points(key)
            else:
                continue
            counted.append(name)
        if not counted:
            return None
        labels = ", ".join(SUBJECT_PATTERN_LABELS.get(name, name) for name in counted)
        return ScoreFactor(
            factor="subject_lure",
            points=round(min(points, self.rules.limit("subject")), 1),
            reason=f"Subject wording typical of phishing/spam: {labels}",
        )

    def _score_attachments(
        self, attachments: list[dict[str, str]], note: Callable[[str, str], None]
    ) -> tuple[ScoreFactor | None, list[str]]:
        """Score dangerous attachment types and macro indicators."""
        def types(rule: str) -> set[str]:
            return set(self.detect.items(rule, "types")) if self.detect.is_on(rule) else set()

        dangerous_exts, macro_exts = types("dangerous_attachment"), types("macro_attachment")
        double_exts = types("double_extension")

        tags: list[str] = []
        points = 0.0
        reasons: list[str] = []

        def count(finding: str, reason: str) -> None:
            nonlocal points
            note(finding, reason)
            if self.rules.is_on(finding):
                points = max(points, self.rules.points(finding))      # the most dangerous file decides
                reasons.append(reason)

        for att in attachments:
            filename = att.get("filename", "").lower()
            _, ext = os.path.splitext(filename)

            # Check for double extension (e.g. invoice.pdf.exe)
            parts = filename.rsplit(".", 2)
            if len(parts) >= 3:
                real_ext = "." + parts[-1]
                if real_ext in double_exts:
                    count("double_extension", f"Double extension: {filename}")
                    tags.append("masquerading_double_extension")

            if ext in dangerous_exts:
                count("dangerous_attachment", f"Dangerous attachment: {filename}")
                if ext in (".js", ".vbs", ".wsf"):
                    tags.append("script_execution")
                elif ext == ".ps1":
                    tags.append("powershell_execution")
                elif ext in (".iso", ".img", ".vhd"):
                    tags.append("disk_image_delivery")

            if ext in macro_exts:
                count("macro_attachment", f"Macro-enabled: {filename}")
                tags.append("macro_execution")

        if points == 0:
            return None, tags

        return (
            ScoreFactor(
                factor="dangerous_attachment",
                points=round(points, 1),
                reason="; ".join(reasons),
            ),
            tags,
        )

    def _score_lookalike(self, domain: str) -> ScoreFactor | None:
        """Detect typosquat / homoglyph domains against the brand list (cached per domain)."""
        key = domain.lower()
        if key in self._lookalike_cache:
            return self._lookalike_cache[key]
        result = self._compute_lookalike(domain)     # ScoreFactor is frozen, so sharing it is safe
        if len(self._lookalike_cache) >= _LOOKALIKE_CACHE_MAX:
            self._lookalike_cache.clear()
        self._lookalike_cache[key] = result
        return result

    def _compute_lookalike(self, domain: str) -> ScoreFactor | None:
        """Uncached typosquat / homoglyph check (see :meth:`_score_lookalike`)."""
        threshold = self._limit("typosquat_domain", "distance")

        domain_lower = domain.lower()

        # 1. Homoglyph check — normalise and compare
        if self.detect.is_on("homoglyph_domain") and _has_homoglyphs(domain_lower):
            normalised = _normalize_homoglyphs(domain_lower)
            for brand in self._brands:
                if normalised == brand:
                    return self._factor(
                        "lookalike", "homoglyph_domain",
                        f"Homoglyph attack: '{domain}' looks like '{brand}' after normalisation")

        # 2. Levenshtein distance check
        if not self.detect.is_on("typosquat_domain"):
            return None
        # Extract the registrable domain (drop subdomains)
        parts = domain_lower.split(".")
        if len(parts) >= 2:
            registrable = ".".join(parts[-2:])
        else:
            registrable = domain_lower

        for brand in self._brands:
            if registrable == brand:
                continue  # exact match = it IS the brand, not a lookalike
            dist = levenshtein_bounded(registrable, brand, threshold)
            if dist <= threshold:
                return self._factor("lookalike", "typosquat_domain",
                                    f"Typosquat: '{registrable}' is {dist} edit(s) from '{brand}'")

        return None

    def _score_frequency(self, frequency: int) -> ScoreFactor | None:
        """Score based on IOC frequency across emails."""
        high_thresh = max(1, int(self._w_section("ioc_frequency").get("high_freq_threshold", 20)))
        if not self.detect.is_on("ioc_frequency") or frequency < self.detect.number("ioc_frequency", "least"):
            return None
        return self._factor("ioc_frequency", "ioc_frequency",
                            f"IOC seen {frequency} times across emails", frequency / high_thresh)
