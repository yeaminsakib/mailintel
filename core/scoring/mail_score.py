"""
core/scoring/mail_score.py
Score a mail of the current scan.

One place joins the detection rules and the risk scoring, so every screen (Dashboard
column, mail view, graph) and the command line show the same result::

    mail -> active detection rules -> whitelist / blacklist -> points -> Low / Medium / High

* SPF / DKIM / DMARC, Reply-To, Return-Path, display name, subject and attachments
  are checked by :meth:`RiskScorer.score_email`;
* look-alike domains, lookups and how often an indicator appears by
  :meth:`RiskScorer.score_ioc`;
* everything else (links, QR codes, file contents, commands, header checks, custom
  rules, blacklist) by :class:`core.detection.engine.DetectionEngine`.

``EmailScore.detections`` has everything that was found.  Points are given only for
findings that are ticked in Config > Risk scoring.
"""
from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from core.detection.catalog import RULE_BY_KEY
from core.detection.engine import Detection, Hit

from .risk_score import EmailScore, RiskScorer

if TYPE_CHECKING:
    from core.scan import ScanSession

#: findings of an indicator that say it is known to be bad
_KNOWN_BAD = ("blacklisted", "virustotal", "abusech", "otx")
_SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2}
MAX_PER_RULE = 5


def _json_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    try:
        parsed = json.loads(value or "{}")
    except (TypeError, ValueError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def email_flag_inputs(email: dict[str, Any]) -> dict[str, Any]:
    """Keyword arguments for ``score_email`` taken from a mail's flag fields."""
    flags = _json_dict(email.get("flags_json"))
    return {
        "return_path_mismatch": bool(email.get("return_path_mismatch")),
        "display_name_spoof": bool(flags.get("display_name_spoof")),
        "subject_patterns": list(flags.get("subject_patterns") or []),
        "subject": str(email.get("subject") or ""),
    }


def _points_for(detections: list[Detection]) -> dict[str, str]:
    """``finding key -> reason`` of everything that may give points (each finding once)."""
    reasons: dict[str, list[str]] = {}
    for d in detections:
        if d.counted:
            text = f"{d.name}: {d.evidence}" if d.rule.startswith("custom_") else d.evidence
            reasons.setdefault(d.finding, []).append(text)
    return {key: "; ".join(dict.fromkeys(texts))[:400] for key, texts in reasons.items()}


def _sorted(detections: list[Detection]) -> list[Detection]:
    """Worst first, without repeats and with at most a few lines per rule."""
    kept: list[Detection] = []
    count: dict[str, int] = {}
    for d in detections:
        if d not in kept and count.get(d.rule, 0) < MAX_PER_RULE:
            kept.append(d)
            count[d.rule] = count.get(d.rule, 0) + 1
    return sorted(kept, key=lambda d: _SEVERITY_ORDER.get(d.severity, 3))


def score_stored_email(
    scorer: RiskScorer,
    email: dict[str, Any],
    iocs: list[dict[str, Any]],
    attachments: list[dict[str, Any]],
    enrichments_by_ioc: dict[int, list[dict[str, Any]]] | None = None,
    detections: list[Detection] | None = None,
) -> EmailScore:
    """Score one mail from its row, indicators, attachments and lookups.

    *detections* are the results of the detection engine if they are known already.
    """
    headers = _json_dict(email.get("headers_json"))
    auth = _json_dict(email.get("auth_json"))
    enrichments_by_ioc = enrichments_by_ioc or {}
    engine = scorer.engine

    ioc_scores = {}
    for ioc in iocs:
        ioc_scores[ioc["value"]] = scorer.score_ioc(
            ioc_type=ioc["type"],
            ioc_value=ioc["value"],
            enrichment_results=enrichments_by_ioc.get(ioc["id"]),
            frequency=int(ioc.get("frequency") or 1),
        )

    found = list(detections) if detections is not None else engine.detect(email, iocs, attachments)
    if engine.config.is_on("qr_known_bad"):                # needs the lookups, so it cannot run during the scan
        for ioc in iocs:
            if ioc.get("context") == "qr_code":
                bad = next((d for d in ioc_scores[ioc["value"]].detections if d.rule in _KNOWN_BAD), None)
                if bad is not None:
                    found.append(engine.detection("qr_known_bad", Hit(f"{ioc['value']}: {bad.evidence}", ioc["type"],
                                                                      ioc["value"])))

    result = scorer.score_email(
        auth_results={key: str(auth.get(key, "none")) for key in ("spf", "dkim", "dmarc")},
        from_addr=headers.get("from_addr") or email.get("from_addr", ""),
        reply_to=headers.get("reply_to", ""),
        attachments=[
            {"filename": a.get("filename", ""), "mime_type": a.get("mime_type", "")}
            for a in attachments
        ],
        ioc_scores=ioc_scores,
        urls=[i["value"] for i in iocs if i["type"] == "url"],
        other_findings=_points_for(found),
        **email_flag_inputs(email),
    )
    of_indicators = [d for s in ioc_scores.values() for d in s.detections
                     if d.rule not in ("ioc_frequency", "blacklisted")]     # the engine reports the blacklist
    result.detections = _sorted(result.detections + found + of_indicators)
    tags = [RULE_BY_KEY[d.rule].tag for d in found if d.counted and d.rule in RULE_BY_KEY and RULE_BY_KEY[d.rule].tag]
    result.behaviour_tags = list(dict.fromkeys(result.behaviour_tags + tags))
    return result


def score_session_mail(scorer: RiskScorer, session: ScanSession, mail: dict[str, Any]) -> EmailScore:
    """Score one mail of *session*."""
    mail_id = int(mail["id"])
    return score_stored_email(scorer, mail, session.iocs_for_mail(mail_id), session.attachments_for(mail_id),
                              session.enrichments, session.detections_for(mail_id, scorer.engine))


def score_emails(
    scorer: RiskScorer,
    session: ScanSession,
    emails: list[dict[str, Any]],
) -> dict[int, EmailScore]:
    """Score many mails of *session*: ``mail id -> score``."""
    return {int(e["id"]): score_session_mail(scorer, session, e) for e in emails}
