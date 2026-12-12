"""
core/header_analysis.py
E-mail header analysis of one mail: the delivery path hop by hop, the delay
between hops, authentication results, plain-language checks and every other
header.

Pure logic (no Qt).  Works on a mail row of a scan session or of a saved mail
CSV (core.scan_csv).  Mails saved before every header line was kept have no
``raw_headers_json``; for those the original .eml file is read again when it
still exists, otherwise only the stored main fields are used.
"""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from email.parser import BytesHeaderParser
from email.utils import parseaddr, parsedate_to_datetime
from pathlib import Path
from typing import Any

from core.ioc.flags import _header_domain, _text_domain, related_domains

_RE_FROM = re.compile(r"^\s*from\s+(.*?)(?=\s+by\s|\s+with\s|;|$)", re.IGNORECASE | re.DOTALL)
_RE_BY = re.compile(r"\bby\s+([^\s;()]+)", re.IGNORECASE)
_RE_WITH = re.compile(r"\bwith\s+([A-Za-z0-9_\-]+(?:\s*\([^)]*\))?)", re.IGNORECASE)
_RE_ID = re.compile(r"\bid\s+<?([^\s;>]+)", re.IGNORECASE)
_RE_FOR = re.compile(r"\bfor\s+<?([^\s;>]+@[^\s;>]+)", re.IGNORECASE)
_RE_IP = re.compile(r"\[(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+:[0-9a-fA-F:.]+)\]|\((\d{1,3}(?:\.\d{1,3}){3})\)"
                    r"|\b(\d{1,3}(?:\.\d{1,3}){3})\b")

#: Check levels, most serious first.
LEVELS = ("bad", "warn", "info", "ok")


@dataclass
class Hop:
    """One ``Received`` header, numbered in sending order (1 = first server)."""

    number: int
    from_text: str
    by: str
    with_: str
    ip: str
    time: datetime | None
    time_text: str
    delay: float | None = None          # seconds since the previous hop (None for the first / unknown)
    note: str = ""                      # e.g. "may be forged", "private IP"
    sending_server: bool = False        # the first hop from a public IP (the real sender)
    raw: str = ""
    id: str = ""
    for_addr: str = ""


@dataclass
class Check:
    level: str                          # bad / warn / info / ok
    title: str
    detail: str = ""
    finding: str = ""                   # key in core.scoring.rules, if the user can give it points


@dataclass
class HeaderReport:
    summary: list[tuple[str, str]]
    hops: list[Hop]
    auth: list[tuple[str, str, str]]    # (method, verdict, level)
    checks: list[Check]
    other_headers: list[tuple[str, str]]
    total_delay: float | None = None
    headers_complete: bool = True       # False: only the stored main fields were available
    source: str = ""

    def raw_text(self) -> str:
        """All header lines as text (for copying)."""
        return "\n".join(f"{n}: {v}" for n, v in self.other_headers_all)

    other_headers_all: list[tuple[str, str]] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Reading the headers of a stored mail
# ---------------------------------------------------------------------------

def _json(text: Any, default: Any) -> Any:
    if isinstance(text, (list, dict)):
        return text
    try:
        return json.loads(text) if text else default
    except ValueError:
        return default


def raw_headers_of(mail: dict[str, Any]) -> tuple[list[tuple[str, str]], str]:
    """``(header lines, source)``: from the scan, else from the .eml file on disk, else ``([], "")``."""
    stored = _json(mail.get("raw_headers_json"), [])
    if stored:
        return [(str(n), str(v)) for n, v in stored], "scan"
    path = Path(str(mail.get("filepath") or ""))
    if path.is_file():
        try:
            msg = BytesHeaderParser().parsebytes(path.read_bytes()[:2_000_000])
            return [(str(n), " ".join(str(v).split())) for n, v in msg.items()], "file"
        except Exception:  # noqa: BLE001 - a broken file just means "no headers"
            pass
    return [], ""


# ---------------------------------------------------------------------------
# Hops
# ---------------------------------------------------------------------------

def _parse_time(text: str) -> datetime | None:
    try:
        dt = parsedate_to_datetime(text.strip())
    except (TypeError, ValueError, IndexError):
        return None
    return dt if dt.tzinfo is not None else None


def _ip_of(text: str) -> str:
    for groups in _RE_IP.findall(text):
        for candidate in groups:
            if candidate:
                try:
                    ipaddress.ip_address(candidate)
                    return candidate
                except ValueError:
                    continue
    return ""


def _public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def parse_hops(received: list[str]) -> list[Hop]:
    """``Received`` header values (top = newest) -> hops in sending order with delays."""
    hops: list[Hop] = []
    for n, raw in enumerate(reversed(received), start=1):
        raw = " ".join(raw.split())
        head, _, when = raw.rpartition(";") if ";" in raw else (raw, "", "")
        m_from = _RE_FROM.search(head)
        from_text = m_from.group(1).strip() if m_from else ""
        m_by, m_with = _RE_BY.search(head), _RE_WITH.search(head)
        m_id, m_for = _RE_ID.search(head), _RE_FOR.search(head)
        ip = _ip_of(from_text)
        notes = []
        if "forged" in raw.lower():
            notes.append("may be forged")
        if ip and not _public(ip):
            notes.append("private / reserved IP")
        hops.append(Hop(number=n, from_text=from_text, by=m_by.group(1) if m_by else "",
                        with_=m_with.group(1) if m_with else "", ip=ip, time=_parse_time(when),
                        time_text=when.strip(), note=", ".join(notes), raw=raw,
                        id=m_id.group(1) if m_id else "", for_addr=m_for.group(1) if m_for else ""))
    previous: datetime | None = None
    for hop in hops:
        if hop.time is not None and previous is not None:
            hop.delay = (hop.time - previous).total_seconds()
        if hop.time is not None:
            previous = hop.time
    sender = next((h for h in hops if h.ip and _public(h.ip)), None)
    if sender is not None:
        sender.sending_server = True
    return hops


def human_delay(seconds: float | None) -> str:
    if seconds is None:
        return "*"
    sign = "-" if seconds < 0 else ""
    s = int(abs(round(seconds)))
    if s < 60:
        return f"{sign}{s} sec"
    if s < 3600:
        return f"{sign}{s // 60} min, {s % 60} sec"
    if s < 86400:
        return f"{sign}{s // 3600} h, {(s % 3600) // 60} min"
    return f"{sign}{s // 86400} days, {(s % 86400) // 3600} h"


# ---------------------------------------------------------------------------
# The report
# ---------------------------------------------------------------------------

def _first(lines: list[tuple[str, str]], name: str) -> str:
    return next((v for n, v in lines if n.lower() == name.lower()), "")


def _verdict(text: str, method: str) -> str:
    m = re.search(rf"\b{method}\s*=\s*(\w+)", text or "", re.IGNORECASE)
    return m.group(1).lower() if m else "none"


def _auth_level(verdict: str) -> str:
    if verdict == "pass":
        return "ok"
    if verdict in ("fail", "permerror"):
        return "bad"
    if verdict in ("softfail", "temperror", "neutral"):
        return "warn"
    return "info"


def analyze_mail(mail: dict[str, Any]) -> HeaderReport:
    """Header analysis of one stored mail."""
    lines, source = raw_headers_of(mail)
    stored = _json(mail.get("headers_json"), {})
    complete = bool(lines)
    if not lines:                                       # only the main fields are known
        lines = [(k, str(stored.get(f) or "")) for k, f in (
            ("From", "from_addr"), ("To", "to"), ("Cc", "cc"), ("Reply-To", "reply_to"),
            ("Return-Path", "return_path"), ("Subject", "subject"), ("Date", "date"),
            ("Message-ID", "message_id")) if stored.get(f)]
        received = [str(h.get("raw") or "") for h in _json(mail.get("received_json"), []) if h.get("raw")]
        auth_raw = str(_json(mail.get("auth_json"), {}).get("raw") or "")
        if auth_raw:
            lines.append(("Authentication-Results", auth_raw))
    else:
        received = [v for n, v in lines if n.lower() == "received"]

    get = lambda name: _first(lines, name)  # noqa: E731
    summary = [(label, get(name)) for label, name in (
        ("Subject", "Subject"), ("Message-ID", "Message-ID"), ("Creation time", "Date"), ("From", "From"),
        ("To", "To"), ("Cc", "Cc"), ("Reply-To", "Reply-To"), ("Return-Path", "Return-Path"))]
    summary = [(k, v) for k, v in summary if v]

    hops = parse_hops(received)
    times = [h.time for h in hops if h.time is not None]
    total = (times[-1] - times[0]).total_seconds() if len(times) >= 2 else None

    auth_text = " ".join(v for n, v in lines if n.lower() in ("authentication-results", "arc-authentication-results"))
    spf_text = get("Received-SPF")
    auth: list[tuple[str, str, str]] = []
    for method in ("spf", "dkim", "dmarc"):
        verdict = _verdict(auth_text, method)
        if method == "spf" and verdict == "none" and spf_text:
            verdict = spf_text.split()[0].lower()
        auth.append((method.upper(), verdict, _auth_level(verdict)))

    checks = _checks(lines, hops, auth, get)
    others = [(n, v) for n, v in lines if n.lower() != "received"]
    report = HeaderReport(summary=summary, hops=hops, auth=auth, checks=checks, other_headers=others,
                          total_delay=total, headers_complete=complete, source=source)
    report.other_headers_all = lines
    return report


def _checks(lines: list[tuple[str, str]], hops: list[Hop], auth: list[tuple[str, str, str]], get) -> list[Check]:
    out: list[Check] = []
    from_value = get("From")
    from_dom = _header_domain(from_value)

    for method, verdict, level in auth:
        finding = f"{method.lower()}_fail" if verdict in ("fail", "softfail") else "auth_weak"
        if level == "bad":
            out.append(Check("bad", f"{method} failed ({verdict})",
                             "The sending server was not allowed to send for this domain, or the mail was changed.",
                             finding))
        elif level == "warn":
            out.append(Check("warn", f"{method} {verdict}", "Weak result: the domain does not confirm the sender.",
                             finding))
        elif level == "ok":
            out.append(Check("ok", f"{method} passed"))
        else:
            out.append(Check("info", f"No {method} result", "The receiving server recorded no result.",
                             "auth_missing"))

    name, _addr = parseaddr(from_value)
    shown = _text_domain(name) if "@" in name else None
    if shown and not related_domains(from_dom, shown):
        out.append(Check("bad", "Display name shows another address",
                         f"The name says {name.strip()} but the real sender domain is {from_dom}.",
                         "display_name_spoof"))
    reply_dom = _header_domain(get("Reply-To"))
    if get("Reply-To") and not related_domains(from_dom, reply_dom):
        out.append(Check("warn", "Reply-To goes to another domain",
                         f"Answers go to {reply_dom}, not to the sender domain {from_dom}.", "reply_to_mismatch"))
    rp = get("Return-Path")
    rp_dom = _header_domain(rp)
    if rp and rp.strip("<> ") and not related_domains(from_dom, rp_dom):
        out.append(Check("warn", "Return-Path on another domain",
                         f"Bounces go to {rp_dom}. Normal for mailing lists and bulk senders, suspicious otherwise.",
                         "return_path_mismatch"))
    mid_dom = _header_domain(get("Message-ID").strip("<>"))
    if get("Message-ID") and mid_dom and not related_domains(from_dom, mid_dom):
        out.append(Check("info", "Message-ID from another domain",
                         f"The Message-ID was created by {mid_dom}, the sender claims {from_dom}.",
                         "message_id_mismatch"))
    if not get("Message-ID"):
        out.append(Check("warn", "No Message-ID", "Every normal mail program adds one.", "message_id_missing"))

    if not hops:
        out.append(Check("warn", "No Received headers", "The delivery path is unknown.", "no_received"))
    for hop in hops:
        if "forged" in hop.note:
            out.append(Check("warn", f"Hop {hop.number} may be forged",
                             "The receiving server could not confirm the name the sender gave.", "hop_forged"))
        if hop.delay is not None and hop.delay < 0:
            out.append(Check("warn", f"Hop {hop.number} has a time before the previous hop",
                             "Wrong clocks, or a hop written by the sender (forged).", "hop_time_reversed"))
    sender = next((h for h in hops if h.sending_server), None)
    if sender is not None:
        out.append(Check("info", f"Sending server: {sender.ip}",
                         f"First public hop (hop {sender.number}): {sender.from_text[:120]}"))
    date = _parse_time(get("Date")) if get("Date") else None
    first_time = next((h.time for h in hops if h.time is not None), None)
    if date and first_time and abs((first_time - date).total_seconds()) > 86400:
        out.append(Check("warn", "Date header far from the first hop",
                         f"Written {human_delay((first_time - date).total_seconds())} before the first server saw it.",
                         "date_far_off"))
    mailer = get("X-Mailer") or get("User-Agent")
    if mailer:
        out.append(Check("info", "Mail program", mailer))
    order = {lvl: i for i, lvl in enumerate(LEVELS)}
    return sorted(out, key=lambda c: order.get(c.level, 9))
