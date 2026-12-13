"""
core/detection/engine.py
Run the active detection rules on a mail of a scan.

Order for every mail:

1. only rules that are switched on run;
2. every match becomes a :class:`Detection` (rule, severity, what was found, where);
3. the whitelist / blacklist is applied to the indicator the match is about;
4. the risk scoring gets the result (``core.scoring.mail_score``) and gives points
   only for findings that are ticked in Config > Risk scoring.

The checks whose result is also part of the old score (SPF, attachments, look-alike
domains, lookups) stay in ``core.scoring.risk_score``, which asks
``DetectionEngine.config`` before it looks.  Everything else is here: ``CHECKS`` has
one function per rule key.  A check that fails is logged and skipped, so one bad
mail or rule never stops a scan.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import logging
import math
import os
import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, replace
from email.utils import getaddresses, parseaddr
from functools import cached_property, lru_cache
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

from core.ioc.normalize import domain_from_url, email_domain, normalize_url, qr_url

from .catalog import COMMANDS, EVASION, QR, RULE_BY_KEY, RULES, WEB
from .config import CustomRule, DetectionConfig, load_config, option_items
from .evidence import EXPECTED_TYPES, PROGRAM_TYPES, invisible_removed
from .lists import BLACKLIST, NEUTRAL, WHITELIST, IndicatorLists, Match, load_lists
from .matching import matches, number_matches
from .patterns import PATTERNS, base64_findings, find_patterns, url_forms

logger = logging.getLogger(__name__)

BLACKLIST_RULE = "blacklisted"           # findings that are no detection rule of the catalog
CUSTOM_FINDINGS = {"Low": "custom_low", "Medium": "custom_medium", "High": "custom_high"}
MAX_HITS = 5                             # places shown for one rule and mail


@dataclass(frozen=True)
class Detection:
    """One rule that matched in one mail."""

    rule: str                            # key of the rule (custom rules: their id)
    name: str
    category: str
    severity: str
    evidence: str                        # what was found, in plain words
    indicator_type: str = ""             # the indicator it is about ("" = the mail as a whole)
    indicator: str = ""
    classification: str = NEUTRAL        # of that indicator
    counted: bool = True                 # False: the whitelist takes its points away
    note: str = ""

    @property
    def finding(self) -> str:
        """Key of the finding in the risk scoring."""
        return CUSTOM_FINDINGS[self.severity] if self.rule.startswith("custom_") else self.rule

    def to_dict(self) -> dict[str, Any]:
        return {"rule": self.rule, "name": self.name, "category": self.category, "severity": self.severity,
                "evidence": self.evidence, "indicator_type": self.indicator_type, "indicator": self.indicator,
                "classification": self.classification, "counted": self.counted, "note": self.note}


@dataclass(frozen=True)
class Hit:
    """What a check found, before rule name, severity and lists are added."""

    evidence: str
    indicator_type: str = ""
    indicator: str = ""


@dataclass(frozen=True)
class Link:
    url: str
    qr: bool = False

    @cached_property
    def parts(self) -> Any:
        try:
            return urlsplit(self.url.replace("\\", "/"))
        except ValueError:
            return urlsplit("")

    @cached_property
    def raw_host(self) -> str:
        """The host as written (also numbers and international names)."""
        try:
            return (self.parts.hostname or "").rstrip(".").lower()
        except ValueError:
            return ""

    @cached_property
    def host(self) -> str:
        """The normalised domain, "" for an IP address."""
        return domain_from_url(self.url.replace("\\", "/")) or ""

    @cached_property
    def query(self) -> list[tuple[str, str]]:
        try:
            return parse_qsl(self.parts.query, keep_blank_values=True, max_num_fields=200)
        except ValueError:
            return []

    def hit(self, evidence: str) -> Hit:
        return Hit(evidence, "url", normalize_url(self.url))


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

_SECOND_LEVEL = frozenset({"co", "com", "org", "net", "gov", "ac", "edu", "gob", "go", "ne", "or", "nhs"})


def registrable(host: str) -> str:
    """The part of a site name that somebody registered (``a.b.co.uk`` -> ``b.co.uk``); approximate."""
    parts = host.split(".")
    keep = 3 if len(parts) > 2 and len(parts[-1]) == 2 and parts[-2] in _SECOND_LEVEL else 2
    return ".".join(parts[-keep:])


def under(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


@lru_cache(maxsize=4096)
def number_host(host: str) -> str:
    """The IP address a host stands for (``3232235777``, ``0x7f.1``, ``[::1]``), or ``""``."""
    try:
        return str(ipaddress.ip_address(host.strip("[]")))
    except ValueError:
        pass
    parts = host.split(".")
    if not host or len(parts) > 4 or not all(re.fullmatch(r"0x[0-9a-f]{1,8}|[0-9]{1,12}", p) for p in parts):
        return ""
    try:
        numbers = [int(p, 16) if p.startswith("0x") else int(p, 8) if len(p) > 1 and p[0] == "0" else int(p)
                   for p in parts]
        value = numbers[-1]
        if value >= 256 ** (5 - len(parts)) or any(n > 255 for n in numbers[:-1]):
            return ""
        for i, n in enumerate(numbers[:-1]):
            value += n << (24 - 8 * i)
        return str(ipaddress.IPv4Address(value))
    except ValueError:
        return ""


#: letters of other alphabets that look like a Latin letter
_LOOKS_LIKE = {
    **dict(zip("аеорсухкнтвміјѕһԁԛԝЬ", "aeopcyxkhtbmijshdqwb", strict=True)),
    **dict(zip("αβεικνορτυωγηχ", "abeikvoptuwynx", strict=True)),
    "ı": "i", "ł": "l", "ø": "o", "đ": "d", "ß": "b", "æ": "ae", "ɡ": "g", "ɑ": "a", "ⅼ": "l", "ｏ": "o",
}


def latin_look(text: str) -> str:
    """The text as a reader sees it: look-alike letters and accents become plain Latin letters."""
    import unicodedata

    plain = unicodedata.normalize("NFKD", text.lower())
    return "".join(_LOOKS_LIKE.get(ch, ch) for ch in plain if not unicodedata.combining(ch))


@lru_cache(maxsize=4096)
def unicode_host(host: str) -> str:
    """``xn--...`` written with its real letters."""
    out = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                label = label[4:].encode("ascii").decode("punycode")
            except (UnicodeError, ValueError):
                pass
        out.append(label)
    return ".".join(out)


_PAIRS = frozenset(
    "th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng se ha as ou io le ve co me de hi ri ro ic "
    "ne ea ra ce li ch ll be ma si om ur ca el ta la ns di fo ho pe ec pr no ct us ac ot il tr ly nc et ut ss so rs un "
    "lo wa ge ie wh ee wi em ad ol rt po we na ul ni ts mo ow pa im mi ai sh ir su id os iv ia am fi ci vi pl ig tu ev "
    "ld ry mp fe bl ab gh ty op wo sa ay ex ke fr oo av ag if ap gr od bo sp rd do uc bu ei ov by rm ep tt oc fa ef cu "
    "rn sc gi da yo cr cl du ga qu ue ff ba ey ls va um pp ua up lu go ht ru ug ds lt pi rc rr eg au ck ew mu br bi pt "
    "ak pu ui rg ib tl ny ki rk ys ob mm fu ph og ms ye ud mb ip ub oi rl gu dr hr cc tw ft wn nu af hu nn eo vo rv nf "
    "xp gn sm fl iz ok nl my gl aw ju oa eq sy sl ps jo lf nv je nk kn gs dy hy ze ks xt bs ik dd pt ek zo za oz az ax "
    "web app net log".split())


def random_look(name: str) -> int:
    """0 = a normal name, 100 = looks made by a program."""
    letters = [ch for ch in name if ch.isalnum()]
    if len(letters) < 5:
        return 0
    counts = {ch: letters.count(ch) for ch in set(letters)}
    entropy = -sum(n / len(letters) * math.log2(n / len(letters)) for n in counts.values())
    spread = entropy / math.log2(min(len(letters), 36))
    pairs = ["".join(p) for p in zip(letters, letters[1:], strict=False)]
    strange = sum(p not in _PAIRS for p in pairs) / len(pairs)
    digits = sum(ch.isdigit() for ch in letters)
    mixed = 1.0 if 0 < digits < len(letters) and re.search(r"\d[a-z]+\d|[a-z]\d+[a-z]", name) else 0.0
    vowels = sum(ch in "aeiouy" for ch in letters) / len(letters)
    flat = 1.0 if vowels < 0.2 else 0.5 if vowels < 0.28 else 0.0
    return round(100 * (0.45 * strange + 0.25 * spread + 0.15 * mixed + 0.15 * flat))


def _json(value: Any, default: Any) -> Any:
    if isinstance(value, type(default)):
        return value
    try:
        parsed = json.loads(value or "null")
    except (TypeError, ValueError):
        return default
    return parsed if isinstance(parsed, type(default)) else default


# ---------------------------------------------------------------------------
# The mail as the checks see it
# ---------------------------------------------------------------------------

class MailView:
    """One mail of a scan, its indicators and attachments, and the settings."""

    def __init__(self, engine: DetectionEngine, mail: dict[str, Any], iocs: list[dict[str, Any]],
                 attachments: list[dict[str, Any]]) -> None:
        self.engine = engine
        self.config = engine.config
        self.mail = mail
        self.iocs = iocs
        self.attachments = attachments
        self.headers: dict[str, Any] = _json(mail.get("headers_json"), {})
        self.facts: dict[str, Any] = _json(mail.get("evidence_json"), {})
        self.subject = str(self.headers.get("subject") or mail.get("subject") or "")
        self.from_text = str(self.headers.get("from_addr") or mail.get("from_addr") or "")

    @cached_property
    def body(self) -> str:
        return str(self.mail.get("body_text") or "")

    @cached_property
    def body_low(self) -> str:
        return self.body.lower()

    @cached_property
    def raw_headers(self) -> list[tuple[str, str]]:
        return [(str(n), str(v)) for n, v in (row for row in _json(self.mail.get("raw_headers_json"), [])
                                              if isinstance(row, list) and len(row) == 2)]

    @cached_property
    def links(self) -> list[Link]:
        """Links of the body.  Scans saved by an older version only have the collected ones."""
        urls = self.facts.get("urls")
        if not isinstance(urls, list):
            urls = list(dict.fromkeys(i["value"] for i in self.iocs if i["type"] == "url"
                                      and i.get("context") != "qr_code"))
        return [Link(str(u)) for u in urls]

    @cached_property
    def qr_texts(self) -> list[str]:
        codes = self.facts.get("qr")
        return [str(c) for c in codes] if isinstance(codes, list) else []

    @cached_property
    def qr_links(self) -> list[Link]:
        return [Link(qr_url(text), True) for text in self.qr_texts if qr_url(text)]

    @cached_property
    def sender(self) -> tuple[str, str]:
        """Name and domain of the From header."""
        for name, address in getaddresses([self.from_text]):
            domain = email_domain(address)
            if domain:
                return name, domain
        return parseaddr(self.from_text)[0], ""

    @cached_property
    def recipients(self) -> list[str]:
        text = [str(self.headers.get(k) or "") for k in ("to", "cc")]
        return [a.lower() for _, a in getaddresses(text) if "@" in a]

    def code(self, rule: str) -> dict[str, str]:
        """Pattern hits in the HTML code and in attached text files."""
        found: dict[str, str] = {}
        for facts, place in [(self.facts, "HTML of the mail")] + [
                (a.get("facts") or {}, str(a.get("filename") or "attachment")) for a in self.attachments]:
            code = facts.get("code") if isinstance(facts, dict) else None
            hits = code.get(rule) if isinstance(code, dict) else None
            for key, text in hits.items() if isinstance(hits, dict) else ():
                found.setdefault(str(key), f"{text}  [in {place}]")
        return found

    def brand_of(self, host: str) -> str:
        """The protected brand a site belongs to, or ""."""
        return next((b for b in self.engine.brands if under(host, b)), "")


# ---------------------------------------------------------------------------
# Checks: one function per rule
# ---------------------------------------------------------------------------

Check = Callable[[MailView], Iterable[Hit]]
CHECKS: dict[str, Check] = {}


def check(key: str) -> Callable[[Check], Check]:
    def add(function: Check) -> Check:
        CHECKS[key] = function
        return function
    return add


def _each_link(test: Callable[[MailView, Link], str]) -> Check:
    """A check that looks at the links of the mail one by one; *test* returns the reason."""
    def run(view: MailView) -> Iterator[Hit]:
        for link in view.links:
            reason = test(view, link)
            if reason:
                yield link.hit(reason)
    return run


def _listed(host_and_path: str, host: str, services: list[str]) -> str:
    for service in services:
        site, _, path = service.partition("/")
        if under(host, site) and (not path or host_and_path.split("/", 1)[-1].startswith(path)):
            return service
    return ""


# -- links --------------------------------------------------------------------

def _shortener(view: MailView, link: Link) -> str:
    service = _listed(link.host, link.host, view.config.items("url_shortener", "services")) if link.host else ""
    return f"short link of {service}" if service else ""


def _ip_host(view: MailView, link: Link) -> str:
    address = number_host(link.raw_host)
    if not address:
        return ""
    return f"opens {address}" + (f", written as {link.raw_host}" if address != link.raw_host.strip("[]") else "")


def _tld(view: MailView, link: Link) -> str:
    ending = next((e for e in view.config.items("url_suspicious_tld", "endings") if link.host.endswith(e)), "")
    return f"{link.host} ends with {ending}" if ending else ""


def _login_words(view: MailView, link: Link) -> str:
    if not link.host or view.brand_of(link.host):
        return ""
    text = (link.host + link.parts.path).lower()
    words = [w for w in view.config.items("url_login_words", "words") if w in text]
    return f"{link.host}: {', '.join(words[:6])}" if len(words) >= view.config.number("url_login_words", "least") else ""


def _free_hosting(view: MailView, link: Link) -> str:
    service = _listed(link.host, link.host, view.config.items("url_free_hosting", "services")) if link.host else ""
    return f"{link.host} is a page on {service}" if service and link.host != service else ""


def _port(view: MailView, link: Link) -> str:
    try:
        port = link.parts.port
    except ValueError:
        return ""
    if port is None or link.parts.scheme not in ("http", "https"):
        return ""
    return f"port {port}" if str(port) not in view.config.items("url_port", "ports") else ""


def _download(view: MailView, link: Link) -> str:
    ext = os.path.splitext(unquote(link.parts.path).lower())[1]
    return f"opens a {ext} file" if ext and link.parts.path.strip("/") and \
        ext in view.config.items("url_download", "types") else ""


def _brand_in_address(view: MailView, link: Link) -> str:
    """paypal.com.evil.net, paypal-login.net, evil.net/paypal.com/"""
    host = link.host
    if not host or view.brand_of(host):
        return ""
    own = registrable(host)
    for brand in view.engine.brands:
        name = brand.split(".")[0]
        if f".{brand}." in f".{host}.":
            return f"{brand} is only a part of {host}; the real site is {own}"
        if len(name) >= 4:
            labels = re.split(r"[.\-]", host.rsplit(".", 1)[0])
            if name in labels and registrable(brand).split(".")[0] == name and own.split(".")[0] != name:
                return f"{host} has the name {name}, but belongs to {own}"
        if re.search(rf"(?:^|/){re.escape(brand)}(?:/|$)", link.parts.path.lower()):
            return f"{brand} is written in the path; the real site is {own}"
    return ""


def _punycode(view: MailView, link: Link) -> str:
    return f"{link.host} is shown as {unicode_host(link.host)}" if "xn--" in link.host else ""


def _homograph(view: MailView, link: Link) -> str:
    if "xn--" not in link.host:
        return ""
    shown = unicode_host(link.host)
    look = latin_look(shown)
    brand = next((b for b in view.engine.brands if under(look, b)), "")
    if not brand:
        name = registrable(look).split(".")[0]
        brand = next((b for b in view.engine.brands if b.split(".")[0] == name and len(name) >= 4), "")
    return f"{shown} looks like {brand}" if brand else ""


def _redirect(view: MailView, link: Link) -> str:
    names = set(view.config.items("url_redirect", "parameters"))
    for name, value in link.query:
        if name.lower() not in names:
            continue
        target = value if re.match(r"^(?:https?:)?//", value, re.IGNORECASE) else unquote(value)
        if target.startswith("//"):
            target = "http:" + target
        host = domain_from_url(target) if re.match(r"^https?://", target, re.IGNORECASE) else None
        if host and registrable(host) != registrable(link.host):
            return f"{link.host or link.raw_host} forwards to {host} ({name}=)"
    return ""


def _nested(view: MailView, link: Link) -> str:
    match = re.search(r"https?:/{1,2}([^/?#\s]{3,253})", unquote(link.parts.path), re.IGNORECASE)
    host = domain_from_url("http://" + match.group(1)) if match else None
    return f"{host} is written inside a link to {link.host or link.raw_host}" \
        if host and registrable(host) != registrable(link.host) else ""


def _obfuscation(view: MailView, link: Link) -> str:
    tricks = view.config.items("url_obfuscation", "tricks")
    found = []
    try:
        user = link.parts.username
    except ValueError:
        user = None
    if "user_part" in tricks and user and ("." in user or link.parts.password is not None):
        found.append(f"\"{user[:60]}\" before @ is not the site; it opens {link.raw_host}")
    if "encoded" in tricks:
        coded = len(re.findall(r"%(?:4[1-9a-f]|5[0-9a]|6[1-9a-f]|7[0-9a]|3[0-9])", link.url, re.IGNORECASE))
        if coded >= view.config.number("url_obfuscation", "least"):
            found.append(f"{coded} normal letters written as %-codes")
    if "double" in tricks and re.search(r"%25(?:[0-9a-f]{2})", link.url, re.IGNORECASE):
        found.append("%-codes written twice")
    if "backslash" in tricks and re.match(r"^https?:[/\\]*[^/?#]*\\", link.url, re.IGNORECASE):
        found.append("backslash in the address")
    return "; ".join(found)


def _recipient(view: MailView, link: Link) -> str:
    text = unquote(link.url).lower()
    for address in view.recipients:
        if address in text:
            return f"contains {address}"
        coded = base64.b64encode(address.encode()).decode().rstrip("=")
        if len(coded) > 10 and coded in link.url:
            return f"contains {address} as base64"
    names = view.config.items("url_recipient", "parameters")
    found = next((n for n, v in link.query if n.lower() in names and v), "")
    return f"parameter {found}=" if found else ""


def _deep(view: MailView, link: Link) -> str:
    parts = link.host.count(".") + 1 if link.host else 0
    return f"{link.host} has {parts} parts" if parts >= view.config.number("url_deep_subdomain", "least") else ""


def _c2(view: MailView, link: Link) -> str:
    where = f"{link.host}{link.parts.path}".lower()
    service = _listed(where, link.host, view.config.items("url_c2_service", "services")) if link.host else ""
    return f"uses {service}" if service else ""


for _key, _test in {
    "url_shortener": _shortener, "url_ip_host": _ip_host, "url_suspicious_tld": _tld, "url_login_words": _login_words,
    "url_free_hosting": _free_hosting, "url_port": _port, "url_download": _download,
    "url_brand_impersonation": _brand_in_address, "url_punycode": _punycode, "url_idn_homograph": _homograph,
    "url_redirect": _redirect, "url_nested": _nested, "url_obfuscation": _obfuscation, "url_recipient": _recipient,
    "url_deep_subdomain": _deep, "url_c2_service": _c2,
}.items():
    CHECKS[_key] = _each_link(_test)


@check("link_in_mail")
def _link_in_mail(view: MailView) -> Iterator[Hit]:
    links = {i["value"] for i in view.iocs if i["type"] == "url" and i.get("context") != "qr_code"}
    if links:
        yield Hit(f"{len(links)} link(s) in the mail")


@check("ip_in_body")
def _ip_in_body(view: MailView) -> Iterator[Hit]:
    ips = [i["value"] for i in view.iocs if i.get("context") in ("body_ipv4", "body_ipv6")]
    if ips:
        yield Hit("IP address in the text: " + ", ".join(ips[:3]))


@check("url_text_mismatch")
def _text_mismatch(view: MailView) -> Iterator[Hit]:
    for row in view.facts.get("other_text") or ():
        shown, url = str(row[0]), str(row[1])
        yield Link(url).hit(f"the text says {shown}, the link opens {domain_from_url(url)}")


@check("url_script")
def _script_link(view: MailView) -> Iterator[Hit]:
    schemes = tuple(f"{s}:" for s in view.config.items("url_script", "schemes"))
    for address in view.facts.get("other_links") or ():
        if str(address).lower().startswith(schemes):
            yield Hit(str(address)[:120])


@check("dga_domain")
def _dga(view: MailView) -> Iterator[Hit]:
    shortest, limit = view.config.number("dga_domain", "length"), view.config.number("dga_domain", "score")
    domains = {i["value"] for i in view.iocs if i["type"] == "domain" and i.get("context") != "received_host"}
    domains |= {link.host for link in view.links + view.qr_links if link.host}
    for domain in sorted(domains):
        name = registrable(domain).split(".")[0]
        if len(name) < shortest or name.startswith("xn--"):
            continue
        score = random_look(name)
        if score >= limit:
            yield Hit(f"{name} looks random ({score} of 100)", "domain", domain)


@check("html_password_form")
def _password_form(view: MailView) -> Iterator[Hit]:
    for action in view.facts.get("password_form") or ():
        url = str(action)
        if url.startswith(("http://", "https://")):
            yield Link(url).hit(f"password is sent to {url[:100]}")
        else:
            yield Hit(f"password field in the mail {url[:60]}")


# -- sender, content ------------------------------------------------------------

@check("brand_sender")
def _brand_sender(view: MailView) -> Iterator[Hit]:
    name, domain = view.sender
    if not name or not domain or view.brand_of(domain):
        return
    words = set(re.findall(r"[a-z0-9\-]+", latin_look(invisible_removed(name))))
    joined = re.sub(r"[^a-z0-9]", "", latin_look(name))
    for brand in view.engine.brands:
        label = brand.split(".")[0]
        plain = label.replace("-", "")
        if len(plain) < 3 or registrable(brand) != brand and len(plain) < 5:
            continue
        if label in words or (len(plain) >= 8 and plain in joined):
            if label not in domain.split("."):              # e.g. amazon.de for amazon.com
                yield Hit(f"the name says \"{name[:60]}\", the address is on {domain}", "domain", domain)
            return


_BTC_LEGACY = re.compile(r"(?<![A-Za-z0-9])[13][1-9A-HJ-NP-Za-km-z]{25,34}(?![A-Za-z0-9])")
_BTC_NEW = re.compile(r"(?<![A-Za-z0-9])bc1[02-9ac-hj-np-z]{11,71}(?![A-Za-z0-9])", re.IGNORECASE)
_ETH = re.compile(r"(?<![A-Za-z0-9])0x[0-9a-fA-F]{40}(?![A-Za-z0-9])")
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _is_btc(text: str) -> bool:
    """The check digits of a Bitcoin address."""
    if text.lower().startswith("bc1"):
        data = ["qpzry9x8gf2tvdw0s3jn54khce6mua7l".index(ch) for ch in text.lower()[3:]]
        value = 1
        for v in [3, 3, 0, 2, 3, *data]:                   # "bc" spread out, then the address
            top = value >> 25
            value = (value & 0x1FFFFFF) << 5 ^ v
            for i, g in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
                value ^= g if top >> i & 1 else 0
        return value in (1, 0x2BC830A3)
    number = 0
    for ch in text:
        number = number * 58 + _B58.index(ch)
    try:
        raw = number.to_bytes(25, "big")
    except OverflowError:
        return False
    return hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4] == raw[21:]


@check("crypto_wallet")
def _wallet(view: MailView) -> Iterator[Hit]:
    found = [("Bitcoin", m) for rx in (_BTC_LEGACY, _BTC_NEW) for m in rx.findall(view.body) if _is_btc(m)]
    found += [("Ethereum", m) for m in _ETH.findall(view.body)]
    for coin, address in dict.fromkeys(found):
        yield Hit(f"{coin} address {address}")


_CONTENT_SETS: dict[str, tuple[str, ...]] = {
    "blackmail": ("recorded you", "your webcam", "through your camera", "adult site", "adult website",
                  "i hacked your", "i have hacked", "compromising video", "send the video to all"),
    "gift_cards": ("gift card", "google play card", "itunes card", "steam card"),
    "bank_change": ("new bank details", "changed our bank", "bank details have changed", "updated bank account",
                    "new account details", "change of bank"),
    "secret": ("keep this confidential", "keep this between us", "do not call me", "can't take calls", "cannot take calls",
               "don't tell anyone"),
}


@check("content_words")
def _content_words(view: MailView) -> Iterator[Hit]:
    text = invisible_removed(view.body_low)
    for name in view.config.items("content_words", "patterns"):
        words = _CONTENT_SETS.get(name)
        if words is None:
            continue
        word = next((w for w in words if w in text), "")
        # "gift card" alone is an ordinary word: it needs the request for the code
        if word and not (name == "gift_cards" and not re.search(r"scratch|send (?:me )?the code|photo of|picture of",
                                                                text)):
            yield Hit(f"\"{word}\" in the text")
    yield from _other_patterns(view, "content_words", [("mail text", view.body)])


def _other_patterns(view: MailView, rule: str, sources: list[tuple[str, str]],
                    links: Iterable[Link] = ()) -> Iterator[Hit]:
    """The user's own patterns of a rule."""
    operator = view.config.choice(rule, "other_match")
    for pattern in view.config.choice_of(rule, "patterns").other:
        for place, text in sources:
            if matches(operator, pattern, text):
                yield Hit(f"own pattern \"{pattern}\" in the {place}")
                break
        for link in links:
            if any(matches(operator, pattern, form) for form in url_forms(link.url).split("\n")):
                yield link.hit(f"own pattern \"{pattern}\" in {link.url[:100]}")


def _pattern_check(rule: str) -> Check:
    """Commands and scripts: the mail text, its HTML code and attached text files."""
    def run(view: MailView) -> Iterator[Hit]:
        active = view.config.items(rule, "patterns")
        found = {**view.code(rule), **find_patterns(rule, view.body, view.body_low)}
        for pattern in PATTERNS[rule]:
            if pattern.key in active and pattern.key in found:
                yield Hit(f"{pattern.label}: {found[pattern.key]}")
        yield from _other_patterns(view, rule, [("subject", view.subject), ("mail text", view.body)])
    return run


def _web_check(rule: str) -> Check:
    """Web attacks: every link (also with its %-codes undone), and the text if the user wants it."""
    def run(view: MailView) -> Iterator[Hit]:
        active = view.config.items(rule, "patterns")
        labels = {p.key: p.label for p in PATTERNS[rule]}
        links = view.links + view.qr_links
        for link in links:
            found = find_patterns(rule, url_forms(link.url))
            for key, text in found.items():
                if key in active:
                    yield link.hit(f"{labels[key]}: {text}")
        places: dict[str, str] = {}
        if rule in ("web_xxe", "web_deserialization"):      # attached XML / SVG / text files
            places.update(view.code(rule))
        with_text = view.config.choice(rule, "scope") == "links_text"
        if with_text:
            places.update(find_patterns(rule, view.body, view.body_low))
        for key, text in places.items():
            if key in active:
                yield Hit(f"{labels[key]}: {text}")
        yield from _other_patterns(view, rule, [("mail text", view.body)] if with_text else [], links)
    return run


for _rule in RULES:
    if _rule.key in PATTERNS:
        CHECKS[_rule.key] = _web_check(_rule.key) if _rule.key.startswith("web_") else _pattern_check(_rule.key)


@check("base64_payload")
def _base64(view: MailView) -> Iterator[Hit]:
    active = view.config.items("base64_payload", "kinds")
    labels = dict(RULE_BY_KEY["base64_payload"].option("kinds").items)
    for kind, text in {**view.code("base64_payload"), **base64_findings(view.body)}.items():
        if kind in active:
            yield Hit(f"{labels[kind]}: {text}")


@check("hidden_text")
def _hidden_text(view: MailView) -> Iterator[Hit]:
    count = int(view.facts.get("hidden_chars") or 0)
    if count >= view.config.number("hidden_text", "least"):
        yield Hit(f"{count:,} characters are hidden in the HTML")


@check("invisible_chars")
def _invisible(view: MailView) -> Iterator[Hit]:
    count = int(view.facts.get("invisible_chars") or 0)
    if count >= view.config.number("invisible_chars", "least"):
        yield Hit(f"{count:,} places where a word is split by characters without width")


# -- QR codes -------------------------------------------------------------------

@check("qr_code")
def _qr_code(view: MailView) -> Iterator[Hit]:
    for text in view.qr_texts:
        yield Hit(f"contains: {text[:120]}", "qr", text)


@check("qr_link")
def _qr_link(view: MailView) -> Iterator[Hit]:
    for link in view.qr_links:
        yield link.hit(f"opens {link.url[:120]}")


@check("qr_phishing")
def _qr_phishing(view: MailView) -> Iterator[Hit]:
    text = f"{view.subject}\n{view.body}".lower()
    words = [w for w in view.config.items("qr_phishing", "words") if w in text]
    for link in view.qr_links if words else ():
        if not view.brand_of(link.host):
            yield link.hit(f"opens {link.host or link.raw_host}; the mail says: {', '.join(words[:5])}")


@check("qr_payload")
def _qr_payload(view: MailView) -> Iterator[Hit]:
    labels = dict(RULE_BY_KEY["qr_payload"].option("types").items)
    for text in view.qr_texts:
        low = text.strip().lower()
        for start in view.config.items("qr_payload", "types"):
            if low.startswith(start.lower()) or low.split("://", 1)[-1].startswith(start.lower()):
                yield Hit(f"{labels.get(start, 'starts with ' + start)}: {text[:100]}", "qr", text)
                break


def _qr_by(*tests: Callable[[MailView, Link], str]) -> Check:
    def run(view: MailView) -> Iterator[Hit]:
        for link in view.qr_links:
            reason = next((r for test in tests if (r := test(view, link))), "")
            if reason:
                yield link.hit(reason)
    return run


def _qr_lookalike(view: MailView, link: Link) -> str:
    return view.engine.lookalike(link.host) if link.host else ""


CHECKS["qr_redirect"] = _qr_by(_shortener, _redirect, _nested)
CHECKS["qr_brand"] = _qr_by(_brand_in_address, _homograph, _qr_lookalike)
CHECKS["qr_disguised"] = _qr_by(_ip_host, _obfuscation, _punycode)


@check("qr_multiple")
def _qr_multiple(view: MailView) -> Iterator[Hit]:
    if len(view.qr_texts) >= view.config.number("qr_multiple", "least"):
        yield Hit(f"{len(view.qr_texts)} QR codes in one mail")


# -- files ------------------------------------------------------------------------

def _file_hit(attachment: dict[str, Any], evidence: str) -> Hit:
    return Hit(f"{attachment.get('filename')}: {evidence}", "hash_sha256", str(attachment.get("sha256") or ""))


def _each_file(test: Callable[[MailView, dict[str, Any], dict[str, Any], str], str]) -> Check:
    """A check that looks at attachments one by one: ``test(view, attachment, facts, extension)``."""
    def run(view: MailView) -> Iterator[Hit]:
        for attachment in view.attachments:
            facts = attachment.get("facts")
            ext = os.path.splitext(str(attachment.get("filename") or "").lower())[1]
            reason = test(view, attachment, facts if isinstance(facts, dict) else {}, ext)
            if reason:
                yield _file_hit(attachment, reason)
    return run


@check("any_attachment")
def _any_attachment(view: MailView) -> Iterator[Hit]:
    if view.attachments:
        yield Hit(f"{len(view.attachments)} attachment(s)")


def _mismatch(view: MailView, a: dict[str, Any], facts: dict[str, Any], ext: str) -> str:
    real, expected = facts.get("real_type"), EXPECTED_TYPES.get(ext)
    return f"the content is a {real} file" if real and expected and real not in expected else ""


def _program(view: MailView, a: dict[str, Any], facts: dict[str, Any], ext: str) -> str:
    return f"the content is a {facts['real_type']}" if facts.get("real_type") in PROGRAM_TYPES else ""


def _archive(view: MailView, a: dict[str, Any], facts: dict[str, Any], ext: str) -> str:
    types = view.config.items("archive_dangerous", "types")
    names = [n for n in facts.get("names") or () if os.path.splitext(str(n).lower().rstrip())[1] in types]
    return "contains " + ", ".join(names[:3]) if names else ""


def _odd_archive(view: MailView, a: dict[str, Any], facts: dict[str, Any], ext: str) -> str:
    found = []
    if facts.get("inner_archives"):
        found.append("contains another archive: " + ", ".join(facts["inner_archives"][:3]))
    grows = int(facts.get("grows") or 0)
    if grows >= view.config.number("archive_suspicious", "grows"):
        found.append(f"becomes {grows:,} times larger when opened")
    return "; ".join(found)


def _marks(rule: str, option: str, fact: str) -> Callable[[MailView, dict[str, Any], dict[str, Any], str], str]:
    labels = dict(RULE_BY_KEY[rule].option(option).items)

    def test(view: MailView, a: dict[str, Any], facts: dict[str, Any], ext: str) -> str:
        active = view.config.items(rule, option)
        return ", ".join(labels[m] for m in facts.get(fact) or () if m in active and m in labels)
    return test


def _name_trick(view: MailView, a: dict[str, Any], facts: dict[str, Any], ext: str) -> str:
    name = str(a.get("filename") or "")
    if re.search("[‪-‮⁦-⁩]", name):
        return "the name contains characters that reverse the text"
    if re.search(r"\s{5,}\.?\w{1,5}$", name):
        return "many spaces before the real ending"
    return "invisible letters in the name" if invisible_removed(name) != name else ""


for _key, _file_test in {
    "file_type_mismatch": _mismatch,
    "file_is_program": _program,
    "archive_dangerous": _archive,
    "archive_locked": lambda v, a, f, e: "needs a password" if f.get("locked") else "",
    "file_test_virus": lambda v, a, f, e: "EICAR test file" if f.get("test_virus") else "",
    "macro_content": lambda v, a, f, e: "contains macros" if f.get("macros") else "",
    "html_attachment": lambda v, a, f, e: "is a web page" if f.get("html") or e in (".html", ".htm") else "",
    "html_attachment_form": lambda v, a, f, e: "asks for a password" if f.get("password_form") else "",
    "archive_suspicious": _odd_archive,
    "office_trick": _marks("office_trick", "tricks", "office"),
    "pdf_active": _marks("pdf_active", "marks", "pdf"),
    "hidden_program": lambda v, a, f, e: "a Windows program is hidden inside" if f.get("hidden_program") else "",
    "filename_trick": _name_trick,
}.items():
    CHECKS[_key] = _each_file(_file_test)


# -- header report ------------------------------------------------------------------

#: attack signs inside a link.  Trusting a whole domain or network does not cover them, only trusting that link does:
#: a trusted site can be used to forward to a bad one or to offer a bad file.
_ATTACK_IN_LINK = frozenset({"url_download", "url_redirect", "url_nested", "url_obfuscation", "url_script"})
_HEADER_RULES = ("auth_weak", "auth_missing", "message_id_missing", "message_id_mismatch", "no_received", "hop_forged",
                 "hop_time_reversed", "date_far_off")


def _header_detections(view: MailView) -> dict[str, list[Hit]]:
    from core.header_analysis import analyze_mail

    found: dict[str, list[Hit]] = {}
    for item in analyze_mail(view.mail).checks:
        if item.finding in _HEADER_RULES:
            found.setdefault(item.finding, []).append(Hit(item.title))
    return found


# ---------------------------------------------------------------------------
# Custom rules
# ---------------------------------------------------------------------------

def _targets(view: MailView, target: str, header: str) -> list[tuple[str, str, str]]:
    """``(text, indicator type, indicator)`` for everything a condition looks at."""
    if target == "url":
        links = view.links + view.qr_links
        return [(form, "url", normalize_url(link.url)) for link in links for form in url_forms(link.url).split("\n")]
    if target in ("domain", "ip", "file_hash"):
        types = {"domain": ("domain",), "ip": ("ipv4", "ipv6"), "file_hash": ("hash_md5", "hash_sha1", "hash_sha256")}
        return [(i["value"], i["type"], i["value"]) for i in view.iocs if i["type"] in types[target]]
    if target == "attachment_name":
        return [(str(a.get("filename") or ""), "hash_sha256", str(a.get("sha256") or "")) for a in view.attachments]
    if target == "attachment_type":
        return [(" ".join(filter(None, (str((a.get("facts") or {}).get("real_type") or ""),
                                        str(a.get("mime_type") or "")))), "hash_sha256", str(a.get("sha256") or ""))
                for a in view.attachments]
    if target == "qr":
        return [(text, "qr", text) for text in view.qr_texts]
    if target == "header":
        return [(value, "", "") for name, value in view.raw_headers if name.lower() == header.lower()]
    texts = {"subject": view.subject, "body": view.body, "from": view.from_text,
             "reply_to": str(view.headers.get("reply_to") or ""),
             "to": f"{view.headers.get('to') or ''}, {view.headers.get('cc') or ''}".strip(", ")}
    return [(texts[target], "", "")]


def _number(view: MailView, target: str) -> int:
    if target == "link_count":
        return len(view.links)
    if target == "attachment_count":
        return len(view.attachments)
    if target == "recipient_count":
        return len(view.recipients)
    return max((int(a.get("size") or 0) for a in view.attachments), default=0) // 1024


def run_custom_rule(rule: CustomRule, view: MailView) -> Hit | None:
    """The hit of a custom rule in a mail, or None."""
    reasons: list[str] = []
    about: tuple[str, str] = ("", "")
    for condition in rule.conditions:
        reason, place = "", ("", "")
        if condition.operator in ("at_least", "at_most", "number_equals"):
            number = _number(view, condition.target)
            if number_matches(condition.operator, condition.value, number):
                reason = f"{condition.text()} (is {number})"
        else:
            values = _targets(view, condition.target, condition.header)
            if condition.operator == "not_contains":       # true only if none of them contains it
                if not any(matches("contains", condition.value, text) for text, _, _ in values):
                    reason = condition.text()
            else:
                for text, kind, value in values:
                    if text and matches(condition.operator, condition.value, text):
                        shown = value or (text if len(text) <= 80 else "")
                        reason = condition.text() + (f": {shown[:120]}" if shown else "")
                        place = (kind, value)
                        break
        if reason:
            reasons.append(reason)
            if place[1] and not about[1]:
                about = place
        elif rule.match_all:
            return None
        if reason and not rule.match_all:
            break
    if not reasons:
        return None
    # several conditions together are about the mail, not about one indicator
    return Hit("; ".join(reasons), *(about if len(reasons) == 1 else ("", "")))


# ---------------------------------------------------------------------------
# The engine
# ---------------------------------------------------------------------------

class DetectionEngine:
    """The user's rules and lists, ready to run.  Make a new one after a change of the settings."""

    def __init__(self, config: DetectionConfig | None = None, lists: IndicatorLists | None = None,
                 brands: list[str] | None = None) -> None:
        self.config = config if config is not None else load_config()
        self.lists = lists if lists is not None else load_lists()
        self._shipped_brands = brands
        self._lookalike: Callable[[str], str] | None = None

    @cached_property
    def brands(self) -> list[str]:
        """Protected brands: the list of the program and the user's own."""
        if self._shipped_brands is None:
            from core.scoring.risk_score import _load_brands

            self._shipped_brands = _load_brands()
        return list(dict.fromkeys([*self._shipped_brands, *self.config.brands]))

    def lookalike(self, domain: str) -> str:
        """Why a domain looks like a protected brand, or "" (the test of the risk scoring)."""
        if self._lookalike is None:
            from core.scoring.risk_score import RiskScorer

            scorer = RiskScorer(engine=DetectionEngine(replace(self.config, disabled=frozenset()), IndicatorLists(),
                                                       self._shipped_brands))
            self._lookalike = scorer.lookalike_reason
        return self._lookalike(domain)

    @cached_property
    def fingerprint(self) -> str:
        """Changes when the rules or lists change (results of a scan are kept per fingerprint)."""
        from_file = [option_items(o) if o.kind == "items" else self.config.number(r.key, o.key)
                     for r in RULES for o in r.options if o.from_file]
        return json.dumps([self.config.to_dict(), [repr(e) for e in self.lists.active], from_file], sort_keys=True)

    @property
    def reads_qr(self) -> bool:
        """False if no active rule needs the QR codes, so the pictures need not be searched."""
        return any(self.config.is_on(r.key) for r in RULES if r.category == QR) or \
            any(c.target == "qr" for rule in self.config.custom if rule.enabled for c in rule.conditions) or \
            bool(self.lists.active)

    # ---------------------------------------------------------------- lists
    def classify(self, ioc_type: str, value: str) -> Match:
        return self.lists.classify(ioc_type, value)

    def trusts(self, ioc_type: str, value: str) -> bool:
        """True if findings about this indicator give no points."""
        return self.config.whitelist_policy == "trust" and \
            self.classify(ioc_type, value).classification == WHITELIST

    # ---------------------------------------------------------------- detection
    def detection(self, rule: str, hit: Hit) -> Detection:
        """A hit with name and severity of its rule, and the decision of the lists."""
        entry = RULE_BY_KEY[rule]
        return self._listed(Detection(rule, entry.name, entry.category, self.config.severity(rule), hit.evidence,
                                      hit.indicator_type, hit.indicator))

    def _listed(self, found: Detection) -> Detection:
        if not found.indicator:
            return found
        match = self.classify(found.indicator_type, found.indicator)
        if match.entry is None:
            return found
        counted = not (match.classification == WHITELIST and self.config.whitelist_policy == "trust")
        note = match.reason()
        if not counted and match.entry.kind != found.indicator_type and \
                (found.rule in _ATTACK_IN_LINK or found.category in (WEB, COMMANDS, EVASION)):
            counted = True
            note += ". This sign of an attack still counts: the entry trusts the site, not this link."
        return replace(found, classification=match.classification, counted=counted, note=note)

    def detect(self, mail: dict[str, Any], iocs: list[dict[str, Any]],
               attachments: list[dict[str, Any]]) -> list[Detection]:
        """Everything the rules of this module, the custom rules and the blacklist find in a mail."""
        view = MailView(self, mail, iocs, attachments)
        found: list[Detection] = []
        headers: dict[str, list[Hit]] = {}
        if any(self.config.is_on(key) for key in _HEADER_RULES):
            headers = self._safely("header checks", lambda: _header_detections(view)) or {}
        for rule in RULES:
            if not self.config.is_on(rule.key):
                continue
            if rule.key in CHECKS:
                run = CHECKS[rule.key]
                hits = self._safely(rule.key, lambda run=run: _first(run(view))) or []    # type: ignore[misc]
            else:
                hits = headers.get(rule.key, [])
            found += [self.detection(rule.key, hit) for hit in hits]
        for custom in self.config.custom:
            if custom.enabled:
                hit = self._safely(custom.name, lambda custom=custom: run_custom_rule(custom, view))  # type: ignore[misc]
                if hit is not None:
                    found.append(self._listed(Detection(custom.id, custom.name, custom.category, custom.severity,
                                                        hit.evidence, hit.indicator_type, hit.indicator)))
        return found + self._blacklisted(view)

    def _blacklisted(self, view: MailView) -> list[Detection]:
        if not self.lists.of(BLACKLIST):
            return []
        wanted = [(i["type"], i["value"]) for i in view.iocs] + [("qr", t) for t in view.qr_texts] + \
            [("filename", str(a.get("filename") or "")) for a in view.attachments]
        found = []
        for kind, value in dict.fromkeys(wanted):
            match = self.classify(kind, value)
            if match.classification == BLACKLIST:
                found.append(Detection(BLACKLIST_RULE, "On your blacklist", "Blacklist", "High",
                                       f"{value} is blacklisted", kind, value, BLACKLIST, True, match.reason()))
        return found

    @staticmethod
    def _safely(name: str, run: Callable[[], Any]) -> Any:
        try:
            return run()
        except Exception as exc:  # noqa: BLE001 - one rule must never stop the scan
            logger.warning("Detection rule %s failed on a mail and was skipped: %s", name, exc, exc_info=True)
            return None


def _first(hits: Iterable[Hit]) -> list[Hit]:
    """The first hits without repeats."""
    out: list[Hit] = []
    for hit in hits:
        if hit not in out:
            out.append(hit)
        if len(out) >= MAX_HITS:
            break
    return out


def flag_words(config: DetectionConfig, subject: str, patterns: list[str]) -> list[str]:
    """Active subject rules that match: the stored ones plus the user's own words."""
    from core.ioc.flags import SUBJECT_PATTERNS

    low = subject.lower()
    found = []
    for name in dict.fromkeys([*SUBJECT_PATTERNS, *patterns]):
        key = f"subject_{name}"
        if key not in RULE_BY_KEY:
            if name in patterns:
                found.append(name)
        elif config.is_on(key) and (name in patterns or any(w in low for w in config.items(key, "words"))):
            found.append(name)
    return found

