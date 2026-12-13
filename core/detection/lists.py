"""
core/detection/lists.py
The user's whitelist and blacklist.  They work differently on purpose:

* **Whitelist** = a list of candidates with a tick box.  Adding an entry trusts
  nothing; only an entry that is ticked *and saved* (``checked``) is whitelisted.
* **Blacklist** = entries the user typed in and submitted.  They are active at once.
  Nothing in a scan ever adds one.

One indicator can be on one list only.  Everything else is "neutral" (unclassified),
also an entry of the whitelist that is not ticked.

Which active entry decides when several match (for example a blacklisted domain and a
whitelisted page on it)?  **The most specific one**::

    exact link > part of a link > e-mail address > exact domain > parent domain
    (the longer one first); single IP > smaller network > larger network

If two are equally specific (only possible in a file edited by hand), the
blacklist wins.

A whitelist entry is about that indicator only.  It never hides other findings of
the mail, and reports of lookup services (VirusTotal, abuse.ch, ...) always count.

Stored in ``indicator_lists.json`` beside the settings file, one per user account.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from core import audit, settings
from core.ioc.normalize import domain_from_url, email_domain, normalize_domain, normalize_url

logger = logging.getLogger(__name__)

WHITELIST, BLACKLIST, NEUTRAL = "whitelist", "blacklist", "neutral"
CLASSIFICATIONS: dict[str, str] = {WHITELIST: "Whitelisted", BLACKLIST: "Blacklisted", NEUTRAL: "Unclassified"}

#: kind of entry -> text on the screen
KINDS: dict[str, str] = {
    "domain": "Domain",
    "url": "Link (URL)",
    "ip": "IP address or network",
    "hash": "File hash",
    "email": "E-mail address",
    "qr": "QR code content",
    "filename": "Other: file name",
}
_KIND_OF_IOC = {"domain": "domain", "url": "url", "ipv4": "ip", "ipv6": "ip", "email": "email",
                "hash_md5": "hash", "hash_sha1": "hash", "hash_sha256": "hash", "qr": "qr", "filename": "filename"}

#: second-level names under which anybody can get a domain
_SHARED_ENDINGS = frozenset({"co", "com", "org", "net", "gov", "ac", "edu", "gob", "go", "ne", "or"})
#: services where every customer has an own page: trusting the whole domain trusts strangers
_SHARED_HOSTS = ("amazonaws.com", "googleapis.com", "google.com", "sharepoint.com", "github.io", "web.app", "pages.dev",
                 "workers.dev", "blogspot.com", "azurewebsites.net", "windows.net", "cloudfront.net", "dropbox.com",
                 "onedrive.com", "wixsite.com", "weebly.com", "herokuapp.com", "netlify.app", "vercel.app",
                 "sendgrid.net", "mailchimp.com", "discord.com", "telegram.org", "pastebin.com", "gmail.com",
                 "outlook.com", "yahoo.com", "hotmail.com")


class ListError(ValueError):
    """The entry cannot be added; the text says why."""


class DuplicateError(ListError):
    """The indicator is already on this list."""


class ConflictError(ListError):
    """The indicator is on the other list; ``entry`` is the one that is there."""

    def __init__(self, message: str, entry: Entry) -> None:
        super().__init__(message)
        self.entry = entry


@dataclass(frozen=True)
class Entry:
    kind: str
    value: str
    classification: str
    below: bool = False           # also subdomains of a domain / pages below a link
    note: str = ""
    added: str = ""
    checked: bool = False         # whitelist only: ticked and saved by the user

    @property
    def key(self) -> tuple[str, str]:
        return self.kind, self.value

    @property
    def active(self) -> bool:
        """True if the entry has an effect on a scan."""
        return self.classification == BLACKLIST or self.checked

    def scope(self) -> str:
        """What the entry covers besides the value itself."""
        if self.kind == "ip" and "/" in self.value:
            return f"{ipaddress.ip_network(self.value).num_addresses:,} addresses"
        if not self.below:
            return "only this"
        return "with subdomains" if self.kind == "domain" else "with pages below"

    def match(self, kind: str, value: str) -> int:
        """How specific this entry is for an indicator (0 = does not match)."""
        if self.kind == "domain":
            host = _host(kind, value)
            if not host:
                return 0
            labels = self.value.count(".") + 1
            if host == self.value:
                return 2000 + labels
            return 1000 + labels if self.below and host.endswith("." + self.value) else 0
        if self.kind == "ip":
            if kind == "url":
                kind, value = "ip", _url_host(value)
            if kind != "ip":
                return 0
            try:
                address, network = ipaddress.ip_address(value), ipaddress.ip_network(self.value)
            except ValueError:
                return 0
            return 2000 + network.prefixlen if address.version == network.version and address in network else 0
        if self.kind != kind:
            return 0
        if value == self.value:
            return 5000
        if self.below and kind == "url" and value.startswith(self.value) and \
                (self.value[-1] in "/?=&" or value[len(self.value)] in "/?#&"):
            return 3000 + min(len(self.value), 1900)
        return 0


def entry_key(ioc_type: str, value: str) -> tuple[str, str] | None:
    """Kind and stored value of an indicator of a scan, ``None`` if it cannot be on a list."""
    kind = _KIND_OF_IOC.get(ioc_type, ioc_type)
    try:
        return kind, clean_value(kind, value)
    except ListError:
        return None


def _url_host(url: str) -> str:
    try:
        return urlsplit(url if "://" in url else "http://" + url).hostname or ""
    except ValueError:
        return ""


def without_scheme(url: str) -> str:
    """``https://a.com/x`` -> ``a.com/x``: an entry is for http and https alike."""
    return re.sub(r"^https?://", "", url)


def _host(kind: str, value: str) -> str:
    if kind == "domain":
        return value
    if kind == "url":
        return domain_from_url(value if "://" in value else "http://" + value) or ""
    return (email_domain(value) or "") if kind == "email" else ""


# ---------------------------------------------------------------------------
# Reading what the user typed
# ---------------------------------------------------------------------------

def guess_kind(value: str) -> str:
    """The kind of an indicator, from how it looks."""
    text = _refanged(value)
    if re.match(r"^(?:https?|ftp)://", text, re.IGNORECASE):
        return "url"
    if re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", text):
        return "hash"
    try:
        ipaddress.ip_network(text, strict=False)
        return "ip"
    except ValueError:
        pass
    if "@" in text and email_domain(text):
        return "email"
    if "/" in text and normalize_domain(text.split("/", 1)[0]):
        return "url"
    return "domain"


def _refanged(value: str) -> str:
    """``hxxp://evil[.]com`` -> ``http://evil.com``"""
    text = value.strip()
    text = re.sub(r"^hxxp", "http", text, flags=re.IGNORECASE)
    return text.replace("[://]", "://").replace("[.]", ".").replace("(.)", ".").replace("[@]", "@").replace("[:]", ":")


def clean_value(kind: str, value: str) -> str:
    """The indicator in its stored form.  Raises :class:`ListError` with a plain message."""
    if kind not in KINDS:
        raise ListError("Choose the type of the indicator.")
    text = value.strip() if kind in ("qr", "filename") else _refanged(value)
    if not text:
        raise ListError("Enter an indicator first.")
    if len(text) > 2000:
        raise ListError("The value is too long.")
    if kind == "domain":
        text = text.removeprefix("*.")
        domain = normalize_domain(text)
        if domain is None:
            raise ListError(f"\"{value.strip()}\" is not a domain. Example: example-domain.com")
        labels = domain.split(".")
        if len(labels) == 2 and len(labels[1]) == 2 and labels[0] in _SHARED_ENDINGS:
            raise ListError(f"\"{domain}\" is an ending shared by many sites, not one domain.")
        return domain
    if kind == "url":
        if "://" not in text:
            text = "http://" + text
        url = normalize_url(text)
        if not re.match(r"^(?:https?|ftp)://[^/\s]+", url) or not _url_host(url) or re.search(r"\s", url):
            raise ListError(f"\"{value.strip()}\" is not a web address. Example: https://example.com/page")
        return without_scheme(url)
    if kind == "ip":
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError:
            raise ListError(f"\"{value.strip()}\" is not an IP address or network. "
                            "Example: 192.0.2.10 or 192.0.2.0/24") from None
        if network.prefixlen < (8 if network.version == 4 else 16):
            raise ListError("This network is too large: it would cover a big part of the Internet.")
        return str(network.network_address) if network.num_addresses == 1 else str(network)
    if kind == "hash":
        if not re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", text):
            raise ListError("A file hash has 32 (MD5), 40 (SHA-1) or 64 (SHA-256) characters, 0-9 and a-f.")
        return text.lower()
    if kind == "email":
        domain = email_domain(text)
        if domain is None or not re.fullmatch(r"[^\s@<>]+@[^\s@<>]+", text):
            raise ListError(f"\"{value.strip()}\" is not an e-mail address. Example: name@example.com")
        return f"{text.rsplit('@', 1)[0].lower()}@{domain}"
    return text.lower() if kind == "filename" else text


def broad_warning(entry: Entry) -> str:
    """Why a whitelist entry covers more than it seems, or ``""``."""
    if entry.classification != WHITELIST:
        return ""
    if entry.kind == "ip" and "/" in entry.value:
        return f"This trusts {entry.scope()}. Every one of them would count as harmless."
    host = entry.value if entry.kind == "domain" else ""
    for shared in _SHARED_HOSTS:
        if host == shared or (entry.below and host and shared.endswith("." + host)):
            return (f"{shared} is used by many different people. Attackers can send from there or put pages there too. "
                    "Better trust one exact link or address.")
    if entry.below:
        return ("This also trusts everything below it. Findings about those indicators will give no points "
                "(reports of lookup services still count).")
    return ""


# ---------------------------------------------------------------------------
# The lists
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Match:
    """The decision for one indicator."""

    classification: str = NEUTRAL
    entry: Entry | None = None
    beaten: Entry | None = None           # less specific entry of the other list

    def reason(self) -> str:
        if self.entry is None:
            return ""
        text = f"{CLASSIFICATIONS[self.classification]}: {self.entry.value}"
        if self.entry.note:
            text += f" ({self.entry.note})"
        if self.beaten is not None:
            text += f"; more specific than the {self.beaten.classification} entry {self.beaten.value}"
        return text


_NO_MATCH = Match()


class IndicatorLists:
    """Whitelist and blacklist of one user.  Changes return a new object (see the functions below)."""

    def __init__(self, entries: list[Entry] | None = None) -> None:
        self.entries: tuple[Entry, ...] = tuple(entries or ())
        self.active: tuple[Entry, ...] = tuple(e for e in self.entries if e.active)
        self._known: dict[tuple[str, str], Entry] = {}
        self._exact: dict[tuple[str, str], list[Entry]] = {}
        self._wide: list[Entry] = []                       # link parts and networks
        for entry in self.entries:
            self._known.setdefault(entry.key, entry)
        for entry in self.active:                          # an unticked entry has no effect at all
            self._exact.setdefault(entry.key, []).append(entry)
            if (entry.kind == "url" and entry.below) or (entry.kind == "ip" and "/" in entry.value):
                self._wide.append(entry)

    def __bool__(self) -> bool:
        return bool(self.entries)

    def of(self, classification: str) -> list[Entry]:
        return [e for e in self.entries if e.classification == classification]

    def get(self, kind: str, value: str) -> Entry | None:
        """The entry of exactly this indicator, ticked or not."""
        return self._known.get((kind, value))

    def classify(self, ioc_type: str, value: str) -> Match:
        """Whitelisted, blacklisted or neutral (``ioc_type`` as in a scan); only active entries count."""
        kind = _KIND_OF_IOC.get(ioc_type)
        if not self.active or kind is None or not value:
            return _NO_MATCH
        if kind in ("hash", "filename"):
            value = value.lower()
        elif kind == "url":
            value = without_scheme(value)
        if kind == "qr" and re.match(r"^https?://", value, re.IGNORECASE):
            whole = self.classify("url", normalize_url(value))
            if whole.entry is not None:
                return whole
        candidates = list(self._exact.get((kind, value), []))
        host = _host(kind, value)
        labels = host.split(".") if host else []
        for i in range(len(labels) - 1):
            candidates += self._exact.get(("domain", ".".join(labels[i:])), [])
        if kind == "url" and not host:
            candidates += self._exact.get(("ip", _url_host(value)), [])
        ranked = sorted(((e.match(kind, value), e.classification == BLACKLIST, i, e)
                         for i, e in enumerate([*candidates, *self._wide])), key=lambda r: r[:3], reverse=True)
        ranked = [r for r in ranked if r[0] > 0]
        if not ranked:
            return _NO_MATCH
        best = ranked[0][3]
        beaten = next((r[3] for r in ranked[1:] if r[3].classification != best.classification), None)
        return Match(best.classification, best, beaten)

    def related(self, entry: Entry) -> list[Entry]:
        """Active entries of the other list that cover the same indicators, partly or completely."""
        out = []
        for other in self.active:
            if other.classification == entry.classification or other.key == entry.key:
                continue
            if other.match(entry.kind, entry.value) or entry.match(other.kind, other.value):
                out.append(other)
        return out


def lists_path() -> Path:
    return settings.settings_path().with_name("indicator_lists.json")


def load_lists() -> IndicatorLists:
    """The user's lists; entries that cannot be used are left out."""
    path = lists_path()
    try:
        stored = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    except (OSError, ValueError) as exc:
        logger.warning("Whitelist / blacklist %s not read: %s", path, exc)
        stored = {}
    entries: dict[tuple[str, str], Entry] = {}
    rows = stored.get("entries") if isinstance(stored, dict) else None
    # version 1 had no tick boxes: every whitelist entry was trusted, and stays so
    always_trusted = isinstance(stored, dict) and stored.get("version") == 1
    for row in rows if isinstance(rows, list) else ():
        entry = _entry_from(row, always_trusted)
        if entry is None:
            logger.warning("A whitelist / blacklist entry was left out because it is not valid: %s", str(row)[:200])
            continue
        known = entries.get(entry.key)
        if known is None or (known.classification == WHITELIST and entry.classification == BLACKLIST):
            entries[entry.key] = entry                     # twice in a file edited by hand: the blacklist wins
    return IndicatorLists(list(entries.values()))


def _entry_from(row: Any, always_trusted: bool = False) -> Entry | None:
    if not isinstance(row, dict) or row.get("classification") not in (WHITELIST, BLACKLIST):
        return None
    try:
        value = clean_value(str(row.get("kind")), str(row.get("value") or ""))
    except ListError:
        return None
    return Entry(str(row["kind"]), value, row["classification"], row.get("below") is True,
                 str(row.get("note") or "")[:300], str(row.get("added") or ""),
                 row["classification"] == WHITELIST and (always_trusted or row.get("checked") is True))


def _save(lists: IndicatorLists) -> IndicatorLists:
    path = lists_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps({"version": 2, "entries": [
        {"kind": e.kind, "value": e.value, "classification": e.classification, "below": e.below, "note": e.note,
         "added": e.added, "checked": e.checked} for e in lists.entries]}, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)
    return lists


def make_entry(kind: str, value: str, classification: str, below: bool = False, note: str = "") -> Entry:
    """An entry with a valid value; on the whitelist it is not ticked yet.  Raises :class:`ListError`."""
    if classification not in (WHITELIST, BLACKLIST):
        raise ListError("Choose Whitelist or Blacklist.")
    return Entry(kind, clean_value(kind, value), classification, below and kind in ("domain", "url"),
                 note.strip()[:300], datetime.now().isoformat(timespec="seconds"))


def add_entry(entry: Entry, replace_other: bool = False) -> IndicatorLists:
    """Add an entry and store the lists.  A blacklist entry is active at once, a whitelist entry after ticking it.

    Raises :class:`DuplicateError` if it is already on this list and
    :class:`ConflictError` if it is on the other one (``replace_other`` takes it from there).
    An unticked whitelist entry has no effect, so it never stops an entry of the blacklist.
    """
    lists = load_lists()
    known = lists.get(*entry.key)
    if known is not None:
        if known.classification == entry.classification:
            raise DuplicateError(f"{entry.value} is already on the {entry.classification}.")
        if known.active and not replace_other:
            raise ConflictError(f"{entry.value} is on the {known.classification}.", known)
    result = _save(IndicatorLists([e for e in lists.entries if e.key != entry.key] + [entry]))
    if known is not None:
        audit.record("Whitelist / blacklist",
                     f"{entry.kind} {entry.value}: {known.classification} -> {entry.classification}")
    else:
        audit.record("Whitelist / blacklist", f"{entry.kind} {entry.value} added to the {entry.classification}"
                     + (", not ticked" if entry.classification == WHITELIST else "")
                     + (f" ({entry.scope()})" if entry.scope() != "only this" else ""))
    return result


def change_entry(old: Entry, new: Entry) -> IndicatorLists:
    """Replace an entry by its edited form (which must not collide with a third one).

    A whitelist entry that now means something else has to be ticked again.
    """
    lists = load_lists()
    if new.key != old.key:
        known = lists.get(*new.key)
        if known is not None:
            raise DuplicateError(f"{new.value} is already on the {known.classification}.")
    if old.key not in {e.key for e in lists.entries}:
        raise ListError(f"{old.value} is no longer on a list.")
    same = (new.key, new.below, new.classification) == (old.key, old.below, old.classification)
    new = replace(new, added=old.added, checked=old.checked and same)
    result = _save(IndicatorLists([new if e.key == old.key else e for e in lists.entries]))
    audit.record("Whitelist / blacklist", f"{old.kind} {old.value} ({old.classification}, {old.scope()}) changed to "
                                          f"{new.kind} {new.value} ({new.classification}, {new.scope()})")
    return result


def remove_entry(entry: Entry) -> IndicatorLists:
    """Take an entry off its list; the indicator is neutral again."""
    lists = load_lists()
    result = _save(IndicatorLists([e for e in lists.entries if e.key != entry.key]))
    audit.record("Whitelist / blacklist", f"{entry.kind} {entry.value} removed from the {entry.classification}")
    return result


def save_selection(ticked: dict[tuple[str, str], bool], new: list[Entry] | None = None) -> IndicatorLists:
    """Store the tick boxes of the whitelist: only ticked entries are whitelisted.

    *ticked* holds the changed boxes.  *new* are ticked indicators of the open scan that are not
    in the list yet; they are added.  Raises :class:`ConflictError` if one is on the blacklist.
    """
    lists = load_lists()
    added = []
    for entry in new or ():
        known = lists.get(*entry.key)
        if known is None:
            added.append(replace(entry, classification=WHITELIST, checked=True))
        elif known.classification == BLACKLIST:
            raise ConflictError(f"{entry.value} is on the blacklist. Remove it there first.", known)
        else:
            ticked = {**ticked, entry.key: True}
    entries: list[Entry] = []
    on, off = [e.value for e in added], list[str]()
    for entry in lists.entries:
        wanted = ticked.get(entry.key, entry.checked)
        if entry.classification == WHITELIST and wanted != entry.checked:
            (on if wanted else off).append(entry.value)
            entry = replace(entry, checked=wanted)
        entries.append(entry)
    if not on and not off:
        return lists
    result = _save(IndicatorLists(entries + added))
    for values, text in ((on, "whitelisted"), (off, "no longer whitelisted")):
        if values:
            more = f" and {len(values) - 20} more" if len(values) > 20 else ""
            audit.record("Whitelist / blacklist", f"{text}: {', '.join(values[:20])}{more}")
    return result
