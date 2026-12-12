"""
core/ioc/collect.py
Which indicators a parsed mail contains, and where in the mail each was found.

Pure business logic (no Qt, nothing stored): the scanner calls
:func:`collect_iocs` for every mail and keeps the result in memory.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from core.ioc.extractors import (
    extract_email_addresses,
    extract_ipv4,
    extract_ipv6,
)
from core.ioc.normalize import domain_from_url, email_domain, normalize_domain, normalize_url, qr_url
from core.ioc.whitelist import WhitelistPolicy, current_whitelist
from core.parser.models import ParsedEmail

if TYPE_CHECKING:
    from core.detection.lists import IndicatorLists


def collect_iocs(
    parsed: ParsedEmail,
    whitelist: WhitelistPolicy | None = None,
    lists: IndicatorLists | None = None,
) -> list[tuple[str, str, str]]:
    """``(type, value, context)`` for every indicator in *parsed*, without repeats.

    * IPs of external Received hops (``header_ip``) and IPs in the body;
    * body URLs (normalised) and their domains - whitelisted domains skipped;
    * From / Reply-To / Return-Path addresses and their domains;
    * host names of external Received hops;
    * MD5 / SHA-1 / SHA-256 of every attachment;
    * links in QR codes and their domains.

    *whitelist* is the noise filter (``data/whitelist.yaml``).  An indicator on the
    user's blacklist (*lists*) is always collected, also if the noise filter has it.

    The same value can appear with several contexts (e.g. a domain that is both
    the sender domain and a URL host); each pair is listed once.
    """
    if whitelist is None:
        whitelist = current_whitelist()
    found: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str, str]] = set()

    def add(ioc_type: str, value: str, context: str) -> None:
        key = (ioc_type, value, context)
        if value and key not in seen:
            seen.add(key)
            found.append(key)

    def skip(ioc_type: str, value: str, domain: str, context: str) -> bool:
        return whitelist.is_whitelisted(domain, context=context) and \
            not (lists is not None and lists.classify(ioc_type, value).classification == "blacklist")

    # 1. IPs from the Received chain (infrastructure)
    for hop in parsed.received_chain:
        if hop.from_ip and hop.is_external:
            add("ipv6" if ":" in hop.from_ip else "ipv4", hop.from_ip, "header_ip")

    # 2. IPs in the plain-text body
    for ip in extract_ipv4(parsed.body_plain):
        add("ipv4", ip, "body_ipv4")
    for ip in extract_ipv6(parsed.body_plain):
        add("ipv6", ip, "body_ipv6")

    # 3. URLs (strict whitelist) and their domains
    for raw_url in parsed.urls:
        url = normalize_url(raw_url)
        domain = domain_from_url(url)
        if domain and skip("url", url, domain, "body_url"):
            continue
        add("url", url, "body_url")
        if domain:
            add("domain", domain, "url_domain")

    # 4. Addresses from the sender headers
    header_text = " ".join([parsed.headers.from_addr, parsed.headers.reply_to, parsed.headers.return_path])
    for addr in extract_email_addresses(header_text):
        domain = email_domain(addr)
        if domain and skip("email", addr, domain, "sender"):
            continue
        add("email", addr, "header_email")
        if domain:
            add("domain", domain, "sender_domain")

    # 4b. Host names of external Received hops (the relay's own name)
    for hop in parsed.received_chain:
        host = normalize_domain(hop.from_host) if hop.is_external else None
        if host and not skip("domain", host, host, "infrastructure"):
            add("domain", host, "received_host")

    # 5. Attachment hashes
    for att in parsed.attachments:
        for hash_type, hash_val in (
            ("hash_md5", att.hashes.md5),
            ("hash_sha1", att.hashes.sha1),
            ("hash_sha256", att.hashes.sha256),
        ):
            add(hash_type, hash_val, "attachment_hash")

    # 6. Links in QR codes
    for text in parsed.evidence.get("qr") or ():
        url = normalize_url(qr_url(text)) if qr_url(text) else ""
        domain = domain_from_url(url)
        if url and not (domain and skip("url", url, domain, "body_url")):
            add("url", url, "qr_code")
            add("domain", domain or "", "qr_code")

    return found
