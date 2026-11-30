"""
core/enrichment/shodan.py
Shodan InternetDB provider: open ports, host names, known vulnerabilities (CVEs)
and tags such as ``tor``, ``vpn``, ``proxy``, ``cloud`` or ``c2`` of an IP address.

InternetDB is free and needs no key.  Only the IP address is sent.  An IP
Shodan has never seen answers HTTP 404, which here means "nothing open"
rather than an error.

API docs: https://internetdb.shodan.io/docs
"""
from __future__ import annotations

import requests

from .base import BaseProvider, _safe_json
from .models import EnrichmentResult

#: Tags that make an IP malicious / suspicious on their own.
MALICIOUS_TAGS = frozenset({"c2", "malware", "compromised"})
SUSPICIOUS_TAGS = frozenset({"tor", "proxy", "vpn", "scanner", "honeypot"})


class ShodanInternetDBProvider(BaseProvider):
    """What Shodan's internet scans saw on an IP."""

    PROVIDER_NAME = "shodan"
    SUPPORTED_IOC_TYPES = frozenset({"ipv4", "ipv6"})
    RATE_LIMIT_TOKENS = 10
    RATE_LIMIT_PERIOD = 10.0

    _BASE_URL = "https://internetdb.shodan.io"

    def _requires_api_key(self) -> bool:
        return False

    def enrich(self, ioc_type: str, ioc_value: str) -> EnrichmentResult:
        result = super().enrich(ioc_type, ioc_value)
        if result.error and result.error.startswith("HTTP 404"):      # never seen by Shodan
            return EnrichmentResult(provider=self.PROVIDER_NAME, ioc_type=ioc_type, ioc_value=ioc_value,
                                    verdict="unknown", tags=["not_seen"],
                                    raw={"ip": ioc_value, "ports": [], "tags": [], "vulns": [], "hostnames": []})
        return result

    def _query(self, ioc_type: str, ioc_value: str) -> requests.Response:
        return self._session.get(f"{self._BASE_URL}/{ioc_value}", timeout=self._timeout)

    def _normalize(self, ioc_type: str, ioc_value: str, response: requests.Response) -> EnrichmentResult:
        data = _safe_json(response)
        tags = [str(t).lower() for t in data.get("tags") or []]
        if MALICIOUS_TAGS & set(tags):
            verdict = "malicious"
        elif SUSPICIOUS_TAGS & set(tags) or data.get("vulns"):
            verdict = "suspicious"
        else:
            verdict = "unknown"
        out = list(tags) + [f"port:{p}" for p in data.get("ports") or []]
        return EnrichmentResult(provider=self.PROVIDER_NAME, ioc_type=ioc_type, ioc_value=ioc_value,
                                verdict=verdict, score=None, tags=out, raw=data)

    def _test_connectivity(self) -> tuple[bool, str]:
        try:
            resp = self._query("ipv4", "8.8.8.8")
            if resp.status_code in (200, 404):
                return True, f"HTTP {resp.status_code} - Shodan InternetDB reachable"
            return False, f"HTTP {resp.status_code}: {resp.reason}"
        except requests.RequestException as exc:
            return False, f"Connection failed: {exc}"
