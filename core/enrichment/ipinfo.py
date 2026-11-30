"""
core/enrichment/ipinfo.py
IP location provider: city, region, country, coordinates, network (ASN / owner),
host name and time zone of an IP address.

* Without a key it asks **ipwho.is** (HTTPS, free for non-commercial use).
* With an **IPinfo** access token (stored like the other API keys under
  ``ipinfo``) it asks ipinfo.io instead; IPinfo no longer answers without a token.

Both answers are normalised to IPinfo's field names (``city``, ``region``,
``country``, ``loc``, ``org``, ``hostname``, ``timezone``) plus ``source``.
Only the IP address is sent.

API docs: https://ipinfo.io/developers , https://ipwhois.io/documentation
"""
from __future__ import annotations

from typing import Any

import requests

from .base import BaseProvider, _safe_json
from .models import EnrichmentResult


def from_ipwhois(data: dict[str, Any]) -> dict[str, Any]:
    """ipwho.is answer -> IPinfo field names."""
    conn: dict[str, Any] = data["connection"] if isinstance(data.get("connection"), dict) else {}
    tz: dict[str, Any] = data["timezone"] if isinstance(data.get("timezone"), dict) else {}
    lat, lon = data.get("latitude"), data.get("longitude")
    org = " ".join(x for x in (f"AS{conn['asn']}" if conn.get("asn") else "", conn.get("org") or conn.get("isp") or "")
                   if x)
    return {
        "ip": data.get("ip", ""), "city": data.get("city", ""), "region": data.get("region", ""),
        "country": data.get("country_code", ""), "country_name": data.get("country", ""),
        "loc": f"{lat},{lon}" if lat is not None and lon is not None else "",
        "org": org, "hostname": "", "timezone": tz.get("id", ""), "source": "ipwho.is",
    }


class IPinfoProvider(BaseProvider):
    """Where an IP address is and which network owns it."""

    PROVIDER_NAME = "ipinfo"
    SUPPORTED_IOC_TYPES = frozenset({"ipv4", "ipv6"})
    RATE_LIMIT_TOKENS = 10
    RATE_LIMIT_PERIOD = 10.0

    _IPINFO_URL = "https://ipinfo.io"
    _IPWHOIS_URL = "https://ipwho.is"

    def _requires_api_key(self) -> bool:
        return False

    def _query(self, ioc_type: str, ioc_value: str) -> requests.Response:
        if self._api_key:
            return self._session.get(f"{self._IPINFO_URL}/{ioc_value}/json", timeout=self._timeout,
                                     headers={"Accept": "application/json",
                                              "Authorization": f"Bearer {self._api_key}"})
        return self._session.get(f"{self._IPWHOIS_URL}/{ioc_value}", timeout=self._timeout,
                                 headers={"Accept": "application/json"})

    def _normalize(self, ioc_type: str, ioc_value: str, response: requests.Response) -> EnrichmentResult:
        data = _safe_json(response)
        if self._api_key:
            data = {**data, "source": "ipinfo.io"}
        elif data.get("success") is False:                  # ipwho.is answers errors with HTTP 200
            return EnrichmentResult(provider=self.PROVIDER_NAME, ioc_type=ioc_type, ioc_value=ioc_value,
                                    error=f"ipwho.is: {data.get('message') or 'lookup failed'}", raw=data)
        else:
            data = from_ipwhois(data)
        tags = [f"{k}:{data[k]}" for k in ("country", "region", "city", "org", "hostname") if data.get(k)]
        if data.get("bogon"):
            tags.append("bogon")
        return EnrichmentResult(provider=self.PROVIDER_NAME, ioc_type=ioc_type, ioc_value=ioc_value,
                                verdict="unknown", score=None, tags=tags, raw=data)

    def _test_connectivity(self) -> tuple[bool, str]:
        try:
            resp = self._query("ipv4", "8.8.8.8")
            service = "IPinfo (token)" if self._api_key else "ipwho.is (no key)"
            if resp.status_code == 200:
                return True, f"HTTP 200 OK - {service} reachable"
            return False, f"{service}: HTTP {resp.status_code}: {resp.reason}"
        except requests.RequestException as exc:
            return False, f"Connection failed: {exc}"
