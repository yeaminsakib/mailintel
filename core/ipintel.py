"""
core/ipintel.py
IP-centric view: every IP address of a scan, whether it is a real internet
address, where it was found, and a short summary of the online lookups.

Pure logic (no Qt).  The IPs come from the indicators of a scan - either the
scan in memory or a saved IOC CSV file (core.scan_csv) - so the IP page can
work on any saved scan.

"Real" means *globally routable*: private LAN ranges, loopback, documentation
ranges, carrier-grade NAT, multicast and other reserved blocks can never be
the address of a server on the internet.  Such IPs in a mail are either the
inside of a network or forged, and they are never sent to an online service.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from core.scan_csv import _rows

if TYPE_CHECKING:
    from core.enrichment.models import EnrichmentResult
    from core.scan import ScanSession

IP_TYPES = ("ipv4", "ipv6")

#: IOC context -> where in the mail the IP was found.
CONTEXT_LABELS: dict[str, str] = {
    "header_ip": "Mail server (Received)",
    "body_ipv4": "Mail body",
    "body_ipv6": "Mail body",
}
SENDING_SERVER = "Sending server (first hop)"

_DOCUMENTATION = [ipaddress.ip_network(n) for n in
                  ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
_CGNAT = ipaddress.ip_network("100.64.0.0/10")


@dataclass(frozen=True)
class IpClass:
    """Offline answer to "is this a real internet address?"."""

    real: bool
    label: str          # short, for a table cell
    note: str           # one sentence for the details panel


def classify_ip(value: str) -> IpClass:
    """Classify *value* without any network access."""
    try:
        ip = ipaddress.ip_address(value.strip().strip("[]"))
    except ValueError:
        return IpClass(False, "Invalid", "This is not a valid IP address.")
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return classify_ip(str(ip.ipv4_mapped))
    if any(ip in net for net in _DOCUMENTATION):
        return IpClass(False, "Documentation (fake)",
                       "Reserved for examples and documentation (RFC 5737 / 3849); no real server uses it.")
    if ip.is_loopback:
        return IpClass(False, "Loopback", "Points back to the same machine (localhost).")
    if ip.is_link_local:
        return IpClass(False, "Link-local", "Only valid on one local network segment.")
    if ip.is_multicast:
        return IpClass(False, "Multicast", "A group address, never the address of a single mail server.")
    if ip.is_unspecified:
        return IpClass(False, "Unspecified", "0.0.0.0 / :: means 'no address'.")
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT:
        return IpClass(False, "Carrier NAT", "Shared address space of an internet provider (RFC 6598), not public.")
    if ip.is_private:
        return IpClass(False, "Private (LAN)", "A private network address (RFC 1918 / ULA): the inside of a company or "
                                               "home network, not reachable from the internet.")
    if ip.is_reserved or not ip.is_global:
        return IpClass(False, "Reserved", "A reserved block that is not used on the public internet.")
    return IpClass(True, "Public", "A globally routable internet address.")


# ---------------------------------------------------------------------------
# Collecting the IPs of a scan
# ---------------------------------------------------------------------------

@dataclass
class IpRecord:
    """One IP address and where it was seen."""

    ip: str
    ioc_type: str
    found_in: set[str] = field(default_factory=set)
    mail_ids: set[int] = field(default_factory=set)
    mail_files: set[str] = field(default_factory=set)
    ioc_id: int | None = None                   # id in the scan session, if it came from one

    @property
    def kind(self) -> IpClass:
        return classify_ip(self.ip)

    @property
    def mail_count(self) -> int:
        return max(len(self.mail_ids), len(self.mail_files))

    @property
    def found_text(self) -> str:
        order = [SENDING_SERVER, *dict.fromkeys(CONTEXT_LABELS.values())]
        return ", ".join(sorted(self.found_in, key=lambda s: order.index(s) if s in order else 99))


def _sort(records: dict[str, IpRecord]) -> list[IpRecord]:
    return sorted(records.values(), key=lambda r: (not r.kind.real, -r.mail_count, r.ip))


def ips_from_session(session: ScanSession) -> list[IpRecord]:
    """Every IP indicator of the scan in memory (public ones first, most mails first)."""
    first_hops = {int(m["id"]): str(m.get("first_hop_ip") or "") for m in session.mails}
    files = {int(m["id"]): str(m.get("filename") or "") for m in session.mails}
    records: dict[str, IpRecord] = {}
    for mail_id, links in session.links.items():
        for ioc_id, context in links:
            ioc = session.iocs.get(ioc_id)
            if not ioc or ioc["type"] not in IP_TYPES:
                continue
            rec = records.setdefault(ioc["value"], IpRecord(ioc["value"], ioc["type"], ioc_id=ioc_id))
            rec.mail_ids.add(int(mail_id))
            if files.get(int(mail_id)):
                rec.mail_files.add(files[int(mail_id)])
            sending = context == "header_ip" and first_hops.get(int(mail_id)) == ioc["value"]
            rec.found_in.add(SENDING_SERVER if sending else CONTEXT_LABELS.get(context, context or "?"))
    return _sort(records)


def ips_from_ioc_file(path: Path | str) -> list[IpRecord]:
    """Every IP of a saved IOC CSV file.  Raises ``ValueError`` for a file of another kind."""
    rows = _rows(Path(path))
    if rows and not {"type", "value", "context"} <= set(rows[0]):
        raise ValueError(f"{Path(path).name} is not a MailIntel IOC file")
    records: dict[str, IpRecord] = {}
    for row in rows:
        if row.get("type") not in IP_TYPES or not row.get("value"):
            continue
        rec = records.setdefault(row["value"], IpRecord(row["value"], row["type"]))
        try:
            rec.mail_ids.add(int(row.get("mail_id") or 0))
        except ValueError:
            pass
        if row.get("mail_file"):
            rec.mail_files.add(row["mail_file"])
        rec.found_in.add(CONTEXT_LABELS.get(row.get("context", ""), row.get("context") or "?"))
    for rec in records.values():
        rec.mail_ids.discard(0)
    return _sort(records)


# ---------------------------------------------------------------------------
# Summary of the online lookups of one IP
# ---------------------------------------------------------------------------

_VERDICT_RANK = {"malicious": 3, "suspicious": 2, "clean": 1, "unknown": 0}


def _tag(tags: list[str], prefix: str) -> str:
    return next((t.split(":", 1)[1] for t in tags if t.startswith(prefix + ":")), "")


@dataclass
class IpSummary:
    """What the lookups say about one IP, ready for the table."""

    location: str = ""
    network: str = ""
    abuse: str = ""
    virustotal: str = ""
    shodan: str = ""
    verdict: str = "unknown"
    flags: list[str] = field(default_factory=list)     # tor / vpn / hosting / ...
    errors: list[str] = field(default_factory=list)


def summarize(results: dict[str, EnrichmentResult]) -> IpSummary:
    """Combine the lookups (provider -> result) of one IP."""
    s = IpSummary()
    worst = 0
    for name, r in results.items():
        if not r.success:
            s.errors.append(f"{name}: {r.error}")
            continue
        worst = max(worst, _VERDICT_RANK.get(r.verdict, 0))
        raw: dict[str, Any] = r.raw or {}
        if name == "ipinfo":
            place = ", ".join(x for x in (raw.get("city"), raw.get("region"), raw.get("country")) if x)
            s.location = place or s.location
            s.network = str(raw.get("org") or s.network)
        elif name == "abuseipdb":
            info = raw.get("data", {}) if isinstance(raw.get("data"), dict) else {}
            s.abuse = f"{int(r.score or 0)}% ({int(info.get('totalReports') or 0)} reports)"
            if not s.location and info.get("countryCode"):
                s.location = str(info["countryCode"])
            if not s.network and info.get("isp"):
                s.network = str(info["isp"])
            usage = str(info.get("usageType") or "")
            if usage:
                s.flags.append(usage)
            if info.get("isTor"):
                s.flags.append("Tor exit node")
        elif name == "virustotal":
            attrs = raw.get("data", {}).get("attributes", {}) if isinstance(raw.get("data"), dict) else {}
            stats = attrs.get("last_analysis_stats", {}) if isinstance(attrs, dict) else {}
            if stats:
                bad = int(stats.get("malicious", 0)) + int(stats.get("suspicious", 0))
                total = sum(int(v) for v in stats.values() if isinstance(v, int))
                s.virustotal = f"{bad} / {total} engines"
            else:
                s.virustotal = r.verdict
            if not s.location and attrs.get("country"):
                s.location = str(attrs["country"])
            if not s.network and attrs.get("as_owner"):
                s.network = str(attrs["as_owner"])
        elif name == "shodan":
            ports = raw.get("ports") or []
            tags = [str(t) for t in raw.get("tags") or []]
            vulns = raw.get("vulns") or []
            parts = []
            if ports:
                parts.append("ports " + ", ".join(str(p) for p in ports[:6]) + ("…" if len(ports) > 6 else ""))
            if vulns:
                parts.append(f"{len(vulns)} CVEs")
            s.shodan = "; ".join(parts) or "nothing open"
            s.flags.extend(tags)
        elif name == "otx":
            pulses = _tag(r.tags, "pulses") or str(raw.get("pulse_info", {}).get("count", "")
                                                    if isinstance(raw.get("pulse_info"), dict) else "")
            if pulses and pulses != "0":
                s.flags.append(f"{pulses} OTX pulses")
    s.verdict = next((k for k, v in _VERDICT_RANK.items() if v == worst), "unknown")
    s.flags = list(dict.fromkeys(f for f in s.flags if f))
    return s


def realness(kind: IpClass, info: IpSummary) -> tuple[str, str, str]:
    """``(label, level, note)`` for the "Real?" column; level is ``ok`` / ``warn``.

    A public IP can still hide the real sender: Tor exit nodes, VPNs and proxies
    forward someone else's traffic, and rented cloud servers say little about who
    is behind them.  Those hints come from the lookups (Shodan / AbuseIPDB tags).
    """
    if not kind.real:
        return f"✕ {kind.label}", "warn", kind.note
    flags = " ".join(info.flags).lower()
    if "tor" in flags.split() or "tor exit" in flags:
        return ("⚠ Tor exit node", "warn",
                "A public Tor exit node: it forwards traffic for anonymous users, so the real sender is hidden.")
    if any(word in flags for word in ("vpn", "proxy")):
        return ("⚠ VPN / proxy", "warn",
                "A public VPN or proxy server: it forwards someone else's traffic, so the real sender is hidden.")
    if any(word in flags for word in ("cloud", "hosting", "data center")):
        return ("✓ Public · cloud / hosting", "ok",
                "A public address of a cloud or hosting provider: a rented server, often used for bulk mail.")
    return "✓ Public", "ok", kind.note


#: Web pages to look an IP up by hand (only the IP goes in the address).
LOOKUP_SITES: list[tuple[str, str]] = [
    ("AbuseIPDB", "https://www.abuseipdb.com/check/{ip}"),
    ("VirusTotal", "https://www.virustotal.com/gui/ip-address/{ip}"),
    ("Shodan", "https://www.shodan.io/host/{ip}"),
    ("GreyNoise", "https://viz.greynoise.io/ip/{ip}"),
    ("Talos", "https://talosintelligence.com/reputation_center/lookup?search={ip}"),
    ("IPinfo", "https://ipinfo.io/{ip}"),
    ("AlienVault OTX", "https://otx.alienvault.com/indicator/ip/{ip}"),
]


# ---------------------------------------------------------------------- map
def coordinates(results: dict[str, EnrichmentResult]) -> tuple[float, float] | None:
    """Latitude and longitude from the location lookup ("loc": "lat,lon"), or None."""
    result = results.get("ipinfo")
    if result is None or not result.success:
        return None
    try:
        lat_text, lon_text = str(result.raw.get("loc") or "").split(",")
        lat, lon = float(lat_text), float(lon_text)
    except ValueError:
        return None
    if not (-90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0) or (lat == 0.0 and lon == 0.0):
        return None
    return lat, lon


@dataclass(frozen=True)
class MapLinks:
    """Full map sites for one point; only the coordinates are in them, never the IP."""

    openstreetmap: str
    google: str


def map_links(lat: float, lon: float, zoom: int = 11) -> MapLinks:
    return MapLinks(
        openstreetmap=f"https://www.openstreetmap.org/?mlat={lat:.5f}&mlon={lon:.5f}#map={zoom}/{lat:.5f}/{lon:.5f}",
        google=f"https://www.google.com/maps/search/?api=1&query={lat:.5f},{lon:.5f}",
    )
