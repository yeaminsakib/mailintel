"""
core/correlation/campaign_map.py
"Campaign map": an easy-to-read picture of which mails belong together and why.

Instead of one big web of every mail and indicator, the map is drawn left to right:

* **all campaigns** - one box per campaign (colour = risk) on the left, and on the
  right only the indicators its mails *share* ("Sending IP 1.2.3.4 - in 8 of 10
  mails").  Mails that share nothing with any other mail are folded into a
  single "stand alone" box.
* **one campaign** - campaign -> shared indicators -> the mails themselves, so you
  see exactly which mail carries which shared indicator.

Only evidence the *sender* controls counts as shared: the first external hop
(the real sending server), sender address / domain, link domains and URLs, IPs
written in the body and attachment hashes.  Relays of the receiving side (later
Received hops) are left out, because every mail of a mailbox passes through
them and they would make unrelated spam look like one campaign.

:func:`findings` turns the same data into a few plain sentences for the
details panel ("what this graph tells you").
"""
from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from html import escape
from typing import Any

from pyvis.network import Network

from .flows import _READABLE_ZOOM, _VIS_OPTIONS
from .graph_builder import finalize_vis_html
from .models import Campaign

# Node id prefixes; the dashboard uses them to know what was clicked.
CAMPAIGN_PREFIX = "cmap-camp:"
SHARED_PREFIX = "cmap-shared:"
MAIL_PREFIX = "cmap-mail:"
ALONE_ID = "cmap-alone"
MORE_PREFIX = "cmap-more:"
#: Separates campaign id and evidence key inside a shared-indicator node id.
ID_SEPARATOR = "\x1f"

#: Kind of shared evidence -> colour.  Order = importance (most telling first).
KIND_COLORS: dict[str, str] = {
    "Sending IP": "#3b82f6",
    "Sender address": "#a78bfa",
    "Sender domain": "#c084fc",
    "Attachment": "#10b981",
    "Link domain": "#f59e0b",
    "Link": "#fbbf24",
    "IP in body": "#60a5fa",
    "Similar subject": "#94a3b8",
}
_KIND_ORDER = {kind: i for i, kind in enumerate(KIND_COLORS)}

#: IOC context (core.ioc.collect) -> kind of evidence.  Contexts not listed here
#: (later Received hops, relay host names) are infrastructure of the receiving
#: side and never count as shared.
_CONTEXT_KIND: dict[str, str] = {
    "header_email": "Sender address",
    "sender_domain": "Sender domain",
    "url_domain": "Link domain",
    "body_url": "Link",
    "body_ipv4": "IP in body",
    "body_ipv6": "IP in body",
}

SEVERITY_COLORS: dict[str, str] = {
    "CRITICAL": "#f43f5e",
    "HIGH": "#f97316",
    "MEDIUM": "#eab308",
    "LOW": "#10b981",
}
MAIL_COLOR = "#00f0ff"
ALONE_COLOR = "#64748b"


# ---------------------------------------------------------------------------
# Evidence
# ---------------------------------------------------------------------------

def _headers(mail: dict[str, Any]) -> dict[str, Any]:
    raw = mail.get("headers_json")
    if isinstance(raw, dict):
        return raw
    try:
        return json.loads(raw or "{}") if isinstance(raw, str) else {}
    except ValueError:
        return {}


def mail_subject(mail: dict[str, Any]) -> str:
    return str(mail.get("subject") or _headers(mail).get("subject") or "").strip()


def mail_sender(mail: dict[str, Any]) -> str:
    return str(mail.get("from_addr") or _headers(mail).get("from_addr") or "").strip()


def mail_evidence(mail: dict[str, Any], iocs: list[dict[str, Any]]) -> dict[str, tuple[str, str]]:
    """``key -> (kind, value)`` of everything in one mail that can link it to other mails."""
    found: dict[str, tuple[str, str]] = {}

    def add(kind: str, value: str) -> None:
        value = (value or "").strip()
        if value:
            found.setdefault(f"{kind}|{value.lower()}", (kind, value))

    add("Sending IP", str(mail.get("first_hop_ip") or ""))
    for ioc in iocs:
        context = str(ioc.get("context") or "")
        itype = str(ioc.get("type") or "")
        if context == "attachment_hash":
            if itype == "hash_sha256":
                add("Attachment", str(ioc.get("value") or ""))
        elif context in _CONTEXT_KIND:
            add(_CONTEXT_KIND[context], str(ioc.get("value") or ""))
    return found


@dataclass
class SharedEvidence:
    """One indicator shared by several mails of a campaign."""

    kind: str
    value: str
    mail_ids: list[int]

    @property
    def key(self) -> str:
        return f"{self.kind}|{self.value.lower()}"


@dataclass
class CampaignView:
    """A campaign with the evidence that ties its mails together."""

    campaign: Campaign
    mails: list[dict[str, Any]]
    shared: list[SharedEvidence] = field(default_factory=list)

    @property
    def size(self) -> int:
        return len(self.mails)

    @property
    def subject_only(self) -> bool:
        """Linked only because the subjects look alike (no shared indicator)."""
        return self.size > 1 and not self.shared

    def mails_with(self, key: str) -> list[dict[str, Any]]:
        ev = next((s for s in self.shared if s.key == key), None)
        ids = set(ev.mail_ids) if ev else set()
        return [m for m in self.mails if int(m["id"]) in ids]

    def headline(self) -> str:
        """The strongest reason in a few words, e.g. ``all 10 mails: Sending IP 1.2.3.4``."""
        if self.size == 1:
            return "single mail"
        if not self.shared:
            return "similar subjects"
        top = self.shared[0]
        n = len(top.mail_ids)
        if n == self.size:
            share = "both mails" if n == 2 else f"all {n} mails"
        else:
            share = f"{n} of {self.size} mails"
        return f"{share}: {top.kind} {top.value}"


def build_campaign_views(
    campaigns: list[Campaign],
    emails: list[dict[str, Any]],
    email_iocs_map: dict[int, list[dict[str, Any]]],
) -> list[CampaignView]:
    """Pair every campaign with its mails and shared evidence (riskiest level first, then biggest)."""
    by_id = {int(m["id"]): m for m in emails}
    evidence = {mid: mail_evidence(m, email_iocs_map.get(mid, [])) for mid, m in by_id.items()}
    views: list[CampaignView] = []
    for camp in campaigns:
        mails = [by_id[i] for i in camp.email_ids if i in by_id]
        if not mails:
            continue
        counts: Counter[str] = Counter()
        holders: dict[str, list[int]] = {}
        labels: dict[str, tuple[str, str]] = {}
        for mail in mails:
            mid = int(mail["id"])
            for key, kv in evidence.get(mid, {}).items():
                counts[key] += 1
                holders.setdefault(key, []).append(mid)
                labels.setdefault(key, kv)
        shared = [SharedEvidence(labels[k][0], labels[k][1], holders[k]) for k, n in counts.items() if n >= 2]
        shared.sort(key=lambda s: (-len(s.mail_ids), _KIND_ORDER.get(s.kind, 99), s.value.lower()))
        views.append(CampaignView(camp, mails, shared))
    level = {name: i for i, name in enumerate(SEVERITY_COLORS)}             # CRITICAL first
    views.sort(key=lambda v: (level.get(v.campaign.severity, len(level)), -v.size,
                              -v.campaign.risk_score, v.campaign.campaign_id))
    return views


# ---------------------------------------------------------------------------
# Plain-language findings
# ---------------------------------------------------------------------------

def _plural(n: int, word: str) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def findings(views: list[CampaignView], *, limit: int = 6) -> list[str]:
    """A few sentences that sum up the map (most important first)."""
    groups = [v for v in views if v.size > 1]
    alone = sum(v.size for v in views if v.size == 1)
    total = sum(v.size for v in views)
    if not total:
        return []
    lines = []
    if groups:
        linked = total - alone
        lines.append(f"{linked} of {total} mails belong to {_plural(len(groups), 'campaign')}; "
                     f"{alone} mails share nothing with any other mail.")
    else:
        lines.append(f"None of the {total} mails share a sender, server, link or attachment "
                     f"with another mail: no campaigns.")
    for view in groups[: max(0, limit - 1)]:
        c = view.campaign
        text = f"{c.campaign_id} ({_plural(view.size, 'mail')}, {c.severity} risk) - {view.headline()}"
        extra = [s for s in view.shared[1:3]]
        if extra:
            text += "; also " + ", ".join(f"{s.kind} {s.value} ({len(s.mail_ids)})" for s in extra)
        lines.append(text + ".")
    return lines


# ---------------------------------------------------------------------------
# Graph
# ---------------------------------------------------------------------------

def _box(color: str) -> dict[str, Any]:
    return {
        "background": "#1e2533",
        "border": color,
        "highlight": {"background": "#273246", "border": "#ffffff"},
        "hover": {"background": "#273246", "border": color},
    }


def _short(text: str, n: int = 46) -> str:
    text = " ".join(text.split())
    return text if len(text) <= n else text[: n - 1] + "…"


@dataclass
class CampaignMap:
    """Nodes and edges of the campaign map (vis-network format)."""

    nodes: list[dict[str, Any]]
    edges: list[dict[str, Any]]

    def to_html(self) -> str:
        net = Network(height="100%", width="100%", bgcolor="#15181e", font_color="#f1f5f9",
                      cdn_resources="in_line", directed=True)
        for node in self.nodes:
            net.add_node(node["id"], **{k: v for k, v in node.items() if k != "id"})
        for edge in self.edges:
            net.add_edge(edge["from"], edge["to"], **{k: v for k, v in edge.items() if k not in ("from", "to")})
        options = json.loads(json.dumps(_VIS_OPTIONS))
        options["layout"]["hierarchical"]["levelSeparation"] = 360
        options["layout"]["hierarchical"]["nodeSpacing"] = 56
        net.set_options(json.dumps(options))
        html = finalize_vis_html(net.generate_html())
        return html.replace("</head>", _READABLE_ZOOM + "</head>", 1)


def shared_node_id(campaign_id: str, key: str) -> str:
    return f"{SHARED_PREFIX}{campaign_id}{ID_SEPARATOR}{key}"


def parse_shared_node_id(node_id: str) -> tuple[str, str]:
    """``(campaign id, evidence key)`` from a shared-indicator node id."""
    camp, _, key = node_id[len(SHARED_PREFIX):].partition(ID_SEPARATOR)
    return camp, key


def build_campaign_map(views: list[CampaignView], focus: str | None = None, *,
                       max_shared: int = 6, max_mails: int = 60) -> CampaignMap:
    """Left-to-right map of *views* (all campaigns, or only campaign *focus*)."""
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    focused = focus is not None and focus != "all"
    shown = [v for v in views if v.campaign.campaign_id == focus] if focused else [v for v in views if v.size > 1]
    alone = [v for v in views if v.size == 1]

    def edge(src: str, dst: str, count: int, top: int, tip: str, dashed: bool = False) -> None:
        edges.append({"from": src, "to": dst, "title": escape(tip), "dashes": dashed,
                      "width": round(1.5 + 5.5 * min(count, top) / max(1, top), 2)})

    for view in shown:
        c = view.campaign
        cid = CAMPAIGN_PREFIX + c.campaign_id
        color = SEVERITY_COLORS.get(c.severity, SEVERITY_COLORS["LOW"])
        nodes.append({
            "id": cid, "level": 0, "shape": "box", "color": _box(color), "borderWidth": 3,
            "label": f"{c.campaign_id}  ·  {_plural(view.size, 'mail')}\n{c.severity} risk ({c.risk_score:.0f})",
            "title": escape(f"{c.campaign_id}: {view.headline()}. Click for the mails and the reasons."),
            "font": {"color": "#f8fafc", "size": 15, "face": "Segoe UI, sans-serif"},
        })
        if view.subject_only:
            sid = shared_node_id(c.campaign_id, "Similar subject|")
            subject = mail_subject(view.mails[0]) or "(no subject)"
            nodes.append({
                "id": sid, "level": 1, "shape": "box", "color": _box(KIND_COLORS["Similar subject"]),
                "label": f"Similar subject\n{_short(subject)}",
                "title": escape(f"These mails share no sender, server or link, only a look-alike subject: {subject}"),
                "font": {"color": "#e2e8f0", "size": 13, "face": "Consolas, monospace"},
            })
            edge(cid, sid, view.size, view.size, "linked by subject only", dashed=True)
            if focused:
                for mail in view.mails[:max_mails]:
                    _add_mail(nodes, edges, mail, sid, view.size)
            continue

        top_count = max((len(s.mail_ids) for s in view.shared), default=1)
        for ev in view.shared[:max_shared]:
            sid = shared_node_id(c.campaign_id, ev.key)
            n = len(ev.mail_ids)
            nodes.append({
                "id": sid, "level": 1, "shape": "box", "color": _box(KIND_COLORS.get(ev.kind, "#94a3b8")),
                "label": f"{ev.kind}\n{_short(ev.value)}\nin {n} of {view.size} mails",
                "title": escape(f"{ev.kind} {ev.value} is in {n} of the {view.size} mails of {c.campaign_id}. "
                                f"Click for those mails."),
                "font": {"color": "#f1f5f9", "size": 13, "face": "Consolas, monospace"},
            })
            edge(cid, sid, n, top_count, f"{n} mails share {ev.kind} {ev.value}")
        rest = view.shared[max_shared:]
        if rest:
            mid = MORE_PREFIX + c.campaign_id
            nodes.append({
                "id": mid, "level": 1, "shape": "box", "color": _box(ALONE_COLOR),
                "label": f"+{len(rest)} more shared indicators",
                "title": escape(f"Click {c.campaign_id} for the full list."),
                "font": {"color": "#94a3b8", "size": 12},
            })
            edge(cid, mid, 1, top_count, "more shared indicators", dashed=True)

        if focused:
            # each mail hangs under the strongest shared indicator it carries
            shown_keys = [ev.key for ev in view.shared[:max_shared]]
            for mail in view.mails[:max_mails]:
                mid_ = int(mail["id"])
                parent = next((shared_node_id(c.campaign_id, ev.key) for ev in view.shared[:max_shared]
                               if mid_ in ev.mail_ids), None)
                _add_mail(nodes, edges, mail, parent or cid, view.size)
                # extra (thin) links to the other shared indicators of the same mail
                for ev in view.shared[:max_shared]:
                    sid = shared_node_id(c.campaign_id, ev.key)
                    if mid_ in ev.mail_ids and sid != parent and ev.key in shown_keys:
                        edges.append({"from": sid, "to": MAIL_PREFIX + str(mid_), "width": 1,
                                      "dashes": True, "title": escape(f"also shares {ev.kind} {ev.value}")})

    if alone and not focused:
        nodes.append({
            "id": ALONE_ID, "level": 0, "shape": "box", "color": _box(ALONE_COLOR),
            "label": f"{_plural(len(alone), 'mail')} stand alone\n(nothing shared with other mails)",
            "title": escape("Mails that share no sender, server, link or attachment with any other mail. "
                            "Click for the list."),
            "font": {"color": "#cbd5e1", "size": 14, "face": "Segoe UI, sans-serif"},
        })
    return CampaignMap(nodes, edges)


def _add_mail(nodes: list[dict[str, Any]], edges: list[dict[str, Any]], mail: dict[str, Any],
              parent: str, _size: int) -> None:
    mid = MAIL_PREFIX + str(int(mail["id"]))
    subject = mail_subject(mail) or str(mail.get("filename") or "(no subject)")
    sender = mail_sender(mail)
    nodes.append({
        "id": mid, "level": 2, "shape": "box", "color": _box(MAIL_COLOR),
        "label": f"{_short(subject, 40)}\n{_short(sender, 40)}",
        "title": escape(f"{subject}\nFrom: {sender}\nFile: {mail.get('filename', '')}"),
        "font": {"color": "#e2e8f0", "size": 12, "face": "Segoe UI, sans-serif"},
    })
    edges.append({"from": parent, "to": mid, "width": 1.5})
