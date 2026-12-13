"""
core/enrichment/manager.py
Enrichment orchestrator — coordinates the threat-intel providers.

The :class:`EnrichmentManager` is the single entry point for all enrichment
operations.  It:

1. Loads API keys from the OS keyring.
2. Initializes all configured providers.
3. Reuses a lookup already made in the current scan session, then (IP
   addresses only) one saved in the CSV file of :mod:`core.enrichment.store`,
   and only then asks the provider.  This saves API quota.
4. Keeps successful results in the session and in the CSV file when they are given.
5. Never crashes — all provider errors are caught and logged.
"""
from __future__ import annotations

import logging
from datetime import datetime
from typing import TYPE_CHECKING, Any

from .abusech import AbuseCHProvider
from .abuseipdb import AbuseIPDBProvider
from .base import BaseProvider
from .ipinfo import IPinfoProvider
from .keys import get_api_key
from .models import EnrichmentResult
from .otx import OTXProvider
from .rdap import RDAPProvider
from .shodan import ShodanInternetDBProvider
from .virustotal import VirusTotalProvider

if TYPE_CHECKING:
    from core.scan import ScanSession

    from .store import LookupStore

logger = logging.getLogger(__name__)


# Provider registry — maps provider slugs to their classes and
# which IOC types they support.
_PROVIDER_CLASSES: dict[str, type[BaseProvider]] = {
    "virustotal": VirusTotalProvider,
    "abuseipdb":  AbuseIPDBProvider,
    "abusech":    AbuseCHProvider,
    "otx":        OTXProvider,
    "rdap":       RDAPProvider,
    "ipinfo":     IPinfoProvider,             # IPs only, no key needed
    "shodan":     ShodanInternetDBProvider,   # IPs only, no key needed
}


class EnrichmentManager:
    """Central enrichment orchestrator.

    Parameters
    ----------
    session : ScanSession or None
        The current scan.  Its earlier lookups are reused and new successful
        results are added to it.  ``None`` = always ask the providers, keep nothing.
    providers : list[str] or None
        Subset of provider names to enable.  Defaults to all.
    store : LookupStore or None
        Saved IP lookups to reuse and to add to.  ``None`` = do not use any.
    """

    def __init__(
        self,
        session: ScanSession | None = None,
        providers: list[str] | None = None,
        store: LookupStore | None = None,
    ) -> None:
        self._session = session
        self._store = store
        self._providers: dict[str, BaseProvider] = {}

        enabled = providers if providers is not None else list(_PROVIDER_CLASSES.keys())
        for name in enabled:
            self._init_provider(name)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def enrich_ioc(
        self,
        ioc_id: int,
        ioc_type: str,
        ioc_value: str,
        provider_names: list[str] | None = None,
        force_refresh: bool = False,
    ) -> list[EnrichmentResult]:
        """Enrich a single IOC across all (or selected) providers.

        Steps per provider:
        1. Reuse the session's earlier lookup or the saved one (unless force_refresh is True).
        2. Call provider API.
        3. Keep a successful result in the session and the CSV file.

        Parameters
        ----------
        ioc_id : int
            Id of the indicator in the scan session.
        ioc_type : str
            IOC type (``'ipv4'``, ``'domain'``, etc.).
        ioc_value : str
            The IOC value.
        provider_names : list[str] or None
            Restrict to specific providers.  ``None`` = all enabled.
        force_refresh : bool
            When True, ignore earlier lookups and re-query live APIs.

        Returns
        -------
        list[EnrichmentResult]
            One result per provider (may include errors or reused lookups).
        """
        results: list[EnrichmentResult] = []
        targets = provider_names if provider_names else list(self._providers.keys())

        for name in targets:
            provider = self._providers.get(name)
            if provider is None:
                continue
            if ioc_type not in provider.SUPPORTED_IOC_TYPES:
                continue

            # 1. Earlier lookup in this session
            if not force_refresh and self._session is not None:
                earlier = next((r for r in self._session.enrichments_for(ioc_id) if r["provider"] == name), None)
                if earlier is not None:
                    results.append(result_from_row(earlier, ioc_type, ioc_value))
                    continue

            # 1b. Saved lookup of an earlier day
            saves = self._store is not None and ioc_type in ("ipv4", "ipv6")
            if saves and not force_refresh and self._store is not None:
                saved = self._store.get(ioc_value, name)
                if saved is not None:
                    if self._session is not None:
                        self._session.add_enrichment(ioc_id, **lookup_fields(saved))
                    results.append(saved)
                    continue

            # 2. Live query
            try:
                result = provider.enrich(ioc_type, ioc_value)
            except Exception as exc:  # noqa: BLE001
                logger.error("Provider %s crashed: %s", name, exc)
                result = EnrichmentResult(
                    provider=name,
                    ioc_type=ioc_type,
                    ioc_value=ioc_value,
                    error=f"Internal error: {exc}",
                )

            # 3. Keep successful results
            if result.success:
                result.looked_up_at = datetime.now().isoformat(timespec="seconds")
                if self._session is not None:
                    self._session.add_enrichment(ioc_id, **lookup_fields(result))
                if saves and self._store is not None:
                    self._store.put(result)

            results.append(result)

        return results

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _init_provider(self, name: str) -> None:
        """Initialize a provider by name, loading its API key from keyring."""
        cls = _PROVIDER_CLASSES.get(name)
        if cls is None:
            logger.warning("Unknown provider: %s", name)
            return

        # Load API key from keyring (some providers don't need one)
        api_key = get_api_key(name)

        try:
            instance = cls(api_key=api_key)
            self._providers[name] = instance
            logger.info(
                "Initialized provider: %s (key: %s)",
                name, "configured" if api_key else "none",
            )
        except Exception as exc:  # noqa: BLE001
            logger.error("Failed to initialize provider %s: %s", name, exc)


def lookup_fields(result: EnrichmentResult) -> dict[str, Any]:
    """``provider / raw / verdict / score`` of a result, as kept in a scan session.

    Tags and time travel inside ``raw`` (``_tags``, ``_looked_up_at``) so they survive the round trip.
    """
    raw = dict(result.raw)
    raw["_tags"] = result.tags
    raw["_looked_up_at"] = result.looked_up_at
    return {"provider": result.provider, "raw": raw, "verdict": result.verdict, "score": result.score}


def result_from_row(row: dict[str, Any], ioc_type: str, ioc_value: str) -> EnrichmentResult:
    """An :class:`EnrichmentResult` from a lookup kept in the session."""
    raw = row.get("raw") or {}
    return EnrichmentResult(
        provider=row["provider"], ioc_type=ioc_type, ioc_value=ioc_value,
        verdict=row.get("verdict", "unknown"), score=row.get("score"),
        tags=list(raw.get("_tags", [])), raw=raw, cached=True,
        looked_up_at=str(raw.get("_looked_up_at") or ""),
    )
