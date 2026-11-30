"""
core/enrichment/manager.py
Enrichment orchestrator — coordinates the threat-intel providers.

The :class:`EnrichmentManager` is the single entry point for all enrichment
operations.  It:

1. Loads API keys from the OS keyring.
2. Initializes all configured providers.
3. Reuses a lookup already made in the current scan session (nothing is
   stored on disk), otherwise asks the provider.
4. Keeps successful results in the session when one is given.
5. Never crashes — all provider errors are caught and logged.
"""
from __future__ import annotations

import logging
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
    """

    def __init__(
        self,
        session: ScanSession | None = None,
        providers: list[str] | None = None,
    ) -> None:
        self._session = session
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
        1. Reuse the session's earlier lookup (unless force_refresh is True).
        2. Call provider API.
        3. Keep a successful result in the session.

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

            # 3. Keep successful results in the session
            if result.success and self._session is not None:
                self._session.add_enrichment(ioc_id, **lookup_fields(result))

            results.append(result)

        return results

    def enrich_all_iocs(
        self,
        provider_names: list[str] | None = None,
        limit: int | None = None,
    ) -> dict[int, list[EnrichmentResult]]:
        """Enrich every indicator of the session (none without a session).

        Parameters
        ----------
        provider_names : list[str] or None
            Restrict to specific providers.
        limit : int or None
            Maximum number of IOCs to enrich (for testing / quota management).

        Returns
        -------
        dict[int, list[EnrichmentResult]]
            Mapping of ioc_id → list of results.
        """
        all_iocs = self._session.find_iocs() if self._session is not None else []
        if limit:
            all_iocs = all_iocs[:limit]

        results_map: dict[int, list[EnrichmentResult]] = {}
        for ioc in all_iocs:
            ioc_id = ioc["id"]
            results = self.enrich_ioc(
                ioc_id=ioc_id,
                ioc_type=ioc["type"],
                ioc_value=ioc["value"],
                provider_names=provider_names,
            )
            results_map[ioc_id] = results

        return results_map

    def test_provider(self, provider_name: str) -> tuple[bool, str]:
        """Test connectivity for a single provider.

        Returns ``(True, message)`` on success or ``(False, message)`` on failure.
        """
        provider = self._providers.get(provider_name)
        if provider is None:
            return False, f"Provider '{provider_name}' is not configured"
        return provider.test_connectivity()

    def get_enabled_providers(self) -> list[str]:
        """Return names of all initialized providers."""
        return list(self._providers.keys())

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

    The tags travel inside ``raw`` (``_tags``) so they survive the round trip.
    """
    raw = dict(result.raw)
    raw["_tags"] = result.tags
    return {"provider": result.provider, "raw": raw, "verdict": result.verdict, "score": result.score}


def result_from_row(row: dict[str, Any], ioc_type: str, ioc_value: str) -> EnrichmentResult:
    """An :class:`EnrichmentResult` from a lookup kept in the session."""
    raw = row.get("raw") or {}
    return EnrichmentResult(
        provider=row["provider"], ioc_type=ioc_type, ioc_value=ioc_value,
        verdict=row.get("verdict", "unknown"), score=row.get("score"),
        tags=list(raw.get("_tags", [])), raw=raw, cached=True,
    )
