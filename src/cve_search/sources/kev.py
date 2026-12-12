"""CISA Known Exploited Vulnerabilities (KEV) catalog client."""

from typing import Any

import httpx

from cve_search.cache import SqliteCache
from cve_search.config import CISA_KEV_URL, DEFAULT_HTTP_TIMEOUT, KEV_CACHE_TTL_SECONDS


class CisaKevClient:
    """Fetches and caches the CISA KEV catalog for 24 hours."""

    def __init__(
        self,
        timeout: float = DEFAULT_HTTP_TIMEOUT,
        cache: SqliteCache | None = None,
        no_cache: bool = False,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.timeout = timeout
        self.cache = cache
        self.no_cache = no_cache
        self._http_client = http_client

    async def get_kev_map(
        self,
        offline: bool = False,
    ) -> tuple[dict[str, dict[str, Any]], list[str]]:
        """Return mapping {cve_id: {name, ransomware, dateAdded}} from cache or CISA feed."""
        warnings: list[str] = []

        if self.cache is not None and not self.no_cache:
            cached = self.cache.get("cisa_kev", "catalog")
            if isinstance(cached, dict):
                try:
                    if all(isinstance(k, str) and isinstance(v, dict) for k, v in cached.items()):
                        return cached, warnings
                except (ValueError, TypeError, KeyError, AttributeError):
                    pass

        if offline:
            return {}, warnings

        client = self._http_client
        own_client = client is None
        if own_client:
            client = httpx.AsyncClient(timeout=self.timeout)

        try:
            try:
                resp = await client.get(CISA_KEV_URL, headers={"Accept": "application/json"})
            except httpx.HTTPError as exc:
                warnings.append(f"CISA KEV błąd sieciowy: {exc}")
                return {}, warnings

            if resp.status_code != 200:
                warnings.append(f"CISA KEV zwrócił HTTP {resp.status_code}.")
                return {}, warnings

            try:
                payload = resp.json()
            except ValueError:
                warnings.append("CISA KEV zwrócił niepoprawny JSON.")
                return {}, warnings
        finally:
            if own_client and client is not None:
                await client.aclose()

        if not isinstance(payload, dict):
            warnings.append("CISA KEV zwrócił nieoczekiwany format JSON.")
            return {}, warnings

        kev_map: dict[str, dict[str, Any]] = {}
        for item in payload.get("vulnerabilities") or []:
            if not isinstance(item, dict):
                continue
            cve_id = str(item.get("cveID") or "").strip().upper()
            if not cve_id:
                continue
            kev_map[cve_id] = {
                "name": str(item.get("vulnerabilityName") or ""),
                "ransomware": str(item.get("knownRansomwareCampaignUse") or "").lower() == "known",
                "dateAdded": str(item.get("dateAdded") or ""),
            }

        if self.cache is not None and not self.no_cache:
            self.cache.set("cisa_kev", "catalog", kev_map, ttl_seconds=KEV_CACHE_TTL_SECONDS)

        return kev_map, warnings
