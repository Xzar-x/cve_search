"""NVD API v2 client with sliding-window rate limiting, retries, and SQLite caching."""

import asyncio
from collections import deque
import time
from typing import Any

import httpx

from cve_search.cache import SqliteCache
from cve_search.config import DEFAULT_HTTP_TIMEOUT, NVD_API_URL
from cve_search.models import ServiceTarget, VulnCandidate
from cve_search.sources.base import (
    AsyncSingleFlight,
    SourceResult,
    candidate_to_dict,
    dict_to_candidate,
    parse_nvd_cve_item,
)


NVD_RESULTS_PER_PAGE = 100
NVD_MAX_PAGES = 3


class _SlidingWindowRateLimiter:
    """Async sliding-window rate limiter enforcing max N requests per period."""

    def __init__(self, max_requests: int, window_seconds: float = 30.0) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._timestamps: deque[float] = deque()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        while True:
            async with self._lock:
                now = time.monotonic()
                while self._timestamps and now - self._timestamps[0] >= self.window_seconds:
                    self._timestamps.popleft()
                if len(self._timestamps) < self.max_requests:
                    self._timestamps.append(now)
                    return
                sleep_for = self.window_seconds - (now - self._timestamps[0]) + 0.05
            await asyncio.sleep(max(0.05, sleep_for))


class NvdClient:
    """Client for NIST NVD REST API v2."""

    def __init__(
        self,
        api_key: str | None = None,
        timeout: float = DEFAULT_HTTP_TIMEOUT,
        cache: SqliteCache | None = None,
        no_cache: bool = False,
        http_client: httpx.AsyncClient | None = None,
        retry_delays: tuple[float, ...] = (2.0, 5.0),
    ) -> None:
        self.api_key = api_key
        self.timeout = timeout
        self.cache = cache
        self.no_cache = no_cache
        self._http_client = http_client
        self.retry_delays = retry_delays
        max_req = 40 if api_key else 4
        self._limiter = _SlidingWindowRateLimiter(max_requests=max_req, window_seconds=30.0)
        self._singleflight = AsyncSingleFlight()

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.api_key:
            headers["apiKey"] = self.api_key
        return headers

    async def _request_json(
        self,
        params: dict[str, Any],
        warnings: list[str],
    ) -> dict[str, Any] | None:
        client = self._http_client
        own_client = client is None
        if own_client:
            client = httpx.AsyncClient(timeout=self.timeout)

        try:
            for attempt in range(len(self.retry_delays) + 1):
                await self._limiter.acquire()
                try:
                    resp = await client.get(
                        NVD_API_URL,
                        params=params,
                        headers=self._headers(),
                    )
                except httpx.TimeoutException as exc:
                    if attempt < len(self.retry_delays):
                        delay = self.retry_delays[attempt]
                        if delay > 0:
                            await asyncio.sleep(delay)
                        continue
                    warnings.append(f"NVD błąd sieciowy: {exc}")
                    return None
                except httpx.HTTPError as exc:
                    warnings.append(f"NVD błąd sieciowy: {exc}")
                    return None

                if resp.status_code == 200:
                    try:
                        payload = resp.json()
                        return payload if isinstance(payload, dict) else None
                    except ValueError:
                        warnings.append("NVD zwrócił niepoprawny JSON.")
                        return None

                if resp.status_code == 404 and "cpeName" in params:
                    return {"vulnerabilities": [], "totalResults": 0}

                if (
                    resp.status_code in (429, 403) or 500 <= resp.status_code < 600
                ) and attempt < len(self.retry_delays):
                    delay = self.retry_delays[attempt]
                    if delay > 0:
                        await asyncio.sleep(delay)
                    continue

                warnings.append(f"NVD API zwrócił HTTP {resp.status_code}.")
                return None
        finally:
            if own_client and client is not None:
                await client.aclose()

        return None

    async def _query_cached(
        self,
        namespace: str,
        cache_key: str,
        params: dict[str, Any],
        offline: bool,
        warnings: list[str],
    ) -> list[VulnCandidate]:
        if self.cache is not None and not self.no_cache:
            cached = self.cache.get(namespace, cache_key)
            if isinstance(cached, list):
                try:
                    return [dict_to_candidate(item) for item in cached]
                except (ValueError, TypeError, KeyError, AttributeError):
                    pass

        if offline:
            return []

        async def _fetch() -> tuple[list[VulnCandidate], list[str]]:
            local_warnings: list[str] = []
            page_size = int(params.get("resultsPerPage") or NVD_RESULTS_PER_PAGE)
            start_index = 0
            candidates: list[VulnCandidate] = []
            any_success = False
            completed = True

            for page in range(NVD_MAX_PAGES):
                page_params = dict(params)
                if start_index > 0:
                    page_params["startIndex"] = start_index

                payload = await self._request_json(page_params, local_warnings)
                if not payload:
                    if page > 0:
                        completed = False
                    break
                any_success = True

                vulns = payload.get("vulnerabilities") or []
                if not isinstance(vulns, list):
                    break
                for entry in vulns:
                    if not isinstance(entry, dict):
                        continue
                    cve_obj = entry.get("cve")
                    parsed = parse_nvd_cve_item(cve_obj, source_name="nvd")
                    if parsed is not None:
                        candidates.append(parsed)

                if "cveId" in params:
                    break

                try:
                    total_results = int(payload.get("totalResults") or 0)
                except (TypeError, ValueError):
                    total_results = 0

                try:
                    returned_per_page = int(payload.get("resultsPerPage") or 0)
                except (TypeError, ValueError):
                    returned_per_page = 0

                step = returned_per_page if returned_per_page > 0 else (len(vulns) or page_size)
                start_index += step

                if not vulns or total_results <= start_index:
                    break

            if not any_success:
                return [], local_warnings

            if completed and self.cache is not None and not self.no_cache:
                self.cache.set(namespace, cache_key, [candidate_to_dict(c) for c in candidates])

            return candidates, local_warnings

        candidates, flight_warnings = await self._singleflight.do((namespace, cache_key), _fetch)
        warnings.extend(flight_warnings)
        return candidates

    async def search_service(
        self,
        target: ServiceTarget,
        offline: bool = False,
    ) -> SourceResult:
        """Query NVD API v2 using CPE candidates (max 2 vendor aliases) or keyword fallback."""
        warnings: list[str] = []
        all_candidates: list[VulnCandidate] = []

        if target.cpe_candidates:
            seen_pairs: set[tuple[str, str]] = set()
            selected_cpes = []
            for cpe in target.cpe_candidates:
                pair = (cpe.vendor, cpe.product)
                if pair not in seen_pairs:
                    if len(seen_pairs) >= 2:
                        continue
                    seen_pairs.add(pair)
                    selected_cpes.append(cpe)

            for cpe in selected_cpes:
                cpe23 = cpe.to_cpe23()
                if target.clean_version:
                    exact_res = await self._query_cached(
                        "nvd_cpe",
                        f"cpeName:{cpe23}",
                        {"cpeName": cpe23, "resultsPerPage": NVD_RESULTS_PER_PAGE},
                        offline=offline,
                        warnings=warnings,
                    )
                    all_candidates.extend(exact_res)
                    if len(exact_res) < 5:
                        vm_res = await self._query_cached(
                            "nvd_cpe",
                            f"virtualMatchString:{cpe23}",
                            {"virtualMatchString": cpe23, "resultsPerPage": NVD_RESULTS_PER_PAGE},
                            offline=offline,
                            warnings=warnings,
                        )
                        all_candidates.extend(vm_res)
                else:
                    vm_res = await self._query_cached(
                        "nvd_cpe",
                        f"virtualMatchString:{cpe23}",
                        {"virtualMatchString": cpe23, "resultsPerPage": NVD_RESULTS_PER_PAGE},
                        offline=offline,
                        warnings=warnings,
                    )
                    all_candidates.extend(vm_res)
        else:
            kw_base = (target.raw_product or target.canonical_product).strip()
            if kw_base:
                kw = f"{kw_base} {target.clean_version}".strip()
                kw_res = await self._query_cached(
                    "nvd_kw",
                    kw.lower(),
                    {"keywordSearch": kw, "resultsPerPage": NVD_RESULTS_PER_PAGE},
                    offline=offline,
                    warnings=warnings,
                )
                all_candidates.extend(kw_res)

        return SourceResult(candidates=all_candidates, warnings=list(dict.fromkeys(warnings)))

    async def fetch_cve(
        self,
        cve_id: str,
        offline: bool = False,
    ) -> tuple[VulnCandidate | None, list[str]]:
        """Fetch a single CVE record by exact CVE ID from NVD."""
        canonical = cve_id.strip().upper()
        warnings: list[str] = []
        results = await self._query_cached(
            "nvd_cve",
            canonical,
            {"cveId": canonical},
            offline=offline,
            warnings=warnings,
        )
        return (results[0] if results else None), warnings
