"""Optional Vulners API client activated only when VULNERS_API_KEY is configured.

Note: `VULNERS_SEARCH_URL` currently targets legacy v3 `/api/v3/burp/software/`
(accepting `software`, `version`, `type` in {"software", "cpe"}). Modern Vulners
auditing has transitioned to `POST /api/v4/audit/software/` using `X-Api-Key`.
"""

from dataclasses import replace
import re

import httpx

from cve_search.cache import SqliteCache
from cve_search.config import DEFAULT_HTTP_TIMEOUT, VULNERS_SEARCH_URL
from cve_search.models import ExploitRef, ServiceTarget, VulnCandidate
from cve_search.sources.base import (
    AsyncSingleFlight,
    SourceResult,
    candidate_to_dict,
    dict_to_candidate,
)

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_EDB_PREFIX_RE = re.compile(r"^EDB(?:-ID)?\s*:\s*(\d+)$", re.IGNORECASE)


class VulnersClient:
    """Client for Vulners Software API (requires API key)."""

    def __init__(
        self,
        api_key: str | None = None,
        timeout: float = DEFAULT_HTTP_TIMEOUT,
        cache: SqliteCache | None = None,
        no_cache: bool = False,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.api_key = api_key
        self.timeout = timeout
        self.cache = cache
        self.no_cache = no_cache
        self._http_client = http_client
        self._singleflight = AsyncSingleFlight()

    async def search_service(
        self,
        target: ServiceTarget,
        offline: bool = False,
    ) -> SourceResult:
        """Query Vulners API for a product/version if API key is present and online."""
        if not self.api_key or offline:
            return SourceResult()

        product = (target.canonical_product or target.raw_product).strip()
        version = (target.clean_version or target.raw_version).strip()
        if not product or not version:
            return SourceResult()

        cache_key = f"{product.lower()}:{version.lower()}"
        if self.cache is not None and not self.no_cache:
            cached = self.cache.get("vulners", cache_key)
            if isinstance(cached, list):
                try:
                    return SourceResult(candidates=[dict_to_candidate(item) for item in cached])
                except (ValueError, TypeError, KeyError, AttributeError):
                    pass

        async def _fetch() -> SourceResult:
            warnings: list[str] = []
            client = self._http_client
            own_client = client is None
            if own_client:
                client = httpx.AsyncClient(timeout=self.timeout)

            try:
                try:
                    resp = await client.post(
                        VULNERS_SEARCH_URL,
                        json={
                            "software": product,
                            "version": version,
                            "type": "software",
                            "apiKey": self.api_key,
                        },
                        headers={
                            "Accept": "application/json",
                            "X-Api-Key": self.api_key or "",
                        },
                    )
                except httpx.HTTPError as exc:
                    warnings.append(f"Vulners błąd sieciowy: {exc}")
                    return SourceResult(warnings=warnings)

                if resp.status_code != 200:
                    warnings.append(f"Vulners API zwrócił HTTP {resp.status_code}.")
                    return SourceResult(warnings=warnings)

                try:
                    payload = resp.json()
                except ValueError:
                    warnings.append("Vulners zwrócił niepoprawny JSON.")
                    return SourceResult(warnings=warnings)
            finally:
                if own_client and client is not None:
                    await client.aclose()

            if not isinstance(payload, dict) or str(payload.get("result") or "").upper() != "OK":
                warnings.append("Vulners API zwrócił status błędu.")
                return SourceResult(warnings=warnings)

            candidates: list[VulnCandidate] = []
            data_section = payload.get("data")
            items = data_section.get("search") if isinstance(data_section, dict) else []
            if not isinstance(items, list):
                items = []
            for entry in items:
                if not isinstance(entry, dict):
                    continue
                src = entry.get("_source") or entry
                if not isinstance(src, dict):
                    continue

                bullet_id = str(src.get("id") or "").strip()
                bullet_type = str(src.get("type") or "").lower()
                title = str(src.get("title") or "").strip()
                description = str(src.get("description") or title).strip()
                href = str(src.get("href") or "").strip()

                cvelist = [
                    str(c).upper()
                    for c in (src.get("cvelist") or [])
                    if _CVE_RE.fullmatch(str(c).strip())
                ]
                if not cvelist and _CVE_RE.fullmatch(bullet_id):
                    cvelist = [bullet_id.upper()]
                if not cvelist:
                    continue

                cvss_obj = src.get("cvss") or {}
                score_raw = cvss_obj.get("score") if isinstance(cvss_obj, dict) else None
                cvss_score: float | None = None
                if score_raw is not None:
                    try:
                        cvss_score = float(score_raw)
                    except (TypeError, ValueError):
                        cvss_score = None

                exploits: list[ExploitRef] = []
                if bullet_type in {"exploitdb", "exploit", "metasploit", "packetstorm"}:
                    exp_source = "metasploit" if bullet_type == "metasploit" else (
                        "exploit-db" if bullet_type == "exploitdb" else bullet_type
                    )
                    exploit_id = bullet_id
                    edb_match = _EDB_PREFIX_RE.match(bullet_id)
                    if edb_match:
                        exploit_id = edb_match.group(1)
                    exploits.append(
                        ExploitRef(
                            source=exp_source,
                            exploit_id=exploit_id,
                            title=title or bullet_id,
                            url=href,
                            exploit_type="remote",
                        )
                    )

                for cve_id in cvelist:
                    candidates.append(
                        VulnCandidate(
                            vuln_id=cve_id,
                            title=title,
                            description=description,
                            cvss_score=cvss_score,
                            published=str(src.get("published") or ""),
                            sources={"vulners"},
                            references=[href] if href else [],
                            exploits=[replace(e) for e in exploits],
                        )
                    )

            if self.cache is not None and not self.no_cache:
                self.cache.set("vulners", cache_key, [candidate_to_dict(c) for c in candidates])

            return SourceResult(candidates=candidates, warnings=warnings)

        return await self._singleflight.do(("vulners", cache_key), _fetch)
