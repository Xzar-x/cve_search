"""GitHub Search API client for locating public PoC repositories."""

import httpx

from cve_search.cache import SqliteCache
from cve_search.config import DEFAULT_HTTP_TIMEOUT, GITHUB_SEARCH_URL
from cve_search.models import PoCRepo
from cve_search.sources.base import dict_to_poc, poc_to_dict

EMPTY_POC_CACHE_TTL = 1800  # 30 minutes for empty PoC responses


class GithubPocClient:
    """Enriches top vulnerability candidates with GitHub PoC repositories."""

    def __init__(
        self,
        token: str | None = None,
        timeout: float = DEFAULT_HTTP_TIMEOUT,
        cache: SqliteCache | None = None,
        no_cache: bool = False,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.token = token
        self.timeout = timeout
        self.cache = cache
        self.no_cache = no_cache
        self._http_client = http_client
        self._rate_limited = False

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/vnd.github+json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    async def search_poc(
        self,
        cve_id: str,
        offline: bool = False,
    ) -> tuple[list[PoCRepo], str | None]:
        """Search GitHub repositories referencing a CVE ID."""
        canonical = cve_id.strip().upper()
        if not canonical.startswith("CVE-"):
            return [], None

        if self.cache is not None and not self.no_cache:
            cached = self.cache.get("github_poc", canonical)
            if isinstance(cached, list):
                try:
                    return [dict_to_poc(item) for item in cached], None
                except (ValueError, TypeError, KeyError, AttributeError):
                    pass

        if offline or self._rate_limited:
            return [], None

        client = self._http_client
        own_client = client is None
        if own_client:
            client = httpx.AsyncClient(timeout=self.timeout)

        try:
            try:
                resp = await client.get(
                    GITHUB_SEARCH_URL,
                    params={
                        "q": canonical,
                        "sort": "stars",
                        "order": "desc",
                        "per_page": 5,
                    },
                    headers=self._headers(),
                )
            except httpx.HTTPError as exc:
                return [], f"GitHub PoC błąd sieciowy: {exc}"

            remaining = resp.headers.get("X-RateLimit-Remaining")
            if resp.status_code in (403, 429) or remaining == "0":
                self._rate_limited = True
                if resp.status_code != 200:
                    return [], f"Osiągnięto limit zapytań GitHub API (HTTP {resp.status_code})."

            if resp.status_code != 200:
                return [], f"GitHub API zwrócił HTTP {resp.status_code}."

            try:
                payload = resp.json()
            except ValueError:
                return [], "GitHub API zwrócił niepoprawny JSON."
        finally:
            if own_client and client is not None:
                await client.aclose()

        if not isinstance(payload, dict):
            return [], "GitHub API zwrócił nieoczekiwany format JSON."

        needle = canonical.lower()
        repos: list[PoCRepo] = []
        for item in payload.get("items") or []:
            if not isinstance(item, dict):
                continue
            full_name = str(item.get("full_name") or "").strip()
            description = str(item.get("description") or "").strip()
            topics = [str(t).lower() for t in (item.get("topics") or [])]
            if not (
                needle in full_name.lower()
                or needle in description.lower()
                or any(needle in topic for topic in topics)
            ):
                continue

            repos.append(
                PoCRepo(
                    full_name=full_name,
                    url=str(item.get("html_url") or ""),
                    stars=int(item.get("stargazers_count") or 0),
                    description=description,
                )
            )

        repos.sort(key=lambda r: r.stars, reverse=True)
        if self.cache is not None and not self.no_cache:
            ttl = EMPTY_POC_CACHE_TTL if not repos else None
            self.cache.set(
                "github_poc",
                canonical,
                [poc_to_dict(r) for r in repos],
                ttl_seconds=ttl,
            )

        warning = (
            "Wyczerpano limit GitHub API (X-RateLimit-Remaining: 0) — wstrzymano kolejne zapytania."
            if self._rate_limited
            else None
        )
        return repos, warning
