"""CIRCL Vulnerability-Lookup API client supporting fkie_nvd and cvelistv5 schemas."""

import re
from typing import Any
from urllib.parse import quote

import httpx

from cve_search.cache import SqliteCache
from cve_search.config import (
    CIRCL_CVE_URL,
    CIRCL_FALLBACK_CVE_URL,
    CIRCL_SEARCH_URL,
    DEFAULT_HTTP_TIMEOUT,
)
from cve_search.models import ServiceTarget, VersionMatchStatus, VersionRange, VulnCandidate
from cve_search.sources.base import (
    AsyncSingleFlight,
    SourceResult,
    candidate_to_dict,
    dict_to_candidate,
    parse_nvd_cve_item,
)
from cve_search.version_matcher import evaluate_candidate_version

_CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)
_UNSPECIFIED_BOUNDS = {"", "*", "unspecified", "n/a", "none"}


def _extract_cve5_metrics(containers: dict[str, Any]) -> tuple[float | None, str]:
    """Extract CVSS base score and severity from CVE 5.1 CNA or ADP containers."""
    metric_blocks: list[dict[str, Any]] = []
    cna = containers.get("cna") or {}
    if isinstance(cna, dict) and isinstance(cna.get("metrics"), list):
        metric_blocks.extend(m for m in cna["metrics"] if isinstance(m, dict))
    for adp in containers.get("adp") or []:
        if isinstance(adp, dict) and isinstance(adp.get("metrics"), list):
            metric_blocks.extend(m for m in adp["metrics"] if isinstance(m, dict))

    for key in ("cvssV3_1", "cvssV3_0", "cvssV4_0", "cvssV2_0"):
        for block in metric_blocks:
            cvss_obj = block.get(key)
            if isinstance(cvss_obj, dict) and cvss_obj.get("baseScore") is not None:
                try:
                    score = float(cvss_obj["baseScore"])
                except (TypeError, ValueError):
                    continue
                severity = str(cvss_obj.get("baseSeverity") or "").upper()
                return score, severity
    return None, ""


def parse_cve5_item(cve5_dict: dict[str, Any], source_name: str = "circl") -> VulnCandidate | None:
    """Parse a CVE JSON 5.1 record into a VulnCandidate."""
    if not isinstance(cve5_dict, dict):
        return None
    meta = cve5_dict.get("cveMetadata") or {}
    if not isinstance(meta, dict):
        return None
    if str(meta.get("state") or "").strip().upper() == "REJECTED":
        return None
    vuln_id = str(meta.get("cveId") or "").strip().upper()
    if not vuln_id:
        return None

    containers = cve5_dict.get("containers") or {}
    cna = containers.get("cna") or {}
    title = str(cna.get("title") or "").strip()

    description = ""
    descriptions = cna.get("descriptions") or []
    for desc in descriptions:
        if isinstance(desc, dict) and str(desc.get("lang", "")).lower().startswith("en"):
            description = str(desc.get("value") or "").strip()
            break
    if not description and descriptions and isinstance(descriptions[0], dict):
        description = str(descriptions[0].get("value") or "").strip()

    desc_lower = description.lstrip().lower()
    if desc_lower.startswith("** reject **") or desc_lower.startswith("rejected reason:"):
        return None

    cvss_score, cvss_severity = _extract_cve5_metrics(containers)

    cwe_ids: list[str] = []
    seen_cwe: set[str] = set()
    for pt in cna.get("problemTypes") or []:
        if not isinstance(pt, dict):
            continue
        for desc in pt.get("descriptions") or []:
            if not isinstance(desc, dict):
                continue
            cwe = str(desc.get("cweId") or "").strip().upper()
            if _CWE_RE.fullmatch(cwe) and cwe not in seen_cwe:
                seen_cwe.add(cwe)
                cwe_ids.append(cwe)

    references: list[str] = []
    seen_urls: set[str] = set()
    has_exploit_ref = False
    for ref in cna.get("references") or []:
        if not isinstance(ref, dict):
            continue
        url = str(ref.get("url") or "").strip()
        if url and url not in seen_urls:
            seen_urls.add(url)
            references.append(url)
        tags = [str(t).lower() for t in (ref.get("tags") or [])]
        if "exploit" in tags:
            has_exploit_ref = True

    version_ranges: list[VersionRange] = []
    for aff in cna.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        vendor = str(aff.get("vendor") or "").strip().lower() or None
        product = str(aff.get("product") or "").strip().lower() or None
        for ver_entry in aff.get("versions") or []:
            if not isinstance(ver_entry, dict):
                continue
            version_type = str(ver_entry.get("versionType") or "").strip().lower()
            if version_type == "git":
                continue
            status = str(ver_entry.get("status") or "affected").lower()
            if status != "affected":
                continue
            raw_ver = str(ver_entry.get("version") or "").strip()
            less_than = str(ver_entry.get("lessThan") or "").strip()
            less_eq = str(ver_entry.get("lessThanOrEqual") or "").strip()

            if less_than.lower() in _UNSPECIFIED_BOUNDS:
                less_than = ""
            if less_eq.lower() in _UNSPECIFIED_BOUNDS:
                less_eq = ""

            start_val = raw_ver if raw_ver and raw_ver.lower() not in {"*", "unspecified", "n/a", "0"} else None
            if less_than:
                version_ranges.append(
                    VersionRange(
                        version_start_including=start_val,
                        version_end_excluding=less_than,
                        vendor=vendor,
                        product=product,
                    )
                )
            elif less_eq:
                version_ranges.append(
                    VersionRange(
                        version_start_including=start_val,
                        version_end_including=less_eq,
                        vendor=vendor,
                        product=product,
                    )
                )
            elif raw_ver and raw_ver.lower() not in {"*", "unspecified", "n/a", "none"}:
                version_ranges.append(
                    VersionRange(
                        exact_versions=[raw_ver],
                        vendor=vendor,
                        product=product,
                    )
                )

    raw_meta: dict[str, Any] = {}
    if has_exploit_ref:
        raw_meta["has_exploit_ref"] = True

    return VulnCandidate(
        vuln_id=vuln_id,
        title=title,
        description=description,
        cvss_score=cvss_score,
        cvss_severity=cvss_severity,
        published=str(meta.get("datePublished") or ""),
        sources={source_name},
        references=references,
        version_ranges=version_ranges,
        cwe_ids=cwe_ids,
        raw_metadata=raw_meta,
    )


def _parse_circl_search_payload(payload: dict[str, Any]) -> list[VulnCandidate]:
    """Parse CIRCL /api/search/{vendor}/{product} response across nvd/fkie_nvd/cvelistv5."""
    candidates: list[VulnCandidate] = []
    results = payload.get("results")
    if not isinstance(results, dict):
        return candidates

    for section in ("fkie_nvd", "nvd"):
        entries = results.get(section) or []
        if not isinstance(entries, list):
            continue
        for item in entries:
            nvd_dict = item[1] if isinstance(item, (list, tuple)) and len(item) >= 2 else item
            if isinstance(nvd_dict, dict):
                parsed = parse_nvd_cve_item(nvd_dict, source_name="circl")
                if parsed is not None:
                    candidates.append(parsed)

    for item in results.get("cvelistv5") or []:
        cve5_dict = item[1] if isinstance(item, (list, tuple)) and len(item) >= 2 else item
        if isinstance(cve5_dict, dict):
            parsed = parse_cve5_item(cve5_dict, source_name="circl")
            if parsed is not None:
                candidates.append(parsed)

    return candidates


class CirclClient:
    """Client for CIRCL Vulnerability-Lookup API."""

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
        self._singleflight = AsyncSingleFlight()

    async def _fetch_url_json(self, url: str) -> tuple[dict[str, Any] | None, list[str]]:
        local_warnings: list[str] = []
        payload = await self._get_json(url, local_warnings)
        return payload, local_warnings

    async def _get_json(self, url: str, warnings: list[str]) -> dict[str, Any] | None:
        client = self._http_client
        own_client = client is None
        if own_client:
            client = httpx.AsyncClient(timeout=self.timeout)

        try:
            try:
                resp = await client.get(url, headers={"Accept": "application/json"})
            except httpx.HTTPError as exc:
                warnings.append(f"CIRCL błąd sieciowy: {exc}")
                return None

            if resp.status_code == 404:
                return None
            if resp.status_code != 200:
                warnings.append(f"CIRCL API zwrócił HTTP {resp.status_code}.")
                return None
            try:
                data = resp.json()
                return data if isinstance(data, dict) else None
            except ValueError:
                warnings.append("CIRCL zwrócił niepoprawny JSON.")
                return None
        finally:
            if own_client and client is not None:
                await client.aclose()

    async def search_service(
        self,
        target: ServiceTarget,
        offline: bool = False,
    ) -> SourceResult:
        """Search CIRCL Vulnerability-Lookup by vendor/product aliases (max 2)."""
        warnings: list[str] = []
        pairs: list[tuple[str, str]] = []
        if target.vendor_aliases:
            pairs = target.vendor_aliases[:2]
        elif target.canonical_product:
            pairs = [(target.canonical_product, target.canonical_product)]

        candidates: list[VulnCandidate] = []
        ver_scope = target.clean_version.strip().lower() if target.clean_version else "*"
        for vendor, product in pairs:
            cache_key = f"{vendor}/{product}:{ver_scope}".lower()
            if self.cache is not None and not self.no_cache:
                cached = self.cache.get("circl_search", cache_key)
                if isinstance(cached, list):
                    try:
                        candidates.extend([dict_to_candidate(item) for item in cached])
                        continue
                    except (ValueError, TypeError, KeyError, AttributeError):
                        pass

            if offline:
                continue

            url = CIRCL_SEARCH_URL.format(
                vendor=quote(vendor, safe=""),
                product=quote(product, safe=""),
            )
            payload, url_warnings = await self._singleflight.do(
                ("search_url", url),
                lambda u=url: self._fetch_url_json(u),
                clone=lambda r: (r[0], list(r[1])),
            )
            warnings.extend(url_warnings)
            if not payload:
                continue
            parsed = _parse_circl_search_payload(payload)
            if target.clean_version:
                parsed = [
                    cand
                    for cand in parsed
                    if evaluate_candidate_version(cand, target)[0] != VersionMatchStatus.MISMATCH
                ]
            if self.cache is not None and not self.no_cache:
                self.cache.set("circl_search", cache_key, [candidate_to_dict(c) for c in parsed])
            candidates.extend(parsed)

        return SourceResult(candidates=candidates, warnings=list(dict.fromkeys(warnings)))

    async def fetch_cve(
        self,
        cve_id: str,
        offline: bool = False,
    ) -> tuple[VulnCandidate | None, list[str]]:
        """Fetch details for a single CVE from CIRCL primary or fallback endpoint."""
        canonical = cve_id.strip().upper()
        warnings: list[str] = []

        if self.cache is not None and not self.no_cache:
            cached = self.cache.get("circl_cve", canonical)
            if isinstance(cached, dict):
                try:
                    return dict_to_candidate(cached), warnings
                except (ValueError, TypeError, KeyError, AttributeError):
                    pass

        if offline:
            return None, warnings

        async def _fetch() -> tuple[VulnCandidate | None, list[str]]:
            local_warnings: list[str] = []
            encoded_cve = quote(canonical, safe="")
            payload = await self._get_json(CIRCL_CVE_URL.format(cve_id=encoded_cve), local_warnings)
            if not payload:
                payload = await self._get_json(
                    CIRCL_FALLBACK_CVE_URL.format(cve_id=encoded_cve),
                    local_warnings,
                )
            if not payload:
                return None, list(dict.fromkeys(local_warnings))

            candidate: VulnCandidate | None = None
            if "cveMetadata" in payload:
                candidate = parse_cve5_item(payload, source_name="circl")
            elif "descriptions" in payload:
                candidate = parse_nvd_cve_item(payload, source_name="circl")
            elif "id" in payload:
                cvss_val = payload.get("cvss")
                cvss_score: float | None = None
                if cvss_val is not None:
                    try:
                        cvss_score = float(cvss_val)
                    except (TypeError, ValueError):
                        cvss_score = None
                candidate = VulnCandidate(
                    vuln_id=str(payload["id"]).upper(),
                    description=str(payload.get("summary") or ""),
                    cvss_score=cvss_score,
                    published=str(payload.get("Published") or ""),
                    sources={"circl"},
                    references=[str(u) for u in (payload.get("references") or []) if u],
                )

            if candidate is not None and self.cache is not None and not self.no_cache:
                self.cache.set("circl_cve", canonical, candidate_to_dict(candidate))

            return candidate, list(dict.fromkeys(local_warnings))

        candidate, fetch_warnings = await self._singleflight.do(("cve", canonical), _fetch)
        warnings.extend(fetch_warnings)
        return candidate, list(dict.fromkeys(warnings))
