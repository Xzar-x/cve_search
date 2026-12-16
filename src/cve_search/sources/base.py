"""Shared source contracts, NVD/CVE5 schema parsers, and cache serialization helpers."""

import asyncio
from collections.abc import Awaitable, Callable
import copy
from dataclasses import dataclass, field
import re
from typing import Any, TypeVar

from cve_search.models import (
    ExploitRef,
    PoCRepo,
    VersionMatchStatus,
    VersionRange,
    VulnCandidate,
)
from cve_search.normalizer import parse_cpe

_EDB_URL_RE = re.compile(r"exploit-db\.com/exploits/(\d+)", re.IGNORECASE)
_CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)
_T = TypeVar("_T")


@dataclass(slots=True)
class _FlightState:
    """Internal state tracking an active singleflight task and number of active waiters."""

    task: asyncio.Task[Any]
    waiters: int = 1


class AsyncSingleFlight:
    """Coalesce concurrent in-flight async calls for the same key and clone results per caller."""

    def __init__(self) -> None:
        self._flights: dict[Any, _FlightState] = {}

    async def do(
        self,
        key: Any,
        fn: Callable[[], Awaitable[_T]],
        clone: Callable[[_T], _T] = copy.deepcopy,
    ) -> _T:
        """Execute `fn` once for concurrent callers sharing `key`, returning isolated clones."""
        state = self._flights.get(key)
        if state is None:
            async def _runner() -> _T:
                try:
                    return await fn()
                finally:
                    if self._flights.get(key) is state:
                        self._flights.pop(key, None)

            task: asyncio.Task[Any] = asyncio.create_task(_runner())
            task.add_done_callback(
                lambda t: t.exception() if not t.cancelled() else None
            )
            state = _FlightState(task=task, waiters=1)
            self._flights[key] = state
        else:
            state.waiters += 1

        try:
            result = await asyncio.shield(state.task)
            return clone(result)
        finally:
            state.waiters -= 1
            if state.waiters <= 0 and not state.task.done():
                if self._flights.get(key) is state:
                    self._flights.pop(key, None)
                state.task.cancel()


@dataclass(slots=True)
class SourceResult:
    """Container returned by data sources with candidates and non-fatal warnings."""

    candidates: list[VulnCandidate] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _extract_nvd_metrics(metrics: dict[str, Any]) -> tuple[float | None, str]:
    """Extract highest-priority CVSS score and severity from NVD metrics object."""
    if not isinstance(metrics, dict):
        return None, ""
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        metric_list = metrics.get(key)
        if not isinstance(metric_list, list) or not metric_list:
            continue
        dict_items = [m for m in metric_list if isinstance(m, dict)]
        if not dict_items:
            continue
        ordered = sorted(
            dict_items,
            key=lambda m: 0 if str(m.get("type") or "").strip().lower() == "primary" else 1,
        )
        for item in ordered:
            cvss_data = item.get("cvssData") or {}
            if not isinstance(cvss_data, dict):
                continue
            score = cvss_data.get("baseScore")
            severity = cvss_data.get("baseSeverity") or item.get("baseSeverity") or ""
            if score is not None:
                try:
                    return float(score), str(severity).upper()
                except (TypeError, ValueError):
                    continue
    return None, ""


def _walk_nvd_nodes(nodes: list[dict[str, Any]], ranges: list[VersionRange], cpes: list[str]) -> None:
    """Recursively collect VersionRange and CPE criteria from NVD configuration nodes."""
    for node in nodes:
        if not isinstance(node, dict):
            continue
        for cpe_match in node.get("cpeMatch", []) or []:
            if not isinstance(cpe_match, dict):
                continue
            if cpe_match.get("vulnerable") is False:
                continue
            criteria = str(cpe_match.get("criteria") or cpe_match.get("cpe23Uri") or "").strip()
            if criteria:
                cpes.append(criteria)
            parsed = parse_cpe(criteria) if criteria else None
            vendor = parsed.vendor if parsed and parsed.vendor != "*" else None
            product = parsed.product if parsed and parsed.product != "*" else None

            start_inc = cpe_match.get("versionStartIncluding")
            start_exc = cpe_match.get("versionStartExcluding")
            end_inc = cpe_match.get("versionEndIncluding")
            end_exc = cpe_match.get("versionEndExcluding")
            has_bounds = any(b is not None for b in (start_inc, start_exc, end_inc, end_exc))

            if has_bounds:
                ranges.append(
                    VersionRange(
                        version_start_including=str(start_inc) if start_inc is not None else None,
                        version_start_excluding=str(start_exc) if start_exc is not None else None,
                        version_end_including=str(end_inc) if end_inc is not None else None,
                        version_end_excluding=str(end_exc) if end_exc is not None else None,
                        vendor=vendor,
                        product=product,
                    )
                )
            elif parsed and parsed.version not in {"*", "-", ""}:
                exact = (
                    f"{parsed.version}{parsed.update}"
                    if parsed.update not in {"*", "-", ""}
                    else parsed.version
                )
                ranges.append(
                    VersionRange(
                        exact_versions=[exact],
                        vendor=vendor,
                        product=product,
                    )
                )
            elif parsed:
                # Wildcard CPE without bounds -> remains unconstrained (UNVERIFIED).
                ranges.append(VersionRange(vendor=vendor, product=product))

        children = node.get("children")
        if isinstance(children, list) and children:
            _walk_nvd_nodes(children, ranges, cpes)


def _extract_references_and_exploits(
    refs_data: list[dict[str, Any]],
) -> tuple[list[str], list[ExploitRef], bool]:
    """Extract deduplicated URLs, Metasploit/EDB exploit refs, and Exploit-tag flag."""
    urls: list[str] = []
    seen_urls: set[str] = set()
    exploits: list[ExploitRef] = []
    seen_exploits: set[tuple[str, str]] = set()
    has_exploit_tag = False

    for ref in refs_data:
        if not isinstance(ref, dict):
            continue
        url = str(ref.get("url") or "").strip()
        if not url:
            continue
        if url not in seen_urls:
            seen_urls.add(url)
            urls.append(url)

        tags = [str(t).lower() for t in (ref.get("tags") or [])]
        if "exploit" in tags:
            has_exploit_tag = True

        url_lower = url.lower()
        if "rapid7.com/db/modules" in url_lower or "metasploit" in url_lower:
            key = ("metasploit", url)
            if key not in seen_exploits:
                seen_exploits.add(key)
                exploits.append(
                    ExploitRef(
                        source="metasploit",
                        exploit_id=url,
                        title="Metasploit Module Reference",
                        url=url,
                        exploit_type="remote",
                    )
                )
        else:
            edb_match = _EDB_URL_RE.search(url)
            if edb_match:
                edb_id = edb_match.group(1)
                key = ("exploit-db", edb_id)
                if key not in seen_exploits:
                    seen_exploits.add(key)
                    exploits.append(
                        ExploitRef(
                            source="exploit-db",
                            exploit_id=edb_id,
                            title=f"Exploit-DB {edb_id}",
                            url=url,
                        )
                    )

    return urls, exploits, has_exploit_tag


def parse_nvd_cve_item(cve_dict: dict[str, Any], source_name: str = "nvd") -> VulnCandidate | None:
    """Parse an NVD API v2 CVE object (shared by NvdClient and CirclClient fkie_nvd)."""
    if not isinstance(cve_dict, dict):
        return None
    if str(cve_dict.get("vulnStatus") or "").strip().lower() == "rejected":
        return None
    vuln_id = str(cve_dict.get("id") or "").strip().upper()
    if not vuln_id:
        return None

    descriptions = cve_dict.get("descriptions") or []
    description = ""
    for desc in descriptions:
        if isinstance(desc, dict) and str(desc.get("lang", "")).lower().startswith("en"):
            description = str(desc.get("value") or "").strip()
            break
    if not description and descriptions and isinstance(descriptions[0], dict):
        description = str(descriptions[0].get("value") or "").strip()

    desc_lower = description.lstrip().lower()
    if desc_lower.startswith("** reject **") or desc_lower.startswith("rejected reason:"):
        return None

    cvss_score, cvss_severity = _extract_nvd_metrics(cve_dict.get("metrics") or {})

    cwe_ids: list[str] = []
    seen_cwe: set[str] = set()
    for weakness in cve_dict.get("weaknesses") or []:
        if not isinstance(weakness, dict):
            continue
        for desc in weakness.get("description") or []:
            if not isinstance(desc, dict):
                continue
            val = str(desc.get("value") or "").strip().upper()
            if _CWE_RE.fullmatch(val) and val not in seen_cwe:
                seen_cwe.add(val)
                cwe_ids.append(val)

    references, exploits, has_exploit_tag = _extract_references_and_exploits(
        cve_dict.get("references") or []
    )

    version_ranges: list[VersionRange] = []
    matched_cpes: list[str] = []
    configs = cve_dict.get("configurations") or []
    if isinstance(configs, dict):
        configs = [configs]
    for cfg in configs:
        if isinstance(cfg, dict):
            _walk_nvd_nodes(cfg.get("nodes") or [], version_ranges, matched_cpes)

    raw_meta: dict[str, Any] = {}
    if has_exploit_tag:
        raw_meta["has_exploit_ref"] = True

    return VulnCandidate(
        vuln_id=vuln_id,
        title="",
        description=description,
        cvss_score=cvss_score,
        cvss_severity=cvss_severity,
        published=str(cve_dict.get("published") or ""),
        sources={source_name},
        references=references,
        exploits=exploits,
        version_ranges=version_ranges,
        matched_cpes=list(dict.fromkeys(matched_cpes)),
        cwe_ids=cwe_ids,
        raw_metadata=raw_meta,
    )


def exploit_to_dict(exp: ExploitRef) -> dict[str, Any]:
    """Serialize ExploitRef to a JSON-safe dictionary."""
    return {
        "source": exp.source,
        "exploit_id": exp.exploit_id,
        "title": exp.title,
        "url": exp.url,
        "local_path": exp.local_path,
        "exploit_type": exp.exploit_type,
        "platform": exp.platform,
        "verified": exp.verified,
    }


def dict_to_exploit(data: dict[str, Any]) -> ExploitRef:
    """Deserialize ExploitRef from a cached dictionary."""
    if not isinstance(data, dict):
        raise TypeError("Expected dict for ExploitRef")
    return ExploitRef(
        source=str(data.get("source", "")),
        exploit_id=str(data.get("exploit_id", "")),
        title=str(data.get("title", "")),
        url=str(data.get("url", "")),
        local_path=str(data.get("local_path", "")),
        exploit_type=str(data.get("exploit_type", "")),
        platform=str(data.get("platform", "")),
        verified=bool(data.get("verified", False)),
    )


def poc_to_dict(poc: PoCRepo) -> dict[str, Any]:
    """Serialize PoCRepo to a JSON-safe dictionary."""
    return {
        "full_name": poc.full_name,
        "url": poc.url,
        "stars": poc.stars,
        "description": poc.description,
    }


def dict_to_poc(data: dict[str, Any]) -> PoCRepo:
    """Deserialize PoCRepo from a cached dictionary."""
    if not isinstance(data, dict):
        raise TypeError("Expected dict for PoCRepo")
    return PoCRepo(
        full_name=str(data.get("full_name", "")),
        url=str(data.get("url", "")),
        stars=int(data.get("stars", 0)),
        description=str(data.get("description", "")),
    )


def candidate_to_dict(c: VulnCandidate) -> dict[str, Any]:
    """Serialize VulnCandidate to a JSON-safe dictionary for SQLite caching."""
    return {
        "vuln_id": c.vuln_id,
        "title": c.title,
        "description": c.description,
        "cvss_score": c.cvss_score,
        "cvss_severity": c.cvss_severity,
        "published": c.published,
        "sources": sorted(c.sources),
        "references": c.references,
        "exploits": [exploit_to_dict(e) for e in c.exploits],
        "poc_repos": [poc_to_dict(p) for p in c.poc_repos],
        "in_cisa_kev": c.in_cisa_kev,
        "kev_ransomware": c.kev_ransomware,
        "version_ranges": [
            {
                "version_start_including": vr.version_start_including,
                "version_start_excluding": vr.version_start_excluding,
                "version_end_including": vr.version_end_including,
                "version_end_excluding": vr.version_end_excluding,
                "exact_versions": vr.exact_versions,
                "vendor": vr.vendor,
                "product": vr.product,
            }
            for vr in c.version_ranges
        ],
        "matched_cpes": c.matched_cpes,
        "version_match": c.version_match.value,
        "version_match_detail": c.version_match_detail,
        "cwe_ids": c.cwe_ids,
        "raw_metadata": c.raw_metadata,
    }


def dict_to_candidate(data: dict[str, Any]) -> VulnCandidate:
    """Deserialize VulnCandidate from a cached dictionary."""
    if not isinstance(data, dict):
        raise TypeError("Expected dict for VulnCandidate")
    raw_cvss = data.get("cvss_score")
    cvss_score = float(raw_cvss) if raw_cvss is not None else None
    return VulnCandidate(
        vuln_id=str(data["vuln_id"]),
        title=str(data.get("title", "")),
        description=str(data.get("description", "")),
        cvss_score=cvss_score,
        cvss_severity=str(data.get("cvss_severity", "")),
        published=str(data.get("published", "")),
        sources=set(data.get("sources") or []),
        references=list(data.get("references") or []),
        exploits=[dict_to_exploit(e) for e in (data.get("exploits") or [])],
        poc_repos=[dict_to_poc(p) for p in (data.get("poc_repos") or [])],
        in_cisa_kev=bool(data.get("in_cisa_kev", False)),
        kev_ransomware=bool(data.get("kev_ransomware", False)),
        version_ranges=[
            VersionRange(
                version_start_including=vr.get("version_start_including"),
                version_start_excluding=vr.get("version_start_excluding"),
                version_end_including=vr.get("version_end_including"),
                version_end_excluding=vr.get("version_end_excluding"),
                exact_versions=list(vr.get("exact_versions") or []),
                vendor=vr.get("vendor"),
                product=vr.get("product"),
            )
            for vr in (data.get("version_ranges") or [])
        ],
        matched_cpes=list(data.get("matched_cpes") or []),
        version_match=VersionMatchStatus(data.get("version_match", VersionMatchStatus.UNVERIFIED.value)),
        version_match_detail=str(data.get("version_match_detail", "")),
        cwe_ids=list(data.get("cwe_ids") or []),
        raw_metadata=dict(data.get("raw_metadata") or {}),
    )
