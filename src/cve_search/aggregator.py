"""Two-phase vulnerability aggregator, deduplicator, and pipeline orchestrator."""

import asyncio
import copy
import inspect
from typing import Any

import httpx

from cve_search.cache import SqliteCache
from cve_search.config import AppConfig
from cve_search.models import (
    ExploitRef,
    PoCRepo,
    PortReport,
    ScanOptions,
    ScoredFinding,
    ServiceTarget,
    VersionMatchStatus,
    VulnCandidate,
)
from cve_search.normalizer import is_generic_unversioned_runtime, normalize_service
from cve_search.scorer import score_candidate
from cve_search.sources.base import SourceResult
from cve_search.sources.circl import CirclClient
from cve_search.sources.github_poc import GithubPocClient
from cve_search.sources.kev import CisaKevClient
from cve_search.sources.nvd import NvdClient
from cve_search.sources.searchsploit import SearchSploitClient
from cve_search.sources.vulners import VulnersClient
from cve_search.version_matcher import evaluate_candidate_version


def _merge_two_candidates(base: VulnCandidate, incoming: VulnCandidate) -> VulnCandidate:
    """Merge an incoming VulnCandidate into base in-place."""
    base.sources.update(incoming.sources)

    seen_refs = set(base.references)
    for url in incoming.references:
        if url not in seen_refs:
            seen_refs.add(url)
            base.references.append(url)

    seen_cwe = set(base.cwe_ids)
    for cwe in incoming.cwe_ids:
        if cwe not in seen_cwe:
            seen_cwe.add(cwe)
            base.cwe_ids.append(cwe)

    seen_cpes = set(base.matched_cpes)
    for cpe in incoming.matched_cpes:
        if cpe not in seen_cpes:
            seen_cpes.add(cpe)
            base.matched_cpes.append(cpe)

    base.version_ranges.extend(incoming.version_ranges)

    if not base.title and incoming.title:
        base.title = incoming.title
    if len(incoming.description) > len(base.description):
        base.description = incoming.description
    if not base.published and incoming.published:
        base.published = incoming.published

    if incoming.cvss_score is not None:
        if base.cvss_score is None or "nvd" in incoming.sources:
            base.cvss_score = incoming.cvss_score
            if incoming.cvss_severity:
                base.cvss_severity = incoming.cvss_severity
        elif incoming.cvss_score > base.cvss_score and "nvd" not in base.sources:
            base.cvss_score = incoming.cvss_score
            if incoming.cvss_severity:
                base.cvss_severity = incoming.cvss_severity

    exploit_index: dict[tuple[str, str], int] = {
        (e.source, e.exploit_id): idx for idx, e in enumerate(base.exploits)
    }
    for exp in incoming.exploits:
        key = (exp.source, exp.exploit_id)
        if key not in exploit_index:
            exploit_index[key] = len(base.exploits)
            base.exploits.append(exp)
        else:
            existing = base.exploits[exploit_index[key]]
            if exp.verified and not existing.verified:
                existing.verified = True
            if exp.local_path and not existing.local_path:
                existing.local_path = exp.local_path
            if exp.exploit_type and not existing.exploit_type:
                existing.exploit_type = exp.exploit_type

    poc_index: dict[str, int] = {p.full_name: idx for idx, p in enumerate(base.poc_repos)}
    for poc in incoming.poc_repos:
        if poc.full_name not in poc_index:
            poc_index[poc.full_name] = len(base.poc_repos)
            base.poc_repos.append(poc)
        elif poc.stars > base.poc_repos[poc_index[poc.full_name]].stars:
            base.poc_repos[poc_index[poc.full_name]] = poc

    base.in_cisa_kev = base.in_cisa_kev or incoming.in_cisa_kev
    base.kev_ransomware = base.kev_ransomware or incoming.kev_ransomware
    base.raw_metadata.update(incoming.raw_metadata)
    return base


def merge_candidates(candidates: list[VulnCandidate]) -> list[VulnCandidate]:
    """Deduplicate and merge VulnCandidate records by canonical vuln_id."""
    grouped: dict[str, VulnCandidate] = {}
    for cand in candidates:
        key = cand.vuln_id.strip().upper()
        if not key:
            continue
        cand.vuln_id = key
        if key not in grouped:
            grouped[key] = cand
        else:
            _merge_two_candidates(grouped[key], cand)
    return list(grouped.values())


def _apply_kev(candidates: list[VulnCandidate], kev_map: dict[str, dict[str, Any]]) -> None:
    """Annotate candidates present in the CISA KEV catalog."""
    if not kev_map:
        return
    for cand in candidates:
        entry = kev_map.get(cand.vuln_id)
        if entry:
            cand.in_cisa_kev = True
            cand.kev_ransomware = bool(entry.get("ransomware", False))
            cand.sources.add("kev")


def _merge_exploits(candidate: VulnCandidate, new_exploits: list[ExploitRef]) -> None:
    existing_keys = {(e.source, e.exploit_id) for e in candidate.exploits}
    for exp in new_exploits:
        if (exp.source, exp.exploit_id) not in existing_keys:
            existing_keys.add((exp.source, exp.exploit_id))
            candidate.exploits.append(exp)
        if "(metasploit)" in exp.title.lower() or exp.source == "metasploit":
            candidate.raw_metadata["has_metasploit"] = True
    if new_exploits:
        candidate.sources.add("searchsploit")


def _unpack_searchsploit_cve_result(res: Any) -> tuple[list[ExploitRef], list[str]]:
    """Normalize SearchSploitClient.search_by_cve output to (exploits, warnings)."""
    if isinstance(res, tuple) and len(res) == 2:
        exploits, warns = res
        return list(exploits or []), list(warns or [])
    if isinstance(res, list):
        return list(res), []
    return [], []


def _merge_pocs(candidate: VulnCandidate, new_pocs: list[PoCRepo]) -> None:
    existing = {p.full_name for p in candidate.poc_repos}
    for poc in new_pocs:
        if poc.full_name not in existing:
            existing.add(poc.full_name)
            candidate.poc_repos.append(poc)


def _target_analysis_key(target: ServiceTarget) -> tuple[Any, ...]:
    """Return a hashable key identifying the normalized vulnerability search profile of a target."""
    effective_raw_ver = "" if target.clean_version else target.raw_version.strip().lower()
    return (
        target.raw_product.strip().lower(),
        target.canonical_vendor.lower(),
        target.canonical_product.lower(),
        tuple(target.vendor_aliases),
        target.clean_version.lower(),
        effective_raw_ver,
        target.distro_backport,
        tuple(c.to_cpe23() for c in target.cpe_candidates),
        bool(target.raw_cpes),
    )


def _clone_port_report_for_target(template: PortReport, target: ServiceTarget) -> PortReport:
    """Clone a PortReport with deep-copied findings and isolated warnings bound to `target`."""
    return PortReport(
        target=target,
        findings=copy.deepcopy(template.findings),
        total_candidates_evaluated=template.total_candidates_evaluated,
        filtered_out_reason=template.filtered_out_reason,
        warnings=list(template.warnings),
    )


class CveAggregator:
    """Coordinates parallel Phase-1 queries, version checks, Phase-2 enrichment, and ranking."""

    def __init__(
        self,
        config: AppConfig,
        cache: SqliteCache | None = None,
        no_cache: bool = False,
        searchsploit: SearchSploitClient | None = None,
        nvd: NvdClient | None = None,
        circl: CirclClient | None = None,
        kev: CisaKevClient | None = None,
        github_poc: GithubPocClient | None = None,
        vulners: VulnersClient | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.config = config
        self.cache = cache
        self.no_cache = no_cache
        self._owns_http_client = http_client is None
        self._http_client = http_client or httpx.AsyncClient(timeout=config.http_timeout)
        self.searchsploit = searchsploit or SearchSploitClient(
            timeout=config.searchsploit_timeout,
            cache=cache,
            no_cache=no_cache,
        )
        self.nvd = nvd or NvdClient(
            api_key=config.nvd_api_key,
            timeout=config.http_timeout,
            cache=cache,
            no_cache=no_cache,
            http_client=self._http_client,
        )
        self.circl = circl or CirclClient(
            timeout=config.http_timeout,
            cache=cache,
            no_cache=no_cache,
            http_client=self._http_client,
        )
        self.kev = kev or CisaKevClient(
            timeout=config.http_timeout,
            cache=cache,
            no_cache=no_cache,
            http_client=self._http_client,
        )
        self.github_poc = github_poc or GithubPocClient(
            token=config.github_token,
            timeout=config.http_timeout,
            cache=cache,
            no_cache=no_cache,
            http_client=self._http_client,
        )
        self.vulners = vulners or VulnersClient(
            api_key=config.vulners_api_key,
            timeout=config.http_timeout,
            cache=cache,
            no_cache=no_cache,
            http_client=self._http_client,
        )

    async def aclose(self) -> None:
        """Close the shared httpx.AsyncClient if owned by this aggregator."""
        if self._owns_http_client and self._http_client is not None and not self._http_client.is_closed:
            await self._http_client.aclose()

    async def __aenter__(self) -> "CveAggregator":
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.aclose()

    async def _call_searchsploit_service(
        self,
        product: str,
        version: str,
        target: ServiceTarget,
    ) -> SourceResult | list[VulnCandidate]:
        fn = self.searchsploit.search_service
        try:
            sig = inspect.signature(fn)
            params = sig.parameters
            accepts_target = "target" in params or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
            )
        except (TypeError, ValueError):
            accepts_target = True
        if accepts_target:
            return await fn(product, version, target=target)
        return await fn(product, version)

    async def _enrich_phase2(
        self,
        ranked_candidates: list[VulnCandidate],
        options: ScanOptions,
        warnings: list[str],
    ) -> None:
        """Enrich top candidates with searchsploit --cve, NVD CVSS fallback, and GitHub PoCs."""
        cve_candidates = [c for c in ranked_candidates if c.vuln_id.startswith("CVE-")]

        edb_targets = cve_candidates[: max(0, options.searchsploit_cve_top)]
        if edb_targets:
            edb_results = await asyncio.gather(
                *(self.searchsploit.search_by_cve(c.vuln_id) for c in edb_targets),
                return_exceptions=True,
            )
            for cand, res in zip(edb_targets, edb_results):
                if isinstance(res, Exception):
                    warnings.append(f"SearchSploit --cve błąd dla {cand.vuln_id}: {res}")
                else:
                    exploits, edb_warns = _unpack_searchsploit_cve_result(res)
                    if edb_warns:
                        warnings.extend(edb_warns)
                    if exploits:
                        _merge_exploits(cand, exploits)

        if not options.offline:
            cvss_missing = [
                cand
                for cand in cve_candidates[: max(3, options.github_top)]
                if cand.cvss_score is None
                and "nvd" not in cand.sources
                and ("searchsploit" in cand.sources or bool(cand.exploits))
            ][:3]
            if cvss_missing:
                nvd_results = await asyncio.gather(
                    *(self.nvd.fetch_cve(c.vuln_id, offline=False) for c in cvss_missing),
                    return_exceptions=True,
                )
                for cand, res in zip(cvss_missing, nvd_results):
                    if isinstance(res, Exception):
                        warnings.append(f"NVD fetch_cve błąd dla {cand.vuln_id}: {res}")
                    elif isinstance(res, tuple) and len(res) == 2:
                        nvd_cand, nvd_warns = res
                        if isinstance(nvd_warns, list):
                            warnings.extend(nvd_warns)
                        if isinstance(nvd_cand, VulnCandidate):
                            _merge_two_candidates(cand, nvd_cand)

        if not options.offline and options.github_top > 0:
            gh_targets = cve_candidates[: options.github_top]
            if self.github_poc.token:
                sem = asyncio.Semaphore(3)

                async def _fetch_poc(cand: VulnCandidate) -> tuple[VulnCandidate, list[PoCRepo], str | None]:
                    async with sem:
                        pocs, warn = await self.github_poc.search_poc(cand.vuln_id, offline=False)
                        return cand, pocs, warn

                gh_results = await asyncio.gather(
                    *(_fetch_poc(cand) for cand in gh_targets),
                    return_exceptions=True,
                )
                for res in gh_results:
                    if isinstance(res, Exception):
                        warnings.append(f"GitHub PoC błąd: {res}")
                        continue
                    cand, pocs, warn = res
                    if warn:
                        warnings.append(warn)
                    if pocs:
                        _merge_pocs(cand, pocs)
            else:
                for cand in gh_targets:
                    pocs, warn = await self.github_poc.search_poc(cand.vuln_id, offline=False)
                    if warn:
                        warnings.append(warn)
                    if pocs:
                        _merge_pocs(cand, pocs)

    @staticmethod
    def _filter_and_slice(
        scored: list[ScoredFinding],
        options: ScanOptions,
    ) -> tuple[list[ScoredFinding], str]:
        """Apply --min-cvss, --only-exploits, --include-dos filters and top_n cut."""
        filtered = list(scored)

        if options.min_cvss is not None:
            filtered = [
                f
                for f in filtered
                if (
                    (f.candidate.cvss_score is not None and f.candidate.cvss_score >= options.min_cvss)
                    or (
                        f.candidate.cvss_score is None
                        and (bool(f.candidate.exploits) or bool(f.candidate.poc_repos))
                    )
                )
            ]

        if options.only_exploits:
            filtered = [
                f for f in filtered if f.candidate.exploits or f.candidate.poc_repos
            ]

        reason = ""
        if not options.include_dos:
            non_dos = [f for f in filtered if not f.is_dos_only]
            dos_count = len(filtered) - len(non_dos)
            if not non_dos and dos_count > 0:
                reason = f"Pominięto {dos_count} podatność/ci typu DoS (użyj --include-dos)"
            filtered = non_dos

        filtered.sort(key=lambda f: f.score, reverse=True)
        sliced = filtered[: max(1, options.top_n)]
        if not sliced and not reason:
            reason = "Brak potwierdzonych podatności dla tej wersji"
        return sliced, reason

    async def analyze_target(
        self,
        target: ServiceTarget,
        options: ScanOptions,
        kev_map: dict[str, dict[str, Any]] | None = None,
    ) -> PortReport:
        """Run the full 2-phase pipeline for a single ServiceTarget."""
        normalize_service(target)

        if not target.raw_product and not target.canonical_product and not target.raw_cpes:
            return PortReport(
                target=target,
                findings=[],
                total_candidates_evaluated=0,
                filtered_out_reason="Brak konkretnego produktu/wersji z Nmap — pomiń lub użyj lookup",
            )

        if is_generic_unversioned_runtime(target):
            return PortReport(
                target=target,
                findings=[],
                total_candidates_evaluated=0,
                filtered_out_reason="Generyczny runtime HTTP bez rozpoznanej aplikacji i wersji — pominięto ogólne wyszukiwanie",
            )

        warnings: list[str] = []
        edb_product = target.raw_product or target.canonical_product

        async def _fetch_kev() -> dict[str, dict[str, Any]]:
            if kev_map is not None:
                return kev_map
            loaded, kev_warns = await self.kev.get_kev_map(offline=options.offline)
            warnings.extend(kev_warns)
            return loaded

        results = await asyncio.gather(
            self._call_searchsploit_service(edb_product, target.clean_version, target),
            self.nvd.search_service(target, offline=options.offline),
            self.circl.search_service(target, offline=options.offline),
            self.vulners.search_service(target, offline=options.offline),
            _fetch_kev(),
            return_exceptions=True,
        )

        raw_candidates: list[VulnCandidate] = []
        edb_res, nvd_res, circl_res, vulners_res, resolved_kev = results

        if isinstance(edb_res, Exception):
            warnings.append(f"SearchSploit błąd: {edb_res}")
        elif isinstance(edb_res, SourceResult):
            raw_candidates.extend(edb_res.candidates)
            warnings.extend(edb_res.warnings)
        elif isinstance(edb_res, list):
            raw_candidates.extend(edb_res)
            last_warns = getattr(self.searchsploit, "last_warnings", None)
            if isinstance(last_warns, list):
                warnings.extend(last_warns)

        for label, src_res in (("NVD", nvd_res), ("CIRCL", circl_res), ("Vulners", vulners_res)):
            if isinstance(src_res, Exception):
                warnings.append(f"{label} błąd: {src_res}")
            elif isinstance(src_res, SourceResult):
                raw_candidates.extend(src_res.candidates)
                warnings.extend(src_res.warnings)

        active_kev = resolved_kev if isinstance(resolved_kev, dict) else {}

        merged = merge_candidates(raw_candidates)
        _apply_kev(merged, active_kev)

        has_ver = bool(target.clean_version)
        surviving: list[VulnCandidate] = []
        for cand in merged:
            status, detail = evaluate_candidate_version(cand, target)
            cand.version_match = status
            cand.version_match_detail = detail
            if has_ver and status == VersionMatchStatus.MISMATCH:
                continue
            surviving.append(cand)

        total_evaluated = len(merged)

        # Pre-score before Phase 2
        pre_scored = [
            score_candidate(c, has_target_version=has_ver, distro_backport=target.distro_backport)
            for c in surviving
        ]
        pre_scored.sort(key=lambda f: f.score, reverse=True)

        await self._enrich_phase2([f.candidate for f in pre_scored], options, warnings)

        # Re-evaluate version status if Phase 2 added SearchSploit titles or NVD version ranges
        filtered_surviving: list[VulnCandidate] = []
        for cand in surviving:
            if cand.version_match == VersionMatchStatus.UNVERIFIED and (
                cand.exploits or cand.version_ranges
            ):
                status, detail = evaluate_candidate_version(cand, target)
                cand.version_match = status
                cand.version_match_detail = detail
                if has_ver and status == VersionMatchStatus.MISMATCH:
                    continue
            filtered_surviving.append(cand)
        surviving = filtered_surviving

        final_scored = [
            score_candidate(c, has_target_version=has_ver, distro_backport=target.distro_backport)
            for c in surviving
        ]
        top_findings, reason = self._filter_and_slice(final_scored, options)

        return PortReport(
            target=target,
            findings=top_findings,
            total_candidates_evaluated=total_evaluated,
            filtered_out_reason="" if top_findings else reason,
            warnings=list(dict.fromkeys(warnings)),
        )

    async def analyze_targets(
        self,
        targets: list[ServiceTarget],
        options: ScanOptions,
    ) -> list[PortReport]:
        """Analyze ServiceTargets concurrently (bounded by semaphore) sharing one KEV fetch."""
        if not targets:
            return []

        for target in targets:
            normalize_service(target)

        kev_map, kev_warnings = await self.kev.get_kev_map(offline=options.offline)

        unique_representatives: dict[tuple[Any, ...], ServiceTarget] = {}
        target_keys: list[tuple[Any, ...]] = []
        for target in targets:
            key = _target_analysis_key(target)
            target_keys.append(key)
            if key not in unique_representatives:
                unique_representatives[key] = target

        sem = asyncio.Semaphore(4)

        async def _run_one(
            key: tuple[Any, ...],
            rep_target: ServiceTarget,
        ) -> tuple[tuple[Any, ...], PortReport]:
            async with sem:
                report = await self.analyze_target(rep_target, options, kev_map=kev_map)
                return key, report

        unique_results = await asyncio.gather(
            *(_run_one(key, rep_target) for key, rep_target in unique_representatives.items())
        )
        template_by_key = dict(unique_results)

        reports: list[PortReport] = []
        for target, key in zip(targets, target_keys):
            template = template_by_key[key]
            if template.target is target:
                reports.append(template)
            else:
                reports.append(_clone_port_report_for_target(template, target))

        if reports and kev_warnings:
            reports[0].warnings = list(dict.fromkeys([*kev_warnings, *reports[0].warnings]))
        return reports

    async def lookup_cve_id(
        self,
        cve_id: str,
        options: ScanOptions,
    ) -> PortReport:
        """Direct lookup for a single canonical CVE-YYYY-NNNN identifier."""
        canonical = cve_id.strip().upper()
        target = ServiceTarget(
            host="manual",
            port=0,
            protocol="cve",
            state="manual",
            service_name="cve",
            raw_product=canonical,
            raw_version="",
        )
        warnings: list[str] = []

        nvd_task = self.nvd.fetch_cve(canonical, offline=options.offline)
        circl_task = self.circl.fetch_cve(canonical, offline=options.offline)
        edb_task = self.searchsploit.search_by_cve(canonical)
        kev_task = self.kev.get_kev_map(offline=options.offline)

        nvd_res, circl_res, edb_res, kev_res = await asyncio.gather(
            nvd_task,
            circl_task,
            edb_task,
            kev_task,
            return_exceptions=True,
        )

        candidates: list[VulnCandidate] = []
        if isinstance(nvd_res, tuple):
            cand, w = nvd_res
            warnings.extend(w)
            if cand:
                candidates.append(cand)
        elif isinstance(nvd_res, Exception):
            warnings.append(f"NVD błąd: {nvd_res}")

        if isinstance(circl_res, tuple):
            cand, w = circl_res
            warnings.extend(w)
            if cand:
                candidates.append(cand)
        elif isinstance(circl_res, Exception):
            warnings.append(f"CIRCL błąd: {circl_res}")

        edb_exploits: list[ExploitRef] = []
        if isinstance(edb_res, Exception):
            warnings.append(f"SearchSploit błąd: {edb_res}")
        else:
            edb_exploits, edb_warns = _unpack_searchsploit_cve_result(edb_res)
            warnings.extend(edb_warns)
            if isinstance(edb_res, list):
                last_warns = getattr(self.searchsploit, "last_warnings", None)
                if isinstance(last_warns, list):
                    warnings.extend(last_warns)

        kev_map: dict[str, dict[str, Any]] = {}
        if isinstance(kev_res, tuple):
            kev_map, w = kev_res
            warnings.extend(w)

        if not candidates and edb_exploits:
            candidates.append(
                VulnCandidate(
                    vuln_id=canonical,
                    title=edb_exploits[0].title,
                    description=edb_exploits[0].title,
                    sources={"searchsploit"},
                )
            )

        merged = merge_candidates(candidates)
        _apply_kev(merged, kev_map)

        for cand in merged:
            if edb_exploits:
                _merge_exploits(cand, edb_exploits)
            if not options.offline and options.github_top > 0:
                pocs, gh_warn = await self.github_poc.search_poc(cand.vuln_id, offline=False)
                if gh_warn:
                    warnings.append(gh_warn)
                if pocs:
                    _merge_pocs(cand, pocs)

        scored = [score_candidate(c, has_target_version=False) for c in merged]
        return PortReport(
            target=target,
            findings=scored,
            total_candidates_evaluated=len(scored),
            filtered_out_reason="" if scored else f"Nie znaleziono danych dla {canonical}",
            warnings=list(dict.fromkeys(warnings)),
        )
