"""Tests for CveAggregator deduplication, phase-2 enrichment, and filtering flags."""

from unittest.mock import AsyncMock
import asyncio

from cve_search.config import AppConfig
from cve_search.models import (
    ExploitRef,
    PoCRepo,
    ScanOptions,
    ScriptOutput,
    ServiceTarget,
    VersionRange,
    VulnCandidate,
)
from cve_search.sources.base import SourceResult
from cve_search.aggregator import CveAggregator, merge_candidates


def test_merge_candidates_deduplicates_across_sources() -> None:
    c1 = VulnCandidate(
        vuln_id="CVE-2021-41773",
        description="Short",
        cvss_score=7.5,
        cvss_severity="HIGH",
        sources={"nvd"},
        references=["https://nvd.nist.gov/vuln/detail/CVE-2021-41773"],
    )
    c2 = VulnCandidate(
        vuln_id="cve-2021-41773",
        title="Apache HTTP Server 2.4.49 - Path Traversal & RCE",
        description="A flaw was found in a change made to path normalization in Apache HTTP Server 2.4.49.",
        sources={"circl", "searchsploit"},
        exploits=[
            ExploitRef(
                source="exploit-db",
                exploit_id="50383",
                title="Apache HTTP Server 2.4.49 - Path Traversal & RCE",
                exploit_type="webapps",
                verified=True,
            )
        ],
    )
    merged = merge_candidates([c1, c2])
    assert len(merged) == 1
    m = merged[0]
    assert m.vuln_id == "CVE-2021-41773"
    assert m.sources == {"nvd", "circl", "searchsploit"}
    assert m.cvss_score == 7.5
    assert len(m.exploits) == 1
    assert "path normalization" in m.description


async def test_aggregator_filtering_and_phase2_enrichment(test_config: AppConfig) -> None:
    nvd_mock = AsyncMock()
    nvd_mock.search_service = AsyncMock(
        return_value=SourceResult(
            candidates=[
                VulnCandidate(
                    vuln_id="CVE-2024-0001",
                    description="Unauthenticated remote code execution in nginx.",
                    cvss_score=9.8,
                    cvss_severity="CRITICAL",
                    sources={"nvd"},
                    version_ranges=[
                        VersionRange(exact_versions=["1.24.0"], vendor="f5", product="nginx")
                    ],
                ),
                VulnCandidate(
                    vuln_id="CVE-2023-44487",
                    description="HTTP/2 Rapid Reset Denial of Service.",
                    cvss_score=7.5,
                    cvss_severity="HIGH",
                    sources={"nvd"},
                    version_ranges=[
                        VersionRange(version_end_excluding="1.25.3", vendor="f5", product="nginx")
                    ],
                ),
                VulnCandidate(
                    vuln_id="CVE-2009-3896",
                    description="Very old vulnerability.",
                    cvss_score=5.0,
                    sources={"nvd"},
                    version_ranges=[
                        VersionRange(version_end_including="0.7.61", vendor="igor_sysoev", product="nginx")
                    ],
                ),
                VulnCandidate(
                    vuln_id="CVE-2024-0002",
                    description="Low severity info disclosure.",
                    cvss_score=4.3,
                    cvss_severity="MEDIUM",
                    sources={"nvd"},
                    version_ranges=[
                        VersionRange(exact_versions=["1.24.0"], vendor="f5", product="nginx")
                    ],
                ),
            ]
        )
    )
    circl_mock = AsyncMock()
    circl_mock.search_service = AsyncMock(return_value=SourceResult())
    vulners_mock = AsyncMock()
    vulners_mock.search_service = AsyncMock(return_value=SourceResult())
    kev_mock = AsyncMock()
    kev_mock.get_kev_map = AsyncMock(return_value=({"CVE-2024-0001": {"ransomware": False}}, []))
    edb_mock = AsyncMock()
    edb_mock.last_warnings = []
    edb_mock.search_service = AsyncMock(return_value=[])
    edb_mock.search_by_cve = AsyncMock(
        side_effect=lambda cve_id: (
            [ExploitRef(source="exploit-db", exploit_id="59001", title="nginx 1.24.0 RCE", exploit_type="remote")]
            if cve_id == "CVE-2024-0001"
            else []
        )
    )
    gh_mock = AsyncMock()
    gh_mock.search_poc = AsyncMock(
        side_effect=lambda cve_id, offline=False: (
            ([PoCRepo(full_name="sec/cve-2024-0001-poc", url="https://github.com/sec/poc", stars=80)], None)
            if cve_id == "CVE-2024-0001"
            else ([], None)
        )
    )

    agg = CveAggregator(
        config=test_config,
        searchsploit=edb_mock,
        nvd=nvd_mock,
        circl=circl_mock,
        kev=kev_mock,
        github_poc=gh_mock,
        vulners=vulners_mock,
    )
    target = ServiceTarget(
        host="10.10.10.10",
        port=80,
        protocol="tcp",
        state="open",
        service_name="http",
        raw_product="nginx",
        raw_version="1.24.0",
    )

    # Default top_n=1, excludes DoS, rejects CVE-2009-3896
    rep1 = await agg.analyze_target(target, ScanOptions(top_n=1))
    assert len(rep1.findings) == 1
    assert rep1.findings[0].candidate.vuln_id == "CVE-2024-0001"
    assert rep1.findings[0].candidate.in_cisa_kev is True
    assert len(rep1.findings[0].candidate.exploits) == 1
    assert len(rep1.findings[0].candidate.poc_repos) == 1

    # top_n=5 with --include-dos includes CVE-2024-0001, CVE-2024-0002, CVE-2023-44487 (not MISMATCH CVE-2009-3896)
    rep_dos = await agg.analyze_target(target, ScanOptions(top_n=5, include_dos=True))
    ids_dos = [f.candidate.vuln_id for f in rep_dos.findings]
    assert "CVE-2009-3896" not in ids_dos
    assert "CVE-2023-44487" in ids_dos
    assert len(ids_dos) == 3

    # --only-exploits filters out CVE-2024-0002
    rep_exp = await agg.analyze_target(target, ScanOptions(top_n=5, only_exploits=True))
    assert [f.candidate.vuln_id for f in rep_exp.findings] == ["CVE-2024-0001"]

    # --min-cvss 7.0 filters out CVE-2024-0002
    rep_cvss = await agg.analyze_target(target, ScanOptions(top_n=5, min_cvss=7.0))
    assert [f.candidate.vuln_id for f in rep_cvss.findings] == ["CVE-2024-0001"]


async def test_aggregator_skips_nameless_service(test_config: AppConfig) -> None:
    agg = CveAggregator(config=test_config)
    target = ServiceTarget(
        host="10.10.10.10",
        port=80,
        protocol="tcp",
        state="open",
        service_name="http",
        raw_product="",
        raw_version="",
    )
    rep = await agg.analyze_target(target, ScanOptions())
    assert rep.findings == []
    assert "Brak konkretnego produktu/wersji" in rep.filtered_out_reason


async def test_aggregator_phase2_drops_newly_mismatched_candidate(test_config: AppConfig) -> None:
    nvd_mock = AsyncMock()
    nvd_mock.search_service = AsyncMock(
        return_value=SourceResult(
            candidates=[
                VulnCandidate(
                    vuln_id="CVE-2001-0144",
                    description="Integer overflow in SSH1 daemon.",
                    cvss_score=10.0,
                    sources={"nvd"},
                    # Wildcard CPE -> UNVERIFIED in Phase 1
                    version_ranges=[VersionRange(vendor="openbsd", product="openssh")],
                )
            ]
        )
    )
    circl_mock = AsyncMock()
    circl_mock.search_service = AsyncMock(return_value=SourceResult())
    vulners_mock = AsyncMock()
    vulners_mock.search_service = AsyncMock(return_value=SourceResult())
    kev_mock = AsyncMock()
    kev_mock.get_kev_map = AsyncMock(return_value=({}, []))
    edb_mock = AsyncMock()
    edb_mock.last_warnings = []
    edb_mock.search_service = AsyncMock(return_value=[])
    edb_mock.search_by_cve = AsyncMock(
        return_value=[
            ExploitRef(
                source="exploit-db",
                exploit_id="349",
                title="OpenSSH 2.x - Remote Command Execution",
                exploit_type="remote",
            )
        ]
    )
    gh_mock = AsyncMock()
    gh_mock.search_poc = AsyncMock(return_value=([], None))

    agg = CveAggregator(
        config=test_config,
        searchsploit=edb_mock,
        nvd=nvd_mock,
        circl=circl_mock,
        kev=kev_mock,
        github_poc=gh_mock,
        vulners=vulners_mock,
    )
    target = ServiceTarget(
        host="10.10.10.10",
        port=22,
        protocol="tcp",
        state="open",
        service_name="ssh",
        raw_product="OpenSSH",
        raw_version="10.6",
    )
    rep = await agg.analyze_target(target, ScanOptions(offline=True))
    assert rep.findings == []


async def test_phase2_github_poc_concurrent_when_token_set(test_config: AppConfig) -> None:
    in_flight = 0
    max_in_flight = 0

    async def _slow_poc(cve_id: str, offline: bool = False):
        nonlocal in_flight, max_in_flight
        in_flight += 1
        max_in_flight = max(max_in_flight, in_flight)
        await asyncio.sleep(0.02)
        in_flight -= 1
        return [PoCRepo(full_name=f"user/{cve_id}", url=f"https://github.com/user/{cve_id}", stars=10)], None

    gh_mock = AsyncMock()
    gh_mock.token = "ghp_test_token"
    gh_mock.search_poc = _slow_poc

    edb_mock = AsyncMock()
    edb_mock.search_by_cve = AsyncMock(return_value=[])

    agg = CveAggregator(
        config=test_config,
        searchsploit=edb_mock,
        github_poc=gh_mock,
    )
    cands = [VulnCandidate(vuln_id=f"CVE-2024-000{i}") for i in range(5)]
    warnings: list[str] = []
    await agg._enrich_phase2(cands, ScanOptions(offline=False, github_top=5, searchsploit_cve_top=0), warnings)

    assert max_in_flight > 1
    assert max_in_flight <= 3
    assert all(c.poc_repos for c in cands)


async def test_min_cvss_keeps_exploit_candidates_without_cvss_and_fetches_nvd_when_online(
    test_config: AppConfig,
) -> None:
    edb_only = VulnCandidate(
        vuln_id="CVE-2024-7777",
        title="nginx 1.24.0 - Remote Code Execution",
        description="nginx 1.24.0 - Remote Code Execution",
        cvss_score=None,
        sources={"searchsploit"},
        exploits=[
            ExploitRef(
                source="exploit-db",
                exploit_id="59999",
                title="nginx 1.24.0 - Remote Code Execution",
                exploit_type="remote",
            )
        ],
    )
    no_cvss_no_exploit = VulnCandidate(
        vuln_id="CVE-2024-7778",
        description="Unknown impact in nginx 1.24.0.",
        cvss_score=None,
        sources={"circl"},
        version_ranges=[VersionRange(exact_versions=["1.24.0"], vendor="f5", product="nginx")],
    )
    low_cvss = VulnCandidate(
        vuln_id="CVE-2024-7779",
        description="Low severity bug.",
        cvss_score=3.1,
        sources={"nvd"},
        version_ranges=[VersionRange(exact_versions=["1.24.0"], vendor="f5", product="nginx")],
    )

    nvd_mock = AsyncMock()
    nvd_mock.search_service = AsyncMock(return_value=SourceResult(candidates=[low_cvss]))
    nvd_mock.fetch_cve = AsyncMock(return_value=(None, []))
    circl_mock = AsyncMock()
    circl_mock.search_service = AsyncMock(return_value=SourceResult(candidates=[no_cvss_no_exploit]))
    vulners_mock = AsyncMock()
    vulners_mock.search_service = AsyncMock(return_value=SourceResult())
    kev_mock = AsyncMock()
    kev_mock.get_kev_map = AsyncMock(return_value=({}, []))
    edb_mock = AsyncMock()
    edb_mock.search_service = AsyncMock(return_value=SourceResult(candidates=[edb_only]))
    edb_mock.search_by_cve = AsyncMock(return_value=([], []))
    gh_mock = AsyncMock()
    gh_mock.token = None
    gh_mock.search_poc = AsyncMock(return_value=([], None))

    target = ServiceTarget(
        host="10.10.10.10",
        port=80,
        protocol="tcp",
        state="open",
        service_name="http",
        raw_product="nginx",
        raw_version="1.24.0",
    )

    # Offline: edb_only has cvss_score=None but has exploits -> kept under min_cvss=7.0
    async with CveAggregator(
        config=test_config,
        searchsploit=edb_mock,
        nvd=nvd_mock,
        circl=circl_mock,
        kev=kev_mock,
        github_poc=gh_mock,
        vulners=vulners_mock,
    ) as agg:
        rep_offline = await agg.analyze_target(
            target, ScanOptions(top_n=5, min_cvss=7.0, offline=True)
        )
    assert [f.candidate.vuln_id for f in rep_offline.findings] == ["CVE-2024-7777"]
    assert rep_offline.findings[0].candidate.cvss_score is None
    nvd_mock.fetch_cve.assert_not_awaited()

    # Online: Phase 2 enriches Exploit-DB-only CVE with real CVSS from NVD
    edb_only_online = VulnCandidate(
        vuln_id="CVE-2024-7777",
        title="nginx 1.24.0 - Remote Code Execution",
        description="nginx 1.24.0 - Remote Code Execution",
        cvss_score=None,
        sources={"searchsploit"},
        exploits=[
            ExploitRef(
                source="exploit-db",
                exploit_id="59999",
                title="nginx 1.24.0 - Remote Code Execution",
                exploit_type="remote",
            )
        ],
    )
    edb_mock.search_service = AsyncMock(return_value=SourceResult(candidates=[edb_only_online]))
    nvd_mock.fetch_cve = AsyncMock(
        return_value=(
            VulnCandidate(
                vuln_id="CVE-2024-7777",
                description="Full NVD description for RCE.",
                cvss_score=9.8,
                cvss_severity="CRITICAL",
                sources={"nvd"},
            ),
            [],
        )
    )
    async with CveAggregator(
        config=test_config,
        searchsploit=edb_mock,
        nvd=nvd_mock,
        circl=circl_mock,
        kev=kev_mock,
        github_poc=gh_mock,
        vulners=vulners_mock,
    ) as agg:
        rep_online = await agg.analyze_target(
            target, ScanOptions(top_n=5, min_cvss=7.0, offline=False)
        )
    assert [f.candidate.vuln_id for f in rep_online.findings] == ["CVE-2024-7777"]
    assert rep_online.findings[0].candidate.cvss_score == 9.8
    nvd_mock.fetch_cve.assert_awaited_once_with("CVE-2024-7777", offline=False)


async def test_analyze_targets_parallel_bounded_and_preserves_order(test_config: AppConfig) -> None:
    in_flight = 0
    max_in_flight = 0

    async def _slow_search(target: ServiceTarget, offline: bool = False) -> SourceResult:
        nonlocal in_flight, max_in_flight
        in_flight += 1
        max_in_flight = max(max_in_flight, in_flight)
        # Earlier ports sleep longer so unordered gather would flip output order
        await asyncio.sleep(0.01 * (8 - (target.port % 8)))
        in_flight -= 1
        return SourceResult(
            candidates=[
                VulnCandidate(
                    vuln_id=f"CVE-2024-{target.port:04d}",
                    description="Remote code execution.",
                    cvss_score=9.0,
                    sources={"nvd"},
                    version_ranges=[
                        VersionRange(
                            exact_versions=[target.clean_version],
                            vendor=target.canonical_vendor or None,
                            product=target.canonical_product or None,
                        )
                    ],
                )
            ]
        )

    nvd_mock = AsyncMock()
    nvd_mock.search_service = _slow_search
    circl_mock = AsyncMock()
    circl_mock.search_service = AsyncMock(return_value=SourceResult())
    vulners_mock = AsyncMock()
    vulners_mock.search_service = AsyncMock(return_value=SourceResult())
    kev_mock = AsyncMock()
    kev_mock.get_kev_map = AsyncMock(return_value=({}, ["KEV cached notice"]))
    edb_mock = AsyncMock()
    edb_mock.search_service = AsyncMock(return_value=SourceResult())
    edb_mock.search_by_cve = AsyncMock(return_value=([], []))
    gh_mock = AsyncMock()
    gh_mock.token = None
    gh_mock.search_poc = AsyncMock(return_value=([], None))

    targets = [
        ServiceTarget(
            host="10.10.10.10",
            port=8000 + i,
            protocol="tcp",
            state="open",
            service_name="http",
            raw_product="nginx",
            raw_version=f"1.24.{i}",
        )
        for i in range(6)
    ]

    async with CveAggregator(
        config=test_config,
        searchsploit=edb_mock,
        nvd=nvd_mock,
        circl=circl_mock,
        kev=kev_mock,
        github_poc=gh_mock,
        vulners=vulners_mock,
    ) as agg:
        reports = await agg.analyze_targets(targets, ScanOptions(offline=True))

    assert [r.target.port for r in reports] == [8000 + i for i in range(6)]
    assert max_in_flight > 1
    assert max_in_flight <= 4
    assert "KEV cached notice" in reports[0].warnings
    kev_mock.get_kev_map.assert_awaited_once()


async def test_phase2_search_by_cve_and_search_service_warnings_preserved(
    test_config: AppConfig,
) -> None:
    nvd_mock = AsyncMock()
    nvd_mock.search_service = AsyncMock(
        return_value=SourceResult(
            candidates=[
                VulnCandidate(
                    vuln_id="CVE-2024-8888",
                    description="Remote code execution in nginx.",
                    cvss_score=9.8,
                    sources={"nvd"},
                    version_ranges=[VersionRange(exact_versions=["1.24.0"], vendor="f5", product="nginx")],
                )
            ]
        )
    )
    circl_mock = AsyncMock()
    circl_mock.search_service = AsyncMock(return_value=SourceResult())
    vulners_mock = AsyncMock()
    vulners_mock.search_service = AsyncMock(return_value=SourceResult())
    kev_mock = AsyncMock()
    kev_mock.get_kev_map = AsyncMock(return_value=({}, []))

    seen_targets: list[ServiceTarget | None] = []

    async def _edb_search_service(product: str, version: str, target: ServiceTarget | None = None) -> SourceResult:
        seen_targets.append(target)
        return SourceResult(candidates=[], warnings=["SearchSploit phase-1 warning"])

    edb_mock = AsyncMock()
    edb_mock.search_service = _edb_search_service
    edb_mock.search_by_cve = AsyncMock(
        return_value=(
            [
                ExploitRef(
                    source="exploit-db",
                    exploit_id="60001",
                    title="nginx 1.24.0 - RCE",
                    exploit_type="remote",
                )
            ],
            ["SearchSploit phase-2 warning"],
        )
    )
    gh_mock = AsyncMock()
    gh_mock.token = None
    gh_mock.search_poc = AsyncMock(return_value=([], None))

    target = ServiceTarget(
        host="10.10.10.10",
        port=80,
        protocol="tcp",
        state="open",
        service_name="http",
        raw_product="nginx",
        raw_version="1.24.0-1ubuntu1",
    )

    async with CveAggregator(
        config=test_config,
        searchsploit=edb_mock,
        nvd=nvd_mock,
        circl=circl_mock,
        kev=kev_mock,
        github_poc=gh_mock,
        vulners=vulners_mock,
    ) as agg:
        rep = await agg.analyze_target(target, ScanOptions(offline=True))

    assert seen_targets == [target]
    assert "SearchSploit phase-1 warning" in rep.warnings
    assert "SearchSploit phase-2 warning" in rep.warnings
    assert len(rep.findings) == 1
    assert len(rep.findings[0].candidate.exploits) == 1
    assert "uwaga: backport (Ubuntu)" in rep.findings[0].score_breakdown


async def test_shared_http_client_injected_and_closed_via_context_manager(
    test_config: AppConfig,
) -> None:
    async with CveAggregator(config=test_config) as agg:
        shared = agg._http_client
        assert shared is not None
        assert shared.is_closed is False
        assert agg.nvd._http_client is shared
        assert agg.circl._http_client is shared
        assert agg.kev._http_client is shared
        assert agg.github_poc._http_client is shared
        assert agg.vulners._http_client is shared

    assert shared.is_closed is True


async def test_analyze_targets_deduplicates_identical_service_profiles(
    test_config: AppConfig,
) -> None:
    rpc_ports = [135, 49664, 49665, 49666, 49667, 49668, 49669, 49670, 49671]
    http_ports = [(5985, "http", "WinRM"), (5986, "wsman", "HTTPS API"), (47001, "winrm", "WinRM Alt")]

    targets: list[ServiceTarget] = [
        ServiceTarget(
            host="10.0.0.1",
            port=p,
            protocol="tcp",
            state="open",
            service_name="msrpc",
            raw_product="ExampleRPC",
            raw_version="",
        )
        for p in rpc_ports
    ]
    for port, svc_name, title in http_ports:
        targets.append(
            ServiceTarget(
                host="10.0.0.1",
                port=port,
                protocol="tcp",
                state="open",
                service_name=svc_name,
                raw_product="ExampleHTTPAPI",
                raw_version="2.0",
                script_outputs=[ScriptOutput(script_id="http-title", output=title)],
            )
        )

    def _nvd_side_effect(target: ServiceTarget, offline: bool = False) -> SourceResult:
        if target.raw_product == "ExampleHTTPAPI":
            return SourceResult(
                candidates=[
                    VulnCandidate(
                        vuln_id="CVE-2099-0001",
                        description="Remote code execution in ExampleHTTPAPI 2.0.",
                        cvss_score=9.1,
                        sources={"nvd"},
                        version_ranges=[
                            VersionRange(
                                exact_versions=["2.0"],
                                vendor=target.canonical_vendor or None,
                                product=target.canonical_product or None,
                            )
                        ],
                    )
                ],
                warnings=["ExampleHTTPAPI notice"],
            )
        return SourceResult(
            candidates=[
                VulnCandidate(
                    vuln_id="CVE-2099-0002",
                    description="Unverified issue in ExampleRPC.",
                    cvss_score=5.0,
                    sources={"nvd"},
                )
            ],
            warnings=["ExampleRPC notice"],
        )

    nvd_mock = AsyncMock()
    nvd_mock.search_service = AsyncMock(side_effect=_nvd_side_effect)
    circl_mock = AsyncMock()
    circl_mock.search_service = AsyncMock(return_value=SourceResult())
    vulners_mock = AsyncMock()
    vulners_mock.search_service = AsyncMock(return_value=SourceResult())
    kev_mock = AsyncMock()
    kev_mock.get_kev_map = AsyncMock(return_value=({}, []))
    edb_mock = AsyncMock()
    edb_mock.search_service = AsyncMock(return_value=SourceResult())
    edb_mock.search_by_cve = AsyncMock(return_value=([], []))
    gh_mock = AsyncMock()
    gh_mock.token = None
    gh_mock.search_poc = AsyncMock(
        return_value=(
            [PoCRepo(full_name="example/poc", url="https://example.invalid/poc", stars=5)],
            None,
        )
    )

    async with CveAggregator(
        config=test_config,
        searchsploit=edb_mock,
        nvd=nvd_mock,
        circl=circl_mock,
        kev=kev_mock,
        github_poc=gh_mock,
        vulners=vulners_mock,
    ) as agg:
        reports = await agg.analyze_targets(targets, ScanOptions(offline=False, github_top=1))

    assert len(reports) == 12
    assert [r.target.port for r in reports] == [*rpc_ports, 5985, 5986, 47001]
    assert nvd_mock.search_service.await_count == 2
    assert circl_mock.search_service.await_count == 2
    assert edb_mock.search_service.await_count == 2
    assert gh_mock.search_poc.await_count == 2
    kev_mock.get_kev_map.assert_awaited_once()

    # Every cloned target keeps its own port, service_name, script_outputs, and normalized fields
    for r, orig in zip(reports, targets):
        assert r.target is orig
        assert r.target.canonical_product == orig.canonical_product
    assert reports[9].target.service_name == "http"
    assert reports[10].target.service_name == "wsman"
    assert reports[11].target.service_name == "winrm"
    assert reports[9].target.script_outputs[0].output == "WinRM"
    assert reports[10].target.script_outputs[0].output == "HTTPS API"
    assert reports[11].target.script_outputs[0].output == "WinRM Alt"

    # Mutating findings or warnings on one report must not leak into clones
    reports[0].findings[0].candidate.vuln_id = "MUTATED"
    reports[0].warnings.append("MUTATED_WARN")
    assert reports[1].findings[0].candidate.vuln_id == "CVE-2099-0002"
    assert "MUTATED_WARN" not in reports[1].warnings


async def test_aggregator_skips_generic_unversioned_runtime_but_keeps_manual_lookup(
    test_config: AppConfig,
) -> None:
    nvd_mock = AsyncMock()
    nvd_mock.search_service = AsyncMock(return_value=SourceResult())
    circl_mock = AsyncMock()
    circl_mock.search_service = AsyncMock(return_value=SourceResult())
    vulners_mock = AsyncMock()
    vulners_mock.search_service = AsyncMock(return_value=SourceResult())
    kev_mock = AsyncMock()
    kev_mock.get_kev_map = AsyncMock(return_value=({}, []))
    edb_mock = AsyncMock()
    edb_mock.search_service = AsyncMock(return_value=SourceResult())
    edb_mock.search_by_cve = AsyncMock(return_value=([], []))
    gh_mock = AsyncMock()
    gh_mock.token = None

    agg = CveAggregator(
        config=test_config,
        searchsploit=edb_mock,
        nvd=nvd_mock,
        circl=circl_mock,
        kev=kev_mock,
        github_poc=gh_mock,
        vulners=vulners_mock,
    )

    scan_target = ServiceTarget(
        host="10.10.10.10",
        port=3000,
        protocol="tcp",
        state="open",
        service_name="http",
        raw_product="Golang net/http server",
        raw_version="",
    )
    scan_rep = await agg.analyze_target(scan_target, ScanOptions())
    assert scan_rep.findings == []
    assert scan_rep.total_candidates_evaluated == 0
    assert "Generyczny runtime HTTP" in scan_rep.filtered_out_reason
    nvd_mock.search_service.assert_not_awaited()
    circl_mock.search_service.assert_not_awaited()
    vulners_mock.search_service.assert_not_awaited()
    edb_mock.search_service.assert_not_awaited()

    manual_target = ServiceTarget(
        host="manual",
        port=0,
        protocol="unknown",
        state="manual",
        service_name="",
        raw_product="Golang net/http server",
        raw_version="",
    )
    await agg.analyze_target(manual_target, ScanOptions(offline=True))
    nvd_mock.search_service.assert_awaited_once()
    circl_mock.search_service.assert_awaited_once()
    vulners_mock.search_service.assert_awaited_once()
    edb_mock.search_service.assert_awaited_once()
