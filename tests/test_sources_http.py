"""Tests for HTTP data sources (NVD, CIRCL, CISA KEV, GitHub PoC, Vulners) using respx."""

import httpx
import respx

from cve_search.cache import SqliteCache
from cve_search.config import (
    CIRCL_CVE_URL,
    CIRCL_SEARCH_URL,
    CISA_KEV_URL,
    GITHUB_SEARCH_URL,
    NVD_API_URL,
    VULNERS_SEARCH_URL,
)
from cve_search.models import ServiceTarget, VersionMatchStatus
from cve_search.normalizer import normalize_service
from cve_search.sources.circl import CirclClient, parse_cve5_item
from cve_search.sources.github_poc import GithubPocClient
from cve_search.sources.kev import CisaKevClient
from cve_search.sources.nvd import NvdClient
from cve_search.sources.vulners import VulnersClient
from cve_search.version_matcher import evaluate_candidate_version


@respx.mock
async def test_nvd_client_parses_configurations_and_retries_429(tmp_cache: SqliteCache) -> None:
    nvd_payload = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2024-6387",
                    "published": "2024-07-01T00:00:00.000",
                    "descriptions": [
                        {
                            "lang": "en",
                            "value": "Signal handler race condition in OpenSSH allows unauthenticated RCE.",
                        }
                    ],
                    "metrics": {
                        "cvssMetricV31": [
                            {"cvssData": {"baseScore": 8.1, "baseSeverity": "HIGH"}}
                        ]
                    },
                    "weaknesses": [{"description": [{"value": "CWE-362"}]}],
                    "references": [
                        {"url": "https://github.com/example/poc", "tags": ["Exploit"]}
                    ],
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "cpeMatch": [
                                        {
                                            "vulnerable": True,
                                            "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                                            "versionStartIncluding": "8.5p1",
                                            "versionEndExcluding": "9.8p1",
                                        }
                                    ]
                                }
                            ]
                        }
                    ],
                }
            }
        ]
    }
    route = respx.get(NVD_API_URL).mock(
        side_effect=[
            httpx.Response(429),
            httpx.Response(200, json=nvd_payload),
            httpx.Response(200, json={"vulnerabilities": []}),
        ]
    )

    target = normalize_service(
        ServiceTarget(
            host="10.10.10.10",
            port=22,
            protocol="tcp",
            state="open",
            service_name="ssh",
            raw_product="OpenSSH",
            raw_version="9.6p1",
        )
    )
    client = NvdClient(cache=tmp_cache, retry_delays=(0.0, 0.0))
    res = await client.search_service(target, offline=False)

    assert route.call_count >= 2
    assert len(res.candidates) == 1
    cand = res.candidates[0]
    assert cand.vuln_id == "CVE-2024-6387"
    assert cand.cvss_score == 8.1
    assert cand.cwe_ids == ["CWE-362"]
    assert cand.raw_metadata.get("has_exploit_ref") is True

    status, _ = evaluate_candidate_version(cand, target)
    assert status == VersionMatchStatus.IN_RANGE


@respx.mock
async def test_circl_client_parses_fkie_nvd_and_cvelistv5(tmp_cache: SqliteCache) -> None:
    circl_payload = {
        "results": {
            "fkie_nvd": [
                [
                    "CVE-2009-3896",
                    {
                        "id": "CVE-2009-3896",
                        "descriptions": [{"lang": "en", "value": "Old nginx vuln"}],
                        "metrics": {"cvssMetricV2": [{"cvssData": {"baseScore": 5.0}, "baseSeverity": "MEDIUM"}]},
                        "configurations": [
                            {
                                "nodes": [
                                    {
                                        "cpeMatch": [
                                            {
                                                "vulnerable": True,
                                                "criteria": "cpe:2.3:a:igor_sysoev:nginx:*:*:*:*:*:*:*:*",
                                                "versionEndIncluding": "0.7.61",
                                            }
                                        ]
                                    }
                                ]
                            }
                        ],
                    },
                ]
            ],
            "cvelistv5": [
                [
                    "CVE-2024-7347",
                    {
                        "cveMetadata": {"cveId": "CVE-2024-7347", "datePublished": "2024-08-14"},
                        "containers": {
                            "cna": {
                                "title": "nginx mp4 module memory disclosure",
                                "descriptions": [{"lang": "en", "value": "Out-of-bounds read in ngx_http_mp4_module."}],
                                "metrics": [{"cvssV3_1": {"baseScore": 5.3, "baseSeverity": "MEDIUM"}}],
                                "affected": [
                                    {
                                        "vendor": "f5",
                                        "product": "nginx",
                                        "versions": [
                                            {"version": "1.23.0", "lessThan": "1.26.2", "status": "affected"}
                                        ],
                                    }
                                ],
                            }
                        },
                    },
                ]
            ],
        }
    }
    respx.get(CIRCL_SEARCH_URL.format(vendor="f5", product="nginx")).mock(
        return_value=httpx.Response(200, json=circl_payload)
    )
    respx.get(CIRCL_SEARCH_URL.format(vendor="igor_sysoev", product="nginx")).mock(
        return_value=httpx.Response(404)
    )

    target = normalize_service(
        ServiceTarget(
            host="10.10.10.10",
            port=80,
            protocol="tcp",
            state="open",
            service_name="http",
            raw_product="nginx",
            raw_version="1.24.0",
        )
    )
    client = CirclClient(cache=tmp_cache)
    res = await client.search_service(target, offline=False)

    ids = {c.vuln_id for c in res.candidates}
    assert ids == {"CVE-2009-3896", "CVE-2024-7347"}

    by_id = {c.vuln_id: c for c in res.candidates}
    assert evaluate_candidate_version(by_id["CVE-2009-3896"], target)[0] == VersionMatchStatus.MISMATCH
    assert evaluate_candidate_version(by_id["CVE-2024-7347"], target)[0] == VersionMatchStatus.IN_RANGE


@respx.mock
async def test_circl_fetch_cve_single() -> None:
    respx.get(CIRCL_CVE_URL.format(cve_id="CVE-2024-6387")).mock(
        return_value=httpx.Response(
            200,
            json={
                "cveMetadata": {"cveId": "CVE-2024-6387"},
                "containers": {"cna": {"descriptions": [{"lang": "en", "value": "regreSSHion"}]}},
            },
        )
    )
    cand, warnings = await CirclClient().fetch_cve("CVE-2024-6387")
    assert cand is not None
    assert cand.vuln_id == "CVE-2024-6387"
    assert warnings == []


@respx.mock
async def test_cisa_kev_fetch_and_offline_cache(tmp_cache: SqliteCache) -> None:
    respx.get(CISA_KEV_URL).mock(
        return_value=httpx.Response(
            200,
            json={
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2021-41773",
                        "vulnerabilityName": "Apache Path Traversal",
                        "knownRansomwareCampaignUse": "Known",
                        "dateAdded": "2021-11-03",
                    }
                ]
            },
        )
    )
    client = CisaKevClient(cache=tmp_cache)
    kev_map, warnings = await client.get_kev_map(offline=False)
    assert warnings == []
    assert kev_map["CVE-2021-41773"]["ransomware"] is True

    # Offline hit from cache makes zero HTTP calls
    offline_map, _ = await client.get_kev_map(offline=True)
    assert "CVE-2021-41773" in offline_map


@respx.mock
async def test_github_poc_filters_noise_and_handles_rate_limit(tmp_cache: SqliteCache) -> None:
    route = respx.get(GITHUB_SEARCH_URL).mock(
        return_value=httpx.Response(
            200,
            headers={"X-RateLimit-Remaining": "0"},
            json={
                "items": [
                    {
                        "full_name": "zgzhang/cve-2024-6387-poc",
                        "html_url": "https://github.com/zgzhang/cve-2024-6387-poc",
                        "stargazers_count": 528,
                        "description": "PoC for CVE-2024-6387",
                        "topics": ["cve-2024-6387"],
                    },
                    {
                        "full_name": "unrelated/awesome-lists",
                        "html_url": "https://github.com/unrelated/awesome-lists",
                        "stargazers_count": 9999,
                        "description": "Nothing to do with the CVE",
                        "topics": [],
                    },
                ]
            },
        )
    )
    client = GithubPocClient(cache=tmp_cache)
    pocs, warn = await client.search_poc("CVE-2024-6387")
    assert len(pocs) == 1
    assert pocs[0].full_name == "zgzhang/cve-2024-6387-poc"
    assert pocs[0].stars == 528
    assert warn is not None

    # Subsequent call should be blocked by session rate-limit flag
    pocs2, _ = await client.search_poc("CVE-2021-41773")
    assert pocs2 == []
    assert route.call_count == 1


@respx.mock
async def test_vulners_disabled_without_key_and_active_with_key() -> None:
    target = normalize_service(
        ServiceTarget(
            host="10.10.10.10",
            port=21,
            protocol="tcp",
            state="open",
            service_name="ftp",
            raw_product="vsftpd",
            raw_version="2.3.4",
        )
    )
    route = respx.post(VULNERS_SEARCH_URL).mock(
        return_value=httpx.Response(
            200,
            json={
                "result": "OK",
                "data": {
                    "search": [
                        {
                            "_source": {
                                "id": "MSF:EXPLOIT/UNIX/FTP/VSFTPD_234_BACKDOOR",
                                "type": "metasploit",
                                "title": "VSFTPD v2.3.4 Backdoor Command Execution",
                                "cvelist": ["CVE-2011-2523"],
                                "cvss": {"score": 10.0},
                                "href": "https://vulners.com/metasploit/...",
                            }
                        }
                    ]
                },
            },
        )
    )

    disabled = VulnersClient(api_key=None)
    assert (await disabled.search_service(target)).candidates == []
    assert route.call_count == 0

    enabled = VulnersClient(api_key="test-key")
    res = await enabled.search_service(target)
    assert route.call_count == 1
    assert len(res.candidates) == 1
    assert res.candidates[0].vuln_id == "CVE-2011-2523"
    assert res.candidates[0].exploits[0].source == "metasploit"


def test_parse_cve5_ignores_unspecified_less_than() -> None:
    cve5 = {
        "cveMetadata": {"cveId": "CVE-2024-5555"},
        "containers": {
            "cna": {
                "descriptions": [{"lang": "en", "value": "Test vuln"}],
                "affected": [
                    {
                        "vendor": "f5",
                        "product": "nginx",
                        "versions": [
                            {"version": "1.24.0", "lessThan": "unspecified", "status": "affected"},
                            {"version": "1.24.1", "lessThanOrEqual": "none", "status": "affected"},
                        ],
                    }
                ],
            }
        },
    }
    cand = parse_cve5_item(cve5)
    assert cand is not None
    assert len(cand.version_ranges) == 2
    assert cand.version_ranges[0].exact_versions == ["1.24.0"]
    assert cand.version_ranges[0].version_end_excluding is None
    assert cand.version_ranges[1].exact_versions == ["1.24.1"]
    assert cand.version_ranges[1].version_end_including is None


@respx.mock
async def test_circl_url_encodes_vendor_product_and_cve() -> None:
    search_route = respx.get("https://vulnerability.circl.lu/api/search/foo%20bar/baz%2Fq").mock(
        return_value=httpx.Response(200, json={"results": {}})
    )
    cve_route = respx.get("https://vulnerability.circl.lu/api/cve/CVE-2024-1234%2F5").mock(
        return_value=httpx.Response(404)
    )
    fallback_route = respx.get("https://cve.circl.lu/api/cve/CVE-2024-1234%2F5").mock(
        return_value=httpx.Response(404)
    )

    target = ServiceTarget(
        host="manual",
        port=0,
        protocol="unknown",
        state="manual",
        service_name="",
        raw_product="baz/q",
        raw_version="1.0",
        vendor_aliases=[("foo bar", "baz/q")],
    )
    client = CirclClient()
    await client.search_service(target, offline=False)
    await client.fetch_cve("CVE-2024-1234/5", offline=False)

    assert search_route.call_count == 1
    assert cve_route.call_count == 1
    assert fallback_route.call_count == 1
