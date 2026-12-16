"""Tests for HTTP data sources (NVD, CIRCL, CISA KEV, GitHub PoC, Vulners) using respx."""

import asyncio
from unittest.mock import patch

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
from cve_search.sources.base import parse_nvd_cve_item
from cve_search.sources.circl import CirclClient, parse_cve5_item
from cve_search.sources.github_poc import EMPTY_POC_CACHE_TTL, GithubPocClient
from cve_search.sources.kev import CisaKevClient
from cve_search.sources.nvd import NVD_MAX_PAGES, NvdClient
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

    # CVE-2009-3896 (<= 0.7.61) is filtered out as MISMATCH for nginx 1.24.0 before caching
    ids = {c.vuln_id for c in res.candidates}
    assert ids == {"CVE-2024-7347"}

    by_id = {c.vuln_id: c for c in res.candidates}
    assert evaluate_candidate_version(by_id["CVE-2024-7347"], target)[0] == VersionMatchStatus.IN_RANGE

    # Different version uses a separate version-scoped cache key and keeps CVE-2009-3896
    old_target = normalize_service(
        ServiceTarget(
            host="10.10.10.10",
            port=80,
            protocol="tcp",
            state="open",
            service_name="http",
            raw_product="nginx",
            raw_version="0.7.60",
        )
    )
    old_res = await client.search_service(old_target, offline=False)
    assert {c.vuln_id for c in old_res.candidates} == {"CVE-2009-3896"}

    # Offline lookup for 1.24.0 still returns only 1.24.0 cached result
    cached_124 = await client.search_service(target, offline=True)
    assert {c.vuln_id for c in cached_124.candidates} == {"CVE-2024-7347"}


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


def test_parse_nvd_cve_item_prefers_primary_cvss_and_filters_rejected() -> None:
    realistic_nvd = {
        "id": "CVE-2024-3094",
        "sourceIdentifier": "cve@mitre.org",
        "published": "2024-03-29T17:15:19.000",
        "lastModified": "2024-04-02T12:00:00.000",
        "vulnStatus": "Analyzed",
        "descriptions": [
            {"lang": "es", "value": "Puerta trasera en xz."},
            {"lang": "en", "value": "Malicious code discovered in upstream tarballs of xz."},
        ],
        "metrics": {
            "cvssMetricV31": [
                {
                    "source": "cna@example.org",
                    "type": "Secondary",
                    "cvssData": {"version": "3.1", "baseScore": 7.5, "baseSeverity": "HIGH"},
                },
                {
                    "source": "nvd@nist.gov",
                    "type": "Primary",
                    "cvssData": {"version": "3.1", "baseScore": 10.0, "baseSeverity": "CRITICAL"},
                },
            ]
        },
        "weaknesses": [
            {
                "source": "nvd@nist.gov",
                "type": "Primary",
                "description": [{"lang": "en", "value": "CWE-506"}],
            }
        ],
    }
    cand = parse_nvd_cve_item(realistic_nvd)
    assert cand is not None
    assert cand.cvss_score == 10.0
    assert cand.cvss_severity == "CRITICAL"
    assert cand.cwe_ids == ["CWE-506"]

    # Rejected by vulnStatus
    rejected_status = dict(realistic_nvd, id="CVE-2024-0001", vulnStatus="Rejected")
    assert parse_nvd_cve_item(rejected_status) is None

    # Rejected by "** REJECT **" description
    rejected_banner = {
        "id": "CVE-2020-0002",
        "vulnStatus": "Modified",
        "descriptions": [{"lang": "en", "value": "** REJECT ** DO NOT USE THIS CANDIDATE NUMBER."}],
    }
    assert parse_nvd_cve_item(rejected_banner) is None

    # Rejected by "Rejected reason:" description
    rejected_reason = {
        "id": "CVE-2023-0003",
        "descriptions": [{"lang": "en", "value": "Rejected reason: Duplicate of CVE-2023-9999."}],
    }
    assert parse_nvd_cve_item(rejected_reason) is None


def test_parse_cve5_item_filters_rejected_and_skips_git_versions() -> None:
    rejected_state = {
        "dataType": "CVE_RECORD",
        "dataVersion": "5.1",
        "cveMetadata": {"cveId": "CVE-2024-1111", "state": "REJECTED"},
        "containers": {
            "cna": {"descriptions": [{"lang": "en", "value": "Duplicate entry."}]}
        },
    }
    assert parse_cve5_item(rejected_state) is None

    rejected_desc = {
        "cveMetadata": {"cveId": "CVE-2024-1112", "state": "PUBLISHED"},
        "containers": {
            "cna": {"descriptions": [{"lang": "en", "value": "Rejected reason: Withdrawn by CNA."}]}
        },
    }
    assert parse_cve5_item(rejected_desc) is None

    realistic_cve5 = {
        "dataType": "CVE_RECORD",
        "dataVersion": "5.1",
        "cveMetadata": {
            "cveId": "CVE-2024-21626",
            "state": "PUBLISHED",
            "datePublished": "2024-01-31T21:00:00.000Z",
        },
        "containers": {
            "cna": {
                "title": "runc container breakout",
                "descriptions": [{"lang": "en", "value": "File descriptor leak in runc."}],
                "metrics": [{"cvssV3_1": {"baseScore": 8.6, "baseSeverity": "HIGH"}}],
                "affected": [
                    {
                        "vendor": "opencontainers",
                        "product": "runc",
                        "versions": [
                            {
                                "version": "1da177e4c3f41524e8867a8a9c",
                                "lessThan": "6b2c2a3f8e",
                                "status": "affected",
                                "versionType": "git",
                            },
                            {
                                "version": "1.0.0-rc93",
                                "lessThan": "1.1.12",
                                "status": "affected",
                                "versionType": "semver",
                            },
                        ],
                    }
                ],
            }
        },
    }
    cand = parse_cve5_item(realistic_cve5)
    assert cand is not None
    assert cand.cvss_score == 8.6
    assert len(cand.version_ranges) == 1
    assert cand.version_ranges[0].version_start_including == "1.0.0-rc93"
    assert cand.version_ranges[0].version_end_excluding == "1.1.12"


@respx.mock
async def test_circl_fetch_cve_handles_malformed_legacy_cvss() -> None:
    respx.get(CIRCL_CVE_URL.format(cve_id="CVE-2019-9999")).mock(
        return_value=httpx.Response(
            200,
            json={
                "id": "CVE-2019-9999",
                "cvss": "not-a-float",
                "summary": "Legacy CIRCL payload",
                "Published": "2019-05-01",
            },
        )
    )
    cand, warnings = await CirclClient().fetch_cve("CVE-2019-9999")
    assert cand is not None
    assert cand.vuln_id == "CVE-2019-9999"
    assert cand.cvss_score is None
    assert warnings == []


@respx.mock
async def test_nvd_404_on_cpe_name_produces_no_warning_and_falls_back(tmp_cache: SqliteCache) -> None:
    def _nvd_handler(request: httpx.Request) -> httpx.Response:
        if "cpeName" in request.url.params:
            return httpx.Response(404)
        return httpx.Response(
            200,
            json={
                "totalResults": 1,
                "resultsPerPage": 100,
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2024-7347",
                            "vulnStatus": "Analyzed",
                            "descriptions": [{"lang": "en", "value": "nginx bug"}],
                        }
                    }
                ],
            },
        )

    respx.get(NVD_API_URL).mock(side_effect=_nvd_handler)
    target = normalize_service(
        ServiceTarget(
            host="10.0.0.1",
            port=80,
            protocol="tcp",
            state="open",
            service_name="http",
            raw_product="nginx",
            raw_version="1.24.0",
        )
    )
    client = NvdClient(cache=tmp_cache, retry_delays=(0.0, 0.0))
    res = await client.search_service(target, offline=False)

    assert res.warnings == []
    assert any(c.vuln_id == "CVE-2024-7347" for c in res.candidates)


@respx.mock
async def test_nvd_retries_on_5xx_and_timeout_exception(tmp_cache: SqliteCache) -> None:
    route = respx.get(NVD_API_URL).mock(
        side_effect=[
            httpx.ReadTimeout("timed out"),
            httpx.Response(503),
            httpx.Response(
                200,
                json={
                    "totalResults": 1,
                    "resultsPerPage": 1,
                    "vulnerabilities": [
                        {
                            "cve": {
                                "id": "CVE-2024-6387",
                                "descriptions": [{"lang": "en", "value": "OpenSSH bug"}],
                            }
                        }
                    ],
                },
            ),
        ]
    )
    client = NvdClient(cache=tmp_cache, retry_delays=(0.0, 0.0))
    cand, warnings = await client.fetch_cve("CVE-2024-6387")
    assert route.call_count == 3
    assert cand is not None
    assert cand.vuln_id == "CVE-2024-6387"
    assert warnings == []


@respx.mock
async def test_nvd_pagination_fetches_multiple_pages_up_to_cap(tmp_cache: SqliteCache) -> None:
    seen_start_indices: list[int] = []

    def _paginated_handler(request: httpx.Request) -> httpx.Response:
        start_idx = int(request.url.params.get("startIndex", "0"))
        seen_start_indices.append(start_idx)
        return httpx.Response(
            200,
            json={
                "totalResults": 500,
                "resultsPerPage": 100,
                "startIndex": start_idx,
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": f"CVE-2024-{1000 + start_idx}",
                            "descriptions": [{"lang": "en", "value": f"Page at {start_idx}"}],
                        }
                    }
                ],
            },
        )

    respx.get(NVD_API_URL).mock(side_effect=_paginated_handler)
    target = ServiceTarget(
        host="10.0.0.1",
        port=8080,
        protocol="tcp",
        state="open",
        service_name="http",
        raw_product="customapp",
        raw_version="1.0",
    )
    client = NvdClient(cache=tmp_cache, retry_delays=(0.0,))
    res = await client.search_service(target, offline=False)

    assert seen_start_indices == [0, 100, 200]
    assert len(seen_start_indices) == NVD_MAX_PAGES
    assert [c.vuln_id for c in res.candidates] == [
        "CVE-2024-1000",
        "CVE-2024-1100",
        "CVE-2024-1200",
    ]


@respx.mock
async def test_cisa_kev_handles_non_dict_payload(tmp_cache: SqliteCache) -> None:
    respx.get(CISA_KEV_URL).mock(return_value=httpx.Response(200, json=["not", "a", "dict"]))
    client = CisaKevClient(cache=tmp_cache)
    kev_map, warnings = await client.get_kev_map(offline=False)
    assert kev_map == {}
    assert len(warnings) == 1


@respx.mock
async def test_github_poc_uses_short_ttl_for_empty_results(tmp_cache: SqliteCache) -> None:
    route = respx.get(GITHUB_SEARCH_URL).mock(
        return_value=httpx.Response(200, json={"items": []})
    )
    client = GithubPocClient(cache=tmp_cache)
    with patch("cve_search.cache.time.time", return_value=1000.0):
        pocs, warn = await client.search_poc("CVE-2024-9999")
    assert pocs == []
    assert warn is None
    assert route.call_count == 1

    # Within EMPTY_POC_CACHE_TTL (1800s): cache hit, no new HTTP request
    with patch("cve_search.cache.time.time", return_value=1000.0 + EMPTY_POC_CACHE_TTL - 10):
        pocs2, _ = await client.search_poc("CVE-2024-9999")
    assert pocs2 == []
    assert route.call_count == 1

    # After EMPTY_POC_CACHE_TTL: cache expired, triggers fresh HTTP request
    with patch("cve_search.cache.time.time", return_value=1000.0 + EMPTY_POC_CACHE_TTL + 10):
        pocs3, _ = await client.search_poc("CVE-2024-9999")
    assert pocs3 == []
    assert route.call_count == 2


@respx.mock
async def test_vulners_strips_edb_prefix_handles_bad_float_and_non_aliasing() -> None:
    target = normalize_service(
        ServiceTarget(
            host="10.10.10.10",
            port=80,
            protocol="tcp",
            state="open",
            service_name="http",
            raw_product="apache",
            raw_version="2.4.49",
        )
    )
    respx.post(VULNERS_SEARCH_URL).mock(
        return_value=httpx.Response(
            200,
            json={
                "result": "OK",
                "data": {
                    "search": [
                        {
                            "_source": {
                                "id": "EDB-ID:50383",
                                "type": "exploitdb",
                                "title": "Apache 2.4.49 Path Traversal",
                                "cvelist": ["CVE-2021-41773", "CVE-2021-42013"],
                                "cvss": {"score": "invalid-float"},
                                "href": "https://vulners.com/exploitdb/EDB-ID:50383",
                            }
                        }
                    ]
                },
            },
        )
    )
    client = VulnersClient(api_key="test-key")
    res = await client.search_service(target)
    assert res.warnings == []
    assert len(res.candidates) == 2
    assert res.candidates[0].cvss_score is None
    assert res.candidates[0].exploits[0].source == "exploit-db"
    assert res.candidates[0].exploits[0].exploit_id == "50383"
    assert res.candidates[0].exploits[0] is not res.candidates[1].exploits[0]


@respx.mock
async def test_injected_http_client_never_closed_and_corrupted_cache_miss(tmp_cache: SqliteCache) -> None:
    respx.get(NVD_API_URL).mock(return_value=httpx.Response(200, json={"vulnerabilities": []}))
    respx.get(CIRCL_CVE_URL.format(cve_id="CVE-2024-0001")).mock(return_value=httpx.Response(404))
    respx.get("https://cve.circl.lu/api/cve/CVE-2024-0001").mock(return_value=httpx.Response(404))
    respx.get(CISA_KEV_URL).mock(return_value=httpx.Response(200, json={"vulnerabilities": []}))
    respx.get(GITHUB_SEARCH_URL).mock(return_value=httpx.Response(200, json={"items": []}))
    respx.post(VULNERS_SEARCH_URL).mock(
        return_value=httpx.Response(200, json={"result": "OK", "data": {"search": []}})
    )

    # Plant corrupted cached payloads that fail deserialization
    tmp_cache.set("nvd_cve", "CVE-2024-0001", [{"bad": "missing_vuln_id"}])
    tmp_cache.set("github_poc", "CVE-2024-0001", [{"stars": "not-an-int"}])

    target = normalize_service(
        ServiceTarget(
            host="10.0.0.1",
            port=80,
            protocol="tcp",
            state="open",
            service_name="http",
            raw_product="nginx",
            raw_version="1.24.0",
        )
    )

    async with httpx.AsyncClient() as shared_client:
        await NvdClient(cache=tmp_cache, http_client=shared_client).fetch_cve("CVE-2024-0001")
        await CirclClient(cache=tmp_cache, http_client=shared_client).fetch_cve("CVE-2024-0001")
        await CisaKevClient(cache=tmp_cache, http_client=shared_client).get_kev_map()
        await GithubPocClient(cache=tmp_cache, http_client=shared_client).search_poc("CVE-2024-0001")
        await VulnersClient(api_key="k", cache=tmp_cache, http_client=shared_client).search_service(target)

        assert not shared_client.is_closed


@respx.mock
async def test_github_poc_singleflight_and_unauth_rate_limit_blocks_concurrent_cve() -> None:
    async def _slow_github(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(0.02)
        return httpx.Response(
            200,
            headers={"X-RateLimit-Remaining": "0"},
            json={
                "items": [
                    {
                        "full_name": "example/cve-2099-0001-poc",
                        "html_url": "https://example.invalid/example/cve-2099-0001-poc",
                        "stargazers_count": 42,
                        "description": "Synthetic PoC for CVE-2099-0001",
                        "topics": ["cve-2099-0001"],
                    }
                ]
            },
        )

    route = respx.get(GITHUB_SEARCH_URL).mock(side_effect=_slow_github)
    client = GithubPocClient(no_cache=True)

    results = await asyncio.gather(
        *(client.search_poc("CVE-2099-0001") for _ in range(5)),
        client.search_poc("CVE-2099-0002"),
    )

    assert route.call_count == 1
    same_cve_results = results[:5]
    other_cve_result = results[5]

    for repos, warn in same_cve_results:
        assert len(repos) == 1
        assert repos[0].full_name == "example/cve-2099-0001-poc"
        assert warn is not None and "X-RateLimit-Remaining: 0" in warn

    assert same_cve_results[0][0][0] is not same_cve_results[1][0][0]
    assert other_cve_result == ([], None)


@respx.mock
async def test_nvd_and_circl_fetch_cve_singleflight_coalescing() -> None:
    async def _slow_nvd(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(0.02)
        return httpx.Response(
            200,
            json={
                "totalResults": 1,
                "resultsPerPage": 1,
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2099-0001",
                            "descriptions": [{"lang": "en", "value": "Synthetic NVD vuln"}],
                        }
                    }
                ],
            },
        )

    async def _slow_circl(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(0.02)
        return httpx.Response(
            200,
            json={
                "cveMetadata": {"cveId": "CVE-2099-0001"},
                "containers": {
                    "cna": {"descriptions": [{"lang": "en", "value": "Synthetic CIRCL vuln"}]}
                },
            },
        )

    nvd_route = respx.get(NVD_API_URL).mock(side_effect=_slow_nvd)
    circl_route = respx.get(CIRCL_CVE_URL.format(cve_id="CVE-2099-0001")).mock(
        side_effect=_slow_circl
    )

    nvd_client = NvdClient(no_cache=True, retry_delays=(0.0,))
    circl_client = CirclClient(no_cache=True)

    nvd_results = await asyncio.gather(*(nvd_client.fetch_cve("CVE-2099-0001") for _ in range(4)))
    circl_results = await asyncio.gather(
        *(circl_client.fetch_cve("CVE-2099-0001") for _ in range(4))
    )

    assert nvd_route.call_count == 1
    assert circl_route.call_count == 1
    assert nvd_results[0][0] is not None and nvd_results[1][0] is not None
    assert nvd_results[0][0] is not nvd_results[1][0]
    assert circl_results[0][0] is not None and circl_results[1][0] is not None
    assert circl_results[0][0] is not circl_results[1][0]


@respx.mock
async def test_circl_search_service_singleflight_across_different_versions(
    tmp_cache: SqliteCache,
) -> None:
    circl_payload = {
        "results": {
            "cvelistv5": [
                [
                    "CVE-2099-0001",
                    {
                        "cveMetadata": {"cveId": "CVE-2099-0001"},
                        "containers": {
                            "cna": {
                                "descriptions": [{"lang": "en", "value": "Only affects 2.4.1"}],
                                "affected": [
                                    {
                                        "vendor": "example",
                                        "product": "examplehttp",
                                        "versions": [
                                            {
                                                "version": "2.4.1",
                                                "lessThan": "2.4.2",
                                                "status": "affected",
                                            }
                                        ],
                                    }
                                ],
                            }
                        },
                    },
                ],
                [
                    "CVE-2099-0002",
                    {
                        "cveMetadata": {"cveId": "CVE-2099-0002"},
                        "containers": {
                            "cna": {
                                "descriptions": [{"lang": "en", "value": "Affects 2.4.x"}],
                                "affected": [
                                    {
                                        "vendor": "example",
                                        "product": "examplehttp",
                                        "versions": [
                                            {
                                                "version": "2.4.0",
                                                "lessThan": "2.4.5",
                                                "status": "affected",
                                            }
                                        ],
                                    }
                                ],
                            }
                        },
                    },
                ],
            ]
        }
    }

    async def _slow_search(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(0.02)
        return httpx.Response(200, json=circl_payload)

    route = respx.get(CIRCL_SEARCH_URL.format(vendor="example", product="examplehttp")).mock(
        side_effect=_slow_search
    )

    t1 = ServiceTarget(
        host="10.0.0.1",
        port=80,
        protocol="tcp",
        state="open",
        service_name="http",
        raw_product="ExampleHTTP",
        raw_version="2.4.1",
        canonical_vendor="example",
        canonical_product="examplehttp",
        vendor_aliases=[("example", "examplehttp")],
        clean_version="2.4.1",
    )
    t2 = ServiceTarget(
        host="10.0.0.1",
        port=8080,
        protocol="tcp",
        state="open",
        service_name="http",
        raw_product="ExampleHTTP",
        raw_version="2.4.2",
        canonical_vendor="example",
        canonical_product="examplehttp",
        vendor_aliases=[("example", "examplehttp")],
        clean_version="2.4.2",
    )

    client = CirclClient(cache=tmp_cache)
    res1, res2 = await asyncio.gather(
        client.search_service(t1, offline=False),
        client.search_service(t2, offline=False),
    )

    assert route.call_count == 1
    assert {c.vuln_id for c in res1.candidates} == {"CVE-2099-0001", "CVE-2099-0002"}
    assert {c.vuln_id for c in res2.candidates} == {"CVE-2099-0002"}
