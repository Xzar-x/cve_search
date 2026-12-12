"""Tests for version comparison and range evaluation."""

import pytest

from cve_search.models import ServiceTarget, VersionMatchStatus, VersionRange, VulnCandidate
from cve_search.normalizer import normalize_service
from cve_search.version_matcher import (
    compare_versions,
    evaluate_candidate_version,
    is_version_in_range,
    match_searchsploit_title,
)


@pytest.mark.parametrize(
    ("v1", "v2", "expected"),
    [
        ("8.2", "8.2p1", -1),
        ("8.2p1", "8.2p1", 0),
        ("8.2p1", "8.2p2", -1),
        ("8.2p2", "8.2p10", -1),
        ("8.2p2", "8.3", -1),
        ("9.8p1", "10.6", -1),
        ("1.24.0", "1.25.4", -1),
        ("1.24", "1.24.0", 0),
        ("1.1.1k", "1.1.1k", 0),
        ("1.1.1k", "1.1.1l", -1),
        ("1.1.1w", "3.0.0", -1),
        ("2.0.0-alpha1", "2.0.0-beta2", -1),
        ("2.0.0-beta2", "2.0.0-rc1", -1),
        ("2.0.0-beta9", "2.0.0-rc1", -1),
        ("2.0.0-rc1", "2.0.0", -1),
        ("2.0.0-alpha1", "2.0.0", -1),
        ("2.4.49", "2.4.49", 0),
        ("2.4.49", "2.4.50", -1),
        ("2.4.50", "2.4.49", 1),
    ],
)
def test_compare_versions(v1: str, v2: str, expected: int) -> None:
    assert compare_versions(v1, v2) == expected


def test_rejects_cve_2009_3896_for_nginx_1_24_0() -> None:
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
    cand = VulnCandidate(
        vuln_id="CVE-2009-3896",
        version_ranges=[
            VersionRange(
                version_end_including="0.7.61",
                vendor="igor_sysoev",
                product="nginx",
            )
        ],
    )
    status, _ = evaluate_candidate_version(cand, target)
    assert status == VersionMatchStatus.MISMATCH


def test_unrelated_product_ranges_return_unverified() -> None:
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
    cand = VulnCandidate(
        vuln_id="CVE-2024-8888",
        version_ranges=[
            VersionRange(
                version_end_excluding="2.0.0",
                vendor="other_vendor",
                product="unrelated_app",
            )
        ],
    )
    status, _ = evaluate_candidate_version(cand, target)
    assert status == VersionMatchStatus.UNVERIFIED


def test_in_range_and_wildcard_trap() -> None:
    vr_range = VersionRange(
        version_start_including="8.5p1",
        version_end_excluding="9.8p1",
        vendor="openbsd",
        product="openssh",
    )
    assert is_version_in_range("9.6p1", vr_range) is True
    assert is_version_in_range("8.2p1", vr_range) is False
    assert is_version_in_range("9.8p1", vr_range) is False

    vr_wildcard = VersionRange(vendor="f5", product="nginx")
    assert is_version_in_range("1.24.0", vr_wildcard) is None


@pytest.mark.parametrize(
    ("title", "ver", "expected"),
    [
        ("Apache HTTP Server 2.4.49 - Path Traversal & RCE", "2.4.49", VersionMatchStatus.EXACT),
        ("Apache < 2.4.50 - Remote Code Execution", "2.4.49", VersionMatchStatus.IN_RANGE),
        ("Apache < 2.4.50 - Remote Code Execution", "2.4.51", VersionMatchStatus.MISMATCH),
        ("OpenSSH 8.2 - Username Enumeration", "8.2p1", VersionMatchStatus.MINOR_ONLY),
        ("OpenSSH 7.2 - User Enumeration", "10.6", VersionMatchStatus.MISMATCH),
        ("OpenSSH 2.3 < 7.7 - Username Enumeration", "1.9", VersionMatchStatus.MISMATCH),
        ("OpenSSH 2.3 < 7.7 - Username Enumeration", "6.6", VersionMatchStatus.IN_RANGE),
        ("OpenSSH 2.3 < 7.7 - Username Enumeration", "10.6", VersionMatchStatus.MISMATCH),
        ("OpenSSH 2.3 <= 7.7 - Test", "7.7", VersionMatchStatus.IN_RANGE),
        ("OpenSSH 2.x/3.x - Kerberos Overflow", "10.6", VersionMatchStatus.MISMATCH),
        ("nginx - Arbitrary Code Execution", "1.24.0", VersionMatchStatus.UNVERIFIED),
    ],
)
def test_match_searchsploit_title(title: str, ver: str, expected: VersionMatchStatus) -> None:
    assert match_searchsploit_title(title, ver) == expected


def test_relevant_range_normalizes_apache_http_server_alias() -> None:
    target = normalize_service(
        ServiceTarget(
            host="10.10.10.10",
            port=80,
            protocol="tcp",
            state="open",
            service_name="http",
            raw_product="Apache httpd",
            raw_version="2.4.55",
        )
    )
    cand = VulnCandidate(
        vuln_id="CVE-2021-41773",
        version_ranges=[
            VersionRange(
                version_start_including="2.4.49",
                version_end_excluding="2.4.50",
                vendor="apache",
                product="Apache HTTP Server",
            )
        ],
    )
    status, _ = evaluate_candidate_version(cand, target)
    assert status == VersionMatchStatus.MISMATCH


def test_unrelated_product_ranges_return_unverified() -> None:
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
    cand = VulnCandidate(
        vuln_id="CVE-2024-8888",
        version_ranges=[
            VersionRange(
                version_end_excluding="2.0.0",
                vendor="other_vendor",
                product="unrelated_app",
            )
        ],
    )
    status, _ = evaluate_candidate_version(cand, target)
    assert status == VersionMatchStatus.UNVERIFIED
