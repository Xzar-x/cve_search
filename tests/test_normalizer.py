"""Tests for service, version, CPE, and lookup normalization."""

import pytest

from cve_search.models import ServiceTarget
from cve_search.normalizer import (
    clean_version_string,
    is_cve_id,
    is_generic_http_runtime,
    is_generic_unversioned_runtime,
    normalize_service,
    parse_cpe,
    parse_lookup_query,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("8.2p1", "8.2p1"),
        ("8.2p1 Ubuntu 4ubuntu0.5", "8.2p1"),
        ("9.6p1 Debian 3+deb12u1", "9.6p1"),
        ("2.4.49", "2.4.49"),
        ("2.4.49 (Unix)", "2.4.49"),
        ("1.24.0-1ubuntu1", "1.24.0"),
        ("5.5.68-MariaDB", "5.5.68"),
        ("10.11.6-MariaDB-0+deb12u1", "10.11.6"),
        ("7.4.33-1+deb11u4", "7.4.33"),
        ("3.0.11 (Ubuntu)", "3.0.11"),
        ("2.4.57-5.el9", "2.4.57"),
        ("1.24.0-1.el9_3", "1.24.0"),
        ("8.7p1-38.el9", "8.7p1"),
        ("2.0.0-alpha1", "2.0.0-alpha1"),
        ("2.0.0-beta2", "2.0.0-beta2"),
        ("2.0.0-rc1", "2.0.0-rc1"),
        ("1.1.1k", "1.1.1k"),
        ("v1.1.1k", "1.1.1k"),
        ("1.1.1k-fips", "1.1.1k"),
        ("", ""),
    ],
)
def test_clean_version_string(raw: str, expected: str) -> None:
    assert clean_version_string(raw) == expected


def test_parse_cpe_22_and_23() -> None:
    c22 = parse_cpe("cpe:/a:igor_sysoev:nginx:1.24.0")
    assert c22 is not None
    assert (c22.part, c22.vendor, c22.product, c22.version) == ("a", "igor_sysoev", "nginx", "1.24.0")
    assert c22.to_cpe23() == "cpe:2.3:a:igor_sysoev:nginx:1.24.0:*:*:*:*:*:*:*"

    c23 = parse_cpe("cpe:2.3:a:openbsd:openssh:8.2:p1:*:*:*:*:*:*")
    assert c23 is not None
    assert (c23.vendor, c23.product, c23.version, c23.update) == ("openbsd", "openssh", "8.2", "p1")


def test_normalize_nginx_vendor_aliases() -> None:
    target = ServiceTarget(
        host="10.10.10.10",
        port=80,
        protocol="tcp",
        state="open",
        service_name="http",
        raw_product="nginx",
        raw_version="1.24.0",
        raw_cpes=["cpe:/a:igor_sysoev:nginx:1.24.0"],
    )
    normalize_service(target)
    assert target.clean_version == "1.24.0"
    assert ("f5", "nginx") in target.vendor_aliases
    assert ("igor_sysoev", "nginx") in target.vendor_aliases
    cpe_strings = [c.to_cpe23() for c in target.cpe_candidates]
    assert "cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*" in cpe_strings
    assert "cpe:2.3:a:igor_sysoev:nginx:1.24.0:*:*:*:*:*:*:*" in cpe_strings


def test_normalize_openssh_generates_both_cpe_variants_and_ignores_os_cpe() -> None:
    target = ServiceTarget(
        host="10.10.10.10",
        port=22,
        protocol="tcp",
        state="open",
        service_name="ssh",
        raw_product="OpenSSH",
        raw_version="8.2p1 Ubuntu 4ubuntu0.5",
        raw_cpes=["cpe:/a:openbsd:openssh:8.2p1", "cpe:/o:linux:linux_kernel"],
    )
    normalize_service(target)
    assert target.clean_version == "8.2p1"
    cpe_strings = [c.to_cpe23() for c in target.cpe_candidates]
    assert "cpe:2.3:a:openbsd:openssh:8.2:p1:*:*:*:*:*:*" in cpe_strings
    assert "cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*" in cpe_strings
    assert all(":o:" not in c for c in cpe_strings)


def test_parse_lookup_query_variants() -> None:
    t1 = parse_lookup_query("OpenSSH 10.6")
    assert t1.canonical_vendor == "openbsd"
    assert t1.canonical_product == "openssh"
    assert t1.clean_version == "10.6"

    t2 = parse_lookup_query("nginx/1.24.0")
    assert t2.canonical_vendor == "f5"
    assert t2.canonical_product == "nginx"
    assert t2.clean_version == "1.24.0"

    assert is_cve_id("cve-2024-6387") == "CVE-2024-6387"
    assert is_cve_id("nginx 1.24.0") is None


def test_normalize_preserves_part_o_for_kernel_cpe() -> None:
    target = ServiceTarget(
        host="10.10.10.10",
        port=0,
        protocol="tcp",
        state="open",
        service_name="linux",
        raw_product="Linux kernel",
        raw_version="5.15.0",
        raw_cpes=["cpe:/o:linux:linux_kernel:5.15.0"],
    )
    normalize_service(target)
    assert any(c.part == "o" and c.to_cpe23().startswith("cpe:2.3:o:linux:linux_kernel:5.15.0:") for c in target.cpe_candidates)


@pytest.mark.parametrize(
    ("raw_version", "extrainfo", "expected_distro"),
    [
        ("8.2p1 Ubuntu 4ubuntu0.5", "Ubuntu Linux; protocol 2.0", "Ubuntu"),
        ("1.24.0-1ubuntu1", "", "Ubuntu"),
        ("9.6p1 Debian 3+deb12u1", "", "Debian"),
        ("7.4.33-1+deb11u4", "", "Debian"),
        ("2.4.57-5.el9", "", "RHEL"),
        ("2.4.37-51.el8", "", "RHEL"),
        ("8.0p1", "RHEL 8", "RHEL"),
        ("2.4.6", "CentOS", "CentOS"),
        ("8.7p1", "Rocky Linux 9", "Rocky"),
        ("8.7p1", "AlmaLinux 9", "AlmaLinux"),
        ("1.21.5", "openSUSE Leap 15.5", "SUSE"),
        ("1.24.0", "Alpine Linux", "Alpine"),
        ("2.4.49", "Unix", ""),
        ("1.24.0", "", ""),
    ],
)
def test_normalize_detects_distro_backport(
    raw_version: str,
    extrainfo: str,
    expected_distro: str,
) -> None:
    target = ServiceTarget(
        host="10.10.10.10",
        port=22,
        protocol="tcp",
        state="open",
        service_name="ssh",
        raw_product="OpenSSH",
        raw_version=raw_version,
        extrainfo=extrainfo,
    )
    normalize_service(target)
    assert target.distro_backport == expected_distro


@pytest.mark.parametrize(
    ("product", "expected_vendor", "expected_product"),
    [
        ("Gitea", "gitea", "gitea"),
        ("Gogs", "gogs", "gogs"),
        ("Joomla!", "joomla", "joomla\\!"),
        ("SonarQube", "sonarsource", "sonarqube"),
        ("Harbor", "linuxfoundation", "harbor"),
        ("Keycloak", "redhat", "keycloak"),
        ("Nextcloud", "nextcloud", "nextcloud_server"),
        ("Metabase", "metabase", "metabase"),
        ("Kibana", "elastic", "kibana"),
        ("Ghost", "ghost", "ghost"),
        ("Prometheus", "prometheus", "prometheus"),
        ("Roundcube", "roundcube", "webmail"),
        ("phpMyAdmin", "phpmyadmin", "phpmyadmin"),
        ("MinIO", "minio", "minio"),
    ],
)
def test_normalize_new_web_app_aliases(
    product: str,
    expected_vendor: str,
    expected_product: str,
) -> None:
    target = normalize_service(
        ServiceTarget(
            host="10.10.10.10",
            port=80,
            protocol="tcp",
            state="open",
            service_name="http",
            raw_product=product,
            raw_version="1.2.3",
        )
    )
    assert (target.canonical_vendor, target.canonical_product) == (expected_vendor, expected_product)
    assert f"cpe:2.3:a:{expected_vendor}:{expected_product}:1.2.3:" in target.cpe_candidates[0].to_cpe23()


def test_is_generic_http_runtime_and_unversioned_runtime() -> None:
    assert is_generic_http_runtime("Golang net/http server")
    assert is_generic_http_runtime("Werkzeug httpd")
    assert is_generic_http_runtime("Node.js Express framework")
    assert is_generic_http_runtime("Python SimpleHTTPServer")
    assert not is_generic_http_runtime("nginx")
    assert not is_generic_http_runtime("Gitea")

    unversioned = normalize_service(
        ServiceTarget(
            host="10.10.10.10",
            port=3000,
            protocol="tcp",
            state="open",
            service_name="http",
            raw_product="Golang net/http server",
            raw_version="",
        )
    )
    assert is_generic_unversioned_runtime(unversioned) is True

    versioned = normalize_service(
        ServiceTarget(
            host="10.10.10.10",
            port=3000,
            protocol="tcp",
            state="open",
            service_name="http",
            raw_product="Werkzeug httpd",
            raw_version="2.0.1",
        )
    )
    assert is_generic_unversioned_runtime(versioned) is False

    manual_lookup = parse_lookup_query("Golang net/http server")
    assert manual_lookup.state == "manual"
    assert is_generic_unversioned_runtime(manual_lookup) is False
