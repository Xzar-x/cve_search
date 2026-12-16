"""Tests for passive (NSE) and active (HTTP/HTTPS) web application fingerprinting."""

from __future__ import annotations

import json

import httpx
import pytest

from cve_search.models import ScriptOutput, ServiceTarget
from cve_search.web_fingerprint import (
    MAX_HTTP_PROBE_BODY_BYTES,
    WebAppFingerprint,
    _sanitize_value,
    detect_from_http_response,
    detect_from_scripts,
    enrich_targets_from_scripts,
    fingerprint_http_targets,
    is_http_candidate,
    parse_version_endpoint_response,
)


def _http_target(
    host: str = "10.10.10.10",
    port: int = 80,
    protocol: str = "tcp",
    state: str = "open",
    service_name: str = "http",
    raw_product: str = "Golang net/http server",
    raw_version: str = "",
    tunnel: str = "",
    script_outputs: list[ScriptOutput] | None = None,
) -> ServiceTarget:
    return ServiceTarget(
        host=host,
        port=port,
        protocol=protocol,
        state=state,
        service_name=service_name,
        raw_product=raw_product,
        raw_version=raw_version,
        tunnel=tunnel,
        script_outputs=script_outputs or [],
    )


def test_is_http_candidate_and_exclusions() -> None:
    assert is_http_candidate(_http_target(port=80, service_name="http", raw_product=""))
    assert is_http_candidate(_http_target(port=3000, service_name="ppp", raw_product="Golang net/http server"))
    assert is_http_candidate(_http_target(port=8443, service_name="ssl/http", raw_product="nginx", tunnel="ssl"))

    # WinRM exclusions
    assert not is_http_candidate(
        _http_target(port=5985, service_name="http", raw_product="Microsoft HTTPAPI httpd")
    )
    assert not is_http_candidate(
        _http_target(port=5986, service_name="ssl/http", raw_product="Microsoft HTTPAPI httpd")
    )
    assert not is_http_candidate(
        _http_target(port=47001, service_name="http", raw_product="Microsoft HTTPAPI httpd")
    )

    # Non-HTTP / manual / UDP / invalid host exclusions
    assert not is_http_candidate(_http_target(port=22, service_name="ssh", raw_product="OpenSSH"))
    assert not is_http_candidate(_http_target(port=3306, service_name="mysql", raw_product="MySQL"))
    assert not is_http_candidate(_http_target(port=161, protocol="udp", service_name="snmp", raw_product=""))
    assert not is_http_candidate(_http_target(port=0, state="manual", service_name="http", raw_product="nginx"))
    assert not is_http_candidate(_http_target(host="unknown", port=80, service_name="http", raw_product="nginx"))


def test_detect_from_http_response_signatures() -> None:
    # Jenkins
    fp, follow = detect_from_http_response({"X-Jenkins": "2.319.1"}, [], "")
    assert fp == WebAppFingerprint("Jenkins", "2.319.1", "header X-Jenkins")
    assert follow is None

    # Kibana
    fp, follow = detect_from_http_response({"kbn-version": "7.17.3"}, [], "")
    assert fp == WebAppFingerprint("Kibana", "7.17.3", "header kbn-version")
    assert follow is None

    # Gitea variant A (HTML with version)
    fp, follow = detect_from_http_response(
        {}, [], "<footer>Powered by Gitea Version: v1.21.0</footer>"
    )
    assert fp == WebAppFingerprint("Gitea", "1.21.0", "HTML Gitea")
    assert follow is None

    # Gitea variant B (cookie only -> follow-up)
    fp, follow = detect_from_http_response({}, ["i_like_gitea=abc123; Path=/"], "<html>Sign In</html>")
    assert fp == WebAppFingerprint("Gitea", "", "cookie i_like_gitea")
    assert follow == "/api/v1/version"

    # Grafana with buildInfo version and without version
    fp, follow = detect_from_http_response(
        {},
        [],
        '<script>window.grafanaBootData = {"buildInfo":{"version":"9.5.2","commit":"abc"}};</script>',
    )
    assert fp == WebAppFingerprint("Grafana", "9.5.2", "HTML Grafana")
    assert follow is None

    fp, follow = detect_from_http_response({}, ["grafana_session=xyz"], "<title>Grafana</title>")
    assert fp is not None and fp.product == "Grafana" and fp.version == ""
    assert follow == "/api/health"

    # WordPress (meta generator both attribute orders + wp-content/wp-includes)
    fp, follow = detect_from_http_response(
        {}, [], '<meta name="generator" content="WordPress 6.4.2">'
    )
    assert fp is not None and fp.product == "WordPress" and fp.version == "6.4.2"
    assert follow is None

    fp, follow = detect_from_http_response(
        {}, [], '<meta content="WordPress 6.5.1" name="generator">'
    )
    assert fp is not None and fp.product == "WordPress" and fp.version == "6.5.1"

    fp, follow = detect_from_http_response(
        {},
        [],
        '<link href="/wp-content/themes/a/style.css"><script src="/wp-includes/js/wp-embed.min.js?ver=6.3.1"></script>',
    )
    assert fp is not None and fp.product == "WordPress" and fp.version == "6.3.1"

    # Drupal, Joomla, Ghost, GitLab, Tomcat
    fp, _ = detect_from_http_response({"X-Generator": "Drupal 10 (https://www.drupal.org)"}, [], "")
    assert fp is not None and fp.product == "Drupal" and fp.version == "10"

    fp, _ = detect_from_http_response({}, [], '<meta name="generator" content="Joomla! 4.2.8">')
    assert fp is not None and fp.product == "Joomla" and fp.version == "4.2.8"

    fp, _ = detect_from_http_response({}, [], '<meta name="generator" content="Ghost 5.75">')
    assert fp is not None and fp.product == "Ghost" and fp.version == "5.75"

    fp, _ = detect_from_http_response({}, ["_gitlab_session=123"], 'gon={};gon.version="16.1.2"')
    assert fp is not None and fp.product == "GitLab" and fp.version == "16.1.2"

    fp, _ = detect_from_http_response({}, [], "<title>Apache Tomcat/9.0.50</title>")
    assert fp is not None and fp.product == "Apache Tomcat" and fp.version == "9.0.50"

    # SonarQube, Harbor, Nextcloud, Metabase, Prometheus, Roundcube, phpMyAdmin
    fp, follow = detect_from_http_response({}, [], "<title>SonarQube</title><script>window.baseUrl='';</script>")
    assert fp is not None and fp.product == "SonarQube" and follow == "/api/server/version"

    fp, follow = detect_from_http_response({}, [], "<title>Harbor</title><harbor-app></harbor-app>")
    assert fp is not None and fp.product == "Harbor" and follow == "/api/v2.0/systeminfo"

    fp, follow = detect_from_http_response({}, ["oc_sessionPassphrase=abc"], "")
    assert fp is not None and fp.product == "Nextcloud" and follow == "/status.php"

    fp, follow = detect_from_http_response({}, [], "<title>Metabase</title>")
    assert fp is not None and fp.product == "Metabase" and follow == "/api/session/properties"

    fp, follow = detect_from_http_response(
        {}, [], "<h1>Prometheus Time Series Collection and Processing Server</h1>"
    )
    assert fp is not None and fp.product == "Prometheus" and follow == "/api/v1/status/buildinfo"

    fp, follow = detect_from_http_response({}, [], "<title>Roundcube Webmail</title><script>var rcmail;</script>")
    assert fp is not None and fp.product == "Roundcube" and follow is None

    fp, follow = detect_from_http_response({}, [], "<title>phpMyAdmin 5.2.1</title>")
    assert fp is not None and fp.product == "phpMyAdmin" and fp.version == "5.2.1"


def test_parse_version_endpoint_responses_and_sanitization() -> None:
    assert parse_version_endpoint_response("Gitea", "/api/v1/version", '{"version":"v1.21.0"}') == "1.21.0"
    assert parse_version_endpoint_response("Grafana", "/api/health", '{"version":"10.2.3"}') == "10.2.3"
    assert parse_version_endpoint_response("SonarQube", "/api/server/version", "9.9.0.65466\n") == "9.9.0.65466"
    assert parse_version_endpoint_response("Harbor", "/api/v2.0/systeminfo", '{"harbor_version":"v2.8.1"}') == "2.8.1"
    assert parse_version_endpoint_response("Nextcloud", "/status.php", '{"versionstring":"27.1.3"}') == "27.1.3"
    assert (
        parse_version_endpoint_response("Metabase", "/api/session/properties", '{"version":{"tag":"v0.48.2"}}')
        == "0.48.2"
    )
    assert (
        parse_version_endpoint_response(
            "Prometheus", "/api/v1/status/buildinfo", '{"data":{"version":"2.47.0"}}'
        )
        == "2.47.0"
    )
    assert parse_version_endpoint_response("Gitea", "/api/v1/version", "not-json") == ""
    assert _sanitize_value("\x1b[31m1.2.3\x1b[0m\x07\n") == "1.2.3"


async def test_fingerprint_gitea_variants_and_follow_up_with_htb_vhost_redirect() -> None:
    seen_requests: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append((str(request.url), request.headers.get("host", "")))
        if request.url.port == 3000 and request.url.path == "/":
            # HTB-style redirect to external vhost hostname
            return httpx.Response(
                302,
                headers={
                    "Location": "http://git.box.htb/user/login",
                    "Set-Cookie": "i_like_gitea=deadbeef; Path=/",
                },
            )
        if request.url.port == 3000 and request.url.path == "/user/login":
            assert request.headers.get("host") == "git.box.htb"
            return httpx.Response(200, text="<html><title>Sign In - Gitea</title></html>")
        if request.url.port == 3000 and request.url.path == "/api/v1/version":
            # Follow-up must reuse the vhost Host header and stay on 10.10.10.10:3000
            assert request.headers.get("host") == "git.box.htb"
            return httpx.Response(200, json={"version": "1.21.4"})
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        targets = [
            _http_target(port=22, service_name="ssh", raw_product="OpenSSH", raw_version="8.9p1"),
            _http_target(port=3000, service_name="http", raw_product="Golang net/http server", raw_version=""),
        ]
        res = await fingerprint_http_targets(targets, http_client=client)

    assert len(res) == 2
    assert res[0].raw_product == "OpenSSH"
    assert res[1].port == 3000
    assert res[1].raw_product == "Gitea"
    assert res[1].raw_version == "1.21.4"
    assert "/api/v1/version" in res[1].extrainfo
    # Never connected to git.box.htb DNS; always hit 10.10.10.10:3000
    assert all(url.startswith("http://10.10.10.10:3000/") for url, _ in seen_requests)
    assert seen_requests[-1] == ("http://10.10.10.10:3000/api/v1/version", "git.box.htb")


async def test_fingerprint_rejects_unsafe_redirects_other_ip_and_other_port() -> None:
    requested_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested_urls.append(str(request.url))
        if request.url.port == 8081:
            return httpx.Response(
                302,
                headers={
                    "Location": "http://127.0.0.1:9000/secret",
                    "X-Jenkins": "2.401.1",
                },
            )
        if request.url.port == 8082:
            return httpx.Response(
                302,
                headers={"Location": "http://169.254.169.254/latest/meta-data/"},
            )
        return httpx.Response(200, text="ok")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        targets = [
            _http_target(port=8081, service_name="http", raw_product="Jetty", raw_version=""),
            _http_target(port=8082, service_name="http", raw_product="nginx", raw_version="1.24.0"),
        ]
        res = await fingerprint_http_targets(targets, http_client=client)

    assert requested_urls == ["http://10.10.10.10:8081/", "http://10.10.10.10:8082/"]
    assert res[0].raw_product == "Jenkins"
    assert res[0].raw_version == "2.401.1"
    assert res[1].raw_product == "nginx"


def _req_port(request: httpx.Request) -> int:
    if request.url.port is not None:
        return request.url.port
    return 443 if request.url.scheme == "https" else 80


async def test_fingerprint_appends_app_beside_versioned_apache_and_replaces_generic_runtime() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        port = _req_port(request)
        if port == 80:
            return httpx.Response(
                200,
                text='<meta name="generator" content="WordPress 6.4.2">',
            )
        if port == 9000:
            if request.url.path == "/":
                return httpx.Response(200, text="<title>SonarQube</title><script>window.baseUrl='';</script>")
            if request.url.path == "/api/server/version":
                return httpx.Response(200, text="9.9.0.65466")
        if port == 9090:
            if request.url.path == "/":
                return httpx.Response(
                    200, text="<h1>Prometheus Time Series Collection and Processing Server</h1>"
                )
            if request.url.path == "/api/v1/status/buildinfo":
                return httpx.Response(200, json={"data": {"version": "2.48.0"}})
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        apache_t = _http_target(
            port=80,
            service_name="http",
            raw_product="Apache httpd",
            raw_version="2.4.49",
            script_outputs=[ScriptOutput("http-title", "Blog")],
        )
        sonar_t = _http_target(port=9000, service_name="http", raw_product="Golang net/http server", raw_version="")
        prom_t = _http_target(port=9090, service_name="http", raw_product="", raw_version="")
        res = await fingerprint_http_targets([apache_t, sonar_t, prom_t], http_client=client)

    assert len(res) == 4
    assert (res[0].port, res[0].raw_product, res[0].raw_version) == (80, "Apache httpd", "2.4.49")
    assert len(res[0].script_outputs) == 1
    assert (res[1].port, res[1].raw_product, res[1].raw_version) == (80, "WordPress", "6.4.2")
    assert res[1].script_outputs == []  # Avoid duplicating NSE scripts
    assert (res[2].port, res[2].raw_product, res[2].raw_version) == (9000, "SonarQube", "9.9.0.65466")
    assert (res[3].port, res[3].raw_product, res[3].raw_version) == (9090, "Prometheus", "2.48.0")


async def test_fingerprint_scheme_fallback_http_400_and_connect_error_and_ipv6() -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        port = _req_port(request)
        # Port 8443 without tunnel=ssl tries http first -> gets HTTP 400 plain HTTP to HTTPS -> retries https
        if port == 8443 and request.url.scheme == "http":
            return httpx.Response(
                400,
                text="<html>400 Bad Request: The plain HTTP request was sent to HTTPS port</html>",
            )
        if port == 8443 and request.url.scheme == "https":
            return httpx.Response(200, headers={"kbn-version": "8.11.0"}, text="Kibana")

        # Port 443 with tunnel=ssl tries https first -> ConnectError -> falls back to http
        if port == 443 and request.url.scheme == "https":
            raise httpx.ConnectError("TLS failed", request=request)
        if port == 443 and request.url.scheme == "http":
            return httpx.Response(200, text="<title>Apache Tomcat/10.1.15</title>")

        # IPv6 port 8080 timeout on both schemes -> graceful None
        if request.url.host == "2001:db8::1":
            raise httpx.ReadTimeout("timed out", request=request)

        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        targets = [
            _http_target(port=8443, service_name="http", raw_product="nginx", raw_version=""),
            _http_target(port=443, service_name="https", raw_product="", raw_version="", tunnel="ssl"),
            _http_target(host="2001:db8::1", port=8080, service_name="http", raw_product="Werkzeug httpd", raw_version=""),
        ]
        res = await fingerprint_http_targets(targets, http_client=client)

    assert (res[0].raw_product, res[0].raw_version) == ("Kibana", "8.11.0")
    assert (res[1].raw_product, res[1].raw_version) == ("Apache Tomcat", "10.1.15")
    assert res[2].raw_product == "Werkzeug httpd"
    assert "http://[2001:db8::1]:8080/" in calls
    assert "https://[2001:db8::1]:8080/" in calls


async def test_fingerprint_truncates_body_at_256kb() -> None:
    # Signature placed AFTER 262,144 bytes must NOT be detected because body is capped at 256 KB
    padding = "A" * (MAX_HTTP_PROBE_BODY_BYTES + 1024)
    huge_body = padding + '<meta name="generator" content="WordPress 6.4.2">'

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=huge_body)

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        t = _http_target(port=80, service_name="http", raw_product="Golang net/http server", raw_version="")
        res = await fingerprint_http_targets([t], http_client=client)

    assert len(res) == 1
    assert res[0].raw_product == "Golang net/http server"


async def test_passive_nse_enrichment_and_active_dedup_no_duplicates() -> None:
    # Port 80 has Apache 2.4.49 + http-generator WordPress 6.4.2
    # Port 8080 has Golang net/http server + http-headers with multiple Set-Cookie (i_like_gitea)
    t1 = _http_target(
        port=80,
        service_name="http",
        raw_product="Apache httpd",
        raw_version="2.4.49",
        script_outputs=[ScriptOutput("http-generator", "WordPress 6.4.2")],
    )
    t2 = _http_target(
        port=8080,
        service_name="http",
        raw_product="Golang net/http server",
        raw_version="",
        script_outputs=[
            ScriptOutput(
                "http-headers",
                "HTTP/1.1 200 OK\nSet-Cookie: lang=en-US\nSet-Cookie: i_like_gitea=abc; Path=/",
            ),
            ScriptOutput("http-title", "Sign In - Gitea"),
        ],
    )

    assert detect_from_scripts(t1) == WebAppFingerprint("WordPress", "6.4.2", "meta generator WordPress")
    assert detect_from_scripts(t2) == WebAppFingerprint("Gitea", "", "cookie i_like_gitea")

    enriched = enrich_targets_from_scripts([t1, t2])
    assert len(enriched) == 3
    assert [(x.port, x.raw_product, x.raw_version) for x in enriched] == [
        (80, "Apache httpd", "2.4.49"),
        (80, "WordPress", "6.4.2"),
        (8080, "Gitea", ""),
    ]

    # Active probing after passive enrichment must probe port 80 ONCE and NOT duplicate WordPress,
    # while filling in Gitea's version via /api/v1/version.
    probe_calls: list[tuple[int, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        port = _req_port(request)
        probe_calls.append((port, request.url.path))
        if port == 80:
            return httpx.Response(200, text='<meta name="generator" content="WordPress 6.4.2">')
        if port == 8080 and request.url.path == "/":
            return httpx.Response(200, headers={"Set-Cookie": "i_like_gitea=abc"}, text="Gitea")
        if port == 8080 and request.url.path == "/api/v1/version":
            return httpx.Response(200, json={"version": "1.22.0"})
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        final = await fingerprint_http_targets(enriched, http_client=client)

    assert [(x.port, x.raw_product, x.raw_version) for x in final] == [
        (80, "Apache httpd", "2.4.49"),
        (80, "WordPress", "6.4.2"),
        (8080, "Gitea", "1.22.0"),
    ]
    assert probe_calls.count((80, "/")) == 1
