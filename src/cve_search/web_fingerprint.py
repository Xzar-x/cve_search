"""Lightweight passive (NSE) and active (HTTP/HTTPS) web application fingerprinting."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from dataclasses import dataclass
import ipaddress
import json
import re
from urllib.parse import urljoin, urlsplit

import httpx

from cve_search.models import ServiceTarget
from cve_search.nmap_parser import _strip_ansi
from cve_search.normalizer import clean_version_string, is_generic_http_runtime

DEFAULT_HTTP_PROBE_TIMEOUT = 3.0
DEFAULT_HTTP_PROBE_CONNECT_TIMEOUT = 2.0
MAX_HTTP_PROBE_BODY_BYTES = 262_144
MAX_HTTP_PROBE_REDIRECTS = 3
MAX_HTTP_PROBE_CONCURRENCY = 6

_HTTP_SERVICE_NAMES = frozenset({"www", "ssl/http", "ssl/https", "radan-http", "caldav", "webdav"})
_HTTPS_PORTS = frozenset({443, 8443, 4443, 9443, 6443})
_WINRM_PORTS = frozenset({5985, 5986, 47001})
_HTTP_PRODUCT_KEYWORDS = (
    "http",
    "golang",
    "net/http",
    "nginx",
    "apache",
    "iis",
    "werkzeug",
    "gunicorn",
    "uvicorn",
    "tornado",
    "jetty",
    "tomcat",
    "caddy",
    "lighttpd",
    "openresty",
    "node.js",
    "express",
    "kestrel",
    "puma",
    "webrick",
    "cherrypy",
    "aiohttp",
    "waitress",
    "traefik",
    "haproxy",
    "envoy",
    "cowboy",
)
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_NSE_HTTP_SCRIPT_IDS = frozenset({"http-headers", "http-title", "http-generator", "http-server-header"})

_WHITESPACE_CTRL_RE = re.compile(r"[\r\n\t]+")
_META_TAG_RE = re.compile(r"<meta\b([^>]*)>", re.IGNORECASE | re.DOTALL)
_META_NAME_GEN_RE = re.compile(r"""\bname\s*=\s*(?:["']generator["']|generator\b)""", re.IGNORECASE)
_META_CONTENT_RE = re.compile(r"""\bcontent\s*=\s*(?:"([^"]*)"|'([^']*)')""", re.IGNORECASE)

_GITEA_VER_RE_1 = re.compile(
    r"Gitea\s+Version:\s*v?(\d+\.\d+(?:\.\d+)*(?:[-+._][A-Za-z0-9]+)?)",
    re.IGNORECASE,
)
_GITEA_VER_RE_2 = re.compile(
    r"Powered\s+by\s+Gitea\s+Version:?\s*v?(\d+\.\d+(?:\.\d+)*)",
    re.IGNORECASE,
)
_GOGS_VER_RE = re.compile(r"Gogs\s+Version:\s*v?(\d+\.\d+(?:\.\d+)*)", re.IGNORECASE)
_GRAFANA_TITLE_RE = re.compile(r"<title>\s*grafana\s*</title>", re.IGNORECASE)
_GRAFANA_BUILDINFO_VER_RE = re.compile(
    r'"?buildInfo"?\s*:\s*\{[^{}]{0,400}"version"\s*:\s*"(\d+\.\d+\.\d+(?:[-+._A-Za-z0-9]*)?)"',
    re.IGNORECASE | re.DOTALL,
)
_GRAFANA_BOOTDATA_VER_RE = re.compile(
    r'grafanaBootData.{0,1500}?"version"\s*:\s*"(\d+\.\d+\.\d+(?:[-+._A-Za-z0-9]*)?)"',
    re.IGNORECASE | re.DOTALL,
)
_WP_GEN_RE = re.compile(r"^WordPress(?:\s+([0-9][^\"']*))?$", re.IGNORECASE)
_WP_INCLUDES_VER_RE = re.compile(
    r"""/wp-includes/[^"'\s>]*?[?&]ver=(\d+\.\d+(?:\.\d+)?)""",
    re.IGNORECASE,
)
_DRUPAL_VER_RE = re.compile(r"Drupal(?:\s+(\d+(?:\.\d+)*))?", re.IGNORECASE)
_JOOMLA_GEN_RE = re.compile(r"Joomla!(?:\s*([0-9][^\"']*))?", re.IGNORECASE)
_GHOST_GEN_RE = re.compile(r"Ghost(?:\s+(\d+\.\d+(?:\.\d+)?))?", re.IGNORECASE)
_GITLAB_META_RE = re.compile(r"""<meta[^>]+content=["']GitLab["']""", re.IGNORECASE)
_GITLAB_GON_VER_RE = re.compile(
    r'gon.{0,500}?(?:"version"\s*:\s*|\.version\s*=\s*)"(\d+\.\d+\.\d+)"',
    re.IGNORECASE | re.DOTALL,
)
_TOMCAT_TITLE_RE = re.compile(r"<title>\s*Apache\s+Tomcat/(\d+\.\d+(?:\.\d+)*)", re.IGNORECASE)
_TOMCAT_BODY_RE = re.compile(r"Apache\s+Tomcat/(\d+\.\d+(?:\.\d+)*)", re.IGNORECASE)
_HARBOR_TITLE_RE = re.compile(r"<title>\s*harbor\s*</title>", re.IGNORECASE)
_METABASE_TITLE_RE = re.compile(r"<title>\s*metabase\s*</title>", re.IGNORECASE)
_PHPMYADMIN_TITLE_RE = re.compile(r"<title>\s*phpMyAdmin", re.IGNORECASE)
_PHPMYADMIN_VER_RE = re.compile(r"phpMyAdmin\s+(\d+\.\d+(?:\.\d+)*)", re.IGNORECASE)


@dataclass(slots=True)
class WebAppFingerprint:
    """Detected web application product, optional clean version, and evidence label."""

    product: str
    version: str = ""
    evidence: str = ""


def is_http_candidate(target: ServiceTarget) -> bool:
    """Return True if a ServiceTarget represents an HTTP/HTTPS service worth probing."""
    if (
        target.state == "manual"
        or target.protocol != "tcp"
        or target.port <= 0
        or target.host in {"", "unknown", "manual"}
    ):
        return False

    prod_lower = (target.raw_product or "").lower()
    if "microsoft httpapi" in prod_lower and target.port in _WINRM_PORTS:
        return False

    svc_lower = (target.service_name or "").lower()
    if "http" in svc_lower or svc_lower in _HTTP_SERVICE_NAMES:
        return True

    return any(keyword in prod_lower for keyword in _HTTP_PRODUCT_KEYWORDS)


def _preferred_schemes(target: ServiceTarget) -> tuple[str, str]:
    """Return ordered (primary, fallback) URL schemes for a target."""
    svc_lower = (target.service_name or "").lower()
    if (
        target.tunnel == "ssl"
        or "https" in svc_lower
        or "ssl" in svc_lower
        or target.port in _HTTPS_PORTS
    ):
        return ("https", "http")
    return ("http", "https")


def _format_host_for_url(host: str) -> str:
    """Wrap bare IPv6 addresses in brackets for URL construction."""
    if ":" in host and not (host.startswith("[") and host.endswith("]")):
        return f"[{host}]"
    return host


def _sanitize_value(text: str, max_len: int = 80) -> str:
    """Strip ANSI escape sequences, C0 controls, and trim length."""
    if not text:
        return ""
    cleaned = _strip_ansi(text)
    cleaned = _WHITESPACE_CTRL_RE.sub(" ", cleaned).strip()
    return cleaned[:max_len].strip()


def _extract_version(raw: str) -> str:
    """Sanitize and normalize a raw version string."""
    if not raw:
        return ""
    sanitized = _sanitize_value(raw)
    return clean_version_string(sanitized.lstrip("vV"))


def _extract_meta_generators(body: str) -> list[str]:
    """Extract content values from all <meta name='generator' ...> tags."""
    generators: list[str] = []
    for match in _META_TAG_RE.finditer(body):
        attrs = match.group(1)
        if not _META_NAME_GEN_RE.search(attrs):
            continue
        content_match = _META_CONTENT_RE.search(attrs)
        if content_match:
            val = content_match.group(1) if content_match.group(1) is not None else content_match.group(2)
            if val:
                generators.append(val)
    return generators


def detect_from_http_response(
    headers: Mapping[str, str],
    cookies_raw: list[str],
    body: str,
    location_history: list[str] | None = None,
) -> tuple[WebAppFingerprint | None, str | None]:
    """Detect a web application and optional follow-up version endpoint from HTTP response data."""
    del location_history  # Reserved for future URL/redirect-based signatures.
    norm_headers = {str(k).lower(): str(v) for k, v in headers.items()}

    all_cookies = list(cookies_raw)
    if norm_headers.get("set-cookie"):
        all_cookies.append(norm_headers["set-cookie"])
    cookies_blob = "\n".join(all_cookies).lower()
    body_text = body or ""
    body_lower = body_text.lower()

    # 1. Jenkins
    if "x-jenkins" in norm_headers:
        ver = _extract_version(norm_headers["x-jenkins"])
        return WebAppFingerprint("Jenkins", ver, "header X-Jenkins"), None

    # 2. Kibana
    if "kbn-version" in norm_headers:
        ver = _extract_version(norm_headers["kbn-version"])
        return WebAppFingerprint("Kibana", ver, "header kbn-version"), None

    # 3. Gitea
    gitea_cookie = "i_like_gitea" in cookies_blob
    gitea_html = (
        "powered by gitea" in body_lower
        or "gitea version:" in body_lower
        or 'content="gitea"' in body_lower
        or "content='gitea'" in body_lower
    )
    if gitea_cookie or gitea_html:
        ver = ""
        for pattern in (_GITEA_VER_RE_1, _GITEA_VER_RE_2):
            m = pattern.search(body_text)
            if m:
                ver = _extract_version(m.group(1))
                if ver:
                    break
        evidence = "cookie i_like_gitea" if gitea_cookie and not gitea_html else "HTML Gitea"
        follow_up = None if ver else "/api/v1/version"
        return WebAppFingerprint("Gitea", ver, evidence), follow_up

    # 4. Gogs
    gogs_cookie = "i_like_gogits" in cookies_blob
    gogs_html = "powered by gogs" in body_lower or "gogs version:" in body_lower
    if gogs_cookie or gogs_html:
        ver = ""
        m = _GOGS_VER_RE.search(body_text)
        if m:
            ver = _extract_version(m.group(1))
        evidence = "cookie i_like_gogits" if gogs_cookie and not gogs_html else "HTML Gogs"
        return WebAppFingerprint("Gogs", ver, evidence), None

    # 5. Grafana
    grafana_html = (
        "grafanabootdata" in body_lower
        or "grafana-app" in body_lower
        or bool(_GRAFANA_TITLE_RE.search(body_text))
    )
    grafana_cookie = "grafana_session" in cookies_blob
    if grafana_html or grafana_cookie:
        ver = ""
        for pattern in (_GRAFANA_BUILDINFO_VER_RE, _GRAFANA_BOOTDATA_VER_RE):
            m = pattern.search(body_text)
            if m:
                ver = _extract_version(m.group(1))
                if ver:
                    break
        evidence = "cookie grafana_session" if grafana_cookie and not grafana_html else "HTML Grafana"
        follow_up = None if ver else "/api/health"
        return WebAppFingerprint("Grafana", ver, evidence), follow_up

    meta_generators = _extract_meta_generators(body_text)

    # 6. WordPress
    for gen in meta_generators:
        m = _WP_GEN_RE.match(gen.strip())
        if m:
            ver = _extract_version(m.group(1) or "")
            return WebAppFingerprint("WordPress", ver, "meta generator WordPress"), None
    if "/wp-content/" in body_lower and "/wp-includes/" in body_lower:
        ver = ""
        m = _WP_INCLUDES_VER_RE.search(body_text)
        if m:
            ver = _extract_version(m.group(1))
        return WebAppFingerprint("WordPress", ver, "HTML wp-content/wp-includes"), None

    # 7. Drupal
    x_gen = norm_headers.get("x-generator", "")
    if "drupal" in x_gen.lower():
        m = _DRUPAL_VER_RE.search(x_gen)
        ver = _extract_version(m.group(1) or "") if m else ""
        return WebAppFingerprint("Drupal", ver, "header X-Generator"), None
    for gen in meta_generators:
        if "drupal" in gen.lower():
            m = _DRUPAL_VER_RE.search(gen)
            ver = _extract_version(m.group(1) or "") if m else ""
            return WebAppFingerprint("Drupal", ver, "meta generator Drupal"), None

    # 8. Joomla
    for gen in meta_generators:
        m = _JOOMLA_GEN_RE.search(gen)
        if m:
            ver = _extract_version(m.group(1) or "")
            return WebAppFingerprint("Joomla", ver, "meta generator Joomla!"), None

    # 9. Ghost
    for gen in meta_generators:
        m = _GHOST_GEN_RE.search(gen)
        if m:
            ver = _extract_version(m.group(1) or "")
            return WebAppFingerprint("Ghost", ver, "meta generator Ghost"), None

    # 10. GitLab
    gitlab_cookie = "_gitlab_session" in cookies_blob
    gitlab_header = "x-gitlab-meta" in norm_headers
    gitlab_meta = bool(_GITLAB_META_RE.search(body_text))
    if gitlab_cookie or gitlab_header or gitlab_meta:
        ver = ""
        m = _GITLAB_GON_VER_RE.search(body_text)
        if m:
            ver = _extract_version(m.group(1))
        if gitlab_header:
            evidence = "header X-Gitlab-Meta"
        elif gitlab_cookie:
            evidence = "cookie _gitlab_session"
        else:
            evidence = "meta GitLab"
        return WebAppFingerprint("GitLab", ver, evidence), None

    # 11. Apache Tomcat
    m = _TOMCAT_TITLE_RE.search(body_text) or _TOMCAT_BODY_RE.search(body_text)
    if m:
        ver = _extract_version(m.group(1))
        return WebAppFingerprint("Apache Tomcat", ver, "HTML Apache Tomcat"), None

    # 12. SonarQube
    if "sonarqube" in body_lower and ("window.baseurl" in body_lower or "/js/out" in body_lower):
        return WebAppFingerprint("SonarQube", "", "HTML SonarQube"), "/api/server/version"

    # 13. Harbor
    if _HARBOR_TITLE_RE.search(body_text) or "harbor-app" in body_lower:
        return WebAppFingerprint("Harbor", "", "HTML Harbor"), "/api/v2.0/systeminfo"

    # 14. Nextcloud
    nc_cookie = "oc_sessionpassphrase" in cookies_blob or "nc_samesitecookielax" in cookies_blob
    nc_html = "nextcloud" in body_lower and "oc_requesttoken" in body_lower
    if nc_cookie or nc_html:
        evidence = "cookie Nextcloud" if nc_cookie and not nc_html else "HTML Nextcloud"
        return WebAppFingerprint("Nextcloud", "", evidence), "/status.php"

    # 15. Metabase
    if _METABASE_TITLE_RE.search(body_text) or "_metabasebootstrap" in body_lower:
        return WebAppFingerprint("Metabase", "", "HTML Metabase"), "/api/session/properties"

    # 16. Prometheus
    if "prometheus time series collection and processing server" in body_lower:
        return WebAppFingerprint("Prometheus", "", "HTML Prometheus"), "/api/v1/status/buildinfo"

    # 17. Roundcube
    if "rcmail" in body_lower and "roundcube" in body_lower:
        return WebAppFingerprint("Roundcube", "", "HTML Roundcube"), None

    # 18. phpMyAdmin
    pma_cookie = "phpmyadmin" in cookies_blob
    pma_title = bool(_PHPMYADMIN_TITLE_RE.search(body_text))
    if pma_cookie or pma_title:
        ver = ""
        m = _PHPMYADMIN_VER_RE.search(body_text)
        if m:
            ver = _extract_version(m.group(1))
        evidence = "HTML phpMyAdmin" if pma_title else "cookie phpMyAdmin"
        return WebAppFingerprint("phpMyAdmin", ver, evidence), None

    return None, None


def parse_version_endpoint_response(product: str, endpoint: str, body: str) -> str:
    """Extract and sanitize application version from a targeted version endpoint response."""
    del product  # Endpoint path uniquely identifies expected response schema.
    if not body:
        return ""

    if endpoint == "/api/server/version":
        return _extract_version(body)

    try:
        data = json.loads(body)
    except (ValueError, TypeError):
        return ""

    if not isinstance(data, dict):
        return ""

    raw_val: object = None
    if endpoint in {"/api/v1/version", "/api/health"}:
        raw_val = data.get("version")
    elif endpoint == "/api/v2.0/systeminfo":
        raw_val = data.get("harbor_version")
    elif endpoint == "/status.php":
        raw_val = data.get("versionstring") or data.get("version")
    elif endpoint == "/api/session/properties":
        version_obj = data.get("version")
        if isinstance(version_obj, dict):
            raw_val = version_obj.get("tag")
    elif endpoint == "/api/v1/status/buildinfo":
        data_obj = data.get("data")
        if isinstance(data_obj, dict):
            raw_val = data_obj.get("version")

    if isinstance(raw_val, (str, int, float)) and not isinstance(raw_val, bool):
        return _extract_version(str(raw_val))
    return ""


def detect_from_scripts(target: ServiceTarget) -> WebAppFingerprint | None:
    """Passively detect a web application from Nmap NSE script outputs on a ServiceTarget."""
    if not target.script_outputs:
        return None

    headers: dict[str, str] = {}
    cookies_raw: list[str] = []
    body_parts: list[str] = []

    for script in target.script_outputs:
        sid = script.script_id.lower()
        if sid not in _NSE_HTTP_SCRIPT_IDS:
            continue
        output = script.output or ""
        if sid == "http-headers":
            for line in output.splitlines():
                if ":" not in line:
                    continue
                key, val = line.split(":", 1)
                norm_key = key.strip().lower()
                norm_val = val.strip()
                if not norm_key:
                    continue
                if norm_key == "set-cookie":
                    cookies_raw.append(norm_val)
                else:
                    headers[norm_key] = norm_val
        elif sid == "http-title":
            cleaned = output.strip()
            if cleaned:
                body_parts.append(f"<title>{cleaned}</title>")
        elif sid == "http-generator":
            cleaned = output.strip().replace('"', "'")
            if cleaned:
                body_parts.append(f'<meta name="generator" content="{cleaned}">')
        elif sid == "http-server-header":
            first_line = next((ln.strip() for ln in output.splitlines() if ln.strip()), "")
            if first_line:
                headers.setdefault("server", first_line)

    if not headers and not cookies_raw and not body_parts:
        return None

    fp, _ = detect_from_http_response(headers, cookies_raw, "\n".join(body_parts))
    return fp


def _apply_fingerprint(target: ServiceTarget, fp: WebAppFingerprint) -> list[ServiceTarget]:
    """Apply a detected WebAppFingerprint to a ServiceTarget (in-place or split)."""
    existing_prod = (target.raw_product or "").strip().lower()
    if fp.product.lower() == existing_prod:
        if not clean_version_string(target.raw_version) and fp.version:
            target.raw_version = fp.version
            target.clean_version = ""
        return [target]

    if (
        not target.raw_product
        or is_generic_http_runtime(target.raw_product)
        or not clean_version_string(target.raw_version)
    ):
        orig = target.raw_product
        target.raw_product = fp.product
        target.raw_version = fp.version
        target.raw_cpes = []
        target.canonical_vendor = ""
        target.canonical_product = ""
        target.vendor_aliases = []
        target.clean_version = ""
        target.cpe_candidates = []
        note = f"HTTP: {fp.evidence}" if fp.evidence else "HTTP fingerprint"
        if orig:
            note = f"{note} (via {orig})"
        target.extrainfo = f"{target.extrainfo}; {note}" if target.extrainfo else note
        return [target]

    app_target = ServiceTarget(
        host=target.host,
        port=target.port,
        protocol=target.protocol,
        state=target.state,
        service_name=target.service_name,
        raw_product=fp.product,
        raw_version=fp.version,
        extrainfo=f"HTTP: {fp.evidence}" if fp.evidence else "HTTP fingerprint",
        tunnel=target.tunnel,
        raw_cpes=[],
        script_outputs=[],
    )
    return [target, app_target]


def enrich_targets_from_scripts(targets: list[ServiceTarget]) -> list[ServiceTarget]:
    """Enrich ServiceTarget list passively using NSE HTTP script outputs."""
    if not targets:
        return []

    existing_products_by_port: dict[tuple[str, int, str], set[str]] = {}
    for t in targets:
        key = (t.host, t.port, t.protocol)
        bucket = existing_products_by_port.setdefault(key, set())
        if t.raw_product:
            bucket.add(t.raw_product.strip().lower())

    enriched: list[ServiceTarget] = []
    for t in targets:
        fp = detect_from_scripts(t)
        if fp is None:
            enriched.append(t)
            continue

        key = (t.host, t.port, t.protocol)
        bucket = existing_products_by_port[key]
        if fp.product.lower() in bucket and fp.product.lower() != (t.raw_product or "").strip().lower():
            enriched.append(t)
            continue

        applied = _apply_fingerprint(t, fp)
        enriched.extend(applied)
        bucket.add(fp.product.lower())

    return enriched


async def _read_limited_body(resp: httpx.Response, max_bytes: int = MAX_HTTP_PROBE_BODY_BYTES) -> str:
    """Stream response body up to max_bytes and decode safely as UTF-8."""
    chunks: list[bytes] = []
    total = 0
    async for chunk in resp.aiter_bytes():
        if not chunk:
            continue
        remaining = max_bytes - total
        if remaining <= 0:
            break
        if len(chunk) > remaining:
            chunks.append(chunk[:remaining])
            total += remaining
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks).decode("utf-8", errors="replace")


def _is_different_ip_literal(loc_host: str, target_host: str) -> bool:
    """Return True if loc_host is an IP address literal different from target_host."""
    cleaned_loc = loc_host.strip("[]")
    try:
        loc_ip = ipaddress.ip_address(cleaned_loc)
    except ValueError:
        return False

    cleaned_target = target_host.strip("[]")
    try:
        target_ip = ipaddress.ip_address(cleaned_target)
        return loc_ip != target_ip
    except ValueError:
        return True


def _resolve_safe_redirect(
    location: str,
    current_scheme: str,
    current_path: str,
    target_host: str,
    target_port: int,
    current_host_header: str | None,
) -> tuple[str, str, str | None] | None:
    """Validate and resolve a Location header without ever leaving target_host:target_port."""
    try:
        parsed = urlsplit(location)
    except ValueError:
        return None

    if not parsed.scheme and not parsed.netloc:
        next_path = urljoin(current_path, location)
        if not next_path.startswith("/"):
            next_path = f"/{next_path}"
        return current_scheme, next_path, current_host_header

    loc_scheme = (parsed.scheme or current_scheme).lower()
    if loc_scheme not in {"http", "https"}:
        return None

    try:
        loc_port = parsed.port
    except ValueError:
        return None
    if loc_port is not None and loc_port != target_port:
        return None

    loc_host = (parsed.hostname or "").strip()
    if not loc_host:
        return None
    if _is_different_ip_literal(loc_host, target_host):
        return None

    next_host_header = current_host_header
    if loc_host.lower() != target_host.strip("[]").lower():
        next_host_header = loc_host

    next_path = parsed.path or "/"
    if not next_path.startswith("/"):
        next_path = f"/{next_path}"
    if parsed.query:
        next_path = f"{next_path}?{parsed.query}"

    return loc_scheme, next_path, next_host_header


async def _fetch_with_safe_redirects(
    client: httpx.AsyncClient,
    scheme: str,
    host: str,
    port: int,
    path: str = "/",
    host_header: str | None = None,
) -> tuple[int, dict[str, str], list[str], str, list[str], str | None] | None:
    """Fetch a path on host:port following safe redirects (including HTB vhost Host headers)."""
    current_scheme = scheme
    current_path = path if path.startswith("/") else f"/{path}"
    current_host_header = host_header
    url_host = _format_host_for_url(host)

    collected_headers: dict[str, str] = {}
    collected_cookies: list[str] = []
    location_history: list[str] = []
    last_response: tuple[int, dict[str, str], list[str], str, list[str], str | None] | None = None

    for hop in range(MAX_HTTP_PROBE_REDIRECTS + 1):
        url = f"{current_scheme}://{url_host}:{port}{current_path}"
        req_headers = {"Host": current_host_header} if current_host_header else None
        try:
            async with client.stream(
                "GET",
                url,
                headers=req_headers,
                follow_redirects=False,
            ) as resp:
                status_code = resp.status_code
                for k, v in resp.headers.items():
                    collected_headers[k.lower()] = v
                cookies = resp.headers.get_list("set-cookie")
                if cookies:
                    collected_cookies.extend(cookies)

                location = (resp.headers.get("location") or "").strip()
                if status_code in _REDIRECT_STATUSES and location and hop < MAX_HTTP_PROBE_REDIRECTS:
                    location_history.append(location)
                    resolved = _resolve_safe_redirect(
                        location=location,
                        current_scheme=current_scheme,
                        current_path=current_path,
                        target_host=host,
                        target_port=port,
                        current_host_header=current_host_header,
                    )
                    if resolved is not None:
                        last_response = (
                            status_code,
                            dict(collected_headers),
                            list(collected_cookies),
                            "",
                            list(location_history),
                            current_host_header,
                        )
                        current_scheme, current_path, current_host_header = resolved
                        continue

                body = await _read_limited_body(resp)
                return (
                    status_code,
                    collected_headers,
                    collected_cookies,
                    body,
                    location_history,
                    current_host_header,
                )
        except (httpx.HTTPError, ValueError):
            if hop > 0 and last_response is not None:
                return last_response
            return None

    return last_response


def _is_plain_http_on_https_response(status_code: int, body: str) -> bool:
    """Detect common HTTP 400 error bodies returned when sending plain HTTP to a TLS port."""
    if status_code != 400:
        return False
    lower = body.lower()
    return (
        "plain http" in lower
        or "http request was sent to an https" in lower
        or "sent an http request to an https server" in lower
    )


async def probe_http_target(
    target: ServiceTarget,
    client: httpx.AsyncClient,
) -> WebAppFingerprint | None:
    """Probe a single HTTP/HTTPS candidate with GET / and at most 1 targeted version endpoint."""
    if not is_http_candidate(target):
        return None

    for scheme in _preferred_schemes(target):
        fetched = await _fetch_with_safe_redirects(client, scheme, target.host, target.port)
        if fetched is None:
            continue

        status_code, headers, cookies, body, locations, effective_host_header = fetched
        if _is_plain_http_on_https_response(status_code, body):
            continue

        fp, follow_up = detect_from_http_response(headers, cookies, body, locations)
        if fp is None:
            return None

        if not fp.version and follow_up:
            ep_fetched = await _fetch_with_safe_redirects(
                client,
                scheme,
                target.host,
                target.port,
                path=follow_up,
                host_header=effective_host_header,
            )
            if ep_fetched is not None:
                ep_status, _, _, ep_body, _, _ = ep_fetched
                if 200 <= ep_status < 300:
                    ep_ver = parse_version_endpoint_response(fp.product, follow_up, ep_body)
                    if ep_ver:
                        fp.version = ep_ver
                        fp.evidence = f"{fp.evidence} + {follow_up}" if fp.evidence else follow_up
        return fp

    return None


async def fingerprint_http_targets(
    targets: list[ServiceTarget],
    *,
    timeout: float = DEFAULT_HTTP_PROBE_TIMEOUT,
    concurrency: int = MAX_HTTP_PROBE_CONCURRENCY,
    http_client: httpx.AsyncClient | None = None,
) -> list[ServiceTarget]:
    """Concurrently probe unique HTTP candidate ports and return enriched ServiceTarget list."""
    if not targets:
        return []

    existing_products_by_port: dict[tuple[str, int, str], set[str]] = {}
    representatives: dict[tuple[str, int, str], ServiceTarget] = {}

    for t in targets:
        key = (t.host, t.port, t.protocol)
        bucket = existing_products_by_port.setdefault(key, set())
        if t.raw_product:
            bucket.add(t.raw_product.strip().lower())
        if key not in representatives and is_http_candidate(t):
            representatives[key] = t

    if not representatives:
        return list(targets)

    owns_client = http_client is None
    client = http_client or httpx.AsyncClient(
        verify=False,
        timeout=httpx.Timeout(timeout, connect=min(timeout, DEFAULT_HTTP_PROBE_CONNECT_TIMEOUT)),
        headers={"User-Agent": "cve-search/0.1"},
    )

    sem = asyncio.Semaphore(max(1, concurrency))

    async def _probe_key(
        key: tuple[str, int, str],
        rep: ServiceTarget,
    ) -> tuple[tuple[str, int, str], WebAppFingerprint | None]:
        async with sem:
            fp = await probe_http_target(rep, client)
            return key, fp

    try:
        probe_results = await asyncio.gather(
            *(_probe_key(key, rep) for key, rep in representatives.items()),
            return_exceptions=True,
        )
    finally:
        if owns_client and not client.is_closed:
            await client.aclose()

    fp_by_key: dict[tuple[str, int, str], WebAppFingerprint] = {}
    for res in probe_results:
        if isinstance(res, BaseException):
            continue
        key, fp = res
        if fp is not None:
            fp_by_key[key] = fp

    result: list[ServiceTarget] = []
    probed_applied: set[tuple[str, int, str]] = set()

    for t in targets:
        key = (t.host, t.port, t.protocol)
        fp = fp_by_key.get(key)
        if fp is None or key in probed_applied:
            result.append(t)
            continue

        bucket = existing_products_by_port[key]
        fp_prod_lower = fp.product.lower()
        t_prod_lower = (t.raw_product or "").strip().lower()

        if fp_prod_lower in bucket and fp_prod_lower != t_prod_lower:
            result.append(t)
            continue

        applied = _apply_fingerprint(t, fp)
        result.extend(applied)
        bucket.add(fp_prod_lower)
        probed_applied.add(key)

    return result
