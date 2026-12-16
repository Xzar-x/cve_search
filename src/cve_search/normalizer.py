"""Normalization of product names, versions, CPEs, and manual lookup queries."""

import re

from cve_search.models import CpeComponents, ServiceTarget

# Mapping of lowercase product / "vendor:product" keys to ordered (vendor, product) CPE pairs.
PRODUCT_ALIASES: dict[str, list[tuple[str, str]]] = {
    "nginx": [("f5", "nginx"), ("igor_sysoev", "nginx"), ("nginx", "nginx")],
    "igor_sysoev:nginx": [("f5", "nginx"), ("igor_sysoev", "nginx"), ("nginx", "nginx")],
    "openssh": [("openbsd", "openssh")],
    "openbsd:openssh": [("openbsd", "openssh")],
    "apache httpd": [("apache", "http_server")],
    "apache http server": [("apache", "http_server")],
    "apache": [("apache", "http_server")],
    "httpd": [("apache", "http_server")],
    "apache:http_server": [("apache", "http_server")],
    "apache tomcat": [("apache", "tomcat")],
    "tomcat": [("apache", "tomcat")],
    "vsftpd": [("vsftpd_project", "vsftpd"), ("vsftpd", "vsftpd")],
    "proftpd": [("proftpd_project", "proftpd"), ("proftpd", "proftpd")],
    "pure-ftpd": [("pureftpd", "pure-ftpd")],
    "samba": [("samba", "samba")],
    "smbd": [("samba", "samba")],
    "mysql": [("oracle", "mysql"), ("mysql", "mysql")],
    "mariadb": [("mariadb", "mariadb")],
    "postgresql": [("postgresql", "postgresql")],
    "redis": [("redis", "redis"), ("redislabs", "redis")],
    "mongodb": [("mongodb", "mongodb")],
    "microsoft iis": [("microsoft", "internet_information_services"), ("microsoft", "iis")],
    "iis": [("microsoft", "internet_information_services"), ("microsoft", "iis")],
    "microsoft iis httpd": [("microsoft", "internet_information_services"), ("microsoft", "iis")],
    "php": [("php", "php")],
    "openssl": [("openssl", "openssl")],
    "dropbear": [("dropbear_ssh_project", "dropbear_ssh"), ("matt_johnston", "dropbear_ssh_server")],
    "dropbear sshd": [
        ("dropbear_ssh_project", "dropbear_ssh"),
        ("matt_johnston", "dropbear_ssh_server"),
    ],
    "exim": [("exim", "exim")],
    "postfix": [("postfix", "postfix")],
    "dovecot": [("dovecot", "dovecot")],
    "squid": [("squid-cache", "squid")],
    "grafana": [("grafana", "grafana")],
    "jenkins": [("jenkins", "jenkins")],
    "gitlab": [("gitlab", "gitlab")],
    "elasticsearch": [("elastic", "elasticsearch")],
    "wordpress": [("wordpress", "wordpress")],
    "drupal": [("drupal", "drupal")],
    "gitea": [("gitea", "gitea"), ("go-gitea", "gitea")],
    "go-gitea:gitea": [("gitea", "gitea"), ("go-gitea", "gitea")],
    "gogs": [("gogs", "gogs")],
    "joomla": [("joomla", "joomla\\!"), ("joomla", "joomla")],
    "joomla!": [("joomla", "joomla\\!"), ("joomla", "joomla")],
    "sonarqube": [("sonarsource", "sonarqube")],
    "harbor": [("linuxfoundation", "harbor"), ("goharbor", "harbor")],
    "keycloak": [("redhat", "keycloak"), ("keycloak", "keycloak")],
    "nextcloud": [("nextcloud", "nextcloud_server"), ("nextcloud", "nextcloud")],
    "metabase": [("metabase", "metabase")],
    "kibana": [("elastic", "kibana")],
    "ghost": [("ghost", "ghost")],
    "prometheus": [("prometheus", "prometheus")],
    "roundcube": [("roundcube", "webmail")],
    "phpmyadmin": [("phpmyadmin", "phpmyadmin")],
    "minio": [("minio", "minio")],
    "docker": [("docker", "docker")],
    "sudo": [("sudo_project", "sudo")],
}

_VERSION_CLEAN_RE = re.compile(
    r"^v?(\d+(?:\.\d+)*(?:(?:[-_.]?(?:rc|alpha|beta|dev|p)\d*|[-_.][ab]\d+)|[a-z])?)(?![a-zA-Z])",
    re.IGNORECASE,
)
# Nmap platform-qualified versions, e.g. OpenSSH "for_Windows_9.5".
_PLATFORM_VERSION_PREFIX_RE = re.compile(r"^for[_ ]windows[_ ]+", re.IGNORECASE)
_OPENSSH_PATCH_RE = re.compile(r"^(\d+(?:\.\d+)*)(p\d+)$", re.IGNORECASE)
_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_QUERY_SPLIT_RE = re.compile(r"^(.*?)(?:\s+|/)(v?\d+(?:\.\d+)*(?:.*)?)$")

_GENERIC_HTTP_RUNTIME_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^golang\s+net/http(?:\s+server)?$"),
    re.compile(r"^(?:python\s+)?(?:simplehttpserver|basehttpserver|http\.server)$"),
    re.compile(r"^werkzeug(?:\s+httpd)?$"),
    re.compile(r"^gunicorn$"),
    re.compile(r"^uvicorn$"),
    re.compile(r"^node\.js(?:\s+express\s+framework)?$"),
    re.compile(r"^express(?:\s+framework)?$"),
    re.compile(r"^tornado(?:\s+httpd)?$"),
    re.compile(r"^waitress$"),
    re.compile(r"^kestrel$"),
    re.compile(r"^(?:generic\s+)?http\s+server$"),
)


def is_generic_http_runtime(product: str) -> bool:
    """Return True if product matches a known generic HTTP transport/runtime name."""
    cleaned = (product or "").strip().lower()
    if not cleaned:
        return False
    return any(pattern.fullmatch(cleaned) for pattern in _GENERIC_HTTP_RUNTIME_PATTERNS)


def is_generic_unversioned_runtime(target: ServiceTarget) -> bool:
    """Return True for non-manual unversioned targets whose product is a generic HTTP runtime."""
    if target.state == "manual":
        return False
    if target.clean_version or clean_version_string(target.raw_version):
        return False
    product = target.raw_product or target.canonical_product.replace("_", " ")
    return is_generic_http_runtime(product)

_DISTRO_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Ubuntu", re.compile(r"ubuntu", re.IGNORECASE)),
    ("Debian", re.compile(r"debian|(?:^|[\s.+\-_])deb\d+", re.IGNORECASE)),
    ("AlmaLinux", re.compile(r"almalinux|\balma\d*\b", re.IGNORECASE)),
    ("Rocky", re.compile(r"\brocky\b|rockylinux", re.IGNORECASE)),
    ("CentOS", re.compile(r"\bcentos\b", re.IGNORECASE)),
    (
        "RHEL",
        re.compile(
            r"\brhel\b|red\s*hat|(?:^|[\s.+\-_])el(?:[6-9]|1[0-9])(?:[._\-\s]|$)",
            re.IGNORECASE,
        ),
    ),
    ("SUSE", re.compile(r"\b(?:open)?suse\b|\bsles\b", re.IGNORECASE)),
    ("Alpine", re.compile(r"\balpine\b", re.IGNORECASE)),
]


def detect_distro_backport(raw_version: str, extrainfo: str = "") -> str:
    """Detect Linux distribution packaging indicators that may backport security fixes."""
    combined = f"{raw_version} {extrainfo}".strip()
    if not combined:
        return ""
    for label, pattern in _DISTRO_PATTERNS:
        if pattern.search(combined):
            return label
    return ""


def is_cve_id(query: str) -> str | None:
    """Return canonical uppercase CVE ID if query matches CVE-YYYY-NNNN+, else None."""
    cleaned = query.strip()
    if _CVE_ID_RE.fullmatch(cleaned):
        return cleaned.upper()
    return None


def clean_version_string(raw: str) -> str:
    """Strip distribution suffixes and parenthetical metadata from a version string."""
    if not raw:
        return ""
    candidate = _PLATFORM_VERSION_PREFIX_RE.sub("", raw.strip())
    match = _VERSION_CLEAN_RE.match(candidate)
    if not match:
        return ""
    return match.group(1)


def parse_cpe(cpe_str: str) -> CpeComponents | None:
    """Parse a CPE 2.2 or CPE 2.3 string into CpeComponents."""
    if not cpe_str:
        return None
    text = cpe_str.strip()
    if text.startswith("cpe:2.3:"):
        parts = text.split(":")
        if len(parts) < 5:
            return None
        part = parts[2].lower() or "a"
        vendor = parts[3].lower() or "*"
        product = parts[4].lower() or "*"
        version = parts[5].lower() if len(parts) > 5 and parts[5] not in {"", "-"} else "*"
        update = parts[6].lower() if len(parts) > 6 and parts[6] not in {"", "-"} else "*"
        return CpeComponents(
            part=part,
            vendor=vendor,
            product=product,
            version=version,
            update=update,
            raw=text,
        )

    if text.startswith("cpe:/"):
        body = text[5:]
        parts = body.split(":")
        if len(parts) < 3:
            return None
        part = parts[0].lstrip("/").lower() or "a"
        vendor = parts[1].lower() or "*"
        product = parts[2].lower() or "*"
        version = parts[3].lower() if len(parts) > 3 and parts[3] not in {"", "-"} else "*"
        update = parts[4].lower() if len(parts) > 4 and parts[4] not in {"", "-"} else "*"
        return CpeComponents(
            part=part,
            vendor=vendor,
            product=product,
            version=version,
            update=update,
            raw=text,
        )

    return None


def _build_cpe_variants(
    vendor: str,
    product: str,
    clean_version: str,
    part: str = "a",
) -> list[CpeComponents]:
    """Generate CPE 2.3 variants for a vendor/product/version tuple."""
    if not clean_version:
        return [CpeComponents(part=part, vendor=vendor, product=product, version="*", update="*")]

    if product == "openssh":
        match = _OPENSSH_PATCH_RE.match(clean_version)
        if match:
            base_ver, patch_ver = match.group(1), match.group(2).lower()
            return [
                CpeComponents(
                    part=part,
                    vendor=vendor,
                    product=product,
                    version=base_ver,
                    update=patch_ver,
                ),
                CpeComponents(
                    part=part,
                    vendor=vendor,
                    product=product,
                    version=clean_version.lower(),
                    update="*",
                ),
            ]

    return [
        CpeComponents(
            part=part,
            vendor=vendor,
            product=product,
            version=clean_version.lower(),
            update="*",
        )
    ]


def normalize_service(target: ServiceTarget) -> ServiceTarget:
    """Populate clean_version, canonical vendor/product, aliases, and CPE 2.3 candidates."""
    parsed_cpes = [cpe for raw in target.raw_cpes if (cpe := parse_cpe(raw)) is not None]
    app_cpes = [cpe for cpe in parsed_cpes if cpe.part != "o"]
    active_cpes = app_cpes or (
        parsed_cpes if "linux" in target.raw_product.lower() or "kernel" in target.raw_product.lower() else []
    )

    clean_ver = clean_version_string(target.raw_version)
    if not clean_ver:
        for cpe in active_cpes:
            if cpe.version not in {"*", "-", ""}:
                combined = (
                    f"{cpe.version}{cpe.update}"
                    if cpe.update not in {"*", "-", ""}
                    else cpe.version
                )
                clean_ver = clean_version_string(combined)
                if clean_ver:
                    break
    target.clean_version = clean_ver

    detected_distro = detect_distro_backport(target.raw_version, target.extrainfo)
    if detected_distro:
        target.distro_backport = detected_distro

    aliases: list[tuple[str, str]] = []
    seen_aliases: set[tuple[str, str]] = set()

    def _add_alias(pair: tuple[str, str]) -> None:
        if pair not in seen_aliases and pair[0] != "*" and pair[1] != "*":
            seen_aliases.add(pair)
            aliases.append(pair)

    lookup_keys: list[str] = []
    for cpe in active_cpes:
        lookup_keys.append(f"{cpe.vendor}:{cpe.product}")
        lookup_keys.append(cpe.product)
    if target.raw_product:
        prod_lower = target.raw_product.strip().lower()
        lookup_keys.append(prod_lower)
        lookup_keys.append(prod_lower.replace(" ", "_"))

    for key in lookup_keys:
        if key in PRODUCT_ALIASES:
            for pair in PRODUCT_ALIASES[key]:
                _add_alias(pair)

    for cpe in active_cpes:
        _add_alias((cpe.vendor, cpe.product))

    if aliases:
        target.vendor_aliases = aliases
        target.canonical_vendor, target.canonical_product = aliases[0]
    elif target.raw_product:
        normalized_prod = re.sub(r"\s+", "_", target.raw_product.strip().lower())
        target.canonical_vendor = ""
        target.canonical_product = normalized_prod
        target.vendor_aliases = []
    else:
        target.canonical_vendor = ""
        target.canonical_product = ""
        target.vendor_aliases = []

    cpe_part = "a"
    if active_cpes and all(cpe.part == "o" for cpe in active_cpes):
        cpe_part = "o"

    cpe_candidates: list[CpeComponents] = []
    seen_cpe_str: set[str] = set()
    for vendor, product in target.vendor_aliases:
        for cpe_item in _build_cpe_variants(vendor, product, target.clean_version, part=cpe_part):
            cpe_str = cpe_item.to_cpe23()
            if cpe_str not in seen_cpe_str:
                seen_cpe_str.add(cpe_str)
                cpe_candidates.append(cpe_item)
    target.cpe_candidates = cpe_candidates
    return target


def parse_lookup_query(
    query: str | None = None,
    product: str | None = None,
    version: str | None = None,
) -> ServiceTarget:
    """Parse a manual lookup query or --product/--version pair into a normalized ServiceTarget."""
    raw_product = ""
    raw_version = ""

    if product:
        raw_product = product.strip()
        raw_version = (version or "").strip()
    elif query:
        text = query.strip()
        if version:
            raw_product = text
            raw_version = version.strip()
        else:
            match = _QUERY_SPLIT_RE.match(text)
            if match:
                raw_product = match.group(1).strip()
                raw_version = match.group(2).strip()
            else:
                raw_product = text
                raw_version = ""

    target = ServiceTarget(
        host="manual",
        port=0,
        protocol="unknown",
        state="manual",
        service_name="",
        raw_product=raw_product,
        raw_version=raw_version,
    )
    return normalize_service(target)
