"""Configuration constants and environment-driven settings."""

from dataclasses import dataclass
import os
from pathlib import Path
from platformdirs import user_cache_dir

APP_NAME = "cve-search"
DEFAULT_CACHE_TTL_SECONDS = 24 * 60 * 60  # 24h
KEV_CACHE_TTL_SECONDS = 24 * 60 * 60      # 24h

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CIRCL_SEARCH_URL = "https://vulnerability.circl.lu/api/search/{vendor}/{product}"
CIRCL_CVE_URL = "https://vulnerability.circl.lu/api/cve/{cve_id}"
CIRCL_FALLBACK_CVE_URL = "https://cve.circl.lu/api/cve/{cve_id}"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
GITHUB_SEARCH_URL = "https://api.github.com/search/repositories"
VULNERS_SEARCH_URL = "https://vulners.com/api/v3/burp/software/"

DEFAULT_HTTP_TIMEOUT = 12.0
DEFAULT_NMAP_TIMEOUT = 300
DEFAULT_SEARCHSPLOIT_TIMEOUT = 15

# Default Nmap scan flags (override via CLI options or edit here)
DEFAULT_NMAP_PORTS = "-"
DEFAULT_NMAP_TIMING = 4
# 1500 pkt/s is safer over VPN links (e.g. HTB OpenVPN) with -p-;
# higher values like 5000 frequently drop packets and miss open ports.
# Override via --nmap-args "--min-rate ..." when scanning on a fast LAN.
DEFAULT_NMAP_MIN_RATE = 1500
DEFAULT_NMAP_PN = True
DEFAULT_NMAP_SCRIPTS = "http-title,http-auth,http-headers,ssh-auth-methods"


@dataclass(slots=True)
class AppConfig:
    """Application runtime configuration resolved from environment variables."""

    nvd_api_key: str | None
    github_token: str | None
    vulners_api_key: str | None
    cache_dir: Path
    cache_db_path: Path
    cache_ttl_seconds: int = DEFAULT_CACHE_TTL_SECONDS
    http_timeout: float = DEFAULT_HTTP_TIMEOUT
    nmap_timeout: int = DEFAULT_NMAP_TIMEOUT
    searchsploit_timeout: int = DEFAULT_SEARCHSPLOIT_TIMEOUT

    @classmethod
    def from_env(cls, cache_dir: Path | None = None) -> "AppConfig":
        """Build configuration from environment variables and platform cache directory."""
        resolved_cache = cache_dir or Path(user_cache_dir(APP_NAME))
        return cls(
            nvd_api_key=os.getenv("NVD_API_KEY") or None,
            github_token=os.getenv("CVE_SEARCH_GITHUB_TOKEN") or os.getenv("GITHUB_TOKEN") or None,
            vulners_api_key=os.getenv("VULNERS_API_KEY") or None,
            cache_dir=resolved_cache,
            cache_db_path=resolved_cache / "cache.db",
        )
