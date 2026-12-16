"""Domain models, enums, and inter-module data contracts."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class VersionMatchStatus(str, Enum):
    """Confidence level of version matching against vulnerability ranges."""

    EXACT = "exact"
    IN_RANGE = "in_range"
    MINOR_ONLY = "minor_only"
    UNVERIFIED = "unverified"
    MISMATCH = "mismatch"


class OutputFormat(str, Enum):
    """Supported CLI output formats."""

    TEXT = "text"
    JSON = "json"


@dataclass(slots=True)
class CpeComponents:
    """Structured representation of CPE 2.2/2.3 components."""

    part: str
    vendor: str
    product: str
    version: str = "*"
    update: str = "*"
    raw: str = ""

    def to_cpe23(self) -> str:
        """Render components as a canonical CPE 2.3 string."""
        return (
            f"cpe:2.3:{self.part}:{self.vendor}:{self.product}:"
            f"{self.version}:{self.update}:*:*:*:*:*:*"
        )


@dataclass(slots=True)
class ScriptOutput:
    """Nmap NSE script output attached to an open port."""

    script_id: str
    output: str


@dataclass(slots=True)
class ServiceTarget:
    """Discovered network service or manually queried product/version."""

    host: str
    port: int
    protocol: str
    state: str
    service_name: str
    raw_product: str
    raw_version: str
    extrainfo: str = ""
    ostype: str = ""
    tunnel: str = ""
    raw_cpes: list[str] = field(default_factory=list)
    script_outputs: list[ScriptOutput] = field(default_factory=list)
    canonical_vendor: str = ""
    canonical_product: str = ""
    vendor_aliases: list[tuple[str, str]] = field(default_factory=list)
    clean_version: str = ""
    distro_backport: str = ""
    cpe_candidates: list[CpeComponents] = field(default_factory=list)

    @property
    def display_service(self) -> str:
        """Return a concise human-readable service name and version."""
        base = self.raw_product or self.canonical_product or self.service_name or "unknown"
        ver = self.clean_version or self.raw_version
        return f"{base} {ver}".strip()


@dataclass(slots=True)
class VersionRange:
    """Affected version constraints extracted from NVD, CVE 5.1, or exploits."""

    version_start_including: str | None = None
    version_start_excluding: str | None = None
    version_end_including: str | None = None
    version_end_excluding: str | None = None
    exact_versions: list[str] = field(default_factory=list)
    vendor: str | None = None
    product: str | None = None


@dataclass(slots=True)
class ExploitRef:
    """Reference to a public exploit or Metasploit module."""

    source: str
    exploit_id: str
    title: str
    url: str = ""
    local_path: str = ""
    exploit_type: str = ""
    platform: str = ""
    verified: bool = False


@dataclass(slots=True)
class PoCRepo:
    """GitHub Proof-of-Concept repository metadata."""

    full_name: str
    url: str
    stars: int
    description: str = ""


@dataclass(slots=True)
class VulnCandidate:
    """Deduplicated vulnerability candidate aggregated from multiple sources."""

    vuln_id: str
    title: str = ""
    description: str = ""
    cvss_score: float | None = None
    cvss_severity: str = ""
    published: str = ""
    sources: set[str] = field(default_factory=set)
    references: list[str] = field(default_factory=list)
    exploits: list[ExploitRef] = field(default_factory=list)
    poc_repos: list[PoCRepo] = field(default_factory=list)
    in_cisa_kev: bool = False
    kev_ransomware: bool = False
    version_ranges: list[VersionRange] = field(default_factory=list)
    matched_cpes: list[str] = field(default_factory=list)
    version_match: VersionMatchStatus = VersionMatchStatus.UNVERIFIED
    version_match_detail: str = ""
    cwe_ids: list[str] = field(default_factory=list)
    raw_metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class ScoredFinding:
    """Scored vulnerability finding ready for presentation."""

    candidate: VulnCandidate
    score: float
    tags: list[str]
    score_breakdown: list[str]
    short_reason: str
    is_dos_only: bool = False


@dataclass(slots=True)
class PortReport:
    """Final report for a single service/port target."""

    target: ServiceTarget
    findings: list[ScoredFinding]
    total_candidates_evaluated: int = 0
    filtered_out_reason: str = ""
    warnings: list[str] = field(default_factory=list)


@dataclass(slots=True)
class ScanOptions:
    """Runtime filtering and execution options."""

    top_n: int = 1
    min_cvss: float | None = None
    only_exploits: bool = False
    include_dos: bool = False
    offline: bool = False
    no_cache: bool = False
    verbose: int = 0
    output_format: OutputFormat = OutputFormat.TEXT
    github_top: int = 3
    searchsploit_cve_top: int = 8
    http_probe: bool = True
