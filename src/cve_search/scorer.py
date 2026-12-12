"""CTF-oriented vulnerability scoring engine and DoS/high-value classification."""

import re

from cve_search.models import ScoredFinding, VersionMatchStatus, VulnCandidate

CTF_HIGH_VALUE_PATTERNS: list[tuple[str, re.Pattern[str], float]] = [
    (
        "RCE",
        re.compile(
            r"remote code execution|arbitrary code execution|\brce\b|command execution|os command injection|code injection",
            re.IGNORECASE,
        ),
        30.0,
    ),
    (
        "Pre-Auth",
        re.compile(
            r"unauthenticated|without authentication|pre-auth|prior to authentication",
            re.IGNORECASE,
        ),
        15.0,
    ),
    (
        "Auth Bypass",
        re.compile(
            r"authentication bypass|auth bypass|bypass authentication|improper authentication|default credential",
            re.IGNORECASE,
        ),
        24.0,
    ),
    (
        "PrivEsc",
        re.compile(
            r"privilege escalation|local privilege|\bgain(?:\s+\w+){0,4}?\s+root\b|elevate privileges",
            re.IGNORECASE,
        ),
        20.0,
    ),
    (
        "SQLi",
        re.compile(r"sql injection|\bsqli\b", re.IGNORECASE),
        18.0,
    ),
    (
        "File Read/LFI",
        re.compile(
            r"arbitrary file read|arbitrary file write|path traversal|directory traversal|\blfi\b|\brfi\b|local file inclusion",
            re.IGNORECASE,
        ),
        18.0,
    ),
    (
        "Deserialization",
        re.compile(
            r"deserialization|unsafe deserialization|pickle|java serialized",
            re.IGNORECASE,
        ),
        18.0,
    ),
    (
        "SSRF/XXE/SSTI",
        re.compile(
            r"\bssrf\b|server-side request forgery|\bxxe\b|xml external entity|\bssti\b|template injection",
            re.IGNORECASE,
        ),
        16.0,
    ),
]

DOS_ONLY_PATTERN = re.compile(
    r"denial of service|\bdos\b|resource exhaustion|infinite loop|memory leak|"
    r"out-of-memory|\boom\b|crash(?:es)? the|null pointer dereference|rapid reset|"
    r"http/2.*reset|cpu consumption|amplification",
    re.IGNORECASE,
)

_DOS_EXCLUSION_PATTERN = re.compile(
    r"code execution|arbitrary code|privilege|bypass|disclosure of sensitive|read arbitrary",
    re.IGNORECASE,
)

_BOILERPLATE_PREFIX_RE = re.compile(
    r"^(?:a vulnerability (?:was )?(?:found|discovered) in [^.]+\.\s*|"
    r"an issue was discovered in [^.]+\.\s*)",
    re.IGNORECASE,
)

_CTF_CATEGORY_CAP = 55.0

_METASPLOIT_URL_RE = re.compile(
    r"^(?:https?://)?(?:(?:www\.)?rapid7\.com/db/modules|"
    r"(?:www\.)?(?:github\.com|raw\.githubusercontent\.com)/rapid7/metasploit-framework/(?:.*/)?modules/)",
    re.IGNORECASE,
)


def _build_short_reason(candidate: VulnCandidate, max_len: int = 90) -> str:
    """Create a concise one-line summary (<= 90 chars) from title or description."""
    raw = (candidate.title or candidate.description or "").strip()
    if not raw and candidate.exploits:
        raw = candidate.exploits[0].title.strip()
    if not raw:
        return candidate.vuln_id

    cleaned = _BOILERPLATE_PREFIX_RE.sub("", raw).strip() or raw
    cleaned = re.sub(r"\s+", " ", cleaned)
    first_sentence = re.split(r"(?<=[.!?])\s+", cleaned, maxsplit=1)[0]
    chosen = first_sentence if len(first_sentence) >= 20 else cleaned

    if len(chosen) <= max_len:
        return chosen
    return chosen[: max_len - 3].rstrip() + "..."


def _has_metasploit(candidate: VulnCandidate) -> bool:
    if candidate.raw_metadata.get("has_metasploit"):
        return True
    for exp in candidate.exploits:
        if exp.source == "metasploit" or "(metasploit)" in exp.title.lower():
            return True
    for ref in candidate.references:
        if _METASPLOIT_URL_RE.search(ref.strip()):
            return True
    return False


def score_candidate(
    candidate: VulnCandidate,
    has_target_version: bool = True,
    distro_backport: str = "",
) -> ScoredFinding:
    """Compute CTF usefulness score, category tags, and score breakdown for a candidate."""
    exploit_titles = " ".join(e.title for e in candidate.exploits)
    analysis_text = f"{candidate.title} {candidate.description} {exploit_titles}".strip()

    score = 0.0
    breakdown: list[str] = []
    tags: list[str] = []

    # 1. Version match
    if candidate.version_match == VersionMatchStatus.EXACT:
        score += 35.0
        breakdown.append("+35.0 exact version")
    elif candidate.version_match == VersionMatchStatus.IN_RANGE:
        score += 28.0
        breakdown.append("+28.0 version in range")
    elif candidate.version_match == VersionMatchStatus.MINOR_ONLY:
        score += 12.0
        breakdown.append("+12.0 minor version match")
    elif candidate.version_match == VersionMatchStatus.UNVERIFIED:
        if has_target_version:
            score -= 15.0
            breakdown.append("-15.0 unverified version")
    elif candidate.version_match == VersionMatchStatus.MISMATCH:
        score -= 100.0
        breakdown.append("-100.0 version mismatch")

    # 2. Public exploits, Metasploit, GitHub PoC, and CISA KEV
    edb_exploits = [e for e in candidate.exploits if e.source == "exploit-db"]
    non_dos_edb = [e for e in edb_exploits if e.exploit_type != "dos"]
    dos_edb = [e for e in edb_exploits if e.exploit_type == "dos"]

    has_counted_exploit = False
    if non_dos_edb:
        score += 28.0
        breakdown.append("+28.0 Exploit-DB")
        if any(e.verified for e in non_dos_edb):
            score += 5.0
            breakdown.append("+5.0 verified Exploit-DB")
        tags.append("Exploit-DB")
        has_counted_exploit = True
    elif dos_edb:
        score += 4.0
        breakdown.append("+4.0 Exploit-DB (dos)")
        tags.append("Exploit-DB")
        has_counted_exploit = True

    if _has_metasploit(candidate):
        score += 25.0
        breakdown.append("+25.0 Metasploit")
        tags.append("Metasploit")
        has_counted_exploit = True

    if candidate.poc_repos:
        max_stars = max(repo.stars for repo in candidate.poc_repos)
        if max_stars >= 50:
            score += 22.0
            breakdown.append(f"+22.0 GitHub PoC (★{max_stars})")
        elif max_stars >= 5:
            score += 16.0
            breakdown.append(f"+16.0 GitHub PoC (★{max_stars})")
        else:
            score += 10.0
            breakdown.append(f"+10.0 GitHub PoC (★{max_stars})")
        tags.append(f"GitHub ★{max_stars}")
        has_counted_exploit = True

    if candidate.in_cisa_kev:
        score += 20.0
        breakdown.append("+20.0 CISA KEV")
        tags.append("KEV")
        has_counted_exploit = True

    if not has_counted_exploit and candidate.raw_metadata.get("has_exploit_ref"):
        score += 8.0
        breakdown.append("+8.0 Exploit reference")
        tags.append("Exploit Ref")

    # 3. CTF high-value categories (capped at +55.0)
    matched_ctf_tags: list[str] = []
    ctf_sum = 0.0
    for tag, pattern, bonus in CTF_HIGH_VALUE_PATTERNS:
        if pattern.search(analysis_text):
            matched_ctf_tags.append(tag)
            ctf_sum += bonus

    if matched_ctf_tags:
        capped_ctf = min(_CTF_CATEGORY_CAP, ctf_sum)
        score += capped_ctf
        breakdown.append(f"+{capped_ctf:.1f} CTF ({', '.join(matched_ctf_tags)})")
        tags.extend(matched_ctf_tags)

    # 4. CVSS contribution
    if candidate.cvss_score is not None and candidate.cvss_score > 0:
        cvss_pts = min(25.0, candidate.cvss_score * 2.5)
        score += cvss_pts
        breakdown.append(f"+{cvss_pts:.1f} CVSS {candidate.cvss_score:.1f}")

    # 5. DoS-only detection and penalty
    has_high_value_or_exclusion = bool(matched_ctf_tags) or bool(
        _DOS_EXCLUSION_PATTERN.search(analysis_text)
    )
    matches_dos_text = bool(DOS_ONLY_PATTERN.search(analysis_text))
    only_dos_exploits = bool(candidate.exploits) and all(
        e.exploit_type == "dos" for e in candidate.exploits
    )
    is_dos_only = (matches_dos_text or only_dos_exploits) and not has_high_value_or_exclusion

    if is_dos_only:
        score -= 45.0
        breakdown.append("-45.0 DoS-only penalty")
        tags.append("DoS ONLY")

    if distro_backport:
        breakdown.append(f"uwaga: backport ({distro_backport})")

    return ScoredFinding(
        candidate=candidate,
        score=round(score, 2),
        tags=list(dict.fromkeys(tags)),
        score_breakdown=breakdown,
        short_reason=_build_short_reason(candidate),
        is_dos_only=is_dos_only,
    )
