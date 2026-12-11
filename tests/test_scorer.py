"""Tests for CTF scoring engine and DoS filtering behavior."""

from cve_search.models import ExploitRef, PoCRepo, VersionMatchStatus, VulnCandidate
from cve_search.scorer import score_candidate


def test_rce_exploit_beats_dos_on_nginx_1_24_0() -> None:
    rapid_reset = VulnCandidate(
        vuln_id="CVE-2023-44487",
        title="HTTP/2 Rapid Reset Denial of Service",
        description="The HTTP/2 protocol allows a denial of service (server resource consumption) via rapid reset.",
        cvss_score=7.5,
        cvss_severity="HIGH",
        version_match=VersionMatchStatus.IN_RANGE,
        in_cisa_kev=True,
    )
    rce_cand = VulnCandidate(
        vuln_id="CVE-2024-99999",
        title="nginx 1.24.0 - Unauthenticated Remote Code Execution",
        description="Unauthenticated remote code execution vulnerability in nginx module.",
        cvss_score=9.8,
        cvss_severity="CRITICAL",
        version_match=VersionMatchStatus.EXACT,
        exploits=[
            ExploitRef(
                source="exploit-db",
                exploit_id="55555",
                title="nginx 1.24.0 - RCE",
                exploit_type="remote",
                verified=True,
            )
        ],
        poc_repos=[PoCRepo(full_name="user/cve-2024-99999", url="https://github.com/user/cve-2024-99999", stars=120)],
    )

    dos_scored = score_candidate(rapid_reset)
    rce_scored = score_candidate(rce_cand)

    assert dos_scored.is_dos_only is True
    assert "DoS ONLY" in dos_scored.tags
    assert rce_scored.is_dos_only is False
    assert "RCE" in rce_scored.tags
    assert "Exploit-DB" in rce_scored.tags
    assert rce_scored.score > dos_scored.score + 50.0


def test_dos_with_code_execution_is_not_marked_dos_only() -> None:
    cand = VulnCandidate(
        vuln_id="CVE-2024-1111",
        description="Buffer overflow leading to denial of service or arbitrary code execution.",
        cvss_score=8.8,
        version_match=VersionMatchStatus.IN_RANGE,
    )
    scored = score_candidate(cand)
    assert scored.is_dos_only is False
    assert "RCE" in scored.tags


def test_english_word_do_does_not_trigger_dos_only() -> None:
    cand = VulnCandidate(
        vuln_id="CVE-2024-2222",
        title="Configuration parser flaw",
        description="Applications that do not validate configuration headers may expose internal tokens.",
        cvss_score=6.5,
        version_match=VersionMatchStatus.IN_RANGE,
    )
    scored = score_candidate(cand)
    assert scored.is_dos_only is False
    assert "DoS ONLY" not in scored.tags
