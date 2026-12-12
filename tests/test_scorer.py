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


def test_metasploit_url_matching_is_strict() -> None:
    # Arbitrary blog URL mentioning "metasploit" or non-module PR URL must NOT trigger Metasploit bonus
    false_pos = VulnCandidate(
        vuln_id="CVE-2024-3001",
        description="Information disclosure bug.",
        cvss_score=5.0,
        version_match=VersionMatchStatus.IN_RANGE,
        references=[
            "https://blog.example.com/2024/metasploit-writeup",
            "https://github.com/rapid7/metasploit-framework/pull/19000",
            "https://evil.example/rapid7.com/db/modules/exploit/fake",
        ],
    )
    scored_fp = score_candidate(false_pos)
    assert "Metasploit" not in scored_fp.tags
    assert not any("Metasploit" in b for b in scored_fp.score_breakdown)

    # Official Rapid7 DB module URL triggers Metasploit
    r7_cand = VulnCandidate(
        vuln_id="CVE-2024-3002",
        description="Remote bug.",
        cvss_score=7.5,
        version_match=VersionMatchStatus.IN_RANGE,
        references=["https://www.rapid7.com/db/modules/exploit/unix/ftp/vsftpd_234_backdoor/"],
    )
    assert "Metasploit" in score_candidate(r7_cand).tags

    # Official GitHub metasploit-framework /modules/ path triggers Metasploit
    gh_msf = VulnCandidate(
        vuln_id="CVE-2024-3003",
        description="Remote bug.",
        cvss_score=7.5,
        version_match=VersionMatchStatus.IN_RANGE,
        references=[
            "https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/multi/http/apache_normalize_path_rce.rb"
        ],
    )
    assert "Metasploit" in score_candidate(gh_msf).tags

    # Exploit-DB title containing "(Metasploit)" triggers Metasploit
    edb_msf = VulnCandidate(
        vuln_id="CVE-2011-2523",
        description="Backdoor command execution.",
        cvss_score=9.8,
        version_match=VersionMatchStatus.EXACT,
        exploits=[
            ExploitRef(
                source="exploit-db",
                exploit_id="17491",
                title="vsftpd 2.3.4 - Backdoor Command Execution (Metasploit)",
                exploit_type="remote",
            )
        ],
    )
    assert "Metasploit" in score_candidate(edb_msf).tags


def test_anonymous_ftp_does_not_get_pre_auth_bonus() -> None:
    anon_ftp = VulnCandidate(
        vuln_id="CVE-2024-4001",
        title="vsftpd anonymous FTP directory listing issue",
        description="An issue in anonymous FTP handling leaks file timestamps.",
        cvss_score=5.3,
        version_match=VersionMatchStatus.IN_RANGE,
    )
    scored_anon = score_candidate(anon_ftp)
    assert "Pre-Auth" not in scored_anon.tags

    unauth = VulnCandidate(
        vuln_id="CVE-2024-4002",
        title="Pre-auth command execution",
        description="Allows unauthenticated attackers to execute commands.",
        cvss_score=9.8,
        version_match=VersionMatchStatus.IN_RANGE,
    )
    assert "Pre-Auth" in score_candidate(unauth).tags


def test_privesc_gain_root_is_bounded_non_greedy() -> None:
    unrelated_paragraph = VulnCandidate(
        vuln_id="CVE-2024-5001",
        title="Log leak",
        description=(
            "An attacker can gain read access to diagnostic metrics over HTTP. "
            "After reviewing the entire configuration tree, the root directory path is logged."
        ),
        cvss_score=5.3,
        version_match=VersionMatchStatus.IN_RANGE,
    )
    assert "PrivEsc" not in score_candidate(unrelated_paragraph).tags

    real_privesc = VulnCandidate(
        vuln_id="CVE-2024-5002",
        title="Local privilege flaw",
        description="Allows local users to gain full root privileges via SUID binary.",
        cvss_score=7.8,
        version_match=VersionMatchStatus.IN_RANGE,
    )
    assert "PrivEsc" in score_candidate(real_privesc).tags


def test_score_candidate_adds_distro_backport_breakdown_note() -> None:
    cand = VulnCandidate(
        vuln_id="CVE-2024-6001",
        description="Memory corruption in daemon.",
        cvss_score=7.5,
        version_match=VersionMatchStatus.IN_RANGE,
    )
    scored_with_bp = score_candidate(cand, distro_backport="Ubuntu")
    assert "uwaga: backport (Ubuntu)" in scored_with_bp.score_breakdown
    assert "Backport?" not in scored_with_bp.tags

    scored_clean = score_candidate(cand)
    assert not any("backport" in item.lower() for item in scored_clean.score_breakdown)
