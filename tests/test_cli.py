"""Tests for Typer CLI commands, smart dispatch, stdin parsing, and JSON output."""

from io import StringIO
import json
from pathlib import Path
import sys
from unittest.mock import AsyncMock, patch

from rich.console import Console
from typer.testing import CliRunner

from cve_search.cli import app, main
from cve_search.models import PoCRepo, PortReport, ScoredFinding, ScriptOutput, ServiceTarget, VersionMatchStatus, VulnCandidate
from cve_search.renderer import render_json, render_text

runner = CliRunner()


def _fake_report(vuln_id: str = "CVE-2024-6387", product: str = "OpenSSH", version: str = "8.2p1") -> PortReport:
    target = ServiceTarget(
        host="10.10.10.10",
        port=22,
        protocol="tcp",
        state="open",
        service_name="ssh",
        raw_product=product,
        raw_version=version,
        canonical_vendor="openbsd",
        canonical_product="openssh",
        clean_version=version,
    )
    cand = VulnCandidate(
        vuln_id=vuln_id,
        title="regreSSHion",
        description="Unauthenticated RCE via signal handler race condition.",
        cvss_score=8.1,
        cvss_severity="HIGH",
        sources={"nvd"},
        version_match=VersionMatchStatus.EXACT,
    )
    finding = ScoredFinding(
        candidate=cand,
        score=90.0,
        tags=["RCE"],
        score_breakdown=["+35.0 exact version"],
        short_reason="Unauthenticated RCE via signal handler race condition.",
    )
    return PortReport(target=target, findings=[finding], total_candidates_evaluated=1)


def test_cli_parse_file_and_stdin(tmp_path: Path, sample_nmap_xml: str) -> None:
    xml_file = tmp_path / "scan.xml"
    xml_file.write_text(sample_nmap_xml, encoding="utf-8")

    with patch(
        "cve_search.cli.CveAggregator.analyze_targets",
        new=AsyncMock(return_value=[_fake_report()]),
    ):
        res_file = runner.invoke(app, ["parse", str(xml_file), "--offline"])
        assert res_file.exit_code == 0
        assert "CVE-2024-6387" in res_file.stdout

        res_stdin = runner.invoke(app, ["parse", "-", "--offline", "--json"], input=sample_nmap_xml)
        assert res_stdin.exit_code == 0
        parsed = json.loads(res_stdin.stdout)
        assert isinstance(parsed, list)
        assert parsed[0]["findings"][0]["vuln_id"] == "CVE-2024-6387"


def test_cli_lookup_product_version_json() -> None:
    fake = _fake_report(vuln_id="CVE-2023-44487", product="nginx", version="1.24.0")
    with patch(
        "cve_search.cli.CveAggregator.analyze_target",
        new=AsyncMock(return_value=fake),
    ):
        res = runner.invoke(
            app,
            ["lookup", "--product", "nginx", "--version", "1.24.0", "--offline", "--json"],
        )
    assert res.exit_code == 0
    data = json.loads(res.stdout)
    assert data[0]["findings"][0]["vuln_id"] == "CVE-2023-44487"


def test_cli_lookup_single_cve_id() -> None:
    fake = _fake_report(vuln_id="CVE-2024-6387")
    with patch(
        "cve_search.cli.CveAggregator.lookup_cve_id",
        new=AsyncMock(return_value=fake),
    ) as lookup_mock:
        res = runner.invoke(app, ["lookup", "CVE-2024-6387", "--offline"])
    assert res.exit_code == 0
    lookup_mock.assert_awaited_once()
    assert "CVE-2024-6387" in res.stdout


def test_cli_cache_stats_and_clear(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    res_stats = runner.invoke(app, ["cache", "stats"])
    assert res_stats.exit_code == 0
    assert "Wpisy:" in res_stats.stdout

    res_clear = runner.invoke(app, ["cache", "clear"])
    assert res_clear.exit_code == 0
    assert "Usunięto" in res_clear.stdout


def test_cli_smart_dispatch_xml_and_dash(tmp_path: Path, monkeypatch) -> None:
    xml_file = tmp_path / "target.xml"
    xml_file.write_text("<nmaprun/>", encoding="utf-8")

    captured_argv: list[list[str]] = []

    def _fake_app() -> None:
        captured_argv.append(list(sys.argv))

    monkeypatch.setattr("cve_search.cli.app", _fake_app)

    monkeypatch.setattr(sys, "argv", ["cve-search", str(xml_file), "--offline"])
    main()
    assert captured_argv[-1][:3] == ["cve-search", "parse", str(xml_file)]

    monkeypatch.setattr(sys, "argv", ["cve-search", "-", "--json"])
    main()
    assert captured_argv[-1][:3] == ["cve-search", "parse", "-"]


def test_renderer_escapes_rich_markup_in_external_data() -> None:
    target = ServiceTarget(
        host="host[/bold]",
        port=80,
        protocol="tcp",
        state="open",
        service_name="http",
        raw_product="nginx[/red]",
        raw_version="1.24.0",
        clean_version="1.24.0",
    )
    cand = VulnCandidate(
        vuln_id="CVE-2024-9999",
        title="Title [/bold] [invalid_tag]",
        description="Desc with [/bold] and [cyan]broken markup",
        cvss_score=7.5,
        cvss_severity="HIGH",
        version_match=VersionMatchStatus.EXACT,
        version_match_detail="Detail [/cyan]",
        poc_repos=[
            PoCRepo(
                full_name="user/poc[/bold]",
                url="https://github.com/user/poc",
                stars=5,
                description="PoC [/magenta]",
            )
        ],
        references=["https://example.com/[/bold]"],
    )
    finding = ScoredFinding(
        candidate=cand,
        score=50.0,
        tags=["RCE", "tag[/bold]"],
        score_breakdown=["+35.0 exact [/bold]"],
        short_reason="Reason [/bold] [broken]",
    )
    rep_with_finding = PortReport(
        target=target,
        findings=[finding],
        warnings=["Warning [/yellow]"],
    )
    rep_empty = PortReport(
        target=target,
        findings=[],
        filtered_out_reason="Filtered [/dim]",
    )

    out_buf = StringIO()
    err_buf = StringIO()
    out_con = Console(file=out_buf, force_terminal=False, width=120)
    err_con = Console(file=err_buf, force_terminal=False, width=120)

    render_text([rep_with_finding, rep_empty], out_con, verbose=False, err_console=err_con)
    render_text([rep_with_finding, rep_empty], out_con, verbose=True, err_console=err_con)

    assert "CVE-2024-9999" in out_buf.getvalue()
    assert "Warning [/yellow]" in err_buf.getvalue()


def test_renderer_separates_ports_with_dashed_line() -> None:
    rep1 = _fake_report(vuln_id="CVE-2026-123158", product="OpenSSH", version="10.6")
    rep2 = _fake_report(vuln_id="CVE-2019-11043", product="nginx", version="1.24.0")
    rep2.target.port = 80
    rep2.target.service_name = "http"

    single_buf = StringIO()
    render_text([rep1], Console(file=single_buf, force_terminal=False, width=100))
    assert "┄" not in single_buf.getvalue()

    multi_buf = StringIO()
    render_text([rep1, rep2], Console(file=multi_buf, force_terminal=False, width=100))
    assert "┄┄┄" in multi_buf.getvalue()


def test_renderer_marks_unverified_version_and_renders_scripts() -> None:
    rep_exact = _fake_report(vuln_id="CVE-2026-123158", product="OpenSSH", version="10.6")
    rep_unver = _fake_report(vuln_id="CVE-2019-11043", product="nginx", version="1.24.0")
    rep_unver.target.port = 80
    rep_unver.target.service_name = "http"
    rep_unver.target.script_outputs = [
        ScriptOutput(script_id="http-auth", output='HTTP/1.1 401 Unauthorized\nBasic realm="Zentara"'),
    ]
    rep_unver.findings[0].candidate.version_match = VersionMatchStatus.UNVERIFIED

    buf = StringIO()
    render_text([rep_exact, rep_unver], Console(file=buf, force_terminal=False, width=140))
    rendered = buf.getvalue()
    assert "[?ver]" in rendered
    assert "Podpowiedzi NSE" in rendered
    assert 'Basic realm="Zentara"' in rendered

    parsed_json = json.loads(render_json([rep_exact, rep_unver]))
    assert parsed_json[1]["scripts"][0]["id"] == "http-auth"
    assert "Zentara" in parsed_json[1]["scripts"][0]["output"]


def test_app_config_prefers_cve_search_github_token(monkeypatch) -> None:
    from cve_search.config import AppConfig

    monkeypatch.setenv("GITHUB_TOKEN", "gh_fallback")
    monkeypatch.setenv("CVE_SEARCH_GITHUB_TOKEN", "cve_dedicated")
    assert AppConfig.from_env().github_token == "cve_dedicated"

    monkeypatch.delenv("CVE_SEARCH_GITHUB_TOKEN")
    assert AppConfig.from_env().github_token == "gh_fallback"
