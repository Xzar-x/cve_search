"""Tests for Typer CLI commands, smart dispatch, stdin parsing, and JSON output."""

from io import StringIO
import json
from pathlib import Path
import sys
from unittest.mock import AsyncMock, patch

from rich.console import Console
from typer.testing import CliRunner

from cve_search.cli import _build_scan_options, _run_with_aggregator, app, main
from cve_search.models import (
    OutputFormat,
    PoCRepo,
    PortReport,
    ScoredFinding,
    ScriptOutput,
    ServiceTarget,
    VersionMatchStatus,
    VulnCandidate,
)
from cve_search.renderer import _format_signals, _strip_ansi, render_json, render_text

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


def _attach_distro_backport(target: ServiceTarget, distro: str) -> ServiceTarget:
    """Attach distro_backport safely both before and after ServiceTarget adds the slot."""
    if hasattr(target, "distro_backport"):
        target.distro_backport = distro  # type: ignore[attr-defined]
        return target

    class _TargetWithBackport(ServiceTarget):
        pass

    wrapped = _TargetWithBackport(
        host=target.host,
        port=target.port,
        protocol=target.protocol,
        state=target.state,
        service_name=target.service_name,
        raw_product=target.raw_product,
        raw_version=target.raw_version,
        extrainfo=target.extrainfo,
        ostype=target.ostype,
        raw_cpes=list(target.raw_cpes),
        script_outputs=list(target.script_outputs),
        canonical_vendor=target.canonical_vendor,
        canonical_product=target.canonical_product,
        vendor_aliases=list(target.vendor_aliases),
        clean_version=target.clean_version,
        cpe_candidates=list(target.cpe_candidates),
    )
    wrapped.distro_backport = distro  # type: ignore[attr-defined]
    return wrapped


def test_renderer_preserves_exact_fallback_and_lowercase_tags() -> None:
    rep = _fake_report()
    rep.findings[0].tags = []
    rep.findings[0].candidate.version_match = VersionMatchStatus.EXACT

    assert "[exact]" in _format_signals(rep.findings[0])

    compact_buf = StringIO()
    render_text([rep], Console(file=compact_buf, force_terminal=False, width=140), verbose=False)
    assert "[exact]" in compact_buf.getvalue()

    # Lowercase markup-like tag names must never be eaten by Rich.
    rep.findings[0].tags = ["in_range", "bold", "red"]
    tag_compact_buf = StringIO()
    tag_verbose_buf = StringIO()
    render_text([rep], Console(file=tag_compact_buf, force_terminal=False, width=140), verbose=False)
    render_text([rep], Console(file=tag_verbose_buf, force_terminal=False, width=140), verbose=True)
    for rendered in (tag_compact_buf.getvalue(), tag_verbose_buf.getvalue()):
        assert "[in_range]" in rendered
        assert "[bold]" in rendered
        assert "[red]" in rendered


def test_renderer_strips_ansi_escape_sequences() -> None:
    assert _strip_ansi("\x1b[31mRED\x1b[0m\x1b]0;EvilTitle\x07\x07ok\n\tend") == "REDok\n\tend"

    rep = _fake_report(product="\x1b[31mRED_BANNER\x1b[0m", version="1.0")
    rep.findings[0].candidate.description = "Desc \x1b[31mRED_DESC\x1b[0m \x1b]8;;http://evil\x07link\x1b]8;;\x07"
    rep.findings[0].short_reason = "Short \x1b[32mRED_SHORT\x1b[0m"
    rep.target.script_outputs = [
        ScriptOutput(script_id="http-title", output="\x1b[31mRED_SCRIPT\x1b[0m\nLine2")
    ]
    rep.warnings = ["Warn \x1b[33mRED_WARN\x1b[0m"]

    out_buf = StringIO()
    err_buf = StringIO()
    out_con = Console(file=out_buf, force_terminal=False, width=140)
    err_con = Console(file=err_buf, force_terminal=False, width=140)

    render_text([rep], out_con, verbose=False, err_console=err_con)
    render_text([rep], out_con, verbose=True, err_console=err_con)

    stdout_text = out_buf.getvalue()
    stderr_text = err_buf.getvalue()
    assert "\x1b" not in stdout_text
    assert "\x1b" not in stderr_text
    assert "RED_BANNER" in stdout_text
    assert "RED_DESC" in stdout_text
    assert "RED_SHORT" in stdout_text
    assert "RED_SCRIPT" in stdout_text
    assert "RED_WARN" in stderr_text


def test_renderer_verbose_shows_github_poc_safety_warning() -> None:
    rep_with_poc = _fake_report()
    rep_with_poc.findings[0].candidate.poc_repos = [
        PoCRepo(
            full_name="attacker/cve-poc",
            url="https://github.com/attacker/cve-poc",
            stars=42,
            description="Sample PoC",
        )
    ]

    buf_with_poc = StringIO()
    render_text([rep_with_poc], Console(file=buf_with_poc, force_terminal=False, width=140), verbose=True)
    assert "przejrzyj kod" in buf_with_poc.getvalue().lower()

    rep_without_poc = _fake_report()
    buf_without_poc = StringIO()
    render_text([rep_without_poc], Console(file=buf_without_poc, force_terminal=False, width=140), verbose=True)
    assert "przejrzyj kod" not in buf_without_poc.getvalue().lower()


def test_renderer_shows_distro_backport_indicator_in_compact_and_verbose() -> None:
    rep = _fake_report()
    rep.target = _attach_distro_backport(rep.target, "Ubuntu")

    compact_buf = StringIO()
    render_text([rep], Console(file=compact_buf, force_terminal=False, width=140), verbose=False)
    assert "[backport?]" in compact_buf.getvalue()

    verbose_buf = StringIO()
    render_text([rep], Console(file=verbose_buf, force_terminal=False, width=140), verbose=True)
    verbose_out = verbose_buf.getvalue()
    assert "Ubuntu" in verbose_out
    assert "backport" in verbose_out.lower()

    parsed_json = json.loads(render_json([rep]))
    assert parsed_json[0]["distro_backport"] == "Ubuntu"


def test_build_scan_options_helper() -> None:
    default_opts = _build_scan_options()
    assert default_opts.top_n == 1
    assert default_opts.min_cvss is None
    assert default_opts.only_exploits is False
    assert default_opts.include_dos is False
    assert default_opts.offline is False
    assert default_opts.no_cache is False
    assert default_opts.verbose is False
    assert default_opts.output_format == OutputFormat.TEXT
    assert default_opts.github_top == 3

    custom_opts = _build_scan_options(
        top_n=5,
        min_cvss=7.5,
        only_exploits=True,
        include_dos=True,
        offline=True,
        no_cache=True,
        verbose=True,
        json_output=True,
        github_top=10,
    )
    assert custom_opts.top_n == 5
    assert custom_opts.min_cvss == 7.5
    assert custom_opts.only_exploits is True
    assert custom_opts.include_dos is True
    assert custom_opts.offline is True
    assert custom_opts.no_cache is True
    assert custom_opts.verbose is True
    assert custom_opts.output_format == OutputFormat.JSON
    assert custom_opts.github_top == 10


def test_run_with_aggregator_calls_aclose_when_present() -> None:
    class _ClosableAgg:
        def __init__(self) -> None:
            self.closed = False

        async def work(self) -> str:
            return "ok"

        async def fail(self) -> str:
            raise RuntimeError("boom")

        async def aclose(self) -> None:
            self.closed = True

    agg_ok = _ClosableAgg()
    assert _run_with_aggregator(agg_ok, lambda a: a.work()) == "ok"  # type: ignore[arg-type]
    assert agg_ok.closed is True

    agg_err = _ClosableAgg()
    try:
        _run_with_aggregator(agg_err, lambda a: a.fail())  # type: ignore[arg-type]
    except RuntimeError as exc:
        assert str(exc) == "boom"
    else:
        raise AssertionError("Expected RuntimeError")
    assert agg_err.closed is True

    class _LegacyAgg:
        async def work(self) -> str:
            return "legacy"

    assert _run_with_aggregator(_LegacyAgg(), lambda a: a.work()) == "legacy"  # type: ignore[arg-type]


def test_renderer_shows_host_column_for_multihost_reports() -> None:
    rep1 = _fake_report(vuln_id="CVE-2024-1111", product="nginx", version="1.24.0")
    rep1.target.host = "10.10.10.1"
    rep1.target.port = 8080
    rep1.target.service_name = "http"
    rep1.target.script_outputs = [
        ScriptOutput(script_id="http-title", output="App One"),
    ]

    single_buf = StringIO()
    render_text([rep1], Console(file=single_buf, force_terminal=False, width=140))
    single_out = single_buf.getvalue()
    assert "Host" not in single_out

    rep2 = _fake_report(vuln_id="CVE-2024-2222", product="nginx", version="1.24.0")
    rep2.target.host = "10.10.10.2"
    rep2.target.port = 8080
    rep2.target.service_name = "http"
    rep2.target.script_outputs = [
        ScriptOutput(script_id="http-title", output="App Two"),
    ]

    multi_buf = StringIO()
    render_text([rep1, rep2], Console(file=multi_buf, force_terminal=False, width=140))
    multi_out = multi_buf.getvalue()
    assert "Host" in multi_out
    assert "10.10.10.1" in multi_out
    assert "10.10.10.2" in multi_out
    assert "10.10.10.1 8080/tcp" in multi_out
    assert "10.10.10.2 8080/tcp" in multi_out
