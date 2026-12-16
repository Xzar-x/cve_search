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
    ExploitRef,
    OutputFormat,
    PoCRepo,
    PortReport,
    ScoredFinding,
    ScriptOutput,
    ServiceTarget,
    VersionMatchStatus,
    VulnCandidate,
)
from cve_search.renderer import _strip_ansi, render_json, render_text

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


def test_cli_verbose_summary_and_full_report(sample_nmap_xml: str) -> None:
    report = _fake_report("CVE-2099-0001", "Example Web", "1.2.3")
    finding = report.findings[0]
    finding.short_reason = "Short summary"
    finding.candidate.description = "Detailed description"
    finding.candidate.references = ["https://example.com/report"]
    report.target.script_outputs = [ScriptOutput("info", "Preview " * 40 + "\nLast line")]

    def parse(*flags: str) -> str:
        result = runner.invoke(app, ["parse", "-", "--offline", *flags], input=sample_nmap_xml)
        assert result.exit_code == 0, result.output
        return result.stdout

    with patch("cve_search.cli.CveAggregator.analyze_targets", new=AsyncMock(return_value=[report])):
        summary = parse("-v")
        assert parse("--verbose") == summary
        assert "Short summary" in summary
        assert "Detailed description" not in summary
        assert "Punktacja:" not in summary
        assert "https://" not in summary
        assert "[info] Preview" in summary
        assert "Last line" not in summary
        assert "-vv" in summary
        assert "#1" not in summary

        full = parse("-vv")
        assert parse("--verbose", "--verbose") == full
        assert "Detailed description" in full
        assert "Punktacja:" in full
        assert "https://example.com/report" in full
        assert "Last line" in full
        assert "#1" not in full
        assert json.loads(parse("-vv", "--json")) == json.loads(parse("--json"))


def test_verbose_numbers_only_multiple_findings_per_service() -> None:
    report = _fake_report("CVE-2099-0001")
    report.findings.extend(_fake_report("CVE-2099-0002").findings)
    single = _fake_report("CVE-2099-0003")
    single.target.port = 8022
    for level in (1, 2):
        buf = StringIO()
        render_text([report, single], Console(file=buf, force_terminal=False, width=80), verbose=level)
        text = buf.getvalue()
        assert "#1 CVE-2099-0001" in text
        assert "#2 CVE-2099-0002" in text
        assert "CVE-2099-0003" in text
        assert text.count("#1") == 1


def test_renderer_compact_and_verbose_show_best_exploit_and_poc_links() -> None:
    report = _fake_report("CVE-2019-11043", "nginx", "1.24.0")
    candidate = report.findings[0].candidate
    candidate.exploits = [
        ExploitRef(
            source="metasploit",
            exploit_id="msf-1",
            title="MSF module",
            url="https://example.com/msf",
            verified=False,
        ),
        ExploitRef(
            source="exploit-db",
            exploit_id="47553",
            title="PHP-FPM + Nginx RCE",
            url="https://www.exploit-db.com/exploits/47553",
            verified=True,
        ),
    ]
    candidate.poc_repos = [
        PoCRepo(
            full_name="user/low-stars",
            url="https://github.com/user/low-stars",
            stars=12,
        ),
        PoCRepo(
            full_name="neex/phuip-fpizdam",
            url="https://github.com/neex/phuip-fpizdam",
            stars=1837,
        ),
    ]

    for level in (0, 1):
        buf = StringIO()
        render_text([report], Console(file=buf, force_terminal=False, width=100), verbose=level)
        out = buf.getvalue()
        assert "https://www.exploit-db.com/exploits/47553 (searchsploit -m 47553)" in out
        assert "https://github.com/neex/phuip-fpizdam (★1837)" in out
        assert "https://example.com/msf" not in out
        assert "https://github.com/user/low-stars" not in out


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
    assert "host[/bold]" in out_buf.getvalue()
    assert "nginx[/red]" in out_buf.getvalue()
    render_text([rep_with_finding, rep_empty], out_con, verbose=True, err_console=err_con)
    render_text([rep_with_finding, rep_empty], out_con, verbose=2, err_console=err_con)

    assert "CVE-2024-9999" in out_buf.getvalue()
    assert "Warning [/yellow]" in err_buf.getvalue()


def test_renderer_groups_ports_and_counts_displayed_candidates() -> None:
    report = _fake_report("CVE-2099-0001", "Example Web", "1.2.3")
    report.target.port = 8080
    for candidate_id in ("CVE-2099-0002", "CVE-2099-0003"):
        report.findings.extend(_fake_report(candidate_id).findings)
    report.findings[1].candidate.version_match = VersionMatchStatus.IN_RANGE
    report.findings[2].candidate.version_match = VersionMatchStatus.UNVERIFIED
    report.total_candidates_evaluated = 12
    empty = _fake_report(product="Example Admin", version="4.5.6")
    empty.target.port = 8443
    empty.findings = []

    buf = StringIO()
    render_text([report, empty], Console(file=buf, force_terminal=False, width=80))
    rendered = buf.getvalue()
    assert rendered.count(report.target.host) == 1
    assert "PORT SERVICE CANDIDATE CVSS" in " ".join(rendered.split())
    assert "┄" not in rendered
    assert rendered.count("8080/tcp") == 2
    assert "Potwierdzone dopasowania wersji (✓)" in rendered
    upper, lower = rendered.split("Potwierdzone dopasowania wersji (✓)")
    assert upper.count("8080/tcp") == 1
    assert lower.count("8080/tcp") == 1
    assert "CVE-2099-0003" in upper
    assert "8443/tcp" in upper
    assert "CVE-2099-0001 ✓" in lower
    assert "CVE-2099-0002 ✓" in lower
    assert "Example Web 1.2.3" in rendered
    assert "CVE-2099-0003 ✓" not in rendered
    assert "✓ Dopasowanie wersji (2)" in rendered
    assert any("8443/tcp" in line and "—" in line for line in rendered.splitlines())
    assert rendered.rstrip().endswith("1 host · 2 usługi · 3 kandydatów")


def test_renderer_stacks_rows_in_a_narrow_terminal() -> None:
    report = _fake_report("CVE-2099-0001", "Example Web", "1.2.3")
    report.target.port = 65535
    finding = report.findings[0]
    finding.candidate.version_match = VersionMatchStatus.MINOR_ONLY
    finding.candidate.cvss_score = 10.0

    buf = StringIO()
    render_text([report], Console(file=buf, force_terminal=False, width=40))
    lines = buf.getvalue().splitlines()
    assert all(len(line) <= 40 for line in lines)
    assert "65535/tcp  Example Web 1.2.3" in lines
    assert "  CVE-2099-0001  CVSS 10.0" in lines
    assert "Zgodna tylko wersja" in buf.getvalue()
    assert "✓" not in buf.getvalue()
    assert lines[-1] == "1 host · 1 usługa · 1 kandydat"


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
    assert "Wersja niepotwierdzona" in rendered
    assert "[?ver]" not in rendered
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


def test_renderer_reserves_tags_and_reason_for_details() -> None:
    rep = _fake_report()
    finding = rep.findings[0]
    finding.tags = ["in_range", "bold", "red"]
    finding.short_reason = "Example detail"

    compact_buf = StringIO()
    render_text([rep], Console(file=compact_buf, force_terminal=False, width=140), verbose=False)
    assert finding.short_reason not in compact_buf.getvalue()
    assert "[in_range]" not in compact_buf.getvalue()

    # Lowercase markup-like tag names must never be eaten by Rich.
    verbose_buf = StringIO()
    render_text([rep], Console(file=verbose_buf, force_terminal=False, width=140), verbose=True)
    verbose = verbose_buf.getvalue()
    assert "[EXACT]" in verbose
    assert finding.short_reason in verbose
    for tag in finding.tags:
        assert f"[{tag}]" in verbose
    data = json.loads(render_json([rep]))[0]["findings"][0]
    assert data["tags"] == finding.tags
    assert data["short_reason"] == finding.short_reason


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
    render_text([rep], out_con, verbose=2, err_console=err_con)

    stdout_text = out_buf.getvalue()
    stderr_text = err_buf.getvalue()
    assert "\x1b" not in stdout_text
    assert "\x1b" not in stderr_text
    assert "RED_BANNER" in stdout_text
    assert "RED_DESC" in stdout_text
    assert "RED_SHORT" in stdout_text
    assert "RED_SCRIPT" in stdout_text
    assert "RED_WARN" in stderr_text


def test_renderer_full_report_shows_github_poc_safety_warning() -> None:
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
    render_text([rep_with_poc], Console(file=buf_with_poc, force_terminal=False, width=140), verbose=2)
    assert "przejrzyj kod" in buf_with_poc.getvalue().lower()

    rep_without_poc = _fake_report()
    buf_without_poc = StringIO()
    render_text([rep_without_poc], Console(file=buf_without_poc, force_terminal=False, width=140), verbose=2)
    assert "przejrzyj kod" not in buf_without_poc.getvalue().lower()


def test_renderer_shows_distro_backport_indicator_in_compact_and_verbose() -> None:
    rep = _fake_report()
    rep.target = _attach_distro_backport(rep.target, "Ubuntu")

    compact_buf = StringIO()
    render_text([rep], Console(file=compact_buf, force_terminal=False, width=140), verbose=False)
    assert "możliwy backport" in compact_buf.getvalue().lower()
    assert "✓" not in compact_buf.getvalue()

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
    assert default_opts.verbose == 0
    assert default_opts.output_format == OutputFormat.TEXT
    assert default_opts.github_top == 3
    assert default_opts.http_probe is True

    custom_opts = _build_scan_options(
        top_n=5,
        min_cvss=7.5,
        only_exploits=True,
        include_dos=True,
        offline=True,
        no_cache=True,
        verbose=2,
        json_output=True,
        github_top=10,
        http_probe=False,
    )
    assert custom_opts.top_n == 5
    assert custom_opts.min_cvss == 7.5
    assert custom_opts.only_exploits is True
    assert custom_opts.include_dos is True
    assert custom_opts.offline is True
    assert custom_opts.no_cache is True
    assert custom_opts.verbose == 2
    assert custom_opts.output_format == OutputFormat.JSON
    assert custom_opts.github_top == 10
    assert custom_opts.http_probe is False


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


def test_renderer_preserves_full_ipv6_headers_and_script_labels_at_80_columns() -> None:
    rep1 = _fake_report("CVE-2099-0001", "Example Web", "1.2.3")
    rep1.target.host = "2001:0db8:ffff:ffff:1234:5678:9abc:def0"
    rep1.target.port = 8080
    rep1.target.service_name = "http"
    rep1.target.script_outputs = [
        ScriptOutput(script_id="http-title", output="App One"),
    ]

    rep2 = _fake_report("CVE-2099-0002", "Example Web", "1.2.3")
    rep2.target.host = "2001:0db8:ffff:ffff:1234:5678:9abc:def1"
    rep2.target.port = 8080
    rep2.target.service_name = "http"
    rep2.target.script_outputs = [
        ScriptOutput(script_id="http-title", output="App Two"),
    ]

    buf = StringIO()
    render_text([rep1, rep2], Console(file=buf, force_terminal=False, width=80))
    tables, scripts = buf.getvalue().split("Podpowiedzi NSE")
    headers = [line.split() for line in tables.splitlines() if "PORT" in line]
    assert headers == [["PORT", "SERVICE", "CANDIDATE", "CVSS"]] * 2
    assert tables.index(rep1.target.host) < tables.index("CVE-2099-0001")
    assert tables.index("CVE-2099-0001") < tables.index(rep2.target.host) < tables.index("CVE-2099-0002")
    assert tables.count("8080/tcp") == 2
    assert f"{rep1.target.host} 8080/tcp" in scripts
    assert f"{rep2.target.host} 8080/tcp" in scripts


def test_renderer_groups_multi_port_scan_and_aligns_tree_indent() -> None:
    rpc_ports = [135, 49664, 49665, 49666, 49667, 49668, 49669, 49670, 49671]
    http_ports = [5985, 5986, 47001]

    reports: list[PortReport] = []
    for p in rpc_ports:
        t = ServiceTarget(
            host="10.0.0.1",
            port=p,
            protocol="tcp",
            state="open",
            service_name="msrpc",
            raw_product="ExampleRPC",
            raw_version="",
        )
        reports.append(PortReport(target=t, findings=[]))

    for p in http_ports:
        rep = _fake_report("CVE-2099-0002", "ExampleHTTPAPI", "2.0")
        rep.target.host = "10.0.0.1"
        rep.target.port = p
        rep.target.service_name = "http"
        rep.findings[0].candidate.version_match = VersionMatchStatus.UNVERIFIED
        reports.append(rep)

    confirmed_rep = _fake_report("CVE-2099-0001", "ExampleWeb", "1.2.3")
    confirmed_rep.target.host = "10.0.0.1"
    confirmed_rep.target.port = 8080
    confirmed_rep.target.service_name = "http"
    confirmed_rep.findings[0].candidate.version_match = VersionMatchStatus.EXACT
    reports.append(confirmed_rep)

    buf = StringIO()
    render_text(reports, Console(file=buf, force_terminal=False, width=100))
    rendered = buf.getvalue()

    assert "135, 49664-49671/tcp" in rendered
    assert "5985-5986, 47001/tcp" in rendered
    assert "8080/tcp" in rendered
    assert "Potwierdzone dopasowania wersji (✓)" in rendered
    assert rendered.index("135, 49664-49671/tcp") < rendered.index("Potwierdzone dopasowania wersji (✓)")
    assert rendered.index("5985-5986, 47001/tcp") < rendered.index("Potwierdzone dopasowania wersji (✓)")
    assert rendered.index("Potwierdzone dopasowania wersji (✓)") < rendered.index("8080/tcp")
    assert rendered.index("8080/tcp") < rendered.index("✓ Dopasowanie wersji (1)")
    assert rendered.rstrip().endswith("1 host · 13 usług (3 grupy) · 2 kandydatów")

    lines = rendered.splitlines()
    svc_line = next(ln for ln in lines if "5985-5986, 47001/tcp" in ln)
    tree_line = next(ln for ln in lines if "└─ Wersja niepotwierdzona" in ln)
    assert svc_line.index("ExampleHTTPAPI 2.0") == tree_line.index("└─")

    json_items = json.loads(render_json(reports))
    assert len(json_items) == 13
    assert [item["port"] for item in json_items] == [*rpc_ports, *http_ports, 8080]


def test_renderer_omits_divider_for_homogeneous_sections_and_lookup() -> None:
    unconf = _fake_report("CVE-2099-0002", "ExampleHTTPAPI", "2.0")
    unconf.target.port = 80
    unconf.findings[0].candidate.version_match = VersionMatchStatus.UNVERIFIED
    empty = _fake_report(product="ExampleRPC", version="")
    empty.target.port = 135
    empty.findings = []

    buf_unconf = StringIO()
    render_text([unconf, empty], Console(file=buf_unconf, force_terminal=False, width=90))
    assert "Potwierdzone dopasowania wersji" not in buf_unconf.getvalue()

    conf = _fake_report("CVE-2099-0001", "ExampleWeb", "1.2.3")
    conf.target.port = 8080
    conf.findings[0].candidate.version_match = VersionMatchStatus.EXACT

    buf_conf = StringIO()
    render_text([conf], Console(file=buf_conf, force_terminal=False, width=90))
    assert "Potwierdzone dopasowania wersji" not in buf_conf.getvalue()

    lookup_rep = _fake_report("CVE-2099-0001", "CVE-2099-0001", "")
    lookup_rep.target = ServiceTarget(
        host="manual",
        port=0,
        protocol="cve",
        state="manual",
        service_name="cve",
        raw_product="CVE-2099-0001",
        raw_version="",
    )
    lookup_rep.findings[0].candidate.version_match = VersionMatchStatus.UNVERIFIED
    buf_lookup = StringIO()
    render_text([lookup_rep], Console(file=buf_lookup, force_terminal=False, width=90))
    assert "Potwierdzone dopasowania wersji" not in buf_lookup.getvalue()


def test_renderer_verbose_and_full_group_ports_and_nse_scripts() -> None:
    rep_a = _fake_report("CVE-2099-0002", "ExampleHTTPAPI", "2.0")
    rep_a.target.host = "10.0.0.1"
    rep_a.target.port = 5985
    rep_a.target.service_name = "http"
    rep_a.target.script_outputs = [ScriptOutput(script_id="http-title", output="WinRM")]
    rep_a.findings[0].candidate.version_match = VersionMatchStatus.UNVERIFIED

    rep_b = _fake_report("CVE-2099-0002", "ExampleHTTPAPI", "2.0")
    rep_b.target.host = "10.0.0.1"
    rep_b.target.port = 5986
    rep_b.target.service_name = "http"
    rep_b.target.script_outputs = [ScriptOutput(script_id="http-title", output="WinRM")]
    rep_b.findings[0].candidate.version_match = VersionMatchStatus.UNVERIFIED

    rep_c = _fake_report("CVE-2099-0002", "ExampleHTTPAPI", "2.0")
    rep_c.target.host = "10.0.0.1"
    rep_c.target.port = 47001
    rep_c.target.service_name = "http"
    rep_c.target.script_outputs = [ScriptOutput(script_id="http-title", output="Custom Page")]
    rep_c.findings[0].candidate.version_match = VersionMatchStatus.UNVERIFIED

    rep_conf = _fake_report("CVE-2099-0001", "ExampleWeb", "1.2.3")
    rep_conf.target.host = "10.0.0.1"
    rep_conf.target.port = 8080
    rep_conf.target.service_name = "http"
    rep_conf.findings[0].candidate.version_match = VersionMatchStatus.EXACT

    reports = [rep_a, rep_b, rep_c, rep_conf]

    # -v groups 5985-5986/tcp (same NSE output), keeps 47001/tcp separate (different NSE output),
    # and puts confirmed 8080/tcp after the confirmed section divider
    buf_v = StringIO()
    render_text(reports, Console(file=buf_v, force_terminal=False, width=100), verbose=1)
    out_v = buf_v.getvalue()
    assert "5985-5986/tcp" in out_v
    assert "47001/tcp" in out_v
    assert "Potwierdzone dopasowania wersji (✓)" in out_v
    assert out_v.index("5985-5986/tcp") < out_v.index("Potwierdzone dopasowania wersji (✓)")
    assert out_v.index("Potwierdzone dopasowania wersji (✓)") < out_v.index("8080/tcp")

    # -vv groups all 3 identical vulnerability panels (5985-5986, 47001/tcp) and groups identical scripts in summary
    buf_vv = StringIO()
    render_text(reports, Console(file=buf_vv, force_terminal=False, width=100), verbose=2)
    out_vv = buf_vv.getvalue()
    panels_vv, scripts_vv = out_vv.split("Podpowiedzi NSE")
    assert "5985-5986, 47001/tcp" in panels_vv
    assert panels_vv.index("5985-5986, 47001/tcp") < panels_vv.index("Potwierdzone dopasowania wersji (✓)")
    assert panels_vv.index("Potwierdzone dopasowania wersji (✓)") < panels_vv.index("8080/tcp")
    assert "5985-5986/tcp — http (ExampleHTTPAPI 2.0)" in scripts_vv
    assert "47001/tcp — http (ExampleHTTPAPI 2.0)" in scripts_vv


def test_renderer_long_port_list_wraps_cleanly_and_narrow_terminal_stays_bounded() -> None:
    non_contiguous = [1001, 1003, 1005, 1007, 1009, 1011, 1013, 1015, 1017]
    reports: list[PortReport] = []
    for p in non_contiguous:
        rep = _fake_report("CVE-2099-0002", "ExampleService", "1.0")
        rep.target.host = "10.0.0.1"
        rep.target.port = p
        rep.findings[0].candidate.version_match = VersionMatchStatus.UNVERIFIED
        reports.append(rep)

    buf_80 = StringIO()
    render_text(reports, Console(file=buf_80, force_terminal=False, width=80))
    lines_80 = buf_80.getvalue().splitlines()
    assert all(len(line) <= 80 for line in lines_80)
    svc_line = next(ln for ln in lines_80 if "ExampleService 1.0" in ln)
    tree_line = next(ln for ln in lines_80 if "└─ Wersja niepotwierdzona" in ln)
    # _MAX_PORT_WIDTH (26) + _COLUMN_GAP (2) == 28
    assert svc_line.index("ExampleService 1.0") == 28
    assert tree_line.index("└─") == 28

    buf_40 = StringIO()
    render_text(reports, Console(file=buf_40, force_terminal=False, width=40))
    lines_40 = buf_40.getvalue().splitlines()
    assert all(len(line) <= 40 for line in lines_40)
    tree_line_40 = next(ln for ln in lines_40 if "└─ Wersja niepotwierdzona" in ln)
    assert tree_line_40.index("└─") == 2


def test_cli_scan_http_probe_flag_and_parse_passive_only() -> None:
    xml_http = """<nmaprun>
      <host>
        <status state="up"/>
        <address addr="10.10.10.10" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="3000">
            <state state="open"/>
            <service name="http" product="Golang net/http server"/>
            <script id="http-headers" output="Set-Cookie: i_like_gitea=abc; Path=/"/>
          </port>
        </ports>
      </host>
    </nmaprun>"""

    seen_targets_in_agg: list[list[ServiceTarget]] = []

    async def _fake_analyze(self, targets: list[ServiceTarget], options) -> list[PortReport]:
        seen_targets_in_agg.append(list(targets))
        return [PortReport(target=t, findings=[]) for t in targets]

    async def _fake_fp(targets: list[ServiceTarget]) -> list[ServiceTarget]:
        for t in targets:
            if t.port == 3000:
                t.raw_product = "Gitea"
                t.raw_version = "1.21.0"
        return targets

    with (
        patch("cve_search.cli.run_nmap_scan", new=AsyncMock(return_value=xml_http)),
        patch("cve_search.cli.fingerprint_http_targets", new=AsyncMock(side_effect=_fake_fp)) as fp_mock,
        patch("cve_search.cli.CveAggregator.analyze_targets", new=_fake_analyze),
    ):
        res_probe = runner.invoke(app, ["scan", "10.10.10.10", "--offline", "--json"])
        assert res_probe.exit_code == 0, res_probe.output
        assert fp_mock.await_count == 1
        assert seen_targets_in_agg[-1][0].raw_product == "Gitea"
        assert seen_targets_in_agg[-1][0].raw_version == "1.21.0"

        fp_mock.reset_mock()
        res_no_probe = runner.invoke(app, ["scan", "10.10.10.10", "--no-http-probe", "--offline", "--json"])
        assert res_no_probe.exit_code == 0, res_no_probe.output
        fp_mock.assert_not_awaited()
        # Passive NSE still ran
        assert seen_targets_in_agg[-1][0].raw_product == "Gitea"
        assert seen_targets_in_agg[-1][0].raw_version == ""

        fp_mock.reset_mock()
        res_parse = runner.invoke(app, ["parse", "-", "--offline", "--json"], input=xml_http)
        assert res_parse.exit_code == 0, res_parse.output
        fp_mock.assert_not_awaited()
        assert seen_targets_in_agg[-1][0].raw_product == "Gitea"
        assert seen_targets_in_agg[-1][0].raw_version == ""
