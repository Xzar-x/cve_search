"""Rich terminal and JSON output renderers."""

import json
import re
from typing import Any

from rich.cells import cell_len
from rich.console import Console
from rich.markup import escape
from rich.padding import Padding
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from cve_search.models import (
    ExploitRef,
    PoCRepo,
    PortReport,
    ScoredFinding,
    VersionMatchStatus,
    VulnCandidate,
)

_ANSI_ESCAPE_RE = re.compile(
    r"\x1b\[[0-9;?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x1b[@-Z\\-_]"
)
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def _strip_ansi(text: str) -> str:
    """Remove ANSI CSI/OSC/ESC sequences and stray control characters (preserving \\n and \\t)."""
    cleaned = _ANSI_ESCAPE_RE.sub("", text)
    return _CONTROL_CHAR_RE.sub("", cleaned)


def _safe_text(text: str) -> str:
    """Strip ANSI escape sequences and escape Rich markup tags."""
    return escape(_strip_ansi(text))


def _format_port(report: PortReport) -> str:
    t = report.target
    if t.port == 0 and t.protocol in {"unknown", "cve"}:
        return "manual"
    return f"{t.port}/{t.protocol}"


def _format_service(report: PortReport) -> str:
    t = report.target
    if t.service_name and t.raw_product:
        return f"{t.service_name} ({t.display_service})"
    return t.display_service


def _format_cvss(finding: ScoredFinding) -> str:
    c = finding.candidate
    if c.cvss_score is None:
        return "—"
    sev = f" {c.cvss_severity}" if c.cvss_severity else ""
    return f"{c.cvss_score:.1f}{sev}"


def render_json(reports: list[PortReport]) -> str:
    """Serialize PortReport list into a clean JSON string."""
    payload: list[dict[str, Any]] = []
    for rep in reports:
        t = rep.target
        payload.append(
            {
                "host": t.host,
                "port": t.port,
                "protocol": t.protocol,
                "service": t.service_name,
                "product": t.raw_product,
                "canonical_vendor": t.canonical_vendor,
                "canonical_product": t.canonical_product,
                "version": t.clean_version or t.raw_version,
                "distro_backport": getattr(t, "distro_backport", ""),
                "total_candidates_evaluated": rep.total_candidates_evaluated,
                "filtered_out_reason": rep.filtered_out_reason,
                "warnings": rep.warnings,
                "scripts": [
                    {"id": s.script_id, "output": s.output}
                    for s in t.script_outputs
                ],
                "findings": [
                    {
                        "vuln_id": f.candidate.vuln_id,
                        "score": f.score,
                        "cvss_score": f.candidate.cvss_score,
                        "cvss_severity": f.candidate.cvss_severity,
                        "version_match": f.candidate.version_match.value,
                        "version_match_detail": f.candidate.version_match_detail,
                        "in_cisa_kev": f.candidate.in_cisa_kev,
                        "is_dos_only": f.is_dos_only,
                        "tags": f.tags,
                        "short_reason": f.short_reason,
                        "description": f.candidate.description,
                        "sources": sorted(f.candidate.sources),
                        "score_breakdown": f.score_breakdown,
                        "exploits": [
                            {
                                "source": e.source,
                                "exploit_id": e.exploit_id,
                                "title": e.title,
                                "url": e.url,
                                "local_path": e.local_path,
                                "exploit_type": e.exploit_type,
                                "verified": e.verified,
                            }
                            for e in f.candidate.exploits
                        ],
                        "poc_repos": [
                            {
                                "full_name": p.full_name,
                                "url": p.url,
                                "stars": p.stars,
                                "description": p.description,
                            }
                            for p in f.candidate.poc_repos
                        ],
                        "references": f.candidate.references[:5],
                    }
                    for f in rep.findings
                ],
            }
        )
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_text(
    reports: list[PortReport],
    console: Console,
    verbose: int = 0,
    err_console: Console | None = None,
) -> None:
    """Render the table, short per-service summaries (-v), or detailed panels (-vv)."""
    if not reports:
        console.print("[yellow]Brak rozpoznanych otwartych usług do analizy.[/yellow]")
        return

    if verbose >= 2:
        _render_full(reports, console)
        _render_scripts_summary(reports, console, verbose=True)
    elif verbose:
        _render_verbose(reports, console)
    else:
        _render_compact(reports, console)

    warn_target = err_console or console
    all_warnings: list[str] = []
    for rep in reports:
        for w in rep.warnings:
            if w not in all_warnings:
                all_warnings.append(w)
    for w in all_warnings:
        warn_target.print(f"[yellow]Uwaga:[/yellow] {_safe_text(w)}")


def _render_scripts_summary(
    reports: list[PortReport],
    console: Console,
    verbose: bool = False,
) -> None:
    """Render NSE <script> hints (e.g. WWW-Authenticate, http-title) under findings."""
    with_scripts = [rep for rep in reports if rep.target.script_outputs]
    if not with_scripts:
        return

    multi_host = len({rep.target.host for rep in reports}) > 1

    console.print()
    console.print("[bold cyan]Podpowiedzi NSE (skrypty Nmap):[/bold cyan]")
    for rep in with_scripts:
        prefix = f"{rep.target.host} " if multi_host else ""
        port_label = _safe_text(f"{prefix}{_format_port(rep)} — {_format_service(rep)}")
        console.print(f"  [cyan]{port_label}[/cyan]")
        for script in rep.target.script_outputs:
            cleaned_output = _strip_ansi(script.output)
            lines = [ln.strip() for ln in cleaned_output.splitlines() if ln.strip()]
            if not lines:
                continue
            tag = _safe_text(f"[{script.script_id}]")
            if verbose or len(lines) == 1:
                if len(lines) == 1:
                    console.print(f"    [magenta]{tag}[/magenta] {_safe_text(lines[0])}")
                else:
                    console.print(f"    [magenta]{tag}[/magenta]")
                    for line in lines:
                        console.print(f"      {_safe_text(line)}")
            else:
                preview = " | ".join(lines[:4])
                if len(lines) > 4:
                    preview = f"{preview} (+{len(lines) - 4} więcej; użyj -vv)"
                console.print(f"    [magenta]{tag}[/magenta] {_safe_text(preview)}")


_MIN_TABLE_WIDTH = 50
_PORT_WIDTH = 9  # 65535/tcp
_CANDIDATE_WIDTH = 19  # Identifier plus space and version match marker
_CVSS_WIDTH = 4
_COLUMN_GAP = 2
_VERSION_MATCH_MARKER = "✓"


def _print_compact_row(
    console: Console,
    width: int,
    port: str,
    service: str,
    candidate: str,
    cvss: str,
    *,
    header: bool = False,
    version_matches: bool = False,
) -> None:
    """Keep columns aligned across hosts, leaving notes free to span the full row."""
    port_cell = Text(_strip_ansi(port), style="cyan")
    service_cell = Text(_strip_ansi(service))
    candidate_cell = Text(_strip_ansi(candidate), style="dim" if candidate == "—" else "bold")
    if version_matches:
        candidate_cell.append(f" {_VERSION_MATCH_MARKER}", style="green")
    cvss_cell = Text(cvss, style="dim" if cvss == "—" else "")

    if width < _MIN_TABLE_WIDTH:
        if header:
            return
        if port:
            console.print(Text.assemble(port_cell, "  ", service_cell))
        score = f"  CVSS {cvss}" if cvss != "—" else ""
        console.print(Text.assemble("  ", candidate_cell, score))
        return

    row = Table.grid(padding=(0, _COLUMN_GAP), expand=True)
    row.width = width
    row.add_column(width=_PORT_WIDTH, overflow="fold")
    row.add_column(ratio=1, overflow="fold")
    row.add_column(width=_CANDIDATE_WIDTH, overflow="fold")
    row.add_column(width=_CVSS_WIDTH, justify="right")
    if header:
        row.add_row(port, service, candidate, cvss, style="bold dim")
    else:
        row.add_row(port_cell, service_cell, candidate_cell, cvss_cell)
    console.print(row)


def _version_matches(finding: ScoredFinding, distro_backport: str) -> bool:
    return not distro_backport and finding.candidate.version_match in (
        VersionMatchStatus.EXACT,
        VersionMatchStatus.IN_RANGE,
    )


def _version_note(finding: ScoredFinding, distro_backport: str) -> str:
    notes = []
    status = finding.candidate.version_match
    if status == VersionMatchStatus.UNVERIFIED:
        notes.append("Wersja niepotwierdzona")
    elif status == VersionMatchStatus.MINOR_ONLY:
        notes.append("Zgodna tylko wersja główna i poboczna")
    if distro_backport:
        notes.append("możliwy backport")
    return " · ".join(notes)


def _count_label(count: int, singular: str, few: str, many: str) -> str:
    """Select the Polish noun form for a non-negative count."""
    if count == 1:
        return f"{count} {singular}"
    if 2 <= count % 10 <= 4 and not 12 <= count % 100 <= 14:
        return f"{count} {few}"
    return f"{count} {many}"


def _group_by_host(reports: list[PortReport]) -> dict[str, list[PortReport]]:
    by_host: dict[str, list[PortReport]] = {}
    for report in reports:
        by_host.setdefault(report.target.host, []).append(report)
    return by_host


def _exploit_priority(exp: ExploitRef) -> tuple[int, int, int]:
    source_rank = {"exploit-db": 0, "metasploit": 1}.get(exp.source, 2)
    return (0 if exp.verified else 1, source_rank, 0 if exp.url else 1)


def _format_exploit_link(exp: ExploitRef) -> str:
    url = _strip_ansi(exp.url).strip()
    exploit_id = _strip_ansi(exp.exploit_id).strip()
    if exp.source == "exploit-db" and exploit_id:
        cmd = f"searchsploit -m {exploit_id}"
        return f"{url} ({cmd})" if url else cmd
    if url:
        return url
    return _strip_ansi(exp.title or exploit_id).strip()


def _best_action_links(candidate: VulnCandidate) -> list[tuple[str, str]]:
    """Return the best-matched exploit and GitHub PoC link for compact/summary views."""
    links: list[tuple[str, str]] = []
    if candidate.exploits:
        best_exploit = min(candidate.exploits, key=_exploit_priority)
        formatted = _format_exploit_link(best_exploit)
        if formatted:
            links.append(("Exploit", formatted))
    if candidate.poc_repos:
        best_poc: PoCRepo = max(candidate.poc_repos, key=lambda p: p.stars)
        poc_target = _strip_ansi(best_poc.url or best_poc.full_name).strip()
        if poc_target:
            links.append(("PoC", f"{poc_target} (★{best_poc.stars})"))
    return links


def _render_compact(reports: list[PortReport], console: Console) -> None:
    by_host = _group_by_host(reports)
    service_width = 28
    for report in reports:
        service_width = max(service_width, cell_len(_strip_ansi(report.target.display_service)))

    fixed_width = _PORT_WIDTH + _CANDIDATE_WIDTH + _CVSS_WIDTH + 3 * _COLUMN_GAP
    width = min(console.width, fixed_width + service_width)
    manual = reports[0].target.state == "manual"
    indent = _PORT_WIDTH + _COLUMN_GAP if width >= _MIN_TABLE_WIDTH else 2
    has_version_match = False
    for index, (host, group) in enumerate(by_host.items()):
        if index:
            console.print()
        if not manual:
            console.print(Text(_strip_ansi(host), style="bold blue"))
            console.print(Text("─" * width, style="dim"))
        _print_compact_row(console, width, "PORT", "SERVICE", "CANDIDATE", "CVSS", header=True)

        for report in group:
            port = _format_port(report)
            service = report.target.display_service
            if not report.findings:
                _print_compact_row(console, width, port, service, "—", "—")
                if manual and report.filtered_out_reason:
                    console.print(Text(_strip_ansi(report.filtered_out_reason), style="dim"))
                continue

            if report.target.protocol == "cve":
                service = "—"
            for finding in report.findings:
                candidate = finding.candidate
                score = f"{candidate.cvss_score:.1f}" if candidate.cvss_score is not None else "—"
                version_matches = _version_matches(finding, report.target.distro_backport)
                has_version_match = has_version_match or version_matches
                _print_compact_row(
                    console,
                    width,
                    port,
                    service,
                    candidate.vuln_id,
                    score,
                    version_matches=version_matches,
                )
                note = _version_note(finding, report.target.distro_backport)
                if note:
                    warning = Text(f"└─ {note}", style="yellow")
                    console.print(Padding(warning, (0, 0, 0, indent), expand=False))
                for label, value in _best_action_links(candidate):
                    link_line = Text.assemble(("└─ ", "dim"), (f"{label}: ", "cyan"), value)
                    console.print(Padding(link_line, (0, 0, 0, indent), expand=False))
                port = service = ""

    _render_scripts_summary(reports, console)
    summary = []
    if not manual:
        summary.append(_count_label(len(by_host), "host", "hosty", "hostów"))
        summary.append(_count_label(len(reports), "usługa", "usługi", "usług"))
    displayed = sum(len(report.findings) for report in reports)
    summary.append(_count_label(displayed, "kandydat", "kandydatów", "kandydatów"))
    console.print()
    if has_version_match:
        legend = Text.assemble((_VERSION_MATCH_MARKER, "green"), (" Dopasowanie wersji", "dim"))
        console.print(legend)
    console.print(Text(" · ".join(summary), style="dim"))


def _print_preview(console: Console, text: str, style: str) -> None:
    line = Text("  " + " ".join(_strip_ansi(text).split()), style=style)
    line.truncate(console.width, overflow="ellipsis")
    console.print(line)


def _render_finding_summary(
    report: PortReport, finding: ScoredFinding, rank: int, console: Console
) -> None:
    candidate = finding.candidate
    prefix = f"#{rank} " if len(report.findings) > 1 else ""
    separator = "  ·  "
    line = Text.assemble(
        (f"{prefix}{_strip_ansi(candidate.vuln_id)}", "bold"),
        (separator, "dim"),
        f"CVSS {_strip_ansi(_format_cvss(finding))}",
    )
    if report.target.protocol != "cve":
        status = f"[{candidate.version_match.value.upper()}]"
        color = "green" if _version_matches(finding, report.target.distro_backport) else "yellow"
        version = Text.assemble("Wersja ", (status, color))
        fits = line.cell_len + cell_len(separator) + version.cell_len <= console.width - 2
        line.append(separator if fits else "\n", style="dim")
        line.append(version)
    console.print(Padding(line, (0, 0, 0, 2), expand=False))

    summary = " ".join(_strip_ansi(finding.short_reason).split())
    if summary and summary != candidate.vuln_id:
        console.print(Padding(Text(summary), (0, 0, 0, 2), expand=False))
    if finding.tags:
        _print_preview(console, " ".join(f"[{tag}]" for tag in finding.tags), "magenta")
    for label, value in _best_action_links(candidate):
        link_line = Text.assemble((f"{label}: ", "cyan"), value)
        console.print(Padding(link_line, (0, 0, 0, 2), expand=False))


def _render_verbose(reports: list[PortReport], console: Console) -> None:
    """Show one short description per finding, keeping long source data in -vv."""
    for host_index, (host, group) in enumerate(_group_by_host(reports).items()):
        if host_index:
            console.print()
        if group[0].target.state != "manual":
            console.print(Text(_strip_ansi(host), style="bold blue"))
            console.print(Text("─" * min(console.width, 80), style="dim"))

        for index, report in enumerate(group):
            if index:
                console.print()
            target = report.target
            if target.protocol != "cve":
                header = Text()
                if target.state != "manual":
                    header.append(f"{_strip_ansi(_format_port(report))}  ", style="cyan")
                header.append(_strip_ansi(target.display_service), style="bold")
                console.print(header)
            if target.distro_backport:
                distro = _strip_ansi(target.distro_backport)
                console.print(Text(f"  {distro} · możliwy backport", style="yellow"))
            if not report.findings:
                reason = report.filtered_out_reason or "Brak pasujących podatności."
                console.print(Text(f"  {_strip_ansi(reason)}", style="dim"))

            for rank, finding in enumerate(report.findings, start=1):
                if rank > 1:
                    console.print()
                _render_finding_summary(report, finding, rank, console)

            for script in target.script_outputs:
                if script.output.strip():
                    _print_preview(console, f"[{script.script_id}] {script.output}", "dim")

    if any(report.findings or report.target.script_outputs for report in reports):
        console.print()
        console.print("[dim]Użyj [bold]-vv[/bold], aby zobaczyć pełny raport.[/dim]")


def _render_full(reports: list[PortReport], console: Console) -> None:
    for rep in reports:
        header = _safe_text(f"{_format_port(rep)} — {_format_service(rep)} (host: {rep.target.host})")
        distro = getattr(rep.target, "distro_backport", "")
        if not rep.findings:
            msg = _safe_text(rep.filtered_out_reason or "Brak pasujących podatności.")
            body = f"[dim]{msg}[/dim]"
            if distro:
                body = (
                    f"[yellow]Uwaga: wykryto dystrybucję {_safe_text(distro)} — "
                    f"wersja upstream może mieć backportowane łatki.[/yellow]\n{body}"
                )
            console.print(Panel(body, title=header, border_style="dim"))
            continue

        lines: list[str] = []
        if distro:
            lines.append(
                f"[yellow]Uwaga: wykryto dystrybucję {_safe_text(distro)} — "
                f"wersja upstream może mieć backportowane łatki.[/yellow]"
            )
            lines.append("")

        for idx, finding in enumerate(rep.findings, start=1):
            c = finding.candidate
            prefix = f"#{idx} " if len(rep.findings) > 1 else ""
            tags_str = " ".join(_safe_text(f"[{t}]") for t in finding.tags)
            version_badge = _safe_text(f"[{c.version_match.value.upper()}]")
            lines.append(
                f"[bold green]{prefix}{_safe_text(c.vuln_id)}[/bold green] | "
                f"CVSS: [bold]{_safe_text(_format_cvss(finding))}[/bold] | "
                f"Wersja: {version_badge} | "
                f"Score: [cyan]{finding.score:.1f}[/cyan]"
            )
            if tags_str:
                lines.append(f"  Tagi: [magenta]{tags_str}[/magenta]")
            if c.version_match_detail:
                lines.append(f"  Dopasowanie: {_safe_text(c.version_match_detail)}")

            desc = _strip_ansi((c.description or c.title or "")).strip()
            reason = _strip_ansi(finding.short_reason).strip()
            if reason and reason != c.vuln_id and reason.removesuffix("...") not in desc:
                lines.append(f"  Skrót: {escape(reason)}")
            if desc:
                short_desc = desc if len(desc) <= 300 else desc[:297].rstrip() + "..."
                lines.append(f"  Opis: {escape(short_desc)}")

            if finding.score_breakdown:
                lines.append(f"  Punktacja: {_safe_text(', '.join(finding.score_breakdown))}")

            edb_exploits = [e for e in c.exploits if e.source == "exploit-db" and e.exploit_id]
            for exp in edb_exploits:
                verified_str = " (verified)" if exp.verified else ""
                lines.append(
                    f"  Exploit-DB: [bold yellow]searchsploit -m {_safe_text(exp.exploit_id)}[/bold yellow] "
                    f"— {_safe_text(exp.title)}{verified_str}"
                )

            other_exploits = [e for e in c.exploits if e.source != "exploit-db"]
            for exp in other_exploits:
                lines.append(
                    f"  Exploit ({_safe_text(exp.source)}): {_safe_text(exp.title)} {_safe_text(exp.url)}".strip()
                )

            if c.poc_repos:
                for poc in c.poc_repos[:3]:
                    desc_part = f" — {_safe_text(poc.description)}" if poc.description else ""
                    lines.append(
                        f"  GitHub PoC: {_safe_text(poc.full_name)} (★{poc.stars}) -> {_safe_text(poc.url)}{desc_part}"
                    )
                lines.append(
                    "  [yellow]Uwaga: przejrzyj kod PoC przed uruchomieniem (ryzyko fałszywych PoC / malware).[/yellow]"
                )

            if c.references:
                lines.append("  Referencje:")
                for ref_url in c.references[:3]:
                    lines.append(f"    - {_safe_text(ref_url)}")
            lines.append("")

        console.print(Panel("\n".join(lines).rstrip(), title=header, border_style="cyan"))
