"""Rich terminal and JSON output renderers."""

import json
import re
from typing import Any

from rich import box
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from cve_search.models import PortReport, ScoredFinding, VersionMatchStatus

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


def _format_signals(finding: ScoredFinding, distro_backport: str = "") -> str:
    parts = [_safe_text(f"[{tag}]") for tag in finding.tags]
    status = finding.candidate.version_match
    if status == VersionMatchStatus.UNVERIFIED:
        parts.append(f"[yellow]{escape('[?ver]')}[/yellow]")
    elif status == VersionMatchStatus.MINOR_ONLY:
        parts.append(f"[dim]{escape('[~ver]')}[/dim]")
    if not parts:
        parts.append(_safe_text(f"[{status.value}]"))
    if distro_backport and not any(t.lower() == "backport?" for t in finding.tags):
        parts.append(f"[yellow]{escape('[backport?]')}[/yellow]")
    return " ".join(parts)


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
    verbose: bool = False,
    err_console: Console | None = None,
) -> None:
    """Render PortReport results in compact table mode or detailed --verbose mode."""
    if not reports:
        console.print("[yellow]Brak rozpoznanych otwartych usług do analizy.[/yellow]")
        return

    if verbose:
        _render_verbose(reports, console)
    else:
        _render_compact(reports, console)

    _render_scripts_summary(reports, console, verbose=verbose)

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
                    preview = f"{preview} (+{len(lines) - 4} więcej; użyj -v)"
                console.print(f"    [magenta]{tag}[/magenta] {_safe_text(preview)}")


_COMPACT_DASHED_BOX = box.Box(
    "    \n"
    "    \n"
    " ── \n"
    "    \n"
    " ┄┄ \n"
    " ┄┄ \n"
    "    \n"
    "    \n"
)


def _render_compact(reports: list[PortReport], console: Console) -> None:
    multi_host = len({rep.target.host for rep in reports}) > 1
    table = Table(
        box=_COMPACT_DASHED_BOX,
        show_edge=False,
        pad_edge=False,
        border_style="dim",
    )
    if multi_host:
        table.add_column("Host", style="blue", no_wrap=True)
    table.add_column("Port", style="cyan", no_wrap=True)
    table.add_column("Usługa / Wersja", style="bold")
    table.add_column("Najlepsze trafienie", style="green", no_wrap=True)
    table.add_column("CVSS", justify="right", no_wrap=True)
    table.add_column("Exploit / Sygnały", style="magenta")
    table.add_column("Powód / Skrót")

    has_any_finding = False
    for rep_idx, rep in enumerate(reports):
        if rep_idx > 0:
            table.add_section()
        host_str = _safe_text(rep.target.host)
        port_str = _safe_text(_format_port(rep))
        svc_str = _safe_text(_format_service(rep))
        distro = getattr(rep.target, "distro_backport", "")
        if not rep.findings:
            reason_text = _safe_text(rep.filtered_out_reason or "brak pasujących CVE")
            empty_row = [
                port_str,
                svc_str,
                "—",
                "—",
                "[dim]Brak pewnych trafień CTF[/dim]",
                f"[dim]{reason_text}[/dim]",
            ]
            if multi_host:
                empty_row.insert(0, host_str)
            table.add_row(*empty_row)
            continue

        has_any_finding = True
        for idx, finding in enumerate(rep.findings):
            row = [
                port_str if idx == 0 else "",
                svc_str if idx == 0 else "↳",
                _safe_text(finding.candidate.vuln_id),
                _safe_text(_format_cvss(finding)),
                _format_signals(finding, distro_backport=distro),
                _safe_text(finding.short_reason),
            ]
            if multi_host:
                row.insert(0, host_str if idx == 0 else "")
            table.add_row(*row)

    console.print(table)
    if has_any_finding:
        console.print(
            "[dim]Użyj -v/--verbose po linki, komendy searchsploit -m i szczegóły punktacji.[/dim]"
        )


def _render_verbose(reports: list[PortReport], console: Console) -> None:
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
            tags_str = " ".join(_safe_text(f"[{t}]") for t in finding.tags)
            version_badge = _safe_text(f"[{c.version_match.value.upper()}]")
            lines.append(
                f"[bold green]#{idx} {_safe_text(c.vuln_id)}[/bold green] | "
                f"CVSS: [bold]{_safe_text(_format_cvss(finding))}[/bold] | "
                f"Wersja: {version_badge} | "
                f"Score: [cyan]{finding.score:.1f}[/cyan]"
            )
            if tags_str:
                lines.append(f"  Tagi: [magenta]{tags_str}[/magenta]")
            if c.version_match_detail:
                lines.append(f"  Dopasowanie: {_safe_text(c.version_match_detail)}")

            desc = _strip_ansi((c.description or c.title or "")).strip()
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
