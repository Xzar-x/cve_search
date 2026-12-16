"""Rich terminal and JSON output renderers."""

from collections.abc import Callable
from dataclasses import dataclass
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
    ServiceTarget,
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


def _format_service_target(t: ServiceTarget) -> str:
    if t.service_name and t.raw_product:
        return f"{t.service_name} ({t.display_service})"
    return t.display_service


def _format_service(report: PortReport) -> str:
    return _format_service_target(report.target)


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
    with_scripts = [
        rep
        for rep in reports
        if any(sc.output.strip() for sc in rep.target.script_outputs)
    ]
    if not with_scripts:
        return

    multi_host = len({rep.target.host for rep in reports}) > 1

    grouped: dict[tuple[Any, ...], list[PortReport]] = {}
    for rep in with_scripts:
        non_empty_scripts = tuple(
            (
                _strip_ansi(sc.script_id),
                tuple(
                    ln.strip()
                    for ln in _strip_ansi(sc.output).splitlines()
                    if ln.strip()
                ),
            )
            for sc in rep.target.script_outputs
            if sc.output.strip()
        )
        key = (
            rep.target.host,
            _strip_ansi(_format_service(rep)),
            non_empty_scripts,
        )
        grouped.setdefault(key, []).append(rep)

    console.print()
    console.print("[bold cyan]Podpowiedzi NSE (skrypty Nmap):[/bold cyan]")
    for bucket in grouped.values():
        rep = bucket[0]
        prefix = f"{rep.target.host} " if multi_host else ""
        ports_str = _format_ports([r.target for r in bucket])
        port_label = _safe_text(f"{prefix}{ports_str} — {_format_service(rep)}")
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
_DEFAULT_PORT_WIDTH = 9  # np. "65535/tcp"
_PORT_WIDTH = _DEFAULT_PORT_WIDTH
_MAX_PORT_WIDTH = 26  # np. "135, 139, 49664-49671/tcp"
_MIN_SERVICE_WIDTH = 18
_CANDIDATE_WIDTH = 19  # identyfikator + spacja + znacznik "✓"
_CVSS_WIDTH = 4
_COLUMN_GAP = 2
_VERSION_MATCH_MARKER = "✓"


@dataclass(slots=True)
class _PortSlice:
    """View slice of a PortReport assigned to either the unconfirmed or confirmed section."""

    target: ServiceTarget
    findings: list[ScoredFinding]
    filtered_out_reason: str = ""
    include_scripts: bool = True


@dataclass(slots=True)
class _GroupedEntry:
    """Grouped presentation unit combining one or more ports on the same host."""

    targets: list[ServiceTarget]
    port_label: str
    findings: list[ScoredFinding]
    filtered_out_reason: str = ""
    include_scripts: bool = True

    @property
    def primary_target(self) -> ServiceTarget:
        return self.targets[0]


def _collapse_port_numbers(ports: list[int]) -> str:
    """Collapse sorted unique integers into comma-separated numbers and hyphen ranges (for >=2 consecutive)."""
    unique_sorted = sorted(set(ports))
    if not unique_sorted:
        return ""
    parts: list[str] = []
    start = prev = unique_sorted[0]
    for port in unique_sorted[1:]:
        if port == prev + 1:
            prev = port
        else:
            parts.append(f"{start}" if start == prev else f"{start}-{prev}")
            start = prev = port
    parts.append(f"{start}" if start == prev else f"{start}-{prev}")
    return ", ".join(parts)


def _format_ports(targets: list[ServiceTarget]) -> str:
    """Format one or more ServiceTargets into a compact port label (e.g. '135, 49664-49671/tcp')."""
    if not targets:
        return ""
    if len(targets) == 1:
        t = targets[0]
        if t.port == 0 and t.protocol in {"unknown", "cve"}:
            return "manual"
        return f"{t.port}/{t.protocol}"

    by_proto: dict[str, list[int]] = {}
    manual_seen = False
    for t in targets:
        if t.port == 0 and t.protocol in {"unknown", "cve"}:
            manual_seen = True
        else:
            by_proto.setdefault(t.protocol, []).append(t.port)

    segments: list[str] = []
    if manual_seen:
        segments.append("manual")
    for proto, ports in by_proto.items():
        segments.append(f"{_collapse_port_numbers(ports)}/{proto}")
    return ", ".join(segments)


def _partition_host_reports(
    host_reports: list[PortReport],
) -> tuple[list[_PortSlice], list[_PortSlice]]:
    """Split each PortReport into top (unconfirmed/empty) and bottom (confirmed ✓) slices."""
    unconfirmed: list[_PortSlice] = []
    confirmed: list[_PortSlice] = []
    for rep in host_reports:
        distro = getattr(rep.target, "distro_backport", "")
        if not rep.findings:
            unconfirmed.append(
                _PortSlice(
                    target=rep.target,
                    findings=[],
                    filtered_out_reason=rep.filtered_out_reason,
                    include_scripts=True,
                )
            )
            continue

        unconf_findings: list[ScoredFinding] = []
        conf_findings: list[ScoredFinding] = []
        for finding in rep.findings:
            if _version_matches(finding, distro):
                conf_findings.append(finding)
            else:
                unconf_findings.append(finding)

        if unconf_findings:
            unconfirmed.append(
                _PortSlice(
                    target=rep.target,
                    findings=unconf_findings,
                    include_scripts=not bool(conf_findings),
                )
            )
        if conf_findings:
            confirmed.append(
                _PortSlice(
                    target=rep.target,
                    findings=conf_findings,
                    include_scripts=True,
                )
            )
    return unconfirmed, confirmed


def _compact_slice_key(s: _PortSlice) -> tuple[Any, ...]:
    distro = getattr(s.target, "distro_backport", "")
    service_str = (
        "—"
        if (s.target.protocol == "cve" and s.findings)
        else _strip_ansi(s.target.display_service)
    )
    manual_reason = (
        _strip_ansi(s.filtered_out_reason)
        if (s.target.state == "manual" and not s.findings)
        else ""
    )
    findings_sig = tuple(
        (
            _strip_ansi(f.candidate.vuln_id),
            f"{f.candidate.cvss_score:.1f}" if f.candidate.cvss_score is not None else "—",
            _version_matches(f, distro),
            _version_note(f, distro),
            tuple(_best_action_links(f.candidate)),
        )
        for f in s.findings
    )
    return (s.target.state == "manual", service_str, manual_reason, findings_sig)


def _compact_whole_report_key(rep: PortReport) -> tuple[Any, ...]:
    return _compact_slice_key(
        _PortSlice(
            target=rep.target,
            findings=rep.findings,
            filtered_out_reason=rep.filtered_out_reason,
        )
    )


def _verbose_slice_key(s: _PortSlice) -> tuple[Any, ...]:
    distro = getattr(s.target, "distro_backport", "")
    empty_reason = (
        _strip_ansi(s.filtered_out_reason or "Brak pasujących podatności.")
        if not s.findings
        else ""
    )
    findings_sig = tuple(
        (
            _strip_ansi(f.candidate.vuln_id),
            _strip_ansi(_format_cvss(f)),
            f.candidate.version_match.value,
            _version_matches(f, distro),
            " ".join(_strip_ansi(f.short_reason).split()),
            tuple(f.tags),
            tuple(_best_action_links(f.candidate)),
        )
        for f in s.findings
    )
    scripts_sig = (
        tuple(
            (
                _strip_ansi(sc.script_id),
                " ".join(_strip_ansi(sc.output).split()),
            )
            for sc in s.target.script_outputs
            if sc.output.strip()
        )
        if s.include_scripts
        else ()
    )
    return (
        s.target.protocol == "cve",
        s.target.state == "manual",
        _strip_ansi(s.target.display_service),
        _strip_ansi(distro),
        empty_reason,
        findings_sig,
        scripts_sig,
    )


def _full_slice_key(s: _PortSlice) -> tuple[Any, ...]:
    distro = getattr(s.target, "distro_backport", "")
    empty_reason = (
        _strip_ansi(s.filtered_out_reason or "Brak pasujących podatności.")
        if not s.findings
        else ""
    )
    findings_sig = []
    for f in s.findings:
        c = f.candidate
        desc = _strip_ansi((c.description or c.title or "")).strip()
        reason = _strip_ansi(f.short_reason).strip()
        edb_exploits = tuple(
            (e.exploit_id, e.title, e.verified)
            for e in c.exploits
            if e.source == "exploit-db" and e.exploit_id
        )
        other_exploits = tuple(
            (e.source, e.title, e.url)
            for e in c.exploits
            if e.source != "exploit-db"
        )
        pocs = tuple((p.full_name, p.stars, p.url, p.description) for p in c.poc_repos[:3])
        refs = tuple(c.references[:3])
        findings_sig.append(
            (
                _strip_ansi(c.vuln_id),
                _strip_ansi(_format_cvss(f)),
                c.version_match.value,
                round(f.score, 2),
                tuple(f.tags),
                _strip_ansi(c.version_match_detail),
                reason,
                desc[:300],
                tuple(f.score_breakdown),
                edb_exploits,
                other_exploits,
                pocs,
                refs,
            )
        )
    return (
        _strip_ansi(_format_service_target(s.target)),
        _strip_ansi(distro),
        empty_reason,
        tuple(findings_sig),
    )


def _group_slices(
    slices: list[_PortSlice],
    key_fn: Callable[[_PortSlice], tuple[Any, ...]],
) -> list[_GroupedEntry]:
    buckets: dict[tuple[Any, ...], list[_PortSlice]] = {}
    for s in slices:
        buckets.setdefault(key_fn(s), []).append(s)

    entries: list[_GroupedEntry] = []
    for bucket in buckets.values():
        first = bucket[0]
        targets = [s.target for s in bucket]
        include_scripts = any(
            s.include_scripts and any(sc.output.strip() for sc in s.target.script_outputs)
            for s in bucket
        )
        entries.append(
            _GroupedEntry(
                targets=targets,
                port_label=_format_ports(targets),
                findings=first.findings,
                filtered_out_reason=first.filtered_out_reason,
                include_scripts=include_scripts,
            )
        )
    return entries


def _compute_port_column_width(port_labels: list[str], console_width: int) -> int:
    """Compute adaptive PORT column width bounded safely so SERVICE never starves."""
    max_label = max((cell_len(_strip_ansi(lbl)) for lbl in port_labels), default=_DEFAULT_PORT_WIDTH)
    other_fixed = _CANDIDATE_WIDTH + _CVSS_WIDTH + 3 * _COLUMN_GAP
    available = max(_DEFAULT_PORT_WIDTH, console_width - other_fixed - _MIN_SERVICE_WIDTH)
    cap = min(_MAX_PORT_WIDTH, available)
    return max(_DEFAULT_PORT_WIDTH, min(max_label, cap))


def _print_confirmed_section_divider(console: Console, width: int) -> None:
    """Print visual separator before confirmed version matches when both sections exist."""
    console.print()
    if width < _MIN_TABLE_WIDTH:
        line = Text(f"── Potwierdzone ({_VERSION_MATCH_MARKER}) ──", style="bold green")
        line.truncate(width)
        console.print(line)
        return
    prefix = f"── Potwierdzone dopasowania wersji ({_VERSION_MATCH_MARKER}) "
    fill = "─" * max(2, width - cell_len(prefix))
    line = Text.assemble((prefix, "bold green"), (fill, "green dim"))
    line.truncate(width)
    console.print(line)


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
    port_width: int = _DEFAULT_PORT_WIDTH,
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
    row.add_column(width=port_width, overflow="fold")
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


def _render_compact_entry(
    console: Console,
    width: int,
    port_width: int,
    indent: int,
    entry: _GroupedEntry,
    manual: bool,
) -> int:
    """Render one grouped compact table entry and return count of confirmed matches displayed."""
    port = entry.port_label
    target = entry.primary_target
    service = target.display_service
    if not entry.findings:
        _print_compact_row(console, width, port, service, "—", "—", port_width=port_width)
        if manual and entry.filtered_out_reason:
            console.print(Text(_strip_ansi(entry.filtered_out_reason), style="dim"))
        return 0

    if target.protocol == "cve":
        service = "—"
    confirmed_count = 0
    for finding in entry.findings:
        candidate = finding.candidate
        score = f"{candidate.cvss_score:.1f}" if candidate.cvss_score is not None else "—"
        version_matches = _version_matches(finding, target.distro_backport)
        if version_matches:
            confirmed_count += 1
        _print_compact_row(
            console,
            width,
            port,
            service,
            candidate.vuln_id,
            score,
            version_matches=version_matches,
            port_width=port_width,
        )
        note = _version_note(finding, target.distro_backport)
        if note:
            warning = Text(f"└─ {note}", style="yellow")
            console.print(Padding(warning, (0, 0, 0, indent), expand=False))
        for label, value in _best_action_links(candidate):
            link_line = Text.assemble(("└─ ", "dim"), (f"{label}: ", "cyan"), value)
            console.print(Padding(link_line, (0, 0, 0, indent), expand=False))
        port = service = ""
    return confirmed_count


def _render_compact(reports: list[PortReport], console: Console) -> None:
    by_host = _group_by_host(reports)
    host_sections: list[tuple[str, list[_GroupedEntry], list[_GroupedEntry]]] = []
    all_port_labels: list[str] = []
    whole_port_groups = 0

    for host, group in by_host.items():
        whole_keys = {_compact_whole_report_key(rep): None for rep in group}
        whole_port_groups += len(whole_keys)
        unconf_slices, conf_slices = _partition_host_reports(group)
        unconf_groups = _group_slices(unconf_slices, _compact_slice_key)
        conf_groups = _group_slices(conf_slices, _compact_slice_key)
        host_sections.append((host, unconf_groups, conf_groups))
        for entry in (*unconf_groups, *conf_groups):
            all_port_labels.append(entry.port_label)

    port_width = _compute_port_column_width(all_port_labels, console.width)

    service_width = 28
    for report in reports:
        service_width = max(service_width, cell_len(_strip_ansi(report.target.display_service)))

    fixed_width = port_width + _CANDIDATE_WIDTH + _CVSS_WIDTH + 3 * _COLUMN_GAP
    width = min(console.width, fixed_width + service_width)
    manual = reports[0].target.state == "manual"
    indent = port_width + _COLUMN_GAP if width >= _MIN_TABLE_WIDTH else 2
    confirmed_displayed_count = 0

    for index, (host, unconf_groups, conf_groups) in enumerate(host_sections):
        if index:
            console.print()
        if not manual:
            console.print(Text(_strip_ansi(host), style="bold blue"))
            console.print(Text("─" * width, style="dim"))
        _print_compact_row(
            console,
            width,
            "PORT",
            "SERVICE",
            "CANDIDATE",
            "CVSS",
            header=True,
            port_width=port_width,
        )

        for entry in unconf_groups:
            confirmed_displayed_count += _render_compact_entry(
                console, width, port_width, indent, entry, manual
            )
        if unconf_groups and conf_groups:
            _print_confirmed_section_divider(console, width)
        for entry in conf_groups:
            confirmed_displayed_count += _render_compact_entry(
                console, width, port_width, indent, entry, manual
            )

    _render_scripts_summary(reports, console)
    summary = []
    if not manual:
        summary.append(_count_label(len(by_host), "host", "hosty", "hostów"))
        services_label = _count_label(len(reports), "usługa", "usługi", "usług")
        if whole_port_groups < len(reports):
            services_label = (
                f"{services_label} ({_count_label(whole_port_groups, 'grupa', 'grupy', 'grup')})"
            )
        summary.append(services_label)
    displayed = sum(
        len(g.findings) for _, unconf, conf in host_sections for g in (*unconf, *conf)
    )
    summary.append(_count_label(displayed, "kandydat", "kandydatów", "kandydatów"))
    console.print()
    if confirmed_displayed_count > 0:
        legend = Text.assemble(
            (_VERSION_MATCH_MARKER, "green"),
            (f" Dopasowanie wersji ({confirmed_displayed_count})", "dim"),
        )
        console.print(legend)
    console.print(Text(" · ".join(summary), style="dim"))


def _print_preview(console: Console, text: str, style: str) -> None:
    line = Text("  " + " ".join(_strip_ansi(text).split()), style=style)
    line.truncate(console.width, overflow="ellipsis")
    console.print(line)


def _render_finding_summary(
    entry: _GroupedEntry, finding: ScoredFinding, rank: int, console: Console
) -> None:
    candidate = finding.candidate
    target = entry.primary_target
    prefix = f"#{rank} " if len(entry.findings) > 1 else ""
    separator = "  ·  "
    line = Text.assemble(
        (f"{prefix}{_strip_ansi(candidate.vuln_id)}", "bold"),
        (separator, "dim"),
        f"CVSS {_strip_ansi(_format_cvss(finding))}",
    )
    if target.protocol != "cve":
        status = f"[{candidate.version_match.value.upper()}]"
        color = "green" if _version_matches(finding, target.distro_backport) else "yellow"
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


def _render_verbose_entry(entry: _GroupedEntry, console: Console) -> None:
    target = entry.primary_target
    if target.protocol != "cve":
        header = Text()
        if target.state != "manual":
            header.append(f"{_strip_ansi(entry.port_label)}  ", style="cyan")
        header.append(_strip_ansi(target.display_service), style="bold")
        console.print(header)
    if target.distro_backport:
        distro = _strip_ansi(target.distro_backport)
        console.print(Text(f"  {distro} · możliwy backport", style="yellow"))
    if not entry.findings:
        reason = entry.filtered_out_reason or "Brak pasujących podatności."
        console.print(Text(f"  {_strip_ansi(reason)}", style="dim"))

    for rank, finding in enumerate(entry.findings, start=1):
        if rank > 1:
            console.print()
        _render_finding_summary(entry, finding, rank, console)

    if entry.include_scripts:
        for script in target.script_outputs:
            if script.output.strip():
                _print_preview(console, f"[{script.script_id}] {script.output}", "dim")


def _render_verbose(reports: list[PortReport], console: Console) -> None:
    """Show one short description per finding, keeping long source data in -vv."""
    for host_index, (host, group) in enumerate(_group_by_host(reports).items()):
        if host_index:
            console.print()
        if group[0].target.state != "manual":
            console.print(Text(_strip_ansi(host), style="bold blue"))
            console.print(Text("─" * min(console.width, 80), style="dim"))

        unconf_slices, conf_slices = _partition_host_reports(group)
        unconf_groups = _group_slices(unconf_slices, _verbose_slice_key)
        conf_groups = _group_slices(conf_slices, _verbose_slice_key)

        for index, entry in enumerate(unconf_groups):
            if index:
                console.print()
            _render_verbose_entry(entry, console)

        if unconf_groups and conf_groups:
            console.print()
            console.print(
                Text(
                    f"── Potwierdzone dopasowania wersji ({_VERSION_MATCH_MARKER}) ──",
                    style="bold green",
                )
            )

        for index, entry in enumerate(conf_groups):
            if index:
                console.print()
            _render_verbose_entry(entry, console)

    if any(report.findings or report.target.script_outputs for report in reports):
        console.print()
        console.print("[dim]Użyj [bold]-vv[/bold], aby zobaczyć pełny raport.[/dim]")


def _render_full_entry(entry: _GroupedEntry, console: Console) -> None:
    target = entry.primary_target
    header = _safe_text(
        f"{entry.port_label} — {_format_service_target(target)} (host: {target.host})"
    )
    distro = getattr(target, "distro_backport", "")
    if not entry.findings:
        msg = _safe_text(entry.filtered_out_reason or "Brak pasujących podatności.")
        body = f"[dim]{msg}[/dim]"
        if distro:
            body = (
                f"[yellow]Uwaga: wykryto dystrybucję {_safe_text(distro)} — "
                f"wersja upstream może mieć backportowane łatki.[/yellow]\n{body}"
            )
        console.print(Panel(body, title=header, border_style="dim"))
        return

    lines: list[str] = []
    if distro:
        lines.append(
            f"[yellow]Uwaga: wykryto dystrybucję {_safe_text(distro)} — "
            f"wersja upstream może mieć backportowane łatki.[/yellow]"
        )
        lines.append("")

    for idx, finding in enumerate(entry.findings, start=1):
        c = finding.candidate
        prefix = f"#{idx} " if len(entry.findings) > 1 else ""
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


def _render_full(reports: list[PortReport], console: Console) -> None:
    for _, group in _group_by_host(reports).items():
        unconf_slices, conf_slices = _partition_host_reports(group)
        unconf_groups = _group_slices(unconf_slices, _full_slice_key)
        conf_groups = _group_slices(conf_slices, _full_slice_key)

        for entry in unconf_groups:
            _render_full_entry(entry, console)

        if unconf_groups and conf_groups:
            console.print(
                Text(
                    f"── Potwierdzone dopasowania wersji ({_VERSION_MATCH_MARKER}) ──",
                    style="bold green",
                )
            )

        for entry in conf_groups:
            _render_full_entry(entry, console)
