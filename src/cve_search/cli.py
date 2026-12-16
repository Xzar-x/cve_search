"""Typer CLI application, smart dispatch, and command handlers."""

import asyncio
from collections.abc import Awaitable, Callable
from pathlib import Path
import sys
from typing import Annotated, TypeVar

from rich.console import Console
from rich.markup import escape
import typer

from cve_search import __version__
from cve_search.aggregator import CveAggregator
from cve_search.cache import SqliteCache
from cve_search.config import AppConfig
from cve_search.models import OutputFormat, PortReport, ScanOptions
from cve_search.nmap_parser import NmapParseError, parse_nmap_xml
from cve_search.nmap_runner import NmapExecutionError, run_nmap_scan
from cve_search.normalizer import is_cve_id, parse_lookup_query
from cve_search.renderer import render_json, render_text
from cve_search.web_fingerprint import (
    enrich_targets_from_scripts,
    fingerprint_http_targets,
    is_http_candidate,
)

app = typer.Typer(
    name="cve-search",
    help="CTF CVE & Exploit Search CLI dla wyników Nmap oraz zapytań o konkretne wersje usług.",
    no_args_is_help=True,
    add_completion=False,
)
cache_app = typer.Typer(help="Podgląd i czyszczenie lokalnego cache SQLite.")
app.add_typer(cache_app, name="cache")

_KNOWN_COMMANDS = {"scan", "parse", "lookup", "cache"}
_T = TypeVar("_T")
_Verbosity = Annotated[
    int,
    typer.Option(
        "-v", "--verbose", count=True, show_default=False,
        help="Krótki opis i tagi. Użyj -vv po punktację, linki i szczegóły.",
    ),
]


def _build_scan_options(
    top_n: int = 1,
    min_cvss: float | None = None,
    only_exploits: bool = False,
    include_dos: bool = False,
    offline: bool = False,
    no_cache: bool = False,
    verbose: int = 0,
    json_output: bool = False,
    github_top: int = 3,
    http_probe: bool = True,
) -> ScanOptions:
    return ScanOptions(
        top_n=top_n,
        min_cvss=min_cvss,
        only_exploits=only_exploits,
        include_dos=include_dos,
        offline=offline,
        no_cache=no_cache,
        verbose=verbose,
        output_format=OutputFormat.JSON if json_output else OutputFormat.TEXT,
        github_top=github_top,
        http_probe=http_probe,
    )


def _run_with_aggregator(
    aggregator: CveAggregator,
    operation: Callable[[CveAggregator], Awaitable[_T]],
) -> _T:
    """Execute an async aggregator operation and close shared HTTP clients on exit."""

    async def _runner() -> _T:
        try:
            return await operation(aggregator)
        finally:
            if hasattr(aggregator, "aclose"):
                await aggregator.aclose()

    return asyncio.run(_runner())


def _build_runtime(
    options: ScanOptions,
) -> tuple[AppConfig, SqliteCache, CveAggregator]:
    config = AppConfig.from_env()
    cache = SqliteCache(config.cache_db_path, ttl_seconds=config.cache_ttl_seconds)
    aggregator = CveAggregator(config=config, cache=cache, no_cache=options.no_cache)
    return config, cache, aggregator


def _emit_reports(reports: list[PortReport], options: ScanOptions) -> None:
    if options.output_format == OutputFormat.JSON:
        typer.echo(render_json(reports))
        return
    out_console = Console(stderr=False)
    err_console = Console(stderr=True)
    render_text(reports, out_console, verbose=options.verbose, err_console=err_console)


@app.callback(invoke_without_command=True)
def _root_callback(
    version: bool = typer.Option(False, "--version", help="Pokaż wersję cve-search i zakończ."),
) -> None:
    if version:
        typer.echo(f"cve-search {__version__}")
        raise typer.Exit()


@app.command("scan")
def scan_cmd(
    target: str = typer.Argument(..., help="Cel Nmap (IP, hostname, CIDR, zakres)"),
    ports: str | None = typer.Option(
        None,
        "-p",
        "--ports",
        help="Zakres portów Nmap (np. 22,80,443 lub -; domyślnie -p-)",
    ),
    timing: int | None = typer.Option(
        None,
        "-T",
        "--timing",
        min=0,
        max=5,
        help="Szablon czasowy Nmap (0..5; domyślnie -T4)",
    ),
    nmap_args: str | None = typer.Option(
        None,
        "--nmap-args",
        help="Dodatkowe bezpieczne argumenty Nmap (allowlista, np. '--min-rate 1000 --open')",
    ),
    scripts: bool = typer.Option(
        False,
        "--scripts",
        help="Uruchom lekkie skrypty NSE (http-title, http-auth, http-headers, ssh-auth-methods)",
    ),
    nmap_timeout: int = typer.Option(300, "--nmap-timeout", min=1, help="Timeout wykonania Nmap w sekundach"),
    top_n: int = typer.Option(1, "-n", "--top", min=1, help="Liczba najlepszych trafień na port"),
    min_cvss: float | None = typer.Option(None, "--min-cvss", help="Minimalny wynik CVSS"),
    only_exploits: bool = typer.Option(False, "--only-exploits", help="Pokaż wyłącznie wpisy z publicznym exploitem/PoC"),
    include_dos: bool = typer.Option(False, "--include-dos", help="Uwzględnij podatności wyłącznie typu DoS"),
    offline: bool = typer.Option(
        False,
        "--offline",
        help="Bez zapytań HTTP do źródeł CVE (Nmap nadal skanuje cel; tylko lokalny searchsploit + cache)",
    ),
    no_cache: bool = typer.Option(False, "--no-cache", help="Pomiń lokalny cache SQLite"),
    verbose: _Verbosity = 0,
    json_output: bool = typer.Option(False, "--json", help="Czysty wynik JSON na stdout"),
    github_top: int = typer.Option(3, "--github-top", min=0, help="Maks. kandydatów na port sprawdzanych na GitHubie"),
    http_probe: bool = typer.Option(
        True,
        "--http-probe/--no-http-probe",
        help="Lekkie rozpoznawanie aplikacji HTTP/HTTPS (GET /)",
    ),
) -> None:
    """Uruchom skan Nmap (domyślnie -sV -Pn -p- --min-rate 1500 -T4) i wyszukaj najlepsze podatności CTF."""
    err_console = Console(stderr=True)
    options = _build_scan_options(
        top_n=top_n,
        min_cvss=min_cvss,
        only_exploits=only_exploits,
        include_dos=include_dos,
        offline=offline,
        no_cache=no_cache,
        verbose=verbose,
        json_output=json_output,
        github_top=github_top,
        http_probe=http_probe,
    )

    try:
        with err_console.status(f"[cyan]Skanowanie celu {escape(target)} przez Nmap...[/cyan]"):
            xml_content = asyncio.run(
                run_nmap_scan(
                    target=target,
                    ports=ports,
                    timing=timing,
                    extra_args=nmap_args,
                    timeout=nmap_timeout,
                    scripts=scripts,
                )
            )
        targets = parse_nmap_xml(xml_content)
    except (NmapExecutionError, NmapParseError) as exc:
        err_console.print(f"[bold red]Błąd Nmap:[/bold red] {escape(str(exc))}")
        raise typer.Exit(code=1) from exc

    targets = enrich_targets_from_scripts(targets)
    if options.http_probe and any(is_http_candidate(t) for t in targets):
        with err_console.status("[cyan]Rozpoznawanie aplikacji HTTP...[/cyan]"):
            targets = asyncio.run(fingerprint_http_targets(targets))

    _, _, aggregator = _build_runtime(options)
    with err_console.status(f"[cyan]Analiza {len(targets)} usług...[/cyan]"):
        reports = _run_with_aggregator(
            aggregator, lambda agg: agg.analyze_targets(targets, options)
        )
    _emit_reports(reports, options)


@app.command("parse")
def parse_cmd(
    source: str = typer.Argument(..., help="Ścieżka do pliku XML Nmap lub '-' dla stdin"),
    top_n: int = typer.Option(1, "-n", "--top", min=1, help="Liczba najlepszych trafień na port"),
    min_cvss: float | None = typer.Option(None, "--min-cvss", help="Minimalny wynik CVSS"),
    only_exploits: bool = typer.Option(False, "--only-exploits", help="Pokaż wyłącznie wpisy z publicznym exploitem/PoC"),
    include_dos: bool = typer.Option(False, "--include-dos", help="Uwzględnij podatności wyłącznie typu DoS"),
    offline: bool = typer.Option(
        False,
        "--offline",
        help="Bez zapytań HTTP do źródeł CVE (tylko lokalny searchsploit + cache)",
    ),
    no_cache: bool = typer.Option(False, "--no-cache", help="Pomiń lokalny cache SQLite"),
    verbose: _Verbosity = 0,
    json_output: bool = typer.Option(False, "--json", help="Czysty wynik JSON na stdout"),
    github_top: int = typer.Option(3, "--github-top", min=0, help="Maks. kandydatów na port sprawdzanych na GitHubie"),
) -> None:
    """Przetwórz istniejący plik XML z Nmap lub strumień stdin ('-')."""
    err_console = Console(stderr=True)
    options = _build_scan_options(
        top_n=top_n,
        min_cvss=min_cvss,
        only_exploits=only_exploits,
        include_dos=include_dos,
        offline=offline,
        no_cache=no_cache,
        verbose=verbose,
        json_output=json_output,
        github_top=github_top,
    )

    if source == "-":
        xml_content = sys.stdin.read()
    else:
        xml_path = Path(source)
        if not xml_path.is_file():
            err_console.print(f"[bold red]Błąd:[/bold red] Nie znaleziono pliku '{escape(source)}'.")
            raise typer.Exit(code=1)
        xml_content = xml_path.read_text(encoding="utf-8", errors="replace")

    try:
        targets = parse_nmap_xml(xml_content)
    except NmapParseError as exc:
        err_console.print(f"[bold red]Błąd parsowania XML:[/bold red] {escape(str(exc))}")
        raise typer.Exit(code=1) from exc

    targets = enrich_targets_from_scripts(targets)

    _, _, aggregator = _build_runtime(options)
    with err_console.status(f"[cyan]Analiza {len(targets)} usług...[/cyan]"):
        reports = _run_with_aggregator(
            aggregator, lambda agg: agg.analyze_targets(targets, options)
        )
    _emit_reports(reports, options)


@app.command("lookup")
def lookup_cmd(
    query: str | None = typer.Argument(None, help="Zapytanie np. 'OpenSSH 8.2p1', 'nginx/1.24.0' lub 'CVE-2024-6387'"),
    product: str | None = typer.Option(None, "--product", help="Jawna nazwa produktu"),
    version: str | None = typer.Option(None, "--version", help="Jawna wersja produktu"),
    top_n: int = typer.Option(1, "-n", "--top", min=1, help="Liczba najlepszych trafień"),
    min_cvss: float | None = typer.Option(None, "--min-cvss", help="Minimalny wynik CVSS"),
    only_exploits: bool = typer.Option(False, "--only-exploits", help="Pokaż wyłącznie wpisy z publicznym exploitem/PoC"),
    include_dos: bool = typer.Option(False, "--include-dos", help="Uwzględnij podatności wyłącznie typu DoS"),
    offline: bool = typer.Option(
        False,
        "--offline",
        help="Bez zapytań HTTP do źródeł CVE (tylko lokalny searchsploit + cache)",
    ),
    no_cache: bool = typer.Option(False, "--no-cache", help="Pomiń lokalny cache SQLite"),
    verbose: _Verbosity = 0,
    json_output: bool = typer.Option(False, "--json", help="Czysty wynik JSON na stdout"),
    github_top: int = typer.Option(3, "--github-top", min=0, help="Maks. kandydatów sprawdzanych na GitHubie"),
) -> None:
    """Ręczne wyszukanie podatności i exploitów dla produktu/wersji lub pojedynczego CVE."""
    err_console = Console(stderr=True)
    if not query and not product:
        err_console.print("[bold red]Błąd:[/bold red] Podaj zapytanie (query) lub flagę --product.")
        raise typer.Exit(code=2)

    options = _build_scan_options(
        top_n=top_n,
        min_cvss=min_cvss,
        only_exploits=only_exploits,
        include_dos=include_dos,
        offline=offline,
        no_cache=no_cache,
        verbose=verbose,
        json_output=json_output,
        github_top=github_top,
    )
    _, _, aggregator = _build_runtime(options)

    cve_match = is_cve_id(query) if (query and not product) else None
    if cve_match:
        with err_console.status(f"[cyan]Pobieranie szczegółów {escape(cve_match)}...[/cyan]"):
            report = _run_with_aggregator(
                aggregator, lambda agg: agg.lookup_cve_id(cve_match, options)
            )
        _emit_reports([report], options)
        return

    target = parse_lookup_query(query=query, product=product, version=version)
    with err_console.status(f"[cyan]Wyszukiwanie dla {escape(target.display_service)}...[/cyan]"):
        report = _run_with_aggregator(
            aggregator, lambda agg: agg.analyze_target(target, options)
        )
    _emit_reports([report], options)


@cache_app.command("stats")
def cache_stats_cmd() -> None:
    """Wyświetl statystyki lokalnego cache SQLite."""
    config = AppConfig.from_env()
    cache = SqliteCache(config.cache_db_path, ttl_seconds=config.cache_ttl_seconds)
    stats = cache.stats()
    console = Console()
    console.print(f"Ścieżka cache: [cyan]{config.cache_db_path}[/cyan]")
    console.print(
        f"Wpisy: {stats['total_entries']} (aktywne: {stats['active_entries']}, "
        f"wygasłe: {stats['expired_entries']}), rozmiar: {stats['size_bytes']} B"
    )


@cache_app.command("clear")
def cache_clear_cmd() -> None:
    """Wyczyść wszystkie wpisy z lokalnego cache SQLite."""
    config = AppConfig.from_env()
    cache = SqliteCache(config.cache_db_path, ttl_seconds=config.cache_ttl_seconds)
    removed = cache.clear()
    console = Console()
    console.print(f"Usunięto {removed} wpisów z cache.")


def main() -> None:
    """Entrypoint CLI ze smart-dispatch dla plików .xml oraz '-' (stdin)."""
    if len(sys.argv) >= 2:
        first_arg = sys.argv[1]
        if first_arg == "-" or (
            first_arg not in _KNOWN_COMMANDS
            and not first_arg.startswith("-")
            and (first_arg.endswith(".xml") or Path(first_arg).is_file())
        ):
            sys.argv = [sys.argv[0], "parse", *sys.argv[1:]]
    app()


if __name__ == "__main__":
    main()
