"""Safe asynchronous Nmap subprocess wrapper without shell interpolation."""

import asyncio
import re
import shlex
import shutil

from cve_search.config import (
    DEFAULT_NMAP_MIN_RATE,
    DEFAULT_NMAP_PORTS,
    DEFAULT_NMAP_SCRIPTS,
    DEFAULT_NMAP_TIMING,
)

_TARGET_RE = re.compile(r"^[A-Za-z0-9.:/_,-]+$")
_PORTS_RE = re.compile(r"^[0-9A-Za-z,:_-]+$")
_FORBIDDEN_OUTPUT_FLAGS = ("-oN", "-oG", "-oA", "-oS")


class NmapExecutionError(RuntimeError):
    """Raised when Nmap arguments are invalid or Nmap execution fails."""


def validate_target(target: str) -> str:
    """Validate an Nmap target specification against shell/argument injection."""
    if not target or any(ch.isspace() for ch in target):
        raise NmapExecutionError("Nieprawidłowy cel Nmap: pusty ciąg lub białe znaki.")
    if target.startswith("-"):
        raise NmapExecutionError(
            "Nieprawidłowy cel Nmap: target nie może zaczynać się od '-'."
        )
    if not _TARGET_RE.match(target):
        raise NmapExecutionError(
            f"Nieprawidłowy cel Nmap '{target}': niedozwolone znaki."
        )
    return target


def _validate_extra_args(extra_args: str) -> list[str]:
    """Parse and sanitize extra Nmap CLI arguments."""
    try:
        tokens = shlex.split(extra_args)
    except ValueError as exc:
        raise NmapExecutionError(f"Błąd parsowania --nmap-args: {exc}") from exc

    sanitized: list[str] = []
    skip_next = False
    for idx, token in enumerate(tokens):
        if skip_next:
            skip_next = False
            continue
        if any(token == flag or token.startswith(flag) for flag in _FORBIDDEN_OUTPUT_FLAGS):
            raise NmapExecutionError(
                f"Niedozwolona flaga wyjścia Nmap w --nmap-args: {token}"
            )
        if token == "-oX":
            next_tok = tokens[idx + 1] if idx + 1 < len(tokens) else None
            if next_tok != "-":
                raise NmapExecutionError(
                    "Flaga -oX w --nmap-args może wskazywać wyłącznie na '-'."
                )
            skip_next = True
            continue
        if token.startswith("-oX") and token != "-oX-":
            raise NmapExecutionError(
                f"Niedozwolona flaga wyjścia Nmap w --nmap-args: {token}"
            )
        if token in {"-sV", "-oX-"}:
            continue
        sanitized.append(token)
    return sanitized


def _has_port_flag(tokens: list[str]) -> bool:
    return any(
        t in {"-p", "-F"}
        or t.startswith("--top-ports")
        or (t.startswith("-p") and len(t) > 2 and (t[2].isdigit() or t[2] == "-"))
        for t in tokens
    )


def _has_timing_flag(tokens: list[str]) -> bool:
    return any(
        t == "-T" or (t.startswith("-T") and len(t) == 3 and t[2].isdigit())
        for t in tokens
    )


def _has_rate_flag(tokens: list[str]) -> bool:
    return any(
        t in {"--min-rate", "--max-rate"}
        or t.startswith("--min-rate=")
        or t.startswith("--max-rate=")
        for t in tokens
    )


def _has_script_flag(tokens: list[str]) -> bool:
    return any(
        t == "-sC" or t == "--script" or t.startswith("--script=")
        for t in tokens
    )


def build_nmap_command(
    target: str,
    ports: str | None = None,
    timing: int | None = None,
    extra_args: str | None = None,
    scripts: bool = False,
) -> list[str]:
    """Build a safe Nmap argument vector enforcing -sV and XML stdout output."""
    validated_target = validate_target(target)
    extra_tokens = _validate_extra_args(extra_args) if extra_args else []
    cmd = ["nmap", "-sV", "-oX", "-"]

    if ports is not None and ports != "":
        if ports == "-":
            cmd.append("-p-")
        elif ports.startswith("-") or not _PORTS_RE.match(ports):
            raise NmapExecutionError(f"Nieprawidłowa specyfikacja portów: {ports}")
        else:
            cmd.extend(["-p", ports])
    elif not _has_port_flag(extra_tokens):
        if DEFAULT_NMAP_PORTS == "-":
            cmd.append("-p-")
        elif DEFAULT_NMAP_PORTS:
            cmd.extend(["-p", DEFAULT_NMAP_PORTS])

    if timing is not None:
        if not isinstance(timing, int) or timing < 0 or timing > 5:
            raise NmapExecutionError("Parametr timing (-T) musi być liczbą z zakresu 0..5.")
        cmd.extend(["-T", str(timing)])
    elif DEFAULT_NMAP_TIMING is not None and not _has_timing_flag(extra_tokens):
        cmd.append(f"-T{DEFAULT_NMAP_TIMING}")

    if DEFAULT_NMAP_MIN_RATE is not None and not _has_rate_flag(extra_tokens):
        cmd.extend(["--min-rate", str(DEFAULT_NMAP_MIN_RATE)])

    if scripts and not _has_script_flag(extra_tokens):
        cmd.append(f"--script={DEFAULT_NMAP_SCRIPTS}")

    if extra_tokens:
        cmd.extend(extra_tokens)

    cmd.extend(["--", validated_target])
    return cmd


async def run_nmap_scan(
    target: str,
    ports: str | None = None,
    timing: int | None = None,
    extra_args: str | None = None,
    timeout: int = 300,
    scripts: bool = False,
) -> str:
    """Execute Nmap as a subprocess (without shell=True) and return raw XML stdout."""
    if shutil.which("nmap") is None:
        raise NmapExecutionError("Nie znaleziono binarnego pliku 'nmap' w PATH.")

    cmd = build_nmap_command(
        target=target,
        ports=ports,
        timing=timing,
        extra_args=extra_args,
        scripts=scripts,
    )

    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )

    try:
        stdout_bytes, stderr_bytes = await asyncio.wait_for(
            proc.communicate(),
            timeout=timeout,
        )
    except TimeoutError as exc:
        proc.kill()
        await proc.wait()
        raise NmapExecutionError(
            f"Przekroczono limit czasu ({timeout}s) dla skanu Nmap."
        ) from exc

    stdout_text = stdout_bytes.decode("utf-8", errors="replace")
    stderr_text = stderr_bytes.decode("utf-8", errors="replace").strip()

    if proc.returncode != 0:
        msg = stderr_text or f"Nmap zakończył się kodem błędu {proc.returncode}."
        raise NmapExecutionError(msg)

    if "<nmaprun" not in stdout_text:
        raise NmapExecutionError(
            stderr_text or "Nmap nie zwrócił poprawnego strumienia XML (<nmaprun>)."
        )

    return stdout_text
