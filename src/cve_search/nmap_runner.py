"""Safe asynchronous Nmap subprocess wrapper without shell interpolation."""

import asyncio
from collections.abc import Callable
import re
import shlex
import shutil

from cve_search.config import (
    DEFAULT_NMAP_MIN_RATE,
    DEFAULT_NMAP_PN,
    DEFAULT_NMAP_PORTS,
    DEFAULT_NMAP_SCRIPTS,
    DEFAULT_NMAP_TIMING,
)

_TARGET_RE = re.compile(r"^[A-Za-z0-9.:/_,-]+$")
_PORTS_RE = re.compile(r"^[0-9A-Za-z,:_-]+$")
_DURATION_RE = re.compile(r"^[0-9]+(?:ms|s|m|h)?$")
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+$")
_VALID_TIMING_VALUES = frozenset({"0", "1", "2", "3", "4", "5"})
_VALID_VERSION_INTENSITY_VALUES = frozenset({str(i) for i in range(10)})

_ALLOWED_BOOL_FLAGS = frozenset(
    {
        "-Pn",
        "-P0",
        "-PE",
        "-sn",
        "-sT",
        "-sS",
        "-sU",
        "-sC",
        "-F",
        "-n",
        "-R",
        "-4",
        "-6",
        "-r",
        "--open",
        "--reason",
        "--version-light",
        "--version-all",
        "--disable-arp-ping",
        "--defeat-rst-ratelimit",
        "--randomize-hosts",
    }
)


def _is_positive_int(val: str) -> bool:
    return bool(_ASCII_DIGITS_RE.fullmatch(val)) and int(val) >= 1


def _is_non_negative_int(val: str) -> bool:
    return bool(_ASCII_DIGITS_RE.fullmatch(val))


def _is_version_intensity(val: str) -> bool:
    return val in _VALID_VERSION_INTENSITY_VALUES


def _is_duration(val: str) -> bool:
    return bool(_DURATION_RE.fullmatch(val))


def _is_valid_port_spec(val: str, *, allow_all: bool = True) -> bool:
    if not val:
        return False
    if val == "-":
        return allow_all
    return not val.startswith("-") and bool(_PORTS_RE.fullmatch(val))


_VALUE_FLAG_VALIDATORS: dict[str, Callable[[str], bool]] = {
    "--top-ports": _is_positive_int,
    "--min-rate": _is_positive_int,
    "--max-rate": _is_positive_int,
    "--max-retries": _is_non_negative_int,
    "--version-intensity": _is_version_intensity,
    "--host-timeout": _is_duration,
    "--scan-delay": _is_duration,
    "--max-scan-delay": _is_duration,
    "--min-hostgroup": _is_positive_int,
    "--max-hostgroup": _is_positive_int,
    "--min-parallelism": _is_positive_int,
    "--max-parallelism": _is_positive_int,
}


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
    """Parse and strictly validate extra Nmap CLI arguments against an allowlist."""
    try:
        tokens = shlex.split(extra_args)
    except ValueError as exc:
        raise NmapExecutionError(f"Błąd parsowania --nmap-args: {exc}") from exc

    sanitized: list[str] = []
    idx = 0
    total = len(tokens)
    while idx < total:
        token = tokens[idx]

        # Normalized-away flags already enforced by build_nmap_command
        if token in {"-sV", "-oX-"}:
            idx += 1
            continue
        if token == "-oX":
            next_tok = tokens[idx + 1] if idx + 1 < total else None
            if next_tok != "-":
                raise NmapExecutionError(
                    "Flaga -oX w --nmap-args może wskazywać wyłącznie na '-'."
                )
            idx += 2
            continue

        # Internal meta-flag allowing users to opt out of default -Pn
        if token == "--disable-pn":
            sanitized.append(token)
            idx += 1
            continue

        # Allowed standalone boolean flags
        if token in _ALLOWED_BOOL_FLAGS:
            sanitized.append(token)
            idx += 1
            continue

        # Host discovery probe flags with optional portlist (-PS, -PA, -PS22,80)
        if token in {"-PS", "-PA"}:
            sanitized.append(token)
            idx += 1
            continue
        if token.startswith(("-PS", "-PA")) and len(token) > 3:
            if not _is_valid_port_spec(token[3:], allow_all=False):
                raise NmapExecutionError(
                    f"Nieprawidłowa specyfikacja portów w --nmap-args: {token}"
                )
            sanitized.append(token)
            idx += 1
            continue

        # Port specification (-p-, -p <spec>, -p<spec>)
        if token == "-p-":
            sanitized.append("-p-")
            idx += 1
            continue
        if token == "-p":
            if idx + 1 >= total:
                raise NmapExecutionError("Brak wartości dla flagi -p w --nmap-args.")
            val = tokens[idx + 1]
            if not _is_valid_port_spec(val, allow_all=True):
                raise NmapExecutionError(
                    f"Nieprawidłowa specyfikacja portów dla -p w --nmap-args: {val}"
                )
            if val == "-":
                sanitized.append("-p-")
            else:
                sanitized.extend(["-p", val])
            idx += 2
            continue
        if token.startswith("-p") and len(token) > 2:
            val = token[2:]
            if not _is_valid_port_spec(val, allow_all=False):
                raise NmapExecutionError(
                    f"Nieprawidłowa specyfikacja portów w --nmap-args: {token}"
                )
            sanitized.append(token)
            idx += 1
            continue

        # Timing template (-T <0..5>, -T<0..5>)
        if token == "-T":
            if idx + 1 >= total:
                raise NmapExecutionError("Brak wartości dla flagi -T w --nmap-args.")
            val = tokens[idx + 1]
            if val not in _VALID_TIMING_VALUES:
                raise NmapExecutionError(
                    f"Nieprawidłowa wartość timing dla -T w --nmap-args: {val} (dozwolone 0..5)."
                )
            sanitized.extend(["-T", val])
            idx += 2
            continue
        if token.startswith("-T") and len(token) > 2:
            val = token[2:]
            if val not in _VALID_TIMING_VALUES:
                raise NmapExecutionError(
                    f"Nieprawidłowa wartość timing w --nmap-args: {token} (dozwolone 0..5)."
                )
            sanitized.append(token)
            idx += 1
            continue

        # Long value flags in --flag=val form
        if token.startswith("--") and "=" in token:
            flag, val = token.split("=", 1)
            validator = _VALUE_FLAG_VALIDATORS.get(flag)
            if validator is None:
                raise NmapExecutionError(
                    f"Niedozwolona flaga Nmap w --nmap-args: {token}"
                )
            if not validator(val):
                raise NmapExecutionError(
                    f"Nieprawidłowa wartość dla flagi {flag} w --nmap-args: {val}"
                )
            sanitized.append(token)
            idx += 1
            continue

        # Long value flags in --flag val form
        if token in _VALUE_FLAG_VALIDATORS:
            if idx + 1 >= total:
                raise NmapExecutionError(
                    f"Brak wartości dla flagi {token} w --nmap-args."
                )
            val = tokens[idx + 1]
            if not _VALUE_FLAG_VALIDATORS[token](val):
                raise NmapExecutionError(
                    f"Nieprawidłowa wartość dla flagi {token} w --nmap-args: {val}"
                )
            sanitized.extend([token, val])
            idx += 2
            continue

        raise NmapExecutionError(
            f"Niedozwolony argument Nmap w --nmap-args: {token}"
        )

    return sanitized


def _has_port_flag(tokens: list[str]) -> bool:
    return any(
        t in {"-p", "-F"}
        or t == "--top-ports"
        or t.startswith("--top-ports=")
        or (t.startswith("-p") and len(t) > 2)
        for t in tokens
    )


def _has_timing_flag(tokens: list[str]) -> bool:
    return any(
        t == "-T" or (t.startswith("-T") and len(t) == 3 and t[2] in _VALID_TIMING_VALUES)
        for t in tokens
    )


def _has_rate_flag(tokens: list[str]) -> bool:
    return any(
        t in {"--min-rate", "--max-rate"}
        or t.startswith("--min-rate=")
        or t.startswith("--max-rate=")
        for t in tokens
    )


def _has_host_discovery_flag(tokens: list[str]) -> bool:
    return any(
        t in {"-Pn", "-P0", "-PE", "-sn"} or t.startswith(("-PS", "-PA"))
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
    raw_extra_tokens = _validate_extra_args(extra_args) if extra_args else []
    disable_pn = "--disable-pn" in raw_extra_tokens
    extra_tokens = [t for t in raw_extra_tokens if t != "--disable-pn"]

    cmd = ["nmap", "-sV", "-oX", "-"]

    if DEFAULT_NMAP_PN and not disable_pn and not _has_host_discovery_flag(extra_tokens):
        cmd.append("-Pn")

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
    except (TimeoutError, asyncio.TimeoutError) as exc:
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
