"""Tests for safe Nmap subprocess runner and target validation."""

import asyncio
from unittest.mock import AsyncMock, patch

import pytest

from cve_search.nmap_runner import (
    NmapExecutionError,
    build_nmap_command,
    run_nmap_scan,
    validate_target,
)


@pytest.mark.parametrize(
    "valid",
    ["10.10.10.10", "192.168.1.0/24", "scanme.nmap.org", "10.0.0.1,10.0.0.2", "10.10.10.1-50"],
)
def test_validate_target_accepts_valid(valid: str) -> None:
    assert validate_target(valid) == valid


@pytest.mark.parametrize(
    "invalid",
    ["", "   ", "-oX", "--script=vuln", "10.0.0.1; rm -rf /", "10.0.0.1 && id", "10.0.0.1 10.0.0.2", "host$(id)"],
)
def test_validate_target_rejects_dangerous(invalid: str) -> None:
    with pytest.raises(NmapExecutionError):
        validate_target(invalid)


def test_build_nmap_command_defaults() -> None:
    cmd = build_nmap_command("10.10.10.10")
    assert cmd == [
        "nmap",
        "-sV",
        "-oX",
        "-",
        "-Pn",
        "-p-",
        "-T4",
        "--min-rate",
        "1500",
        "--",
        "10.10.10.10",
    ]


def test_build_nmap_command_enforces_safe_flags() -> None:
    cmd = build_nmap_command("10.10.10.10", ports="22,80", timing=4, extra_args="-Pn --top-ports 100")
    assert cmd[:4] == ["nmap", "-sV", "-oX", "-"]
    assert "-p" in cmd and "22,80" in cmd
    assert "-T" in cmd and "4" in cmd
    assert "--min-rate" in cmd and "1500" in cmd
    assert cmd.count("-Pn") == 1
    assert cmd[-2:] == ["--", "10.10.10.10"]


def test_build_nmap_command_pn_overrides() -> None:
    cmd_disable = build_nmap_command("10.10.10.10", extra_args="--disable-pn")
    assert "-Pn" not in cmd_disable
    assert "--disable-pn" not in cmd_disable

    for discovery_flag in ("-P0", "-PE", "-PS", "-PS22,80", "-PA80,443", "-sn"):
        cmd = build_nmap_command("10.10.10.10", extra_args=discovery_flag)
        assert "-Pn" not in cmd
        assert discovery_flag in cmd


def test_build_nmap_command_allows_overriding_defaults() -> None:
    cmd = build_nmap_command(
        "10.10.10.10",
        ports="-",
        timing=5,
        extra_args="--min-rate 1000 -Pn",
    )
    assert "-p-" in cmd
    assert "-T" in cmd and "5" in cmd
    assert cmd.count("--min-rate") == 1
    assert cmd.count("-Pn") == 1
    assert "1000" in cmd and "1500" not in cmd

    cmd_extra_override = build_nmap_command(
        "10.10.10.10",
        extra_args="--top-ports 100 -T3 --min-rate=2000",
    )
    assert "-p-" not in cmd_extra_override
    assert "-T4" not in cmd_extra_override
    assert "1500" not in cmd_extra_override
    assert "-Pn" in cmd_extra_override
    assert "--top-ports" in cmd_extra_override
    assert "-T3" in cmd_extra_override
    assert "--min-rate=2000" in cmd_extra_override


def test_build_nmap_command_scripts_flag() -> None:
    cmd = build_nmap_command("10.10.10.10", scripts=True)
    assert "--script=http-title,http-auth,http-headers,ssh-auth-methods" in cmd

    cmd_sc = build_nmap_command("10.10.10.10", extra_args="-sC", scripts=True)
    assert "-sC" in cmd_sc
    assert not any("http-auth" in arg for arg in cmd_sc)


@pytest.mark.parametrize(
    "safe_extra,expected_tokens",
    [
        ("-Pn", ["-Pn"]),
        ("--top-ports 100", ["--top-ports", "100"]),
        ("--min-rate=2000", ["--min-rate=2000"]),
        ("-sU --open", ["-sU", "--open"]),
        ("--host-timeout 30s", ["--host-timeout", "30s"]),
        ("-sC --reason --version-light", ["-sC", "--reason", "--version-light"]),
        (
            "-sT -n -4 --max-retries 0 --version-intensity 5 --scan-delay=100ms --max-scan-delay 2s",
            ["-sT", "-n", "-4", "--max-retries", "0", "--version-intensity", "5", "--scan-delay=100ms", "--max-scan-delay", "2s"],
        ),
        (
            "-p22,80 -T 2 --min-hostgroup 4 --max-hostgroup=16 --min-parallelism 10 --max-parallelism=50 -r",
            ["-p22,80", "-T", "2", "--min-hostgroup", "4", "--max-hostgroup=16", "--min-parallelism", "10", "--max-parallelism=50", "-r"],
        ),
        (
            "--disable-arp-ping --defeat-rst-ratelimit --randomize-hosts --version-all -sV -oX -",
            ["--disable-arp-ping", "--defeat-rst-ratelimit", "--randomize-hosts", "--version-all"],
        ),
        ("-p - -oX-", ["-p-"]),
    ],
)
def test_build_nmap_command_allowlist_accepts_safe_flags(
    safe_extra: str, expected_tokens: list[str]
) -> None:
    cmd = build_nmap_command("10.10.10.10", extra_args=safe_extra)
    assert cmd[:4] == ["nmap", "-sV", "-oX", "-"]
    for tok in expected_tokens:
        assert tok in cmd
    assert cmd.count("-sV") == 1
    assert cmd.count("-oX") == 1
    assert cmd[-2:] == ["--", "10.10.10.10"]


@pytest.mark.parametrize(
    "bad_extra",
    [
        "-oN out.txt",
        "-oA scan",
        "-oG grep.txt",
        "-oS script.txt",
        "-oX file.xml",
        "-oXfile.xml",
        "-iL hosts.txt",
        "--script=http-enum",
        "--script vuln",
        "--script-args user=admin",
        "--stylesheet=evil.xsl",
        "--stylesheet evil.xsl",
        "--webxml",
        "--datadir /tmp/nmap",
        "--servicedb /tmp/services",
        "--versiondb /tmp/probes",
        "--resume scan.gnmap",
        "--append-output",
        "--unknown-flag",
        "-Z",
        "10.10.10.2",
        "--min-rate 0",
        "--min-rate -10",
        "--min-rate abc",
        "--min-rate=0",
        "--min-rate",
        "--top-ports=0",
        "--max-retries -1",
        "--version-intensity 10",
        "-T6",
        "-T 9",
        "--host-timeout 30x",
        "--host-timeout=abc",
        "-p ;id",
        "-PS;id",
        "-p",
        "-T",
    ],
)
def test_build_nmap_command_allowlist_rejects_dangerous_or_invalid(bad_extra: str) -> None:
    with pytest.raises(NmapExecutionError):
        build_nmap_command("10.10.10.10", extra_args=bad_extra)


async def test_run_nmap_scan_success() -> None:
    proc_mock = AsyncMock()
    proc_mock.returncode = 0
    proc_mock.communicate = AsyncMock(return_value=(b"<nmaprun></nmaprun>", b""))

    with (
        patch("shutil.which", return_value="/usr/bin/nmap"),
        patch("asyncio.create_subprocess_exec", new=AsyncMock(return_value=proc_mock)) as exec_mock,
    ):
        xml = await run_nmap_scan("10.10.10.10", ports="22")
        assert "<nmaprun>" in xml
        exec_mock.assert_awaited_once()
        args = exec_mock.call_args.args
        assert args[0] == "nmap"
        assert "-sV" in args
        assert "-oX" in args
        assert "-Pn" in args


async def test_run_nmap_scan_nonzero_exit_raises() -> None:
    proc_mock = AsyncMock()
    proc_mock.returncode = 1
    proc_mock.communicate = AsyncMock(return_value=(b"", b"Permission denied"))

    with (
        patch("shutil.which", return_value="/usr/bin/nmap"),
        patch("asyncio.create_subprocess_exec", new=AsyncMock(return_value=proc_mock)),
    ):
        with pytest.raises(NmapExecutionError, match="Permission denied"):
            await run_nmap_scan("10.10.10.10")


@pytest.mark.parametrize("exc_cls", [TimeoutError, asyncio.TimeoutError])
async def test_run_nmap_scan_timeout_kills_process(exc_cls: type[BaseException]) -> None:
    proc_mock = AsyncMock()
    proc_mock.kill = lambda: None
    proc_mock.wait = AsyncMock(return_value=None)
    proc_mock.communicate = AsyncMock(side_effect=exc_cls())

    with (
        patch("shutil.which", return_value="/usr/bin/nmap"),
        patch("asyncio.create_subprocess_exec", new=AsyncMock(return_value=proc_mock)),
    ):
        with pytest.raises(NmapExecutionError, match="limit czasu"):
            await run_nmap_scan("10.10.10.10", timeout=1)
