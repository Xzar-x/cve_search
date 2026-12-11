"""Tests for safe Nmap subprocess runner and target validation."""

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
        "-p-",
        "-T4",
        "--min-rate",
        "5000",
        "--",
        "10.10.10.10",
    ]


def test_build_nmap_command_enforces_safe_flags() -> None:
    cmd = build_nmap_command("10.10.10.10", ports="22,80", timing=4, extra_args="-Pn --top-ports 100")
    assert cmd[:4] == ["nmap", "-sV", "-oX", "-"]
    assert "-p" in cmd and "22,80" in cmd
    assert "-T" in cmd and "4" in cmd
    assert "--min-rate" in cmd and "5000" in cmd
    assert "-Pn" in cmd
    assert cmd[-2:] == ["--", "10.10.10.10"]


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
    assert "1000" in cmd and "5000" not in cmd

    cmd_extra_override = build_nmap_command(
        "10.10.10.10",
        extra_args="--top-ports 100 -T3 --min-rate=2000",
    )
    assert "-p-" not in cmd_extra_override
    assert "-T4" not in cmd_extra_override
    assert "5000" not in cmd_extra_override
    assert "--top-ports" in cmd_extra_override
    assert "-T3" in cmd_extra_override
    assert "--min-rate=2000" in cmd_extra_override


def test_build_nmap_command_scripts_flag() -> None:
    cmd = build_nmap_command("10.10.10.10", scripts=True)
    assert "--script=http-title,http-auth,http-headers,ssh-auth-methods" in cmd

    cmd_override = build_nmap_command("10.10.10.10", extra_args="--script=http-enum", scripts=True)
    assert cmd_override.count("--script=http-enum") == 1
    assert not any("http-auth" in arg for arg in cmd_override)


@pytest.mark.parametrize("bad_extra", ["-oN out.txt", "-oA scan", "-oG grep.txt", "-oX file.xml"])
def test_build_nmap_command_rejects_output_override(bad_extra: str) -> None:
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


async def test_run_nmap_scan_timeout_kills_process() -> None:
    proc_mock = AsyncMock()
    proc_mock.kill = lambda: None
    proc_mock.wait = AsyncMock(return_value=None)
    proc_mock.communicate = AsyncMock(side_effect=TimeoutError())

    with (
        patch("shutil.which", return_value="/usr/bin/nmap"),
        patch("asyncio.create_subprocess_exec", new=AsyncMock(return_value=proc_mock)),
    ):
        with pytest.raises(NmapExecutionError, match="limit czasu"):
            await run_nmap_scan("10.10.10.10", timeout=1)
