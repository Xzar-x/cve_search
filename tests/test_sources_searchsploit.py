"""Tests for SearchSploitClient with mocked subprocess output."""

import json
from unittest.mock import AsyncMock, patch

from cve_search.cache import SqliteCache
from cve_search.sources.searchsploit import SearchSploitClient

SAMPLE_SEARCHSPLOIT_JSON = {
    "SEARCH": "vsftpd 2.3",
    "RESULTS_EXPLOIT": [
        {
            "Title": "vsftpd 2.3.4 - Backdoor Command Execution (Metasploit)",
            "EDB-ID": "17491",
            "Date_Published": "2011-07-05",
            "Type": "remote",
            "Platform": "unix",
            "Verified": "1",
            "Codes": "OSVDB-73573;CVE-2011-2523",
            "Tags": "Metasploit Framework (MSF)",
            "Path": "/usr/share/exploitdb/exploits/unix/remote/17491.rb",
        },
        {
            "Title": "vsftpd 2.3.2 - Denial of Service",
            "EDB-ID": "16270",
            "Date_Published": "2011-03-02",
            "Type": "dos",
            "Platform": "linux",
            "Verified": "1",
            "Codes": "CVE-2011-0762",
            "Tags": "",
            "Path": "/usr/share/exploitdb/exploits/linux/dos/16270.c",
        },
        {
            "Title": "Custom Daemon - Buffer Overflow",
            "EDB-ID": "99999",
            "Date_Published": "2020-01-01",
            "Type": "remote",
            "Platform": "linux",
            "Verified": "0",
            "Codes": "",
            "Tags": "",
            "Path": "/usr/share/exploitdb/exploits/linux/remote/99999.py",
        },
    ],
}


async def test_searchsploit_search_service_parses_cve_and_edb() -> None:
    proc_mock = AsyncMock()
    proc_mock.returncode = 0
    proc_mock.communicate = AsyncMock(
        return_value=(json.dumps(SAMPLE_SEARCHSPLOIT_JSON).encode("utf-8"), b"")
    )

    client = SearchSploitClient()
    with (
        patch("shutil.which", return_value="/usr/bin/searchsploit"),
        patch("asyncio.create_subprocess_exec", new=AsyncMock(return_value=proc_mock)),
    ):
        results = await client.search_service("vsftpd", "2.3.4")

    assert len(results) == 3
    first = results[0]
    assert first.vuln_id == "CVE-2011-2523"
    assert first.exploits[0].exploit_id == "17491"
    assert first.exploits[0].verified is True
    assert first.raw_metadata.get("has_metasploit") is True

    no_cve = results[2]
    assert no_cve.vuln_id == "EDB-99999"


async def test_searchsploit_missing_binary_graceful() -> None:
    client = SearchSploitClient()
    with patch("shutil.which", return_value=None):
        results = await client.search_service("nginx", "1.24.0")
    assert results == []
    assert any("searchsploit" in w for w in client.last_warnings)


async def test_searchsploit_by_cve_uses_cache(tmp_cache: SqliteCache) -> None:
    payload = {
        "RESULTS_EXPLOIT": [
            {
                "Title": "Apache HTTP Server 2.4.49 - Path Traversal & RCE",
                "EDB-ID": "50383",
                "Type": "webapps",
                "Platform": "multiple",
                "Verified": "1",
                "Codes": "CVE-2021-41773",
                "Path": "/usr/share/exploitdb/exploits/multiple/webapps/50383.sh",
            }
        ]
    }
    proc_mock = AsyncMock()
    proc_mock.returncode = 0
    proc_mock.communicate = AsyncMock(return_value=(json.dumps(payload).encode("utf-8"), b""))

    client = SearchSploitClient(cache=tmp_cache)
    with (
        patch("shutil.which", return_value="/usr/bin/searchsploit"),
        patch("asyncio.create_subprocess_exec", new=AsyncMock(return_value=proc_mock)) as exec_mock,
    ):
        first = await client.search_by_cve("CVE-2021-41773")
        second = await client.search_by_cve("CVE-2021-41773")

    assert len(first) == 1
    assert first[0].exploit_id == "50383"
    assert len(second) == 1
    assert exec_mock.await_count == 1


async def test_searchsploit_rejects_flag_injection() -> None:
    proc_mock = AsyncMock()
    proc_mock.returncode = 0
    proc_mock.communicate = AsyncMock(return_value=(b'{"RESULTS_EXPLOIT": []}', b""))

    client = SearchSploitClient()
    with (
        patch("shutil.which", return_value="/usr/bin/searchsploit"),
        patch("asyncio.create_subprocess_exec", new=AsyncMock(return_value=proc_mock)) as exec_mock,
    ):
        assert await client.search_service("-m -x", "-v") == []
        assert exec_mock.await_count == 0

        await client.search_service("-m nginx", "1.24.0")
        assert exec_mock.await_count >= 1
        for call in exec_mock.call_args_list:
            assert "-m" not in call.args

        exec_mock.reset_mock()
        assert await client.search_by_cve("CVE-bad;id") == []
        assert await client.search_by_cve("-m") == []
        assert exec_mock.await_count == 0
