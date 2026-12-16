"""Tests for SearchSploitClient with mocked subprocess output."""

import asyncio
import json
from unittest.mock import AsyncMock, MagicMock, patch

from cve_search.cache import SqliteCache
from cve_search.models import ServiceTarget
from cve_search.sources.base import SourceResult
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
    assert not hasattr(client, "last_warnings")
    with (
        patch("shutil.which", return_value="/usr/bin/searchsploit"),
        patch("asyncio.create_subprocess_exec", new=AsyncMock(return_value=proc_mock)),
    ):
        res = await client.search_service("vsftpd", "2.3.4")

    assert isinstance(res, SourceResult)
    assert res.warnings == []
    # vsftpd 2.3.2 is filtered out as MISMATCH for 2.3.4; 2.3.4 and unversioned Custom Daemon survive
    assert len(res.candidates) == 2
    first = res.candidates[0]
    assert first.vuln_id == "CVE-2011-2523"
    assert first.exploits[0].exploit_id == "17491"
    assert first.exploits[0].verified is True
    assert first.raw_metadata.get("has_metasploit") is True

    no_cve = res.candidates[1]
    assert no_cve.vuln_id == "EDB-99999"


async def test_searchsploit_missing_binary_graceful() -> None:
    client = SearchSploitClient()
    with patch("shutil.which", return_value=None):
        res = await client.search_service("nginx", "1.24.0")
    assert res.candidates == []
    assert any("searchsploit" in w for w in res.warnings)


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
        first, w1 = await client.search_by_cve("CVE-2021-41773")
        second, w2 = await client.search_by_cve("CVE-2021-41773")

    assert w1 == []
    assert w2 == []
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
        res_bad = await client.search_service("-m -x", "-v")
        assert res_bad.candidates == []
        assert exec_mock.await_count == 0

        await client.search_service("-m nginx", "1.24.0")
        assert exec_mock.await_count >= 1
        for call in exec_mock.call_args_list:
            assert "-m" not in call.args

        exec_mock.reset_mock()
        assert await client.search_by_cve("CVE-bad;id") == ([], [])
        assert await client.search_by_cve("-m") == ([], [])
        assert exec_mock.await_count == 0


async def test_searchsploit_exploit_ref_non_aliasing_across_multiple_cves() -> None:
    payload = {
        "RESULTS_EXPLOIT": [
            {
                "Title": "Apache HTTP Server 2.4.49 - Path Traversal & RCE",
                "EDB-ID": "50383",
                "Type": "webapps",
                "Platform": "multiple",
                "Verified": "0",
                "Codes": "CVE-2021-41773;CVE-2021-42013",
                "Path": "/usr/share/exploitdb/exploits/multiple/webapps/50383.sh",
            }
        ]
    }
    proc_mock = AsyncMock()
    proc_mock.returncode = 0
    proc_mock.communicate = AsyncMock(return_value=(json.dumps(payload).encode("utf-8"), b""))

    client = SearchSploitClient()
    with (
        patch("shutil.which", return_value="/usr/bin/searchsploit"),
        patch("asyncio.create_subprocess_exec", new=AsyncMock(return_value=proc_mock)),
    ):
        res = await client.search_service("Apache", "2.4.49")

    assert len(res.candidates) == 2
    assert {c.vuln_id for c in res.candidates} == {"CVE-2021-41773", "CVE-2021-42013"}
    assert res.candidates[0].exploits[0] is not res.candidates[1].exploits[0]
    res.candidates[0].exploits[0].verified = True
    assert res.candidates[1].exploits[0].verified is False


async def test_searchsploit_filters_mismatch_before_slicing_50() -> None:
    # 60 mismatching rows followed by 2 exact matches must NOT lose the 2 matches to [:50]
    rows = [
        {
            "Title": f"Apache HTTP Server 1.3.{i} - Old Bug",
            "EDB-ID": str(10000 + i),
            "Type": "webapps",
            "Platform": "linux",
            "Verified": "0",
            "Codes": "",
            "Path": f"/tmp/{10000 + i}.py",
        }
        for i in range(60)
    ]
    rows.extend(
        [
            {
                "Title": "Apache HTTP Server 2.4.49 - Path Traversal",
                "EDB-ID": "50383",
                "Type": "webapps",
                "Platform": "multiple",
                "Verified": "1",
                "Codes": "CVE-2021-41773",
                "Path": "/tmp/50383.sh",
            },
            {
                "Title": "Apache HTTP Server 2.4.49 - Remote Code Execution",
                "EDB-ID": "50406",
                "Type": "webapps",
                "Platform": "multiple",
                "Verified": "1",
                "Codes": "CVE-2021-42013",
                "Path": "/tmp/50406.sh",
            },
        ]
    )

    # First query (versioned) returns empty; fallback returns all 62 rows
    empty_proc = AsyncMock()
    empty_proc.returncode = 0
    empty_proc.communicate = AsyncMock(return_value=(b'{"RESULTS_EXPLOIT": []}', b""))

    full_proc = AsyncMock()
    full_proc.returncode = 0
    full_proc.communicate = AsyncMock(
        return_value=(json.dumps({"RESULTS_EXPLOIT": rows}).encode("utf-8"), b"")
    )

    client = SearchSploitClient()
    with (
        patch("shutil.which", return_value="/usr/bin/searchsploit"),
        patch(
            "asyncio.create_subprocess_exec",
            new=AsyncMock(side_effect=[empty_proc, full_proc]),
        ),
    ):
        res = await client.search_service("Apache", "2.4.49")

    assert [c.vuln_id for c in res.candidates] == ["CVE-2021-41773", "CVE-2021-42013"]


async def test_searchsploit_multi_query_terms_and_deduplication() -> None:
    calls_seen: list[tuple[str, ...]] = []

    async def _fake_exec(*args: str, **kwargs: object) -> AsyncMock:
        calls_seen.append(args)
        proc = AsyncMock()
        proc.returncode = 0
        if "httpd" in args:
            payload = {
                "RESULTS_EXPLOIT": [
                    {
                        "Title": "Apache 2.4.49 - Traversal",
                        "EDB-ID": "50383",
                        "Codes": "CVE-2021-41773",
                    }
                ]
            }
        elif "server" in args:
            # Duplicate EDB-ID 50383 plus one new EDB-ID 50406
            payload = {
                "RESULTS_EXPLOIT": [
                    {
                        "Title": "Apache 2.4.49 - Traversal",
                        "EDB-ID": "50383",
                        "Codes": "CVE-2021-41773",
                    },
                    {
                        "Title": "Apache HTTP Server 2.4.49 - RCE",
                        "EDB-ID": "50406",
                        "Codes": "CVE-2021-42013",
                    },
                ]
            }
        else:
            payload = {"RESULTS_EXPLOIT": []}
        proc.communicate = AsyncMock(return_value=(json.dumps(payload).encode("utf-8"), b""))
        return proc

    target = ServiceTarget(
        host="10.0.0.1",
        port=80,
        protocol="tcp",
        state="open",
        service_name="http",
        raw_product="Apache httpd",
        raw_version="2.4.49",
        canonical_vendor="apache",
        canonical_product="http_server",
        clean_version="2.4.49",
    )

    client = SearchSploitClient()
    with (
        patch("shutil.which", return_value="/usr/bin/searchsploit"),
        patch("asyncio.create_subprocess_exec", side_effect=_fake_exec),
    ):
        res = await client.search_service("Apache httpd", "2.4.49", target=target)

    # Should have tried product+ver, first-word+ver, canonical_product+ver, vendor+product+ver
    term_lists = [list(c[2:]) for c in calls_seen]
    assert ["Apache", "httpd", "2.4"] in term_lists
    assert ["Apache", "2.4"] in term_lists
    assert ["http", "server", "2.4"] in term_lists
    assert ["apache", "http", "server", "2.4"] in term_lists

    # Deduplicated by EDB-ID -> exactly 2 candidates
    assert [c.vuln_id for c in res.candidates] == ["CVE-2021-41773", "CVE-2021-42013"]


async def test_searchsploit_timeout_and_corrupted_cache(tmp_cache: SqliteCache) -> None:
    tmp_cache.set("edb_cve", "CVE-2024-1234", ["not-a-dict"])

    proc_mock = AsyncMock()
    proc_mock.kill = MagicMock()
    proc_mock.wait = AsyncMock()
    proc_mock.communicate = AsyncMock(side_effect=asyncio.TimeoutError)

    client = SearchSploitClient(timeout=1, cache=tmp_cache)
    with (
        patch("shutil.which", return_value="/usr/bin/searchsploit"),
        patch("asyncio.create_subprocess_exec", new=AsyncMock(return_value=proc_mock)),
    ):
        exploits, warnings = await client.search_by_cve("CVE-2024-1234")

    assert exploits == []
    assert any("limit czasu" in w for w in warnings)


async def test_searchsploit_search_by_cve_singleflight_coalescing() -> None:
    payload = {
        "RESULTS_EXPLOIT": [
            {
                "Title": "ExampleHTTPAPI 2.0 - Remote Code Execution",
                "EDB-ID": "90001",
                "Type": "webapps",
                "Platform": "multiple",
                "Verified": "1",
                "Codes": "CVE-2099-0001",
                "Path": "/tmp/synthetic/90001.py",
            }
        ]
    }

    async def _slow_exec(*args: str, **kwargs: object) -> AsyncMock:
        await asyncio.sleep(0.02)
        proc = AsyncMock()
        proc.returncode = 0
        proc.communicate = AsyncMock(
            return_value=(json.dumps(payload).encode("utf-8"), b"")
        )
        return proc

    client = SearchSploitClient(no_cache=True)
    with (
        patch("shutil.which", return_value="/usr/bin/searchsploit"),
        patch("asyncio.create_subprocess_exec", side_effect=_slow_exec) as exec_mock,
    ):
        results = await asyncio.gather(*(client.search_by_cve("CVE-2099-0001") for _ in range(4)))

    assert exec_mock.call_count == 1
    for exploits, warns in results:
        assert warns == []
        assert len(exploits) == 1
        assert exploits[0].exploit_id == "90001"
    assert results[0][0][0] is not results[1][0][0]
    results[0][0][0].verified = False
    assert results[1][0][0].verified is True
