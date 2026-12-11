"""Tests for SQLite TTL cache."""

from unittest.mock import patch

from cve_search.cache import SqliteCache


def test_cache_set_get_and_ttl_expiry(tmp_cache: SqliteCache) -> None:
    with patch("cve_search.cache.time.time", return_value=1000.0):
        tmp_cache.set("nvd", "nginx:1.24.0", [{"vuln_id": "CVE-2023-44487"}], ttl_seconds=60)
        assert tmp_cache.get("nvd", "nginx:1.24.0") == [{"vuln_id": "CVE-2023-44487"}]

    with patch("cve_search.cache.time.time", return_value=1061.0):
        assert tmp_cache.get("nvd", "nginx:1.24.0") is None


def test_cache_stats_and_clear(tmp_cache: SqliteCache) -> None:
    with patch("cve_search.cache.time.time", return_value=1000.0):
        tmp_cache.set("nvd", "k1", {"a": 1}, ttl_seconds=100)
        tmp_cache.set("circl", "k2", {"b": 2}, ttl_seconds=10)

    with patch("cve_search.cache.time.time", return_value=1020.0):
        stats = tmp_cache.stats()
        assert stats["total_entries"] == 2
        assert stats["active_entries"] == 1
        assert stats["expired_entries"] == 1
        assert stats["size_bytes"] > 0

    removed_nvd = tmp_cache.clear(namespace="nvd")
    assert removed_nvd == 1
    assert tmp_cache.stats()["total_entries"] == 1

    removed_all = tmp_cache.clear()
    assert removed_all == 1
    assert tmp_cache.stats()["total_entries"] == 0
