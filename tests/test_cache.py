"""Tests for SQLite TTL cache."""

import sqlite3
from unittest.mock import patch

from cve_search.cache import CACHE_SCHEMA_VERSION, SqliteCache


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


def test_cache_schema_version_prefix_invalidates_legacy_entries(tmp_cache: SqliteCache) -> None:
    assert CACHE_SCHEMA_VERSION == "v2"
    tmp_cache.set("nvd", "nginx:1.24.0", [{"vuln_id": "CVE-2024-7347"}])

    # Insert a legacy unversioned entry directly into SQLite
    with sqlite3.connect(tmp_cache.db_path) as conn:
        keys = [row[0] for row in conn.execute("SELECT cache_key FROM kv_cache").fetchall()]
        assert keys == [f"{CACHE_SCHEMA_VERSION}:nvd:nginx:1.24.0"]

        conn.execute(
            """
            INSERT INTO kv_cache (cache_key, namespace, payload_json, created_at, expires_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            ("nvd:legacy_key", "nvd", '[{"vuln_id": "CVE-2000-0001"}]', 1000.0, 9999999999.0),
        )
        conn.commit()

    # Legacy unversioned entry must be treated as a cache miss
    assert tmp_cache.get("nvd", "legacy_key") is None
    # Versioned entry remains readable
    assert tmp_cache.get("nvd", "nginx:1.24.0") == [{"vuln_id": "CVE-2024-7347"}]


def test_cache_corrupted_json_returns_none_and_evicts_row(tmp_cache: SqliteCache) -> None:
    tmp_cache.set("nvd", "corrupt", {"ok": True})
    with sqlite3.connect(tmp_cache.db_path) as conn:
        conn.execute(
            "UPDATE kv_cache SET payload_json = ? WHERE cache_key = ?",
            ("{not valid json", f"{CACHE_SCHEMA_VERSION}:nvd:corrupt"),
        )
        conn.commit()

    assert tmp_cache.get("nvd", "corrupt") is None
    assert tmp_cache.stats()["total_entries"] == 0
