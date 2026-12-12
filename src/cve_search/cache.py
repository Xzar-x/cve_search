"""SQLite-backed local key-value cache with TTL support."""

from contextlib import contextmanager
import json
from pathlib import Path
import sqlite3
import time
from typing import Any, Iterator


CACHE_SCHEMA_VERSION = "v2"

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS kv_cache (
    cache_key TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_kv_expires ON kv_cache(expires_at);
"""


class SqliteCache:
    """Persistent SQLite key-value cache with per-namespace isolation and TTL."""

    def __init__(self, db_path: Path, ttl_seconds: int = 86400) -> None:
        self.db_path = Path(db_path)
        self.ttl_seconds = ttl_seconds
        self._initialized = False

    def _ensure_init(self) -> None:
        if self._initialized and self.db_path.exists():
            return
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.executescript(_SCHEMA_SQL)
        self._initialized = True

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=5.0)
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    @staticmethod
    def _versioned_namespace(namespace: str) -> str:
        return f"{CACHE_SCHEMA_VERSION}:{namespace}"

    @staticmethod
    def _make_key(namespace: str, key: str) -> str:
        return f"{SqliteCache._versioned_namespace(namespace)}:{key}"

    def get(self, namespace: str, key: str) -> Any | None:
        """Fetch a cached JSON payload if present and not expired."""
        self._ensure_init()
        composite_key = self._make_key(namespace, key)
        now = time.time()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json, expires_at FROM kv_cache WHERE cache_key = ?",
                (composite_key,),
            ).fetchone()
            if row is None:
                return None
            payload_json, expires_at = row
            try:
                expires_val = float(expires_at)
            except (ValueError, TypeError):
                conn.execute("DELETE FROM kv_cache WHERE cache_key = ?", (composite_key,))
                return None
            if now > expires_val:
                conn.execute("DELETE FROM kv_cache WHERE cache_key = ?", (composite_key,))
                return None
            try:
                return json.loads(payload_json)
            except (ValueError, TypeError, KeyError, AttributeError):
                conn.execute("DELETE FROM kv_cache WHERE cache_key = ?", (composite_key,))
                return None

    def set(
        self,
        namespace: str,
        key: str,
        value: Any,
        ttl_seconds: int | None = None,
    ) -> None:
        """Store a JSON-serializable value in the cache with TTL."""
        self._ensure_init()
        versioned_ns = self._versioned_namespace(namespace)
        composite_key = self._make_key(namespace, key)
        ttl = self.ttl_seconds if ttl_seconds is None else ttl_seconds
        now = time.time()
        expires_at = now + max(0, ttl)
        payload_json = json.dumps(value, ensure_ascii=False)
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO kv_cache (cache_key, namespace, payload_json, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    namespace = excluded.namespace,
                    payload_json = excluded.payload_json,
                    created_at = excluded.created_at,
                    expires_at = excluded.expires_at
                """,
                (composite_key, versioned_ns, payload_json, now, expires_at),
            )

    def clear(self, namespace: str | None = None) -> int:
        """Delete all cache entries or only those in the specified namespace."""
        self._ensure_init()
        with self._connect() as conn:
            if namespace is None:
                cur = conn.execute("DELETE FROM kv_cache")
            else:
                versioned_ns = self._versioned_namespace(namespace)
                cur = conn.execute(
                    "DELETE FROM kv_cache WHERE namespace IN (?, ?)",
                    (versioned_ns, namespace),
                )
            return cur.rowcount

    def stats(self) -> dict[str, int]:
        """Return cache statistics: total, active, expired entries, and DB size in bytes."""
        self._ensure_init()
        now = time.time()
        with self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) FROM kv_cache").fetchone()[0]
            active = conn.execute(
                "SELECT COUNT(*) FROM kv_cache WHERE expires_at >= ?",
                (now,),
            ).fetchone()[0]
        expired = max(0, total - active)
        size_bytes = self.db_path.stat().st_size if self.db_path.exists() else 0
        return {
            "total_entries": int(total),
            "active_entries": int(active),
            "expired_entries": int(expired),
            "size_bytes": int(size_bytes),
        }
