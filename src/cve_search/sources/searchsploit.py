"""Local Exploit-DB client using the `searchsploit -j` CLI wrapper."""

import asyncio
import json
import re
import shutil
from typing import Any

from cve_search.cache import SqliteCache
from cve_search.config import DEFAULT_SEARCHSPLOIT_TIMEOUT
from cve_search.models import ExploitRef, VersionMatchStatus, VulnCandidate
from cve_search.sources.base import dict_to_exploit, exploit_to_dict
from cve_search.version_matcher import match_searchsploit_title

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_CVE_NUMERIC_RE = re.compile(r"\d{4}-\d{4,}")
_MAJOR_MINOR_RE = re.compile(r"^(\d+\.\d+)")


class SearchSploitClient:
    """Asynchronous wrapper around the local `searchsploit` binary."""

    def __init__(
        self,
        timeout: int = DEFAULT_SEARCHSPLOIT_TIMEOUT,
        cache: SqliteCache | None = None,
        no_cache: bool = False,
    ) -> None:
        self.timeout = timeout
        self.cache = cache
        self.no_cache = no_cache
        self.last_warnings: list[str] = []

    async def _run_searchsploit(self, terms: list[str]) -> dict[str, Any] | None:
        if shutil.which("searchsploit") is None:
            msg = "Brak narzędzia 'searchsploit' w PATH — pominięto lokalną bazę Exploit-DB."
            if msg not in self.last_warnings:
                self.last_warnings.append(msg)
            return None

        proc = await asyncio.create_subprocess_exec(
            "searchsploit",
            "-j",
            *terms,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout_bytes, stderr_bytes = await asyncio.wait_for(
                proc.communicate(),
                timeout=self.timeout,
            )
        except TimeoutError:
            proc.kill()
            await proc.wait()
            self.last_warnings.append(
                f"Przekroczono limit czasu ({self.timeout}s) dla searchsploit {' '.join(terms)}."
            )
            return None

        if proc.returncode != 0:
            err = stderr_bytes.decode("utf-8", errors="replace").strip()
            self.last_warnings.append(err or f"searchsploit zakończył się kodem {proc.returncode}.")
            return None

        raw_out = stdout_bytes.decode("utf-8", errors="replace").strip()
        if not raw_out:
            return None
        try:
            data = json.loads(raw_out)
        except json.JSONDecodeError:
            self.last_warnings.append("searchsploit zwrócił niepoprawny JSON.")
            return None
        return data if isinstance(data, dict) else None

    @staticmethod
    def _row_to_exploit_ref(row: dict[str, Any]) -> ExploitRef:
        edb_id = str(row.get("EDB-ID") or "").strip()
        title = str(row.get("Title") or "").strip()
        local_path = str(row.get("Path") or "").strip()
        exploit_type = str(row.get("Type") or "").strip().lower()
        platform = str(row.get("Platform") or "").strip().lower()
        verified = str(row.get("Verified") or "").strip() == "1"
        tags = str(row.get("Tags") or "").lower()

        source = "exploit-db"
        if "metasploit" in tags and not edb_id:
            source = "metasploit"

        return ExploitRef(
            source=source,
            exploit_id=edb_id,
            title=title,
            url=f"https://www.exploit-db.com/exploits/{edb_id}" if edb_id else "",
            local_path=local_path,
            exploit_type=exploit_type,
            platform=platform,
            verified=verified,
        )

    @staticmethod
    def _extract_cves(codes: str) -> list[str]:
        found = [c.upper() for c in _CVE_RE.findall(codes or "")]
        return list(dict.fromkeys(found))

    async def search_service(self, product: str, version: str = "") -> list[VulnCandidate]:
        """Search Exploit-DB for a service product and optional clean version."""
        self.last_warnings = []
        clean_prod = product.strip()
        if not clean_prod:
            return []

        product_terms = [t for t in clean_prod.split() if t and not t.startswith("-")]
        if not product_terms:
            return []

        rows: list[dict[str, Any]] = []
        used_fallback = False

        if version:
            mm_match = _MAJOR_MINOR_RE.match(version.strip())
            ver_term = mm_match.group(1) if mm_match else version.strip()
            query_terms = [*product_terms, ver_term] if ver_term and not ver_term.startswith("-") else product_terms
            data = await self._run_searchsploit(query_terms)
            if data:
                rows = list(data.get("RESULTS_EXPLOIT") or [])

            if not rows:
                used_fallback = True
                data = await self._run_searchsploit(product_terms)
                if data:
                    rows = list(data.get("RESULTS_EXPLOIT") or [])[:50]
        else:
            data = await self._run_searchsploit(product_terms)
            if data:
                rows = list(data.get("RESULTS_EXPLOIT") or [])[:30]

        candidates: list[VulnCandidate] = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            exp = self._row_to_exploit_ref(row)
            if not exp.exploit_id and not exp.title:
                continue

            if used_fallback and version:
                status = match_searchsploit_title(exp.title, version)
                if status == VersionMatchStatus.MISMATCH:
                    continue

            cves = self._extract_cves(str(row.get("Codes") or ""))
            vuln_ids = cves if cves else [f"EDB-{exp.exploit_id}"]
            tags_str = str(row.get("Tags") or "").lower()
            is_msf = "metasploit" in tags_str or "(metasploit)" in exp.title.lower()

            for vid in vuln_ids:
                raw_meta: dict[str, Any] = {}
                if is_msf:
                    raw_meta["has_metasploit"] = True
                candidates.append(
                    VulnCandidate(
                        vuln_id=vid,
                        title=exp.title,
                        description=exp.title,
                        published=str(row.get("Date_Published") or ""),
                        sources={"searchsploit"},
                        exploits=[exp],
                        raw_metadata=raw_meta,
                    )
                )

        return candidates

    async def search_by_cve(self, cve_id: str) -> list[ExploitRef]:
        """Lookup Exploit-DB entries matching a specific CVE ID."""
        canonical_cve = cve_id.strip().upper()
        if not canonical_cve:
            return []

        if self.cache is not None and not self.no_cache:
            cached = self.cache.get("edb_cve", canonical_cve)
            if isinstance(cached, list):
                return [dict_to_exploit(item) for item in cached]

        numeric_part = re.sub(r"^CVE-", "", canonical_cve, flags=re.IGNORECASE)
        if not _CVE_NUMERIC_RE.fullmatch(numeric_part):
            return []
        data = await self._run_searchsploit(["--cve", numeric_part])
        if not data:
            return []

        exploits: list[ExploitRef] = []
        for row in data.get("RESULTS_EXPLOIT") or []:
            if isinstance(row, dict):
                exploits.append(self._row_to_exploit_ref(row))

        if self.cache is not None and not self.no_cache:
            self.cache.set("edb_cve", canonical_cve, [exploit_to_dict(e) for e in exploits])

        return exploits
