"""Local Exploit-DB client using the `searchsploit -j` CLI wrapper."""

import asyncio
from dataclasses import replace
import json
import re
import shutil
from typing import Any

from cve_search.cache import SqliteCache
from cve_search.config import DEFAULT_SEARCHSPLOIT_TIMEOUT
from cve_search.models import ExploitRef, ServiceTarget, VersionMatchStatus, VulnCandidate
from cve_search.sources.base import (
    AsyncSingleFlight,
    SourceResult,
    dict_to_exploit,
    exploit_to_dict,
)
from cve_search.version_matcher import match_searchsploit_title

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_CVE_NUMERIC_RE = re.compile(r"\d{4}-\d{4,}")
_MAJOR_MINOR_RE = re.compile(r"^(\d+\.\d+)")
# Vendor/OS words too broad to search alone (would match unrelated products).
_GENERIC_VENDOR_TERMS = frozenset(
    {"microsoft", "windows", "oracle", "ibm", "cisco", "google", "gnu", "linux"}
)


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
        self._singleflight = AsyncSingleFlight()

    async def _run_searchsploit(
        self,
        terms: list[str],
        warnings: list[str],
    ) -> dict[str, Any] | None:
        async def _exec() -> tuple[dict[str, Any] | None, list[str]]:
            local_warnings: list[str] = []
            if shutil.which("searchsploit") is None:
                local_warnings.append(
                    "Brak narzędzia 'searchsploit' w PATH — pominięto lokalną bazę Exploit-DB."
                )
                return None, local_warnings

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
            except (TimeoutError, asyncio.TimeoutError):
                proc.kill()
                await proc.wait()
                local_warnings.append(
                    f"Przekroczono limit czasu ({self.timeout}s) dla searchsploit {' '.join(terms)}."
                )
                return None, local_warnings

            if proc.returncode != 0:
                err = stderr_bytes.decode("utf-8", errors="replace").strip()
                local_warnings.append(
                    err or f"searchsploit zakończył się kodem {proc.returncode}."
                )
                return None, local_warnings

            raw_out = stdout_bytes.decode("utf-8", errors="replace").strip()
            if not raw_out:
                return None, local_warnings
            try:
                data = json.loads(raw_out)
            except json.JSONDecodeError:
                local_warnings.append("searchsploit zwrócił niepoprawny JSON.")
                return None, local_warnings
            return (data if isinstance(data, dict) else None), local_warnings

        data, cmd_warnings = await self._singleflight.do(("cmd", tuple(terms)), _exec)
        for w in cmd_warnings:
            if w not in warnings:
                warnings.append(w)
        return data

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

    @staticmethod
    def _build_base_variants(product: str, target: ServiceTarget | None = None) -> list[list[str]]:
        """Build deduplicated safe search term variants from product and optional ServiceTarget."""
        variants: list[list[str]] = []
        seen: set[tuple[str, ...]] = set()

        def _add(terms: list[str]) -> None:
            clean = [t for t in terms if t and not t.startswith("-")]
            if not clean:
                return
            key = tuple(t.lower() for t in clean)
            if key not in seen:
                seen.add(key)
                variants.append(clean)

        product_terms = [t for t in product.strip().split() if t and not t.startswith("-")]
        if product_terms:
            _add(product_terms)
            if len(product_terms) > 1 and product_terms[0].lower() not in _GENERIC_VENDOR_TERMS:
                _add([product_terms[0]])

        if target is not None:
            canon_prod = [
                t
                for t in target.canonical_product.replace("_", " ").split()
                if t and not t.startswith("-")
            ]
            canon_vend = [
                t
                for t in target.canonical_vendor.replace("_", " ").split()
                if t and not t.startswith("-")
            ]
            if canon_prod:
                _add(canon_prod)
            if (
                canon_vend
                and canon_prod
                and [t.lower() for t in canon_vend] != [t.lower() for t in canon_prod]
            ):
                _add([*canon_vend, *canon_prod])

        return variants

    async def search_service(
        self,
        product: str,
        version: str = "",
        target: ServiceTarget | None = None,
    ) -> SourceResult:
        """Search Exploit-DB for a service product and optional clean version."""
        warnings: list[str] = []
        base_variants = self._build_base_variants(product, target=target)
        if not base_variants:
            return SourceResult(candidates=[], warnings=warnings)

        if shutil.which("searchsploit") is None:
            warnings.append(
                "Brak narzędzia 'searchsploit' w PATH — pominięto lokalną bazę Exploit-DB."
            )
            return SourceResult(candidates=[], warnings=warnings)

        clean_ver = version.strip()
        ver_term = ""
        if clean_ver and not clean_ver.startswith("-"):
            mm_match = _MAJOR_MINOR_RE.match(clean_ver)
            candidate_ver = mm_match.group(1) if mm_match else clean_ver
            if candidate_ver and not candidate_ver.startswith("-"):
                ver_term = candidate_ver

        raw_rows: list[dict[str, Any]] = []
        seen_row_keys: set[str] = set()

        def _collect_rows(data: dict[str, Any] | None) -> None:
            if not data:
                return
            for row in data.get("RESULTS_EXPLOIT") or []:
                if not isinstance(row, dict):
                    continue
                edb_id = str(row.get("EDB-ID") or "").strip()
                row_key = (
                    f"id:{edb_id}"
                    if edb_id
                    else f"title:{str(row.get('Title') or '').strip()}|{str(row.get('Path') or '').strip()}"
                )
                if row_key not in seen_row_keys:
                    seen_row_keys.add(row_key)
                    raw_rows.append(row)

        if ver_term:
            for variant in base_variants:
                data = await self._run_searchsploit([*variant, ver_term], warnings)
                _collect_rows(data)

            if not raw_rows:
                for variant in base_variants:
                    data = await self._run_searchsploit(variant, warnings)
                    _collect_rows(data)
        else:
            for variant in base_variants:
                data = await self._run_searchsploit(variant, warnings)
                _collect_rows(data)

        matched_pairs: list[tuple[dict[str, Any], ExploitRef]] = []
        for row in raw_rows:
            exp = self._row_to_exploit_ref(row)
            if not exp.exploit_id and not exp.title:
                continue

            if clean_ver and not clean_ver.startswith("-"):
                status = match_searchsploit_title(exp.title, clean_ver)
                if status == VersionMatchStatus.MISMATCH:
                    continue

            matched_pairs.append((row, exp))

        limit = 50 if (clean_ver and not clean_ver.startswith("-")) else 30
        matched_pairs = matched_pairs[:limit]

        candidates: list[VulnCandidate] = []
        for row, exp in matched_pairs:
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
                        exploits=[replace(exp)],
                        raw_metadata=raw_meta,
                    )
                )

        return SourceResult(candidates=candidates, warnings=list(dict.fromkeys(warnings)))

    async def search_by_cve(self, cve_id: str) -> tuple[list[ExploitRef], list[str]]:
        """Lookup Exploit-DB entries matching a specific CVE ID."""
        warnings: list[str] = []
        canonical_cve = cve_id.strip().upper()
        if not canonical_cve:
            return [], warnings

        if self.cache is not None and not self.no_cache:
            cached = self.cache.get("edb_cve", canonical_cve)
            if isinstance(cached, list):
                try:
                    return [dict_to_exploit(item) for item in cached], warnings
                except (ValueError, TypeError, KeyError, AttributeError):
                    pass

        numeric_part = re.sub(r"^CVE-", "", canonical_cve, flags=re.IGNORECASE)
        if not _CVE_NUMERIC_RE.fullmatch(numeric_part):
            return [], warnings

        async def _fetch() -> tuple[list[ExploitRef], list[str]]:
            local_warnings: list[str] = []
            data = await self._run_searchsploit(["--cve", numeric_part], local_warnings)
            if not data:
                return [], list(dict.fromkeys(local_warnings))

            exploits: list[ExploitRef] = []
            for row in data.get("RESULTS_EXPLOIT") or []:
                if isinstance(row, dict):
                    exploits.append(self._row_to_exploit_ref(row))

            if self.cache is not None and not self.no_cache:
                self.cache.set("edb_cve", canonical_cve, [exploit_to_dict(e) for e in exploits])

            return exploits, list(dict.fromkeys(local_warnings))

        exploits, fetch_warnings = await self._singleflight.do(("cve", canonical_cve), _fetch)
        for w in fetch_warnings:
            if w not in warnings:
                warnings.append(w)
        return exploits, list(dict.fromkeys(warnings))
