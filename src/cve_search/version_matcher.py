"""Deterministic version comparison and range validation across NVD, CVE 5.1, and SearchSploit."""

import re

from cve_search.models import ServiceTarget, VersionMatchStatus, VersionRange, VulnCandidate
from cve_search.normalizer import PRODUCT_ALIASES

_PRE_RELEASE_RANK = {
    "dev": -4,
    "a": -3,
    "alpha": -3,
    "b": -2,
    "beta": -2,
    "rc": -1,
}

_VERSION_TOKEN_RE = re.compile(r"\b\d+\.\d+(?:\.\d+)*(?:p\d+|[a-z]|(?:[-_]?(?:rc|alpha|beta)\d*))?\b", re.I)
_MINOR_WILDCARD_RE = re.compile(r"\b(\d+\.\d+)\.x\b", re.I)
_MAJOR_WILDCARD_RE = re.compile(r"\b(\d+)\.x\b", re.I)
_RANGE_HYPHEN_RE = re.compile(
    r"\b(\d+\.\d+(?:\.\d+)*(?:p\d+|[a-z])?)\s*(?:-|through|to)\s*(\d+\.\d+(?:\.\d+)*(?:p\d+|[a-z])?)\b",
    re.I,
)
_RANGE_CMP_RE = re.compile(
    r"\b(\d+\.\d+(?:\.\d+)*(?:p\d+|[a-z])?)\s*(<=|<)\s*(\d+\.\d+(?:\.\d+)*(?:p\d+|[a-z])?)\b",
    re.I,
)
_LT_RE = re.compile(
    r"(?:<\s*|before\s+|prior\s+to\s+)(\d+\.\d+(?:\.\d+)*(?:p\d+|[a-z])?)\b",
    re.I,
)
_LE_RE = re.compile(
    r"<=\s*(\d+\.\d+(?:\.\d+)*(?:p\d+|[a-z])?)\b",
    re.I,
)
_GT_RE = re.compile(
    r"(?:>\s*|after\s+)(\d+\.\d+(?:\.\d+)*(?:p\d+|[a-z])?)\b",
    re.I,
)
_GE_RE = re.compile(
    r">=\s*(\d+\.\d+(?:\.\d+)*(?:p\d+|[a-z])?)\b",
    re.I,
)


def _tokenize_version(ver: str) -> tuple[list[tuple[int, int, int, str]], tuple[int, int, str]]:
    """Convert a version string into comparable release segments and a pre-release tag."""
    cleaned = ver.strip().lstrip("vV")
    pre_release: tuple[int, int, str] = (0, 0, "")

    pre_match = re.search(
        r"(?:[-_.](dev|alpha|beta|rc|a|b)|(?<=\d)(dev|alpha|beta|rc))(\d*)$",
        cleaned,
        re.IGNORECASE,
    )
    if pre_match:
        tag = (pre_match.group(1) or pre_match.group(2)).lower()
        num_str = pre_match.group(3)
        pre_num = int(num_str) if num_str else 0
        pre_release = (_PRE_RELEASE_RANK[tag], pre_num, tag)
        cleaned = cleaned[: pre_match.start()]

    raw_parts = [part for part in re.split(r"[._-]+", cleaned) if part]
    segments: list[tuple[int, int, int, str]] = []
    for part in raw_parts:
        m = re.match(r"^(\d+)(?:(p)(\d+)|([a-z]))?$", part, re.IGNORECASE)
        if m:
            main_num = int(m.group(1))
            if m.group(2):  # p<N> patch suffix (e.g. 8.2p1)
                segments.append((main_num, 1, int(m.group(3)), "p"))
            elif m.group(4):  # single trailing letter (e.g. 1.1.1k)
                segments.append((main_num, 1, 0, m.group(4).lower()))
            else:
                segments.append((main_num, 0, 0, ""))
        elif part.isdigit():
            segments.append((int(part), 0, 0, ""))
        else:
            segments.append((0, 1, 0, part.lower()))

    return segments, pre_release


def compare_versions(v1: str, v2: str) -> int:
    """Compare two version strings: returns -1 if v1 < v2, 0 if equal, 1 if v1 > v2."""
    seg1, pre1 = _tokenize_version(v1)
    seg2, pre2 = _tokenize_version(v2)

    max_len = max(len(seg1), len(seg2))
    seg1_padded = seg1 + [(0, 0, 0, "")] * (max_len - len(seg1))
    seg2_padded = seg2 + [(0, 0, 0, "")] * (max_len - len(seg2))

    if seg1_padded < seg2_padded:
        return -1
    if seg1_padded > seg2_padded:
        return 1

    if pre1 < pre2:
        return -1
    if pre1 > pre2:
        return 1
    return 0


def is_version_in_range(target_ver: str, vr: VersionRange) -> bool | None:
    """Evaluate whether target_ver falls within VersionRange; None if unconstrained."""
    has_bounds = any(
        bound is not None
        for bound in (
            vr.version_start_including,
            vr.version_start_excluding,
            vr.version_end_including,
            vr.version_end_excluding,
        )
    )

    if vr.exact_versions and not has_bounds:
        return any(compare_versions(target_ver, exact) == 0 for exact in vr.exact_versions)

    if not has_bounds:
        return None

    if vr.version_start_including is not None:
        if compare_versions(target_ver, vr.version_start_including) < 0:
            return False
    if vr.version_start_excluding is not None:
        if compare_versions(target_ver, vr.version_start_excluding) <= 0:
            return False
    if vr.version_end_including is not None:
        if compare_versions(target_ver, vr.version_end_including) > 0:
            return False
    if vr.version_end_excluding is not None:
        if compare_versions(target_ver, vr.version_end_excluding) >= 0:
            return False

    return True


def _major_minor(ver: str) -> tuple[int, int] | None:
    parts = ver.strip().split(".")
    if len(parts) < 2:
        return None
    m1 = re.match(r"^(\d+)", parts[0])
    m2 = re.match(r"^(\d+)", parts[1])
    if not m1 or not m2:
        return None
    return int(m1.group(1)), int(m2.group(1))


def match_searchsploit_title(title: str, clean_version: str) -> VersionMatchStatus:
    """Verify whether an Exploit-DB title matches or bounds the target clean_version."""
    if not clean_version:
        return VersionMatchStatus.UNVERIFIED

    range_match = _RANGE_HYPHEN_RE.search(title)
    if range_match:
        start_v, end_v = range_match.group(1), range_match.group(2)
        if compare_versions(start_v, end_v) <= 0:
            if compare_versions(clean_version, start_v) >= 0 and compare_versions(clean_version, end_v) <= 0:
                return VersionMatchStatus.IN_RANGE
            return VersionMatchStatus.MISMATCH

    cmp_range_match = _RANGE_CMP_RE.search(title)
    if cmp_range_match:
        start_v, op, end_v = cmp_range_match.group(1), cmp_range_match.group(2), cmp_range_match.group(3)
        if compare_versions(start_v, end_v) <= 0:
            lower_ok = compare_versions(clean_version, start_v) >= 0
            upper_ok = (
                compare_versions(clean_version, end_v) <= 0
                if op == "<="
                else compare_versions(clean_version, end_v) < 0
            )
            return VersionMatchStatus.IN_RANGE if (lower_ok and upper_ok) else VersionMatchStatus.MISMATCH

    le_match = _LE_RE.search(title)
    if le_match:
        bound = le_match.group(1)
        return (
            VersionMatchStatus.IN_RANGE
            if compare_versions(clean_version, bound) <= 0
            else VersionMatchStatus.MISMATCH
        )

    lt_match = _LT_RE.search(title)
    if lt_match:
        bound = lt_match.group(1)
        return (
            VersionMatchStatus.IN_RANGE
            if compare_versions(clean_version, bound) < 0
            else VersionMatchStatus.MISMATCH
        )

    ge_match = _GE_RE.search(title)
    if ge_match:
        bound = ge_match.group(1)
        return (
            VersionMatchStatus.IN_RANGE
            if compare_versions(clean_version, bound) >= 0
            else VersionMatchStatus.MISMATCH
        )

    gt_match = _GT_RE.search(title)
    if gt_match:
        bound = gt_match.group(1)
        return (
            VersionMatchStatus.IN_RANGE
            if compare_versions(clean_version, bound) > 0
            else VersionMatchStatus.MISMATCH
        )

    tokens = _VERSION_TOKEN_RE.findall(title)
    if not tokens:
        minor_wilds = _MINOR_WILDCARD_RE.findall(title)
        if minor_wilds:
            target_mm = _major_minor(clean_version)
            if target_mm and any(_major_minor(w) == target_mm for w in minor_wilds):
                return VersionMatchStatus.MINOR_ONLY
            return VersionMatchStatus.MISMATCH
        major_wilds = _MAJOR_WILDCARD_RE.findall(title)
        if major_wilds:
            target_maj_match = re.match(r"^(\d+)", clean_version.strip())
            if target_maj_match and target_maj_match.group(1) in major_wilds:
                return VersionMatchStatus.MINOR_ONLY
            return VersionMatchStatus.MISMATCH
        return VersionMatchStatus.UNVERIFIED

    target_norm = clean_version.lower()
    target_mm = _major_minor(clean_version)
    has_minor_only = False

    for tok in tokens:
        tok_norm = tok.lower()
        if tok_norm == target_norm:
            return VersionMatchStatus.EXACT
        if compare_versions(tok_norm, target_norm) == 0:
            # e.g. title has "1.24" and target is "1.24.0": shorter token -> MINOR_ONLY
            if len(tok_norm.split(".")) < len(target_norm.split(".")):
                has_minor_only = True
                continue
            return VersionMatchStatus.EXACT

        tok_mm = _major_minor(tok_norm)
        # If token omits patch/update (e.g. "8.2" vs "8.2p1" or "2.4" vs "2.4.49"), treat as MINOR_ONLY.
        if target_mm and tok_mm == target_mm:
            tok_parts = tok_norm.split(".")
            target_parts = target_norm.split(".")
            tok_has_patch = len(tok_parts) >= 3 or bool(re.search(r"[a-z]", tok_parts[-1]))
            if not tok_has_patch and len(tok_parts) <= len(target_parts):
                has_minor_only = True

    if has_minor_only:
        return VersionMatchStatus.MINOR_ONLY
    return VersionMatchStatus.MISMATCH


def _is_relevant_range(vr: VersionRange, target: ServiceTarget) -> bool:
    """Check if a VersionRange applies to the target product."""
    if not vr.product:
        return True

    known_products = {p.lower() for _, p in target.vendor_aliases}
    if target.canonical_product:
        known_products.add(target.canonical_product.lower())
    if target.raw_product:
        raw_lower = target.raw_product.strip().lower()
        known_products.add(raw_lower)
        known_products.add(raw_lower.replace(" ", "_"))
    if not known_products:
        return True

    prod_lower = vr.product.strip().lower()
    prod_under = re.sub(r"\s+", "_", prod_lower)
    candidate_products = {prod_lower, prod_under, prod_lower.replace("_", " ")}

    alias_keys = [prod_lower, prod_under]
    if vr.vendor:
        vend_lower = vr.vendor.strip().lower()
        alias_keys.extend([f"{vend_lower}:{prod_lower}", f"{vend_lower}:{prod_under}"])
    for key in alias_keys:
        if key in PRODUCT_ALIASES:
            candidate_products.update(p.lower() for _, p in PRODUCT_ALIASES[key])

    return bool(candidate_products & known_products)


def evaluate_candidate_version(
    candidate: VulnCandidate,
    target: ServiceTarget,
) -> tuple[VersionMatchStatus, str]:
    """Evaluate version compatibility of a candidate against ServiceTarget."""
    if not target.clean_version:
        return VersionMatchStatus.UNVERIFIED, "Brak wersji usługi z Nmap"

    relevant_ranges = [vr for vr in candidate.version_ranges if _is_relevant_range(vr, target)]
    if not relevant_ranges and candidate.version_ranges:
        # Ranges exist only for unrelated products
        relevant_ranges = []

    best_status: VersionMatchStatus | None = None
    best_detail = ""
    had_explicit_mismatch = False
    priority = {
        VersionMatchStatus.EXACT: 4,
        VersionMatchStatus.IN_RANGE: 3,
        VersionMatchStatus.MINOR_ONLY: 2,
        VersionMatchStatus.UNVERIFIED: 1,
        VersionMatchStatus.MISMATCH: 0,
    }

    def _update(status: VersionMatchStatus, detail: str) -> None:
        nonlocal best_status, best_detail
        if best_status is None or priority[status] > priority[best_status]:
            best_status = status
            best_detail = detail

    for vr in relevant_ranges:
        matched = is_version_in_range(target.clean_version, vr)
        if matched is True:
            if vr.exact_versions and not any(
                b is not None
                for b in (
                    vr.version_start_including,
                    vr.version_start_excluding,
                    vr.version_end_including,
                    vr.version_end_excluding,
                )
            ):
                _update(VersionMatchStatus.EXACT, f"Dokładne dopasowanie {target.clean_version}")
            else:
                bounds_desc = []
                if vr.version_start_including:
                    bounds_desc.append(f">={vr.version_start_including}")
                if vr.version_start_excluding:
                    bounds_desc.append(f">{vr.version_start_excluding}")
                if vr.version_end_including:
                    bounds_desc.append(f"<={vr.version_end_including}")
                if vr.version_end_excluding:
                    bounds_desc.append(f"<{vr.version_end_excluding}")
                _update(
                    VersionMatchStatus.IN_RANGE,
                    f"Wersja {target.clean_version} w zakresie ({', '.join(bounds_desc)})",
                )
        elif matched is False:
            had_explicit_mismatch = True

    for exp in candidate.exploits:
        if exp.source == "exploit-db":
            edb_status = match_searchsploit_title(exp.title, target.clean_version)
            if edb_status == VersionMatchStatus.EXACT:
                _update(VersionMatchStatus.EXACT, f"EDB-{exp.exploit_id} dokładnie dla {target.clean_version}")
            elif edb_status == VersionMatchStatus.IN_RANGE:
                _update(VersionMatchStatus.IN_RANGE, f"EDB-{exp.exploit_id} obejmuje {target.clean_version}")
            elif edb_status == VersionMatchStatus.MINOR_ONLY:
                _update(VersionMatchStatus.MINOR_ONLY, f"EDB-{exp.exploit_id} pasuje do linii wersji")
            elif edb_status == VersionMatchStatus.MISMATCH:
                had_explicit_mismatch = True

    if best_status is not None and priority[best_status] >= priority[VersionMatchStatus.MINOR_ONLY]:
        return best_status, best_detail

    if had_explicit_mismatch:
        return VersionMatchStatus.MISMATCH, f"Wersja {target.clean_version} poza zakresem podatności"

    return VersionMatchStatus.UNVERIFIED, "Brak dokładnego zakresu wersji w źródle"
