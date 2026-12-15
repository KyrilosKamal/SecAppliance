"""Online CVE enrichment via the CIRCL Vulnerability-Lookup API.

The public API indexes advisories by (vendor, product) and exposes no
product-version filter: a `version` query parameter is accepted and silently
ignored. The banner version is therefore matched locally against each
record's ``containers.cna.affected[]`` CPEs and version ranges
(``core.versioning``), and every finding is labelled with how it matched:
``cpe``/``range``/``exact`` (high confidence), ``cpe_wildcard`` (a CPE
with a wildcard part/vendor/product/version; low-confidence
informational, never high) or ``product`` (the record carries no
machine-readable versions; low confidence). CPE 2.3 components are
parsed with their backslash escapes, ``-`` (NA) never matches, and the
CPE part/vendor/product must agree with the queried product — a record
for a different product is not a match and does not fall back to a
product-only guess. The per-request cap is reported through ``stats``
(``records_returned``/``cap_hit``) so a truncated lookup is a stated
scan limitation, never a claim of completeness. Ranges are honoured,
so ``nginx/1.18.0`` matches no record whose advisories state versions such
as ``through 1.6.2``. Matched findings are enriched with CISA KEV and
FIRST EPSS data (``core.enrichment``); unknowns stay unknown.

Offline signature matching (``core.vuln_lookup``) stays authoritative; this
module only adds context and is expected to fail soft.
"""

import asyncio
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import aiohttp

from core.enrichment import (
    SOURCE_OK,
    SOURCE_UNAVAILABLE,
    enrich_findings,
    merge_source_status,
)
from core.versioning import (
    classify_version_suffix, compare_versions, version_in_range,
)
from utils.logger import logger
from utils.single_flight import single_flight

#: Verified working search route. Returns a flat JSON list of CVE 5.1 records.
API_SEARCH_URL = "https://vulnerability.circl.lu/api/vulnerability/"

#: CIRCL's vendor id differs from the banner product name for some products.
#: Only entries confirmed against the live API are listed; everything else falls
#: back to (product, product), which the same route accepts.
#: Standard CPE dictionary vendor/product names for banner products.
VENDOR_HINTS: Dict[str, Tuple[str, str]] = {
    "openssh": ("openbsd", "openssh"),
    "apache": ("apache", "http_server"),  # CPE name, not the "httpd" package name
    "nginx": ("nginx", "nginx"),
    "microsoft-iis": ("microsoft", "internet_information_services"),
    "vsftpd": ("vsftpd", "vsftpd"),
    "exim": ("exim", "exim"),
    "postfix": ("postfix", "postfix"),
    "samba": ("samba", "samba"),
    "mysql": ("oracle", "mysql"),
}

#: Row 5: only known products are ever queried. A hostile banner
#: ("HTTP/1.1 ...") must not turn into CIRCL quota burn / vendor
#: strings leaving the host for arbitrary parsed tokens.
KNOWN_PRODUCTS = frozenset(VENDOR_HINTS) | frozenset({
    "realvnc", "lighttpd", "tomcat", "jetty", "mariadb", "postgresql",
    "redis", "mongodb", "elasticsearch", "memcached", "docker",
    "kubernetes", "grafana", "jenkins", "gitlab", "wordpress",
    "drupal", "joomla", "php", "python", "node.js", "nodejs",
    "microsoft-iis", "iis", "dropbear", "proftpd", "pure-ftpd",
    "sendmail", "dovecot", "bind", "isc-bind", "squid", "haproxy",
})
#: Distinct banner lookups per scan (stats dict); empty results count.
MAX_DISTINCT_LOOKUPS = 50

#: Seconds before a lookup is abandoned; the scan must not stall on the network.
LOOKUP_TIMEOUT = 10.0

#: CIRCL page size and total record cap (row 6, v3.4.1). The API
#: paginates list endpoints with page/per_page; fetch pages of 25 up
#: to 200 records, then state the truncation limitation.
PAGE_SIZE = 25
MAX_RESULTS = 200

_SUFFIX = r"([-~+][A-Za-z0-9][A-Za-z0-9._-]*)?"
_SSH_RE = re.compile(
    r"OpenSSH[_-](\d+(?:\.\d+)*)" + _SUFFIX, re.IGNORECASE)
_SLASH_RE = re.compile(
    r"\b([A-Za-z][A-Za-z0-9._+-]*)/(\d+(?:\.\d+)*)" + _SUFFIX)
#: Products whose banners use "Name version" instead of "Name/version".
_SPACE_RE = re.compile(
    r"\b(vsftpd|exim|postfix|samba|mysql|realvnc)[\s_-]+v?"
    r"(\d+(?:\.\d+)*)" + _SUFFIX,
    re.IGNORECASE,
)


def _banner_version(numeric: str, suffix: Optional[str]) -> str:
    """Banner version with pre-release/ambiguous suffixes preserved.

    Packaging (``-1ubuntu``) and ``+build`` suffixes are discarded
    (CVE-01); a pre-release (``-rc1``) stays, so it can never match the
    final release, and an ambiguous suffix stays so matching can
    downgrade confidence instead of inventing equality.
    """
    if suffix and classify_version_suffix(suffix) in (
            "prerelease", "ambiguous", "patch", "final"):
        return numeric + suffix
    return numeric


def parse_banner(banner: str) -> Optional[Tuple[str, str]]:
    """Extract (product, version) from a service banner.

    Args:
        banner: Raw banner text, e.g. ``SSH-2.0-OpenSSH_8.9p1``.

    Returns:
        A lowercase ``(product, version)`` tuple, or None when nothing matches.
        Attached patch letters are dropped (``8.9p1`` -> ``8.9``), as are
        packaging/``+build`` suffixes; a hyphenated pre-release is kept
        (``Apache/2.4.49-rc1`` -> ``2.4.49-rc1``).

    Examples:
        >>> parse_banner("SSH-2.0-OpenSSH_8.9p1")
        ('openssh', '8.9')
        >>> parse_banner("Apache/2.4.52 (Ubuntu)")
        ('apache', '2.4.52')
        >>> parse_banner("nginx/1.18.0")
        ('nginx', '1.18.0')
    """
    if not banner:
        return None
    # Row 3: hostile Server headers made the token regex quadratic
    # (~0.2 s at 8 KB, per host, --online only). Real product/version
    # tokens sit at the start; cap the input before any regex runs.
    banner = banner[:256]

    match = _SSH_RE.search(banner)
    if match:
        return ("openssh", _banner_version(match.group(1), match.group(2)))

    match = _SLASH_RE.search(banner)
    if match:
        product = match.group(1).lower()
        version = _banner_version(match.group(2), match.group(3))
        # "Server: OpenSSH/9.6" and "SSH-2.0/..." would otherwise key on "ssh".
        if product in ("ssh", "sshd"):
            return ("openssh", version)
        return (product, version)

    match = _SPACE_RE.search(banner)
    if match:
        return (match.group(1).lower(),
                _banner_version(match.group(2), match.group(3)))

    return None


def _queryable(product: str) -> bool:
    return product.lower() in KNOWN_PRODUCTS


def banner_key(product: str, version: str) -> str:
    """Build the cache key for a parsed banner."""
    return f"{product}/{version}"


def _affected_entries(record: Dict[str, Any]) -> List[Dict[str, Any]]:
    cna = (record.get("containers") or {}).get("cna") or {}
    return [a for a in cna.get("affected") or [] if isinstance(a, dict)]


def _range_from_version_entry(entry: Dict[str, Any]) -> Optional[Dict[str, str]]:
    """Translate one CVE 5.1 versions[] entry into a range dict, if it is one."""
    if str(entry.get("status", "affected")).lower() != "affected":
        return None
    less_than = entry.get("lessThan")
    less_or_equal = entry.get("lessThanOrEqual")
    if less_than or less_or_equal:
        rng: Dict[str, str] = {}
        base = str(entry.get("version") or "")
        if base and base not in ("0", "*"):
            rng["introduced"] = base
        if less_than:
            rng["fixed"] = str(less_than)
        if less_or_equal:
            rng["last_affected"] = str(less_or_equal)
        return rng
    text = str(entry.get("version") or "").strip()
    match = re.match(r"(?i)through\s+(\S+)$", text)
    if match:
        return {"last_affected": match.group(1)}
    match = re.match(r"<=?\s*(\S+)$", text)
    if match:
        key = "last_affected" if text.startswith("<=") else "fixed"
        return {key: match.group(1)}
    match = re.match(r"(?i)(\S+)\s+(?:through|to|-)\s+(\S+)$", text)
    if match:
        return {"introduced": match.group(1), "last_affected": match.group(2)}
    return None


#: CPE 2.3 component names after the ``cpe:2.3`` prefix.
_CPE_COMPONENTS = (
    "part", "vendor", "product", "version", "update", "edition",
    "language", "sw_edition", "target_sw", "target_hw", "other",
)


def parse_cpe23(value) -> Optional[Dict[str, Any]]:
    """Parse a CPE 2.3 formatted string into its components (CVE-02).

    Backslash escapes are honoured: ``\\:`` and ``\\\\`` inside a
    component do not split it, and the returned values are unescaped
    (``2.4.49\\-rc1`` -> version ``2.4.49-rc1``). A component that is
    exactly ``*`` is ANY (wildcard) and exactly ``-`` is NA; the
    escaped forms ``\\*``/``\\-`` are literal values, tracked in
    ``escaped_components`` so they are never read as wildcard/NA.
    Missing trailing components are ANY. Returns None for anything
    that is not a well-formed ``cpe:2.3:...`` string with at least
    part/vendor/product/version.
    """
    if not value or not isinstance(value, str):
        return None
    components: List[str] = []
    escaped: List[bool] = []
    current: List[str] = []
    current_escaped = False
    index = 0
    while index < len(value):
        char = value[index]
        if char == "\\":
            if index + 1 >= len(value):
                return None  # dangling escape
            current.append(value[index + 1])
            current_escaped = True
            index += 2
            continue
        if char == ":":
            components.append("".join(current))
            escaped.append(current_escaped)
            current, current_escaped = [], False
            index += 1
            continue
        current.append(char)
        index += 1
    components.append("".join(current))
    escaped.append(current_escaped)
    if len(components) < 6:
        return None
    if components[0].lower() != "cpe" or components[1] != "2.3":
        return None
    values = components[2:2 + len(_CPE_COMPONENTS)]
    if any(not component for component in values[:4]):
        return None
    values += ["*"] * (len(_CPE_COMPONENTS) - len(values))
    parsed: Dict[str, Any] = dict(
        zip(_CPE_COMPONENTS, values, strict=True))
    parsed["escaped_components"] = tuple(
        name for name, was_escaped in zip(
            _CPE_COMPONENTS, escaped[2:2 + len(_CPE_COMPONENTS)],
            strict=False)
        if was_escaped)
    return parsed


def _cpe_component_state(parsed: Dict[str, Any], name: str) -> str:
    """``wildcard``/``na``/``value`` for one CPE component."""
    value = parsed.get(name)
    if name in (parsed.get("escaped_components") or ()):
        return "value"
    if value == "*":
        return "wildcard"
    if value == "-":
        return "na"
    return "value"


def _cpe_identity(parsed: Dict[str, Any], product: str) -> str:
    """Validate CPE part/vendor/product against the queried product.

    Returns ``match`` (application part, vendor and product agree with
    the CPE dictionary names for the banner product), ``wildcard``
    (some identity component is ANY), ``na`` (some component is NA —
    never a match) or ``mismatch`` (a different part/vendor/product).
    With no queried product (the boolean back-compat wrapper) identity
    cannot be validated and only part/NA/wildcard rules apply.
    """
    states = {name: _cpe_component_state(parsed, name)
              for name in ("part", "vendor", "product")}
    if "na" in states.values():
        return "na"
    part = str(parsed.get("part") or "").lower()
    if states["part"] == "value" and part != "a":
        return "mismatch"
    if product:
        expected_vendor, expected_product = VENDOR_HINTS.get(
            product, (product, product))
        allowed_vendors = {expected_vendor.lower(), product.lower()}
        allowed_products = {expected_product.lower(), product.lower()}
        if states["vendor"] == "value" and str(
                parsed.get("vendor") or "").lower() not in allowed_vendors:
            return "mismatch"
        if states["product"] == "value" and str(
                parsed.get("product") or "").lower() not in allowed_products:
            return "mismatch"
    if "wildcard" in states.values():
        return "wildcard"
    return "match"


def _downgrade_ambiguous(match: Dict[str, str],
                         version: str) -> Dict[str, str]:
    """Ambiguous banner suffix: never a high-confidence match (CVE-01)."""
    for index, char in enumerate(str(version)):
        if char in "-~" and index > 0:
            if classify_version_suffix(str(version)[index:]) == "ambiguous":
                return {**match, "confidence": "low"}
            break
    return match


def _match_record(record: Dict[str, Any], product: str,
                  version: str) -> Optional[Dict[str, str]]:
    """Decide how a record matches the scanned product/version.

    Returns {"match_type", "confidence"} or None for no match. CPE and
    range/exact version evidence is high confidence; a wildcard CPE
    (ANY part/vendor/product/version) is at most a low-confidence
    informational ``cpe_wildcard`` match; NA never matches; a CPE for a
    different part/vendor/product never matches and suppresses the
    product-only fallback for its affected entry. A record with no
    machine-readable version data at all is kept as a low-confidence
    product-level match, labelled as such rather than implied exact.
    """
    saw_version_data = False
    wildcard_candidate = False
    for affected in _affected_entries(record):
        saw_valid_cpe = False
        identity_compatible = False
        for cpe in affected.get("cpes") or []:
            parsed = parse_cpe23(str(cpe))
            if parsed is None:
                continue
            saw_valid_cpe = True
            saw_version_data = True
            identity = _cpe_identity(parsed, product)
            if identity in ("mismatch", "na"):
                continue
            identity_compatible = True
            version_state = _cpe_component_state(parsed, "version")
            if version_state == "na":
                continue
            if version_state == "wildcard" or identity == "wildcard":
                # ANY anywhere in the identity/version: informational
                # only, and only if nothing stronger matches later.
                if version_state == "wildcard" or compare_versions(
                        version, str(parsed.get("version"))) == 0:
                    wildcard_candidate = True
                continue
            if compare_versions(version, str(parsed.get("version"))) == 0:
                return _downgrade_ambiguous(
                    {"match_type": "cpe", "confidence": "high"}, version)
        if saw_valid_cpe and not identity_compatible:
            # This entry's versions[] describe the other product (or an
            # NA identity); they are not evidence for the queried one.
            continue
        for entry in affected.get("versions") or []:
            if not isinstance(entry, dict):
                continue
            if str(entry.get("status", "affected")).lower() != "affected":
                saw_version_data = True
                continue
            rng = _range_from_version_entry(entry)
            if rng:
                saw_version_data = True
                if version_in_range(version, rng):
                    return _downgrade_ambiguous(
                        {"match_type": "range", "confidence": "high"},
                        version)
                continue
            text = str(entry.get("version") or "").strip()
            if text == "*":
                saw_version_data = True
                wildcard_candidate = True
            elif text == "-":
                saw_version_data = True
            elif text:
                saw_version_data = True
                if compare_versions(version, text) == 0:
                    return _downgrade_ambiguous(
                        {"match_type": "exact", "confidence": "high"},
                        version)
    if wildcard_candidate:
        return {"match_type": "cpe_wildcard", "confidence": "low"}
    if not saw_version_data:
        return {"match_type": "product", "confidence": "low"}
    return None


def _version_matches(record: Dict[str, Any], version: str) -> bool:
    """Backwards-compatible boolean wrapper around :func:`_match_record`."""
    return _match_record(record, "", version) is not None


def _extract_cvss(containers: Dict[str, Any]) -> Tuple[str, float]:
    """Return (severity, score) from the first usable CVSS metric.

    CVE 5.1 puts the vector under a versioned key; live records use cvssV3_1,
    cvssV3_0 and cvssV4_0 interchangeably, so all are tried in that order.

    CNA metrics are preferred, but some records (notably Apache advisories)
    carry only a textual severity in the CNA and put the real CVSS vector in an
    ADP container. Both are scanned before falling back to UNKNOWN/0.0.
    """
    sources = [(containers.get("cna") or {}).get("metrics") or []]
    for adp in containers.get("adp") or []:
        if isinstance(adp, dict):
            sources.append(adp.get("metrics") or [])

    for metrics in sources:
        for metric in metrics:
            if not isinstance(metric, dict):
                continue
            for key in ("cvssV3_1", "cvssV3_0", "cvssV4_0", "cvssV2_0"):
                vector = metric.get(key)
                if isinstance(vector, dict):
                    severity = vector.get("baseSeverity") or "UNKNOWN"
                    score = vector.get("baseScore")
                    return str(severity).upper(), float(score) if score is not None else 0.0
    return "UNKNOWN", 0.0


def _extract_finding(record: Dict[str, Any]) -> Dict[str, Any]:
    """Map a CVE 5.1 record onto the flat finding dict callers consume."""
    cve_id = (record.get("cveMetadata") or {}).get("cveId", "Unknown")
    containers = record.get("containers") or {}
    cna = containers.get("cna") or {}

    descriptions = cna.get("descriptions") or []
    summary = "No description available."
    if descriptions and isinstance(descriptions[0], dict):
        summary = descriptions[0].get("value") or summary

    severity, score = _extract_cvss(containers)
    return {
        "cve_id": cve_id,
        "summary": summary,
        "severity": severity,
        "cvss_score": score,
        "match_type": "product",
        "confidence": "low",
        "kev": None,
        "kev_date_added": None,
        "epss_score": None,
        "epss_percentile": None,
    }


def _bump(stats: Optional[Dict[str, Any]], key: str) -> None:
    """Increment one counter in an optional stats dict."""
    if stats is not None:
        stats[key] = stats.get(key, 0) + 1


def _record_cap(stats: Optional[Dict[str, Any]], limit: int) -> None:
    """Mark a lookup as truncated at ``limit`` records/findings."""
    if stats is not None:
        stats["cap_hit"] = 1
        stats["cap_limit"] = int(limit)


def truncation_limitation(
        stats: Optional[Dict[str, Any]]) -> Optional[str]:
    """Scan-limitation note for a capped online lookup (CVE-03).

    Returns None when no cap was hit. Callers add the note to the
    scan limitations so HTML/JSON/SARIF never claim the online CVE
    results are complete when the record cap may have hidden more.
    """
    if stats and stats.get("lookup_cap_hit") and not stats.get("cap_hit"):
        return (
            f"Online CVE lookup hit the {MAX_DISTINCT_LOOKUPS} distinct-"
            "banner cap; additional banners were not queried, so online "
            "CVE results are not complete.")
    if not stats or not stats.get("cap_hit"):
        return None
    limit = stats.get("cap_limit") or MAX_RESULTS
    return (
        f"Online CVE lookup hit the {limit}-record cap; additional "
        "matching records may exist, so online CVE results are not "
        "complete."
    )


async def _fetch_page(session, vendor, product, page, stats):
    params = {"vendor": vendor, "product": product,
              "per_page": PAGE_SIZE, "page": page}
    async with session.get(API_SEARCH_URL, params=params) as response:
        if response.status != 200:
            logger.warning(
                f"CIRCL lookup for {vendor}/{product} returned HTTP {response.status}")
            _bump(stats, "errors")
            return None
        payload = await response.json(content_type=None)
    if isinstance(payload, dict):
        payload = [item for bucket in (payload.get("results") or {}).values()
                   for item in (bucket if isinstance(bucket, list) else [])]
    if not isinstance(payload, list):
        logger.warning(f"Unexpected CIRCL payload for {vendor}/{product}: {type(payload).__name__}")
        _bump(stats, "errors")
        return None
    return payload


async def _fetch_records(session: aiohttp.ClientSession, vendor: str, product: str,
                         stats: Optional[Dict[str, Any]] = None,
                         rate_limiter: Any = None) -> List[Any]:
    """Fetch CIRCL pages (25/page) up to MAX_RESULTS records (row 6).

    Stops on a short page. Each page after the first acquires the
    shared rate limiter and counts as a call, like any other
    outbound request. An error page returns what was gathered so
    far (empty on first-page failure, preserving outage semantics
    via the error counter)."""
    records: List[Any] = []
    page = 1
    while len(records) < MAX_RESULTS:
        if page > 1:
            if rate_limiter is not None:
                await rate_limiter.acquire()
            if stats is not None:
                stats["calls"] = stats.get("calls", 0) + 1
        try:
            # R3 (v3.4.2): timeout is per page, not over all pages +
            # rate waits; a later-page timeout keeps gathered records
            # (truncation stated), first-page timeout stays outage.
            chunk = await asyncio.wait_for(
                _fetch_page(session, vendor, product, page, stats),
                timeout=LOOKUP_TIMEOUT)
        except asyncio.TimeoutError:
            if not records:
                raise
            logger.warning(
                f"CIRCL page {page} for {vendor}/{product} timed out; "
                f"keeping {len(records)} gathered record(s)")
            _record_cap(stats, len(records))
            break
        if chunk is None:
            break
        records.extend(chunk)
        if len(chunk) != PAGE_SIZE:
            break
        page += 1
    return records[:MAX_RESULTS]


async def lookup_online_cves(
    session: aiohttp.ClientSession, banner: str, max_results: int = MAX_RESULTS,
    stats: Optional[Dict[str, Any]] = None, rate_limiter: Any = None,
) -> List[Dict[str, Any]]:
    """Look a service banner up on CIRCL and return matching CVE findings.

    Args:
        session: Caller-owned aiohttp session (connection pooling is the caller's).
        banner: Raw banner text; unparseable banners return an empty list.
        max_results: Maximum findings returned, highest CVSS score first.
        stats: Optional counter dict. ``stats["calls"]`` is incremented for every
            outbound request and ``stats["errors"]`` for every failed one, which
            lets the caller tell "no matches" apart from "online layer down".
            ``stats["records_returned"]`` accumulates the records each
            response carried, and ``stats["cap_hit"]``/``stats["cap_limit"]``
            are set when the per-request record cap (or the findings cap)
            may have truncated the result (CVE-03). When the caller
            seeded ``stats["source_status"]``, the CIRCL outcome
            (``ok``/``unavailable``, ENRICH-01) is merged into it.
        rate_limiter: Shared ``--rate`` limiter; the CIRCL request
            acquires it like any other outbound connection attempt.

    Returns:
        Dicts with ``cve_id``, ``summary``, ``severity`` and ``cvss_score``.
        Network failures and malformed payloads return an empty list.

    Raises:
        Nothing. This is enrichment; a CVE lookup failure must not fail a scan.
    """
    parsed = parse_banner(banner)
    if not parsed:
        return []
    product, version = parsed
    if not _queryable(product):
        logger.debug(f"Online lookup skipped for unknown product {product!r}")
        return []
    vendor, product_id = VENDOR_HINTS.get(product, (product, product))

    if rate_limiter is not None:
        await rate_limiter.acquire()
    if stats is not None:
        stats["calls"] = stats.get("calls", 0) + 1

    def _source(status: str) -> None:
        if stats is not None and isinstance(
                stats.get("source_status"), dict):
            merge_source_status(stats["source_status"], {"circl": status})

    def _fail() -> None:
        _bump(stats, "errors")
        _source(SOURCE_UNAVAILABLE)

    try:
        records = await _fetch_records(
            session, vendor, product_id, stats=stats,
            rate_limiter=rate_limiter)
    except asyncio.TimeoutError:
        logger.warning(f"CIRCL lookup for {banner_key(product, version)} timed out")
        _fail()
        return []
    except aiohttp.ClientError as e:
        logger.warning(f"CIRCL lookup for {banner_key(product, version)} failed: {e}")
        _fail()
        return []
    except (json.JSONDecodeError, ValueError) as e:
        logger.warning(f"CIRCL returned unparseable JSON for {product}: {e}")
        _fail()
        return []

    _source(SOURCE_OK)
    if stats is not None:
        stats["records_returned"] = (
            stats.get("records_returned", 0) + len(records))
        if len(records) >= MAX_RESULTS:
            # A full page at the per-request cap: more records may
            # exist beyond it, so the result is not complete.
            _record_cap(stats, MAX_RESULTS)

    findings: List[Dict[str, Any]] = []
    seen = set()
    for record in records:
        if isinstance(record, list) and len(record) == 2 and isinstance(record[1], dict):
            record = record[1]  # [vuln_id, record] pair form
        if not isinstance(record, dict):
            continue
        match = _match_record(record, product, version)
        if match is None:
            continue
        finding = _extract_finding(record)
        finding.update(match)
        if finding["cve_id"] in seen:
            continue
        seen.add(finding["cve_id"])
        findings.append(finding)

    findings.sort(
        key=lambda f: (bool(f.get("kev")), f.get("epss_score") or 0.0,
                       f["cvss_score"]),
        reverse=True,
    )
    logger.debug(
        f"CIRCL lookup {banner_key(product, version)}: "
        f"{len(findings)} finding(s) from {len(records)} record(s)"
    )
    if len(findings) > max_results:
        _record_cap(stats, max_results)
    return findings[:max_results]


async def _lookup_with_cache_once(
    session: aiohttp.ClientSession,
    db: Any,
    banner: str,
    key: str,
    max_results: int,
    stats: Optional[Dict[str, Any]],
    rate_limiter: Any,
) -> List[Dict[str, Any]]:
    """One cache-check + fetch + enrich + cache-store for a banner."""
    cached = await db.get_cached_cves(key)
    if cached is not None:
        try:
            cached_findings = json.loads(cached)
        except json.JSONDecodeError:
            logger.warning(f"Discarding unparseable CVE cache entry for {key}")
            cached_findings = None
        if isinstance(cached_findings, list):
            if stats is not None and isinstance(
                    stats.get("source_status"), dict):
                # Served from cache: the sources produced this data
                # when it was fetched; no new request is made.
                merge_source_status(stats["source_status"], {
                    "circl": SOURCE_OK, "kev": SOURCE_OK,
                    "epss": SOURCE_OK})
            if len(cached_findings) > max_results:
                _record_cap(stats, max_results)
            return cached_findings[:max_results]

    findings = await lookup_online_cves(
        session, banner, max_results=max_results, stats=stats,
        rate_limiter=rate_limiter)
    if findings:
        cache_dir = None
        db_path = getattr(db, "db_path", None)
        if db_path:
            cache_dir = Path(db_path).parent
        source_status = None
        if stats is not None:
            source_status = stats.setdefault("source_status", {})
        findings = await enrich_findings(
            session, findings, cache_dir=cache_dir,
            rate_limiter=rate_limiter, source_status=source_status)
        findings.sort(
            key=lambda f: (bool(f.get("kev")), f.get("epss_score") or 0.0,
                           f.get("cvss_score") or 0.0),
            reverse=True,
        )
        await db.cache_cves(key, json.dumps(findings))
    elif stats is not None and isinstance(stats.get("source_status"), dict):
        # No findings to enrich: KEV/EPSS were not queried. Record
        # them ok only when CIRCL itself answered; an unavailable
        # CIRCL must not imply the enrichment sources were checked.
        if stats["source_status"].get("circl") == SOURCE_OK:
            merge_source_status(stats["source_status"], {
                "kev": SOURCE_OK, "epss": SOURCE_OK})
    return findings


async def lookup_with_cache(
    session: aiohttp.ClientSession,
    db: Any,
    banner: str,
    max_results: int = MAX_RESULTS,
    stats: Optional[Dict[str, Any]] = None,
    rate_limiter: Any = None,
) -> List[Dict[str, Any]]:
    """Cached wrapper around :func:`lookup_online_cves` used by both scanners.

    Args:
        session: Caller-owned aiohttp session.
        db: Object exposing ``get_cached_cves``/``cache_cves`` (DatabaseManager).
        banner: Raw banner or ``Server`` header value.
        max_results: Maximum findings returned.
        stats: Optional counter dict forwarded to :func:`lookup_online_cves`;
            cache hits do not count as requests. Gains a
            ``source_status`` dict (circl/kev/epss: ok/unavailable,
            ENRICH-01) for the report.
        rate_limiter: Shared ``--rate`` limiter pacing every actual
            CIRCL/KEV/EPSS request (cache hits acquire nothing).

    Returns:
        Findings, or an empty list for an unparseable banner. Empty results are
        not cached: ``[]`` is also what a failed lookup returns, and caching it
        for 7 days would hide the outage.

    Concurrent misses for the same banner (the fleet case: many hosts,
    one banner) are single-flighted into one external lookup; each
    caller receives its own copy of the findings.
    """
    parsed = parse_banner(banner)
    if not parsed:
        return []

    if not _queryable(parsed[0]):
        return []
    key = banner_key(*parsed)
    if stats is not None:
        stats.setdefault("source_status", {})
        seen = stats.setdefault("_distinct_lookup_keys", set())
        if key not in seen:
            if len(seen) >= MAX_DISTINCT_LOOKUPS:
                stats["lookup_cap_hit"] = 1
                return []
            seen.add(key)

    async def _leader():
        findings = await _lookup_with_cache_once(
            session, db, banner, key, max_results, stats, rate_limiter)
        # Snapshot so waiters with their own stats dict still record
        # the shared per-source outcome (counters stay leader-only:
        # only one external request was made).
        snapshot = {}
        if stats is not None and isinstance(
                stats.get("source_status"), dict):
            snapshot = dict(stats["source_status"])
        return findings, snapshot

    findings, snapshot = await single_flight(("circl", id(db), key), _leader)
    if stats is not None and snapshot:
        merge_source_status(
            stats.setdefault("source_status", {}), snapshot)
    return [dict(finding) for finding in findings]
