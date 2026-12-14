"""Offline CVE signature matching against a versioned JSON database.

Signatures live in ``config/cve_signatures.json`` (schema_version +
db_version/db_date, shown in reports so an offline match can be dated).
Each entry names a product, its banner aliases and an affected version
range; matching extracts the banner version and evaluates the range with
:mod:`core.versioning`, so a fixed version no longer matches just
because its text shares a prefix with a vulnerable one.

A missing or corrupt database degrades to zero signatures plus an
``error`` in :func:`signature_db_info` — the report surfaces that as a
scan limitation instead of silently claiming "no CVEs".
"""

import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from core.signatures import validate_cve_signatures
from core.versioning import classify_version_suffix, version_in_range
from utils.logger import logger

_DB_RELATIVE = "config/cve_signatures.json"
_cache: Optional[Dict[str, Any]] = None


def _db_path() -> Path:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS) / _DB_RELATIVE
    return Path(__file__).parent.parent / _DB_RELATIVE


def load_signature_db(path=None) -> Dict[str, Any]:
    """Load and validate the signature DB; never raises.

    Returns dict with schema_version, db_version, db_date, signatures
    and error (None on success, a message otherwise).
    """
    target = Path(path) if path else _db_path()
    empty = {"schema_version": None, "db_version": None, "db_date": None,
             "signatures": [], "error": None}
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except Exception as exc:
        logger.error(f"Offline CVE signature DB unavailable ({target}): {exc}")
        return {**empty, "error": f"offline CVE signature database could not be loaded: {exc}"}
    if not isinstance(data, dict) or not isinstance(data.get("signatures"), list):
        return {**empty, "error": "offline CVE signature database is malformed"}
    # INV-05: shared entry validation. Invalid entries are dropped and
    # surfaced via error (a scan limitation in the report); valid
    # entries still match. An invalid severity never becomes INFO.
    signatures, errors = validate_cve_signatures(data)
    error = None
    if errors:
        error = ("offline CVE signature validation failed: "
                 + "; ".join(errors)
                 + ". The affected signatures were not used.")
        logger.error(error)
    return {
        "schema_version": data.get("schema_version"),
        "db_version": data.get("db_version"),
        "db_date": data.get("db_date"),
        "signatures": signatures,
        "error": error,
    }


def _db() -> Dict[str, Any]:
    global _cache
    if _cache is None:
        _cache = load_signature_db()
    return _cache


def signature_db_info() -> Dict[str, Any]:
    """Version/date/count/error of the loaded offline signature DB."""
    db = _db()
    return {
        "schema_version": db["schema_version"],
        "db_version": db["db_version"],
        "db_date": db["db_date"],
        "count": len(db["signatures"]),
        "error": db["error"],
    }


def _normalize(text: str) -> str:
    """Normalize a string for fuzzy signature matching."""
    return text.replace('_', ' ').replace('-', ' ').replace('/', ' ').strip()


_VERSION_AFTER = r"[\s/_-]*v?(\d+(?:\.\d+)*[a-z]*\d*)"


def _extract_version(alias: str, text: str) -> Optional[str]:
    match = re.search(r"(?<![A-Za-z0-9])" + re.escape(alias)
                      + _VERSION_AFTER, text, re.IGNORECASE)
    return match.group(1) if match else None


def _extract_version_and_suffix(alias: str, text: str):
    """Version plus any distribution packaging suffix that follows it.

    ``Apache/2.4.49-1ubuntu4.7`` -> (``2.4.49``, ``-1ubuntu4.7``). The
    suffix is evidence the banner is a distro build, which may carry
    backported fixes invisible to upstream range matching (CVE-03).
    A pre-release suffix stays in the version (CVE-01:
    ``Apache/2.4.49-rc1`` -> (``2.4.49-rc1``, None)) so it can never
    match the final release; ``+build`` metadata is discarded. An
    unrecognized suffix is returned separately so the caller can
    downgrade confidence instead of inventing final-release equality.
    """
    # Row 35: left boundary, so "xnginx"/"notapache" never match.
    match = re.search(
        r"(?<![A-Za-z0-9])" + re.escape(alias)
        + _VERSION_AFTER + r"([-+~][^\s)]*)?",
        text, re.IGNORECASE)
    if not match:
        return None, None
    version, suffix = match.group(1), match.group(2)
    kind = classify_version_suffix(suffix)
    if kind in ("prerelease", "patch", "final"):
        return version + suffix, None
    if kind == "build":
        return version, None
    return version, suffix


def get_vulns_for_service(service_name, banner) -> List[Dict[str, Any]]:
    """Match a service/banner against the offline signature DB by range.

    Returns finding dicts (cve, severity, title, description,
    remediation) plus match provenance: ``match_type="range"``,
    ``matched_version`` and the signature DB version/date.
    """
    findings = []
    if not banner:
        return findings
    db = _db()
    haystacks = [str(banner), str(service_name or "")]
    for entry in db["signatures"]:
        version = None
        suffix = None
        for alias in entry.get("aliases") or [entry.get("product", "")]:
            for text in haystacks:
                version, suffix = _extract_version_and_suffix(alias, text)
                if version:
                    break
            if version:
                break
        if not version or not version_in_range(version, entry["affected"]):
            continue
        description = entry.get("description", "")
        confidence = "high"
        if suffix:
            # CVE-03: distro builds backport fixes without changing the
            # upstream version, so this match is not confirmed vulnerable.
            # CVE-01: an unrecognized suffix is likewise only a
            # medium-confidence match, never final-release equality.
            confidence = "medium"
            if classify_version_suffix(suffix) == "ambiguous":
                description = (
                    f"{description} Banner version {version}{suffix} carries "
                    "a suffix that is not recognized as a pre-release or "
                    "distribution packaging suffix; verify the exact build "
                    "before treating this as confirmed vulnerable."
                )
            else:
                description = (
                    f"{description} Banner version {version}{suffix} carries a "
                    "distribution packaging suffix; the distribution may have "
                    "backported the fix, so verify the package changelog "
                    "before treating this as confirmed vulnerable."
                )
        findings.append({
            "cve": entry["cve"],
            "severity": entry.get("severity", "INFO"),
            "title": entry.get("title", entry["cve"]),
            "description": description,
            "remediation": entry.get("remediation", ""),
            "product": entry.get("product"),
            "match_type": "range",
            "confidence": confidence,
            "matched_version": version,
            "distribution_suffix": suffix,
            "signature_db_version": db["db_version"],
            "signature_db_date": db["db_date"],
        })
    return findings
