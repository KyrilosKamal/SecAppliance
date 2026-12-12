"""Shared signature validation at load time (INV-05).

Both signature files are validated when loaded, not trusted blindly:

- ``config/signatures.json`` (headers / ports / ssl_errors rules), and
- ``config/cve_signatures.json`` (offline CVE entries).

An invalid entry is dropped and reported as an error string; callers
record those errors as scan limitations, so a broken signature file
can never masquerade as a clean scan. In particular an unknown
severity is an error, never silently treated as INFO.
"""

import json
from pathlib import Path
from typing import Any, Dict, List, Tuple

from core.versioning import parse_version
from utils.logger import logger

#: The only severities a signature may declare (case-insensitive).
SEVERITIES = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"})

_SECTIONS = ("headers", "ports", "ssl_errors")


def _is_text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _check_entry(entry: Any, section: str, index: int,
                 required: Tuple[str, ...]) -> List[str]:
    where = f"{section}[{index}]"
    if not isinstance(entry, dict):
        return [f"{where}: entry is not an object"]
    errors = []
    for field in required:
        if field == "port":
            value = entry.get("port")
            if (not isinstance(value, int) or isinstance(value, bool)
                    or not 1 <= value <= 65535):
                errors.append(f"{where}: port must be an integer 1-65535")
        elif not _is_text(entry.get(field)):
            errors.append(f"{where}: missing or empty required field "
                          f"'{field}'")
    severity = entry.get("severity")
    if _is_text(severity) and severity.strip().upper() not in SEVERITIES:
        errors.append(
            f"{where}: invalid severity {severity!r} (expected one of "
            f"{', '.join(sorted(SEVERITIES))})")
    return errors


def validate_signatures(data: Any) -> Tuple[Dict[str, list], List[str]]:
    """Validate signatures.json content.

    Returns (cleaned, errors): cleaned keeps only valid entries, in
    the original order; every dropped entry or structural problem is
    named in errors.
    """
    cleaned: Dict[str, list] = {section: [] for section in _SECTIONS}
    errors: List[str] = []
    if not isinstance(data, dict):
        return cleaned, ["signatures: top level is not an object"]
    specs = {
        "headers": (("name", "type", "severity", "description",
                     "remediation"),
                    lambda e: (str(e["name"]).lower(),
                               str(e["type"]).lower())),
        "ports": (("port", "title", "severity", "description",
                   "remediation"),
                  lambda e: (e["port"],
                             str(e.get("protocol") or "tcp").lower())),
        "ssl_errors": (("type", "title", "severity", "description",
                        "remediation"),
                       lambda e: str(e["type"]).lower()),
    }
    for section in _SECTIONS:
        entries = data.get(section)
        if not isinstance(entries, list):
            errors.append(f"{section}: missing or not a list")
            continue
        required, key_of = specs[section]
        seen = set()
        for index, entry in enumerate(entries):
            entry_errors = _check_entry(entry, section, index, required)
            if not entry_errors and section == "headers":
                if str(entry["type"]).lower() not in ("absent", "present"):
                    entry_errors.append(
                        f"headers[{index}]: type must be 'absent' or "
                        f"'present'")
                if ("https_only" in entry
                        and not isinstance(entry["https_only"], bool)):
                    entry_errors.append(
                        f"headers[{index}]: https_only must be a boolean")
            if not entry_errors and section == "ports":
                protocol = entry.get("protocol")
                if protocol is not None and str(protocol).lower() not in (
                        "tcp", "udp"):
                    entry_errors.append(
                        f"ports[{index}]: protocol must be 'tcp' or 'udp'")
            if entry_errors:
                errors.extend(entry_errors)
                continue
            key = key_of(entry)
            if key in seen:
                errors.append(f"{section}[{index}]: duplicate entry "
                              f"{key!r}")
                continue
            seen.add(key)
            cleaned[section].append(entry)
    return cleaned, errors


def load_signatures_file(path) -> Tuple[Dict[str, list], List[str]]:
    """Load and validate a signatures.json file; never raises."""
    target = Path(path)
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return ({section: [] for section in _SECTIONS},
                [f"signature file not found: {target}"])
    except Exception as exc:
        return ({section: [] for section in _SECTIONS},
                [f"signature file could not be loaded ({target}): {exc}"])
    cleaned, errors = validate_signatures(data)
    for error in errors:
        logger.error(f"Invalid signature in {target}: {error}")
    return cleaned, errors


def validate_cve_signatures(data: Any) -> Tuple[List[dict], List[str]]:
    """Validate cve_signatures.json content.

    Returns (valid entries, errors). Each entry needs cve, product,
    severity (enum), title, description, remediation, a non-empty
    aliases list of strings when present, and an ``affected`` range
    with at least one parseable bound. Duplicate (cve, product)
    entries are errors.
    """
    if not isinstance(data, dict) or not isinstance(
            data.get("signatures"), list):
        return [], ["cve_signatures: missing 'signatures' list"]
    cleaned: List[dict] = []
    errors: List[str] = []
    seen = set()
    for index, entry in enumerate(data["signatures"]):
        where = f"cve_signatures[{index}]"
        entry_errors = _check_entry(
            entry, "cve_signatures", index,
            ("cve", "product", "severity", "title", "description",
             "remediation"))
        if isinstance(entry, dict):
            aliases = entry.get("aliases")
            if aliases is not None and (
                    not isinstance(aliases, list) or not aliases
                    or not all(_is_text(a) for a in aliases)):
                entry_errors.append(
                    f"{where}: aliases must be a non-empty list of strings")
            affected = entry.get("affected")
            if not isinstance(affected, dict) or not affected:
                entry_errors.append(
                    f"{where}: affected must be a non-empty range object")
            else:
                unknown = set(affected) - {"introduced", "fixed",
                                           "last_affected"}
                if unknown:
                    entry_errors.append(
                        f"{where}: unknown affected bound(s) "
                        f"{sorted(unknown)}")
                for bound, value in affected.items():
                    if parse_version(value) is None:
                        entry_errors.append(
                            f"{where}: affected.{bound} is not a valid "
                            f"version: {value!r}")
        if entry_errors:
            errors.extend(entry_errors)
            continue
        key = (str(entry["cve"]).upper(), str(entry["product"]).lower())
        if key in seen:
            errors.append(f"{where}: duplicate entry {key!r}")
            continue
        seen.add(key)
        cleaned.append(entry)
    return cleaned, errors
