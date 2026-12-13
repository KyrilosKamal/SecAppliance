"""Scan coverage accounting (REL-01 / RISK-02).

Every host scan and web assessment is counted as attempted and then
exactly one of succeeded / failed / skipped, with the affected target
and reason kept for failures. A scan with any failure is ``partial``,
never ``completed``; ordinary skips (discovery found no answer, no web
candidate ports) do not make a scan partial. The counters travel with
the scan (``scans.coverage_json``, migration 6) so the report can state
completeness beside the Risk Index instead of implying full coverage.

Backward compatibility: scans recorded before this accounting have no
coverage record; reports say completeness is unknown for them rather
than inventing counters. ``completed`` keeps its old meaning for scans
with zero failures.
"""

from typing import Any, Dict, Iterable, Optional

_COUNTER_KEYS = ("attempted", "succeeded", "failed", "skipped")
_SECTIONS = ("hosts", "web")

#: Cap stored failure records; the limitation notes cap at 20 anyway.
MAX_FAILURES = 50


def new_coverage() -> Dict[str, Any]:
    """Return a zeroed coverage record."""
    return {
        "hosts": {key: 0 for key in _COUNTER_KEYS},
        "web": {key: 0 for key in _COUNTER_KEYS},
        "failures": [],
    }


def _clean_section(value: Any) -> Dict[str, int]:
    section = {key: 0 for key in _COUNTER_KEYS}
    if isinstance(value, dict):
        for key in _COUNTER_KEYS:
            try:
                section[key] = max(0, int(value.get(key) or 0))
            except (TypeError, ValueError):
                section[key] = 0
    return section


def clean_coverage(value: Any) -> Optional[Dict[str, Any]]:
    """Validate a stored/merged coverage record; None when absent/bad."""
    if not isinstance(value, dict):
        return None
    failures = []
    for item in value.get("failures") or []:
        if isinstance(item, dict) and item.get("target"):
            failures.append({
                "kind": str(item.get("kind") or "host"),
                "target": str(item["target"])[:200],
                "reason": str(item.get("reason") or "")[:300],
            })
    return {
        "hosts": _clean_section(value.get("hosts")),
        "web": _clean_section(value.get("web")),
        "failures": failures[:MAX_FAILURES],
    }


def merge_coverage(*records: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Sum counters and concatenate failures from several scanners."""
    merged = new_coverage()
    for record in records:
        cleaned = clean_coverage(record)
        if cleaned is None:
            continue
        for section in _SECTIONS:
            for key in _COUNTER_KEYS:
                merged[section][key] += cleaned[section][key]
        merged["failures"].extend(cleaned["failures"])
    merged["failures"] = merged["failures"][:MAX_FAILURES]
    return merged


def record_failure(coverage: Dict[str, Any], kind: str, target: str,
                   reason: str) -> None:
    """Append one failure record (bounded) to a coverage dict."""
    failures = coverage.setdefault("failures", [])
    if len(failures) < MAX_FAILURES:
        failures.append({"kind": kind, "target": str(target),
                         "reason": str(reason)[:300]})


def failure_count(coverage: Optional[Dict[str, Any]]) -> int:
    cleaned = clean_coverage(coverage)
    if cleaned is None:
        return 0
    return cleaned["hosts"]["failed"] + cleaned["web"]["failed"]


def scan_status_for_coverage(coverage: Optional[Dict[str, Any]]) -> str:
    """``partial`` when anything failed, else ``completed``.

    Failure records without a counter (e.g. credentialed collection,
    signature validation) also make the scan partial: a check that
    could not run must not read as a completed clean scan.
    """
    cleaned = clean_coverage(coverage)
    if cleaned is None:
        return "completed"
    if failure_count(cleaned) or cleaned["failures"]:
        return "partial"
    return "completed"


def completeness_summary(coverage: Optional[Dict[str, Any]], *,
                         probed: int, alive: int, cve_mode: str,
                         status: Optional[str] = None) -> str:
    """One honest completeness line for beside the risk gauge (RISK-02)."""
    mode = "online" if str(cve_mode).lower() == "online" else "offline"
    cleaned = clean_coverage(coverage)
    if cleaned is None:
        return (
            f"Coverage: {probed} probed, {alive} alive; failure counters "
            f"were not recorded for this scan, so completeness is unknown "
            f"({mode} CVE mode). The Risk Index (heuristic) covers only what was found."
        )
    hosts, web = cleaned["hosts"], cleaned["web"]
    attempted = hosts["attempted"] + web["attempted"]
    succeeded = hosts["succeeded"] + web["succeeded"]
    failed = hosts["failed"] + web["failed"]
    skipped = hosts["skipped"] + web["skipped"]
    not_testable = skipped + failed
    pct = (round(100.0 * succeeded / attempted) if attempted else 100)
    label = "partial" if (status == "partial" or failed
                          or cleaned["failures"]) else "complete"
    return (
        f"Coverage ({label}): {probed} probed, {alive} alive; "
        f"host scans {hosts['succeeded']}/{hosts['attempted']} succeeded "
        f"({hosts['failed']} failed, {hosts['skipped']} skipped); "
        f"web assessments {web['succeeded']}/{web['attempted']} succeeded "
        f"({web['failed']} failed, {web['skipped']} skipped); "
        f"{not_testable} skipped/not-testable; completeness {pct}% of "
        f"attempted assessments ({mode} CVE mode). "
        f"The Risk Index (heuristic) is unchanged by failures and covers only what "
        f"was actually assessed."
    )


def failure_notes(coverage: Optional[Dict[str, Any]]) -> Iterable[str]:
    """Limitation strings naming each affected target and reason."""
    cleaned = clean_coverage(coverage)
    if cleaned is None:
        return []
    return [
        f"{item['kind']} assessment failed for {item['target']}: "
        f"{item['reason']}. Results for this target are incomplete."
        for item in cleaned["failures"]
    ]
