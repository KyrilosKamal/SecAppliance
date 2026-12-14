"""Report generation: HTML, JSON and SARIF from one findings model.

Two paths produce byte-identical reports (modulo generation time):

- Streaming (PERF-02, the production path for file-backed
  databases): ``HTMLReportGenerator.generate_reports`` runs
  ``_StreamingReportData`` in a worker thread — paginated read-only
  retrieval, one aggregate pass for scalars/recommendations/rules/
  gate counts, then per-format re-streaming (incremental JSON/SARIF
  encoding, Jinja ``generate()`` over lazy paginated iterables),
  written atomically in chunks. Peak memory tracks page size plus
  per-distinct-title grouping state, not inventory size.
- Materializing (compatibility/reference): ``_prepare_template_data``
  plus ``build_json_report``/``build_sarif_report`` build whole
  structures in memory. Used for in-memory/fake databases and as the
  equivalence reference in tests. Both paths share every per-finding
  builder and scalar computation so they cannot diverge.
"""
import asyncio
import functools
import hashlib
import json
import ipaddress
import re
import sqlite3
import sys
import threading
from pathlib import Path
from datetime import datetime, timezone
from typing import Dict, Any
from urllib.parse import quote
from jinja2 import Environment, FileSystemLoader

from utils.fs_permissions import atomic_write_stream
from utils.logger import logger
from utils.net_utils import format_target
from core.coverage import completeness_summary, failure_notes
from core.signatures import load_signatures_file
from core.vuln_lookup import get_vulns_for_service, signature_db_info
from core.web_scanner import WEB_COVERAGE_NOTE

def resource_path(relative_path: str = "") -> Path:
    """Get absolute path to resource, works for dev and for PyInstaller"""
    if getattr(sys, 'frozen', False) and hasattr(sys, '_MEIPASS'):
        base_path = Path(sys._MEIPASS)
    else:
        # Resolve path relative to project root
        base_path = Path(__file__).parent.parent
    return base_path / relative_path


#: Severity buckets, most severe first.
_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")

#: Web finding titles embed the port ("... on Port 443/HTTPS").
_PORT_SUFFIX_RE = re.compile(
    r"\s+on\s+port\s+\d+(?:/\w+)?\s*$", flags=re.IGNORECASE)

#: PERF-02: rows fetched per page by every report query. Report
#: generation streams pages of this size from the database and writes
#: output in chunks, so peak memory tracks the page (plus per-title
#: grouping state), not the inventory size.
REPORT_PAGE_SIZE = 500

#: RISK-01: the gauge is a heuristic index, not a measured risk.
#: Weights per finding severity; index = min(100, int(1.5 * sum)).
RISK_INDEX_WEIGHTS = {"CRITICAL": 15, "HIGH": 8, "MEDIUM": 4,
                      "LOW": 1, "INFO": 0.5}
RISK_INDEX_NOTE = (
    "Risk Index (heuristic): min(100, int(1.5 x weighted findings)) "
    "with weights CRITICAL 15, HIGH 8, MEDIUM 4, LOW 1, INFO 0.5 per "
    "finding. It is a triage heuristic over the findings that ran, "
    "not a measured probability or loss expectancy; online CVE "
    "matches are excluded. Grade: A <20, B 20-39, C 40-59, D 60-79, "
    "F >=80."
)


def normalize_severity(value) -> str:
    """Return one of the five severity buckets.

    Case-insensitive and whitespace tolerant; None/empty are INFO,
    unknown non-empty values are LOW (row 20: fail-safe direction,
    so an unrecognised severity cannot escape a --fail-on low gate).

    Args:
        value: A stored severity string (``"High"``, ``"CRITICAL"``, ...).

    Returns:
        "CRITICAL", "HIGH", "MEDIUM", "LOW" or "INFO".
    """
    text = str(value).strip().upper() if value is not None else ""
    if text in _SEVERITIES:
        return text
    return "LOW" if text else "INFO"


def _web_finding(row) -> dict:
    """One canonical web finding from a stored vulnerability row."""
    finding = {
        "source": "web",
        # Effective target IP (FIND-01/FIND-02): the finding's actual
        # connected peer when identity is stored — unknown peer stays
        # None, never the host row's address. Legacy rows (no stored
        # identity) keep the host identity.
        "ip": (row.get("target_ip") if row.get("target_host")
               else row.get("target_ip") or row.get("ip_address")),
        "port": row.get("port"),
        # Final-endpoint protocol attribution (WEB-01) travels
        # into JSON/SARIF instead of being dropped here.
        "protocol": row.get("protocol"),
        "title": row.get("title"),
        "severity": normalize_severity(row.get("severity")),
        "description": row.get("description", ""),
        "remediation": row.get("remediation", ""),
    }
    # Additive endpoint identity (FIND-01): present only when stored,
    # so legacy findings serialize exactly as before.
    for key in ("target_host", "target_url", "original_url", "final_url"):
        if row.get(key):
            finding[key] = row[key]
    if row.get("target_host"):
        # Explicit even when unknown (None), FIND-02.
        finding["target_ip"] = row.get("target_ip")
    return finding


def _cve_finding(row) -> dict:
    """One canonical offline-CVE finding from a signature match row."""
    return {
        "source": "cve",
        "ip": row.get("ip"),
        "port": row.get("port"),
        "title": row.get("cve") or row.get("title"),
        "severity": normalize_severity(row.get("severity")),
        "description": row.get("description", ""),
        "remediation": row.get("remediation", ""),
        "match_type": row.get("match_type"),
        "confidence": row.get("confidence"),
        "matched_version": row.get("matched_version"),
        "kev": row.get("kev"),
        "epss_score": row.get("epss_score"),
    }


def _port_signatures(signatures) -> dict:
    """Port-exposure signature rules keyed by port number."""
    return {
        sig["port"]: sig
        for sig in (signatures or {}).get("ports", [])
        if isinstance(sig, dict) and isinstance(sig.get("port"), int)
        and sig.get("title") and sig.get("severity")
    }


def _exposure_finding(ip_address, port, signature) -> dict:
    """One port-exposure finding (RISK-01: its own source/subtotal).

    Reachability was observed; protocol configuration (SMB dialect,
    RDP NLA, ...) was not verified and is not claimed. The signature
    text is kept so recommendation cards can show it.
    """
    return {
        "source": "exposure",
        "ip": ip_address,
        "port": port,
        "title": signature["title"],
        "severity": normalize_severity(signature["severity"]),
        "description": (
            f"{signature.get('description', '')} Exposure only: "
            "the port was reachable; protocol configuration (for "
            "example SMB dialect or RDP NLA) was not verified."
        ).strip(),
        "remediation": signature.get("remediation", ""),
    }


def build_findings(vulnerabilities, cve_findings, port_data, signatures) -> list:
    """Build the single findings list that drives totals, breakdown and score.

    Args:
        vulnerabilities: Flat web findings (title, severity, ip_address, port).
        cve_findings: Offline signature matches (cve, severity, ip).
        port_data: Open port rows (ip_address, port, ...).
        signatures: Loaded signatures.json (uses the "ports" rules).

    Returns:
        Dictionaries with source ("web"|"cve"|"exposure"), ip, port, title and a
        normalized severity. Port-exposure findings are deduplicated per
        (ip, port, title); web and CVE rows are kept as they are.
    """
    findings = [_web_finding(row) for row in vulnerabilities or []]
    findings.extend(_cve_finding(row) for row in cve_findings or [])

    port_signatures = _port_signatures(signatures)
    seen = set()
    for row in port_data or []:
        signature = port_signatures.get(row.get("port"))
        if signature is None:
            continue
        key = (row.get("ip_address"), row.get("port"), signature["title"])
        if key in seen:
            continue
        seen.add(key)
        findings.append(_exposure_finding(
            row.get("ip_address"), row.get("port"), signature))

    return findings


def report_state(total_findings: int, alive_hosts: int, open_ports_total: int) -> str:
    """Classify what a scan actually established.

    Args:
        total_findings: Number of findings in the single findings list.
        alive_hosts: Hosts that answered.
        open_ports_total: Open ports found in the scanned range.

    Returns:
        "has_findings" (always wins), else "no_hosts", "no_ports" or
        "no_findings".
    """
    if total_findings > 0:
        return "has_findings"
    if alive_hosts == 0:
        return "no_hosts"
    if open_ports_total == 0:
        return "no_ports"
    return "no_findings"


def _target_sort_key(target: str):
    """Sort "ip:port" targets numerically, non-addresses last."""
    host, _sep, port = target.rpartition(":")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1].replace("%25", "%").split("%")[0]
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return (1, 0, host, 0)
    return (0, address.version, address, int(port) if port.isdigit() else 0)


class _RecommendationAccumulator:
    """Streaming form of :func:`build_recommendations` (PERF-02).

    Findings are folded in one at a time; state is one group per
    distinct (title, severity) plus the distinct target strings per
    group (needed for the exact ``extra_targets`` count), never the
    findings themselves.
    """

    def __init__(self):
        self._groups = {}

    def add(self, finding) -> None:
        # Web titles embed the port ("... on Port 443/HTTPS"); group by the
        # issue, not the port, so one card lists every affected target.
        title = _PORT_SUFFIX_RE.sub(
            "", str(finding.get("title") or ""))
        key = (title, finding.get("severity"))
        group = self._groups.setdefault(key, {
            "title": title,
            "source": finding.get("source"),
            "severity": finding.get("severity"),
            "description": finding.get("description", ""),
            "remediation": finding.get("remediation", ""),
            "_targets_seen": set(),
            "kev": None,
            "epss_score": None,
        })
        if finding.get("kev"):
            group["kev"] = True
        elif group["kev"] is None and finding.get("kev") is False:
            group["kev"] = False
        epss = finding.get("epss_score")
        if epss is not None and (group["epss_score"] is None
                                 or epss > group["epss_score"]):
            group["epss_score"] = epss
        group["_targets_seen"].add(
            format_target(finding.get('ip'), finding.get('port')))

    def finalize(self) -> list:
        rank = {severity: index
                for index, severity in enumerate(_SEVERITIES)}
        ordered = sorted(
            self._groups.values(),
            key=lambda group: (0 if group.get("kev") else 1,
                               rank.get(group["severity"],
                                        len(_SEVERITIES)),
                               -(group.get("epss_score") or 0.0),
                               group["title"] or ""),
        )
        recommendations = []
        for group in ordered:
            targets = sorted(group["_targets_seen"],
                             key=_target_sort_key)
            kept = targets[:20]
            recommendations.append({
                "title": group["title"],
                "source": group.get("source"),
                "severity": group["severity"],
                "description": group["description"],
                "remediation": group["remediation"],
                "targets": kept,
                "extra_targets": len(targets) - len(kept),
                "kev": group.get("kev"),
                "epss_score": group.get("epss_score"),
            })
        self._groups = {}
        return recommendations


def build_recommendations(findings) -> list:
    """Group findings into one recommendation per title.

    Args:
        findings: Output of :func:`build_findings`.

    Returns:
        Dicts with title, severity, description, remediation, ``targets``
        ("ip:port", numeric order, capped at 20) and ``extra_targets`` (how many
        were cut). Groups are ordered by severity rank, then title.
    """
    accumulator = _RecommendationAccumulator()
    for finding in findings or []:
        accumulator.add(finding)
    return accumulator.finalize()


#: Online match types that confirm an affected version (CVE-01). A
#: product-only match does not, and must never trip a security gate.
_GATE_MATCH_TYPES = frozenset({"range", "cpe", "exact", "version"})


def _is_gate_online(row) -> bool:
    """True when an online CVE row joins SARIF/``--fail-on`` (CVE-01)."""
    return (
        str(row.get("confidence") or "").lower() == "high"
        and str(row.get("match_type") or "").lower() in _GATE_MATCH_TYPES)


def _online_gate_finding(row) -> dict:
    """One gate finding from a high-confidence online CVE row."""
    return {
        "source": "online_cve",
        "ip": row.get("ip_address") or row.get("ip"),
        "port": row.get("port"),
        "title": row.get("cve_id") or row.get("cve") or row.get("title"),
        "severity": normalize_severity(row.get("severity")),
        "description": row.get("summary") or row.get("description", ""),
        "remediation": row.get("remediation", ""),
        "match_type": row.get("match_type"),
        "confidence": row.get("confidence"),
        "matched_version": row.get("matched_version"),
        "kev": row.get("kev"),
        "epss_score": row.get("epss_score"),
    }


def build_gate_findings(findings, online_cves) -> list:
    """Findings for SARIF and the ``--fail-on`` gate (CVE-01).

    The canonical findings list drives totals, breakdown and risk score,
    and online CVEs stay out of those (documented design). But a
    high-confidence online version-range match is a real finding: it
    belongs in SARIF and must trip ``--fail-on``. Low-confidence
    product-only matches stay informational (HTML/JSON only).
    """
    gate = list(findings or [])
    gate.extend(_online_gate_finding(row)
                for row in online_cves or [] if _is_gate_online(row))
    return gate


def findings_at_or_above(findings, threshold: str) -> list:
    """Return findings whose severity is at or above ``threshold``.

    Args:
        findings: Output of :func:`build_findings`.
        threshold: One of CRITICAL/HIGH/MEDIUM/LOW/INFO (any case).

    Returns:
        The matching findings, in their original order.
    """
    rank = {severity: index for index, severity in enumerate(_SEVERITIES)}
    limit = rank[normalize_severity(threshold)]
    return [
        finding for finding in findings or []
        if rank[normalize_severity(finding.get("severity"))] <= limit
    ]


def gate_count_at_or_above(gate_counts, threshold: str) -> int:
    """Count gate findings at/above ``threshold`` from severity counts.

    ``generate_reports`` returns per-severity gate counts instead of a
    materialized findings list (PERF-02); this is the counts form of
    :func:`findings_at_or_above` for the ``--fail-on`` gate.
    """
    rank = {severity: index for index, severity in enumerate(_SEVERITIES)}
    limit = rank[normalize_severity(threshold)]
    return sum(
        count for severity, count in (gate_counts or {}).items()
        if rank[normalize_severity(severity)] <= limit)


def _hosts_inventory(template_data: dict) -> list:
    """Hosts with their open ports nested, for the JSON report."""
    ports_by_ip = {}
    for port in template_data.get("ports") or []:
        ports_by_ip.setdefault(port.get("ip_address"), []).append({
            "port": port.get("port"),
            "protocol": port.get("protocol"),
            "service_name": port.get("service_name"),
            "banner": port.get("banner"),
        })
    return [
        {
            "ip_address": host.get("ip_address"),
            "hostname": host.get("hostname"),
            "is_alive": host.get("is_alive"),
            "open_ports_count": host.get("open_ports_count"),
            "ports": ports_by_ip.get(host.get("ip_address"), []),
        }
        for host in template_data.get("hosts") or []
    ]


def _json_scan_and_summary(template_data: dict):
    """The ``scan`` and ``summary`` objects of the JSON report.

    Shared by the materializing builder and the streaming writer
    (PERF-02) so the two can never disagree on scalar content.
    """
    breakdown = template_data.get("vulnerability_breakdown") or {}
    scan = {
        "id": template_data.get("scan_id"),
        "target": template_data.get("target_range"),
        "operator": template_data.get("operator"),
        "scope": template_data.get("scope_record"),
        "start_time": template_data.get("scan_start_time"),
        "end_time": template_data.get("scan_end_time"),
        "duration": template_data.get("scan_duration"),
        "status": template_data.get("scan_status"),
        "cve_mode": template_data.get("cve_mode"),
        "online_status": template_data.get("online_status"),
        "enrichment_status": template_data.get("enrichment_status"),
    }
    summary = {
        "hosts_total": template_data.get("total_hosts"),
        "hosts_alive": template_data.get("total_hosts_alive"),
        "hosts_probed": template_data.get("total_hosts_probed"),
        "open_ports": template_data.get("total_open_ports"),
        "total_findings": template_data.get("total_vulnerabilities"),
        "severity_breakdown": {
            severity: (breakdown.get(severity) or {}).get("count", 0)
            for severity in _SEVERITIES
        },
        # risk_score is the historical field; risk_index is the
        # RISK-01 name for the same heuristic value (additive).
        "risk_score": template_data.get("risk_score"),
        "risk_index": template_data.get("risk_score"),
        "risk_index_note": RISK_INDEX_NOTE,
        "enrichment_status": template_data.get("enrichment_status"),
        "risk_grade": template_data.get("risk_grade"),
        "risk_level": template_data.get("risk_level"),
        "report_state": template_data.get("report_state"),
        "online_cve_findings_count": template_data.get("online_cves_count"),
        "online_product_only_count": template_data.get(
            "online_product_only_count"),
        "online_cve_total_count": template_data.get(
            "online_cves_total_count"),
        "exposure_findings_count": template_data.get(
            "exposure_findings_count"),
        "exposure_breakdown": template_data.get("exposure_breakdown"),
        "coverage": template_data.get("coverage"),
        "completeness": template_data.get("completeness_text"),
    }
    return scan, summary


def build_json_report(template_data: dict, tool_version: str) -> dict:
    """Build the versioned JSON report from the HTML template data.

    The findings, totals, breakdown and Risk Index come from the same
    template data the HTML report renders, so the formats can never
    disagree. No credentials exist anywhere in the template data, so none
    can leak into this report.

    This materializing builder is the compatibility/reference path;
    ``generate_reports`` streams the same bytes (PERF-02).
    """
    scan, summary = _json_scan_and_summary(template_data)
    return {
        "schema_version": 1,
        "tool": {"name": "SecAppliance", "version": tool_version},
        "generated_at": template_data.get("report_generated_date"),
        "scan": scan,
        "summary": summary,
        "findings": list(template_data.get("findings") or []),
        "gate_findings": list(
            template_data.get("gate_findings")
            or template_data.get("findings") or []),
        "recommendations": list(template_data.get("recommendations") or []),
        "offline_signature_db": template_data.get("offline_signature_db"),
        "offline_cve_findings": list(template_data.get("cve_findings") or []),
        "online_cve_findings": list(template_data.get("online_cves") or []),
        "scan_limitations": list(template_data.get("scan_notes") or []),
        "collection_status": template_data.get("connection_status"),
        "active_connections": list(template_data.get("active_connections") or []),
        "derived_ports": list(template_data.get("derived_ports") or []),
        "hosts": _hosts_inventory(template_data),
    }


#: SARIF result levels per severity bucket.
_SARIF_LEVELS = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}


def _rule_id(title) -> str:
    """Stable slug ruleId for a finding title, e.g. ``smb-exposure``.

    Web finding titles embed the port ("... on Port 443/HTTPS"); that
    suffix is stripped so the same issue on different ports is one rule.
    """
    return _rule_id_for_text(str(title or "finding"))


@functools.lru_cache(maxsize=4096)
def _rule_id_for_text(text: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-",
                  _PORT_SUFFIX_RE.sub("", text).lower()).strip("-")
    return slug or "finding"


def _sarif_rule(finding) -> dict:
    """The SARIF rule for one finding (first occurrence wins)."""
    severity = normalize_severity(finding.get("severity"))
    rule = {
        "id": _rule_id(finding.get("title")),
        "name": re.sub(r"[^A-Za-z0-9]+", "", str(finding.get("title") or "Finding")),
        "shortDescription": {"text": str(finding.get("title") or "Finding")},
        "defaultConfiguration": {"level": _SARIF_LEVELS[severity]},
        "properties": {"severity": severity, "source": finding.get("source")},
    }
    if finding.get("description"):
        rule["fullDescription"] = {"text": finding["description"]}
    if finding.get("remediation"):
        rule["help"] = {"text": finding["remediation"]}
    return rule


def _sarif_result(finding) -> dict:
    """The SARIF result for one finding; location is the ip:port URI."""
    severity = normalize_severity(finding.get("severity"))
    target = format_target(finding.get('ip'), finding.get('port'))
    message = f"{finding.get('title')} on {target} ({severity})"
    if finding.get("description"):
        message += f": {finding['description']}"
    fingerprint = hashlib.sha256(
        f"{finding.get('title')}|{target}|{finding.get('source')}"
        .encode("utf-8")).hexdigest()
    return {
        "ruleId": _rule_id(finding.get("title")),
        "partialFingerprints": {"secappliance/v1": fingerprint},
        "level": _SARIF_LEVELS[severity],
        "message": {"text": message},
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": target},
            },
            "logicalLocations": [{
                "name": target,
                "kind": "resource",
            }],
        }],
        "properties": {
            "severity": severity,
            "source": finding.get("source"),
            "ip": finding.get("ip"),
            "port": finding.get("port"),
            "protocol": finding.get("protocol"),
            "matchType": finding.get("match_type"),
            "confidence": finding.get("confidence"),
            "matchedVersion": finding.get("matched_version"),
            "kev": finding.get("kev"),
            "epssScore": finding.get("epss_score"),
            **({"targetHost": finding["target_host"],
                "targetIp": finding.get("target_ip")}
               if finding.get("target_host") else {}),
            **({"targetUrl": finding["target_url"]}
               if finding.get("target_url") else {}),
            **({"originalUrl": finding["original_url"]}
               if finding.get("original_url") else {}),
            **({"finalUrl": finding["final_url"]}
               if finding.get("final_url") else {}),
        },
    }


def _sarif_properties(template_data: dict) -> dict:
    """Run-level SARIF properties, shared by builder and streamer."""
    return {
        "scanId": template_data.get("scan_id"),
        "target": template_data.get("target_range"),
        "operator": template_data.get("operator"),
        "scanLimitations": list(template_data.get("scan_notes") or []),
        "coverage": template_data.get("coverage"),
        "completeness": template_data.get("completeness_text"),
        "exposureFindingsCount": template_data.get(
            "exposure_findings_count"),
        "enrichmentStatus": template_data.get("enrichment_status"),
    }


def build_sarif_report(template_data: dict, tool_version: str) -> dict:
    """Build a SARIF 2.1.0 report from the HTML template data.

    Network findings have no source file, so each result's location is the
    affected ``ip:port`` as the artifactLocation URI, with no region (no
    fabricated file paths or line numbers). Rules are deduplicated by
    finding title; the severity travels in rule/result properties because
    SARIF levels only have error/warning/note.

    This materializing builder is the compatibility/reference path;
    ``generate_reports`` streams the same bytes (PERF-02).
    """
    # SARIF carries the gate list: canonical findings plus high-confidence
    # online CVE matches (CVE-01). Fall back to canonical for old data.
    findings = list(
        template_data.get("gate_findings")
        or template_data.get("findings") or [])

    rules = []
    seen_rules = set()
    for finding in findings:
        rule_id = _rule_id(finding.get("title"))
        if rule_id in seen_rules:
            continue
        seen_rules.add(rule_id)
        rules.append(_sarif_rule(finding))

    return {
        "$schema": "https://json.schemastore.org/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "SecAppliance",
                    "version": tool_version,
                    "informationUri": "https://github.com/KyrilosKamal/SecAppliance",
                    "rules": rules,
                },
            },
            "results": [_sarif_result(finding) for finding in findings],
            "properties": _sarif_properties(template_data),
        }],
    }


def _annotate_online(row) -> dict:
    """Annotate one online CVE row with informational labelling (CVE-04).

    Product-only and other low-confidence matches are informational:
    the version was not confirmed, and the severity label says so.
    """
    item = dict(row)
    match_type = str(item.get("match_type") or "").lower()
    informational = (
        match_type in ("product", "cpe_wildcard")
        or str(item.get("confidence") or "").lower() == "low")
    item["informational"] = informational
    label = ("product-only" if match_type == "product"
             else "low-confidence")
    item["severity_label"] = (
        f"{item.get('severity')} ({label}, informational — "
        "version not confirmed)"
        if informational else str(item.get("severity")))
    return item


def _cve_row_from_port(port_info, vuln) -> dict:
    """One offline-CVE row for a port/banner signature match."""
    return {
        "ip": port_info['ip_address'],
        "port": port_info['port'],
        "service": f"{port_info['service_name']} ({port_info['banner']})",
        "cve": vuln['cve'],
        "title": vuln.get('title'),
        "severity": vuln['severity'],
        "description": vuln.get('description', ''),
        "remediation": vuln['remediation'],
        "match_type": vuln.get('match_type'),
        "confidence": vuln.get('confidence'),
        "matched_version": vuln.get('matched_version'),
    }


def _vulnerability_breakdown(vuln_counts, total_vulnerabilities) -> dict:
    """Severity counts with percentages and chart colours."""
    color_map = {
        "CRITICAL": "#EF4444",
        "HIGH": "#F97316",
        "MEDIUM": "#F59E0B",
        "LOW": "#10B981",
        "INFO": "#0EA5E9"
    }
    breakdown = {}
    for severity in _SEVERITIES:
        count = vuln_counts.get(severity, 0)
        if total_vulnerabilities > 0:
            percentage = round((count / total_vulnerabilities) * 100, 1)
        else:
            percentage = 0.0
        breakdown[severity] = {
            "count": count,
            "percentage": percentage,
            "color": color_map.get(severity, "#6B7280")
        }
    return breakdown


def _risk_grade_level(risk_score: int):
    """Grade/level pair for a Risk Index value."""
    if risk_score >= 80:
        return "F", "Critical"
    if risk_score >= 60:
        return "D", "High"
    if risk_score >= 40:
        return "C", "Medium"
    if risk_score >= 20:
        return "B", "Low"
    return "A", "Low"


def _scan_duration(scan_data, scan_id) -> str:
    """HH:MM:SS (or MM:SS) scan duration, or "N/A" when unknown.

    Scan timestamps are stored as naive UTC ISO strings, so UTC is
    attached before subtracting instead of assuming local time.
    """
    if not (scan_data.get("start_time") and scan_data.get("end_time")):
        return "N/A"
    try:
        scan_start = datetime.fromisoformat(
            scan_data["start_time"].replace("Z", "+00:00"))
        if scan_start.tzinfo is None:
            scan_start = scan_start.replace(tzinfo=timezone.utc)
        scan_end = datetime.fromisoformat(
            scan_data["end_time"].replace("Z", "+00:00"))
        if scan_end.tzinfo is None:
            scan_end = scan_end.replace(tzinfo=timezone.utc)
        delta = (scan_end.astimezone(timezone.utc)
                 - scan_start.astimezone(timezone.utc))
        total_seconds = int(delta.total_seconds())
        hours = total_seconds // 3600
        minutes = (total_seconds % 3600) // 60
        seconds = total_seconds % 60
        if hours > 0:
            return f"{hours:02d}:{minutes:02d}:{seconds:02d}"
        return f"{minutes:02d}:{seconds:02d}"
    except (TypeError, ValueError) as exc:
        logger.warning(
            f"Could not compute scan duration for scan {scan_id}: {exc}")
        return "N/A"


def _scope_view(raw_scope):
    """Human-readable scope record for the HTML report, or None."""
    if not raw_scope:
        return None
    insecure = [
        name for name in (
            "accept_invalid_certs",
            "accept_unknown_hosts",
            "allow_insecure_winrm_http",
        )
        if raw_scope.get(name)
    ]
    return {
        "target": raw_scope.get("target"),
        "excluded": ", ".join(raw_scope.get("exclude") or []) or "none",
        "max_hosts": raw_scope.get("max_hosts") or "unlimited",
        "rate": raw_scope.get("rate") or "unlimited",
        "discovery": "On" if raw_scope.get("discovery") else "Off",
        "offline": "Yes" if raw_scope.get("offline") else "No",
        "credentialed": "Yes" if raw_scope.get("credentialed") else "No",
        "authorized": "Yes" if raw_scope.get("authorized") else "No",
        "insecure": ", ".join(insecure) if insecure else "None",
        # SCOPE-01: full port list + force + pinned addresses.
        "ports": ", ".join(
            str(port) for port in (raw_scope.get("ports") or []))
            or f"{raw_scope.get('ports_count') or 0} port(s) "
               "(list not recorded)",
        "force": "Yes" if raw_scope.get("force") else "No",
        "resolved_addresses": ", ".join(
            raw_scope.get("resolved_addresses") or []) or "n/a",
        "dns_timeout": raw_scope.get("dns_timeout"),
    }


def _base_scan_notes(scan_data, signature_errors, coverage):
    """Limitations list before enrichment: stored notes + signature
    validation (INV-05) + coverage failures (REL-01) + static web
    coverage (WEB-04). Returns ``(notes, offline_signature_db_info)``.
    """
    scan_notes = list(scan_data.get("notes") or [])
    db_info = signature_db_info()
    for note in (
            [db_info["error"]] if db_info["error"] else []
    ) + [
        f"Signature validation failed (config/signatures.json): "
        f"{error}. The affected checks were not run."
        for error in signature_errors
    ] + list(failure_notes(coverage)) + [WEB_COVERAGE_NOTE]:
        if note not in scan_notes:
            scan_notes.append(note)
    return scan_notes, db_info


def _enrichment_status_and_notes(scan_data, scan_notes):
    """Per-source online status (ENRICH-01) plus its limitation note.

    Old scans have none recorded; offline scans are disabled by
    construction, and an online scan without a record says so rather
    than implying every source answered. ``scan_notes`` is extended
    in place when a source was unavailable.
    """
    enrichment_status = scan_data.get("enrichment_status")
    if not enrichment_status:
        if (scan_data.get("cve_mode") or "offline") == "offline":
            enrichment_status = {"circl": "disabled", "kev": "disabled",
                                 "epss": "disabled"}
        else:
            enrichment_status = None
    if enrichment_status and any(
            value == "unavailable"
            for value in enrichment_status.values()):
        labels = {"circl": "CIRCL", "kev": "KEV", "epss": "EPSS"}
        note = (
            "Online enrichment sources: " + ", ".join(
                f"{labels[source]} {enrichment_status.get(source, 'unknown')}"
                for source in ("circl", "kev", "epss"))
            + ". Unavailable sources contributed no data; absence "
              "of their findings is not a clean result."
        )
        if note not in scan_notes:
            scan_notes.append(note)
    return enrichment_status


def _summary_fields(*, scan_id, scan_data, total_hosts, total_hosts_alive,
                    total_hosts_probed, total_open_ports,
                    total_vulnerabilities, vuln_counts, weighted_score,
                    exposure_breakdown, online_confirmed,
                    online_product_only, online_total, connection_status,
                    scan_notes, coverage, completeness_text, db_info,
                    enrichment_status, recommendations,
                    report_generated_date) -> dict:
    """Every scalar/small report field, shared by both report paths.

    The materializing path adds the large lists; the streaming path
    adds lazy iterables under the same keys. Risk Index, breakdown,
    report state and grade are derived here exactly once.
    """
    risk_score = min(int(weighted_score * 1.5), 100)
    risk_grade, risk_level = _risk_grade_level(risk_score)
    raw_scope = scan_data.get("scope")
    return {
        "scan_id": scan_id,
        "operator": scan_data.get("operator") or "not recorded",
        "scope": _scope_view(raw_scope),
        # Raw scope record + timestamps, for the JSON/SARIF builders
        # (the HTML template ignores these keys).
        "scope_record": raw_scope,
        "scan_start_time": scan_data.get("start_time"),
        "scan_end_time": scan_data.get("end_time"),
        "target_range": scan_data["target_range"],
        "scan_date": scan_data["start_time"][:10]
                     if scan_data["start_time"] else "Unknown",
        "total_hosts": total_hosts,
        "total_hosts_alive": total_hosts_alive,
        "total_hosts_probed": total_hosts_probed,
        "total_open_ports": total_open_ports,
        "alive_hosts_count": total_hosts_alive,
        "open_ports_total": total_open_ports,
        "scan_status": scan_data.get("status"),
        # Checks that could not run; shown so a skipped check never
        # reads as clean.
        "scan_notes": scan_notes,
        "coverage": coverage,
        "completeness_text": completeness_text,
        "exposure_findings_count": sum(exposure_breakdown.values()),
        "exposure_breakdown": exposure_breakdown,
        "offline_signature_db": db_info,
        "report_state": report_state(
            total_vulnerabilities, total_hosts_alive, total_open_ports),
        "total_vulnerabilities": total_vulnerabilities,
        "risk_level": risk_level,
        "risk_grade": risk_grade,
        "risk_score": risk_score,
        "risk_percentage": risk_score,
        "vulnerability_breakdown": _vulnerability_breakdown(
            vuln_counts, total_vulnerabilities),
        "scan_duration": _scan_duration(scan_data, scan_id),
        "connection_status": connection_status,
        # KPI = confirmed version matches only (CVE-04); product-only
        # matches are a separate informational subtotal. Neither
        # inflates the offline total or the risk score.
        "online_cves_count": online_confirmed,
        "online_product_only_count": online_product_only,
        "online_cves_total_count": online_total,
        # Which CVE source produced this report: offline signatures are
        # the default (v3.0.0); online lookups happen only with --online.
        "cve_mode": scan_data.get("cve_mode") or "offline",
        "online_status": scan_data.get("online_status"),
        "enrichment_status": enrichment_status,
        "risk_index_note": RISK_INDEX_NOTE,
        "recommendations": recommendations,
        "report_generated_date": report_generated_date,
        "assessor": "SecAppliance Automated Scanner",
    }


def _host_row(row) -> dict:
    """Host dict from the hosts-with-port-count query row."""
    return {
        "id": row[0],
        "ip_address": row[1],
        "hostname": row[2],
        "is_alive": bool(row[3]),
        "open_ports_count": row[4],
        "open_ports_list": row[5] if row[5] else ""
    }


def _vuln_row(row, target_display: bool = False) -> dict:
    """Vulnerability dict from the vulnerabilities query row.

    Row[4] is the effective target IP (COALESCE of the finding's own
    endpoint IP and the host row's, FIND-01); rows[7:12] carry the
    stored endpoint identity, NULL for legacy findings.
    """
    vuln = {
        "title": row[0],
        "severity": row[1],
        "description": row[2] or "No description provided.",
        "remediation": row[3] or "No remediation provided.",
        "ip_address": row[4],
        "port": row[5],
        "protocol": row[6],
        "target_host": row[7] if len(row) > 7 else None,
        "target_ip": row[8] if len(row) > 8 else None,
        "target_url": row[9] if len(row) > 9 else None,
        "original_url": row[10] if len(row) > 10 else None,
        "final_url": row[11] if len(row) > 11 else None,
    }
    if target_display:
        # Unknown actual peer (FIND-02) is explicit, never substituted.
        vuln["target_display"] = (
            format_target(row[4], row[5]) if row[4]
            else f"unknown:{row[5]}" if row[5] else "unknown")
    return vuln


def _port_row(row) -> dict:
    """Port dict from the ports query row (``DatabaseManager.get_ports``)."""
    return {
        "id": row[0],
        "port": row[1],
        "protocol": row[2],
        "service_name": row[3],
        "banner": row[4],
        "service_info": row[5],
        "ip_address": row[6]
    }


def _online_row(row) -> dict:
    """Online CVE dict from the online_cves query row."""
    return {
        "ip_address": row[0],
        "cve_id": row[1],
        "summary": row[2] or "",
        "severity": row[3] or "UNKNOWN",
        "cvss_score": row[4] if row[4] is not None else 0.0,
        "match_type": row[5],
        "confidence": row[6],
        "kev": None if row[7] is None else bool(row[7]),
        "kev_date_added": row[8],
        "epss_score": row[9],
        "epss_percentile": row[10],
    }


def _derived_row(row) -> dict:
    """Derived-port dict from the derived_ports query row."""
    return {
        "ip_address": row[0],
        "port": row[1],
        "service_name": row[2],
        "timestamp": row[3]
    }


def _connection_row(row) -> dict:
    """Active-connection dict from the active_connections query row."""
    return {
        "local_address": row[0],
        "remote_address": row[1],
        "remote_classification": row[2],
        "pid": row[3],
        "process_name": row[4],
        "status": row[5],
        # Stored observation time, not the report-generation time.
        "timestamp": (row[7] if row[7] and row[7] != "N/A" else "N/A"),
        # Which host the socket came from; NULL for older rows.
        "host": row[8] if row[8] else "N/A",
    }


def _is_observed_connection(collection_status, local_address, status) -> bool:
    """True for real observed connections.

    Placeholder rows (empty result + a status) are not observed
    connections, whatever the status.
    """
    return (collection_status in ("success", "success_empty")
            and not (local_address == "N/A" and status == "N/A"))


def _collection_status(statuses, total_rows: int,
                       observed_count: int) -> str:
    """Collection status from the stored per-row statuses.

    Distinguish a real collection failure from a deliberate skip (no
    credentials for a remote target) and from missing privileges. All
    three previously collapsed into "failed". Most specific failure
    wins; success-zero is its own status and never collapses into
    failed (REL-02).
    """
    if not total_rows:
        return "no_data"
    for candidate in (
            "auth_failure", "timeout", "connection_failure",
            "parse_error", "unsupported", "command_failure",
            "failed", "permission_denied", "no_service", "not_scanned",
            "skipped"):
        if candidate in statuses:
            return candidate
    if not observed_count and "success_empty" in statuses:
        return "success_empty"
    return "success"


async def _fetch_pages(cursor):
    """Yield rows from an async cursor in bounded pages (PERF-02)."""
    while True:
        rows = await cursor.fetchmany(REPORT_PAGE_SIZE)
        if not rows:
            return
        for row in rows:
            yield row


class _ReportCancelled(Exception):
    """Report generation was cancelled; the partial temp file is removed."""


class _StreamedList:
    """Marker wrapper: a JSON array produced from an iterator."""

    def __init__(self, iterable):
        self.iterable = iterable


def _contains_streamed(value) -> bool:
    if isinstance(value, _StreamedList):
        return True
    if isinstance(value, dict):
        return any(_contains_streamed(item) for item in value.values())
    if isinstance(value, (list, tuple)):
        return any(_contains_streamed(item) for item in value)
    return False


def _json_chunks(value, level: int = 0, _plain: bool = False):
    """Yield ``json.dumps(value, indent=2)`` in chunks (PERF-02).

    Byte-identical to the one-shot encoder (same separators, key
    order and ASCII escaping); plain subtrees are encoded in one
    ``json.dumps`` call and re-indented, while ``_StreamedList``
    arrays are pulled item by item so the whole document never
    exists in memory.
    """
    if isinstance(value, _StreamedList):
        iterator = iter(value.iterable)
        sentinel = object()
        item = next(iterator, sentinel)
        if item is sentinel:
            yield "[]"
            return
        yield "[\n"
        indent = "  " * (level + 1)
        while True:
            yield indent
            yield from _json_chunks(item, level + 1, _plain=True)
            item = next(iterator, sentinel)
            if item is sentinel:
                break
            yield ",\n"
        yield "\n" + "  " * level + "]"
        return
    if not _plain and isinstance(value, dict) \
            and _contains_streamed(value):
        if not value:
            yield "{}"
            return
        yield "{\n"
        indent = "  " * (level + 1)
        items = list(value.items())
        for index, (key, item) in enumerate(items):
            yield indent + json.dumps(key) + ": "
            yield from _json_chunks(item, level + 1)
            yield ",\n" if index < len(items) - 1 else "\n"
        yield "  " * level + "}"
        return
    if not _plain and isinstance(value, (list, tuple)) \
            and _contains_streamed(value):
        if not value:
            yield "[]"
            return
        yield "[\n"
        indent = "  " * (level + 1)
        for index, item in enumerate(value):
            yield indent
            yield from _json_chunks(item, level + 1)
            yield ",\n" if index < len(value) - 1 else "\n"
        yield "  " * level + "]"
        return
    text = json.dumps(value, indent=2)
    if level and "\n" in text:
        text = text.replace("\n", "\n" + "  " * level)
    yield text


class _LazyList:
    """Re-iterable lazy sequence for the Jinja template (PERF-02).

    ``__bool__``/``__len__`` answer from the aggregate pass, so the
    template's ``{% if ports %}`` / ``|length`` checks never consume
    the stream; iteration pulls bounded pages from the database.
    """

    def __init__(self, count: int, factory):
        self._count = count
        self._factory = factory

    def __bool__(self) -> bool:
        return self._count > 0

    def __len__(self) -> int:
        return self._count

    def __iter__(self):
        return iter(self._factory())


class _LazyGroupedVulns:
    """``vulnerabilities_by_host`` mapping shape for the template.

    ``items()`` yields ``(ip, row_iterator)`` in the legacy grouping
    order (first appearance in severity/ip/port order); each host's
    rows stream from the same paginated query, so even a host with
    very many findings is never materialized.
    """

    def __init__(self, count: int, factory):
        self._count = count
        self._factory = factory

    def __bool__(self) -> bool:
        return self._count > 0

    def items(self):
        return self._factory()


def _checked_chunks(chunks, cancel_event):
    """Yield buffered chunks, aborting promptly when cancelled.

    Jinja/JSON producers yield many small strings; joining them into
    ~64 KiB blocks keeps file writes (and allocation tracing) cheap
    while memory stays bounded by the block size.
    """
    parts = []
    size = 0
    for chunk in chunks:
        if cancel_event is not None and cancel_event.is_set():
            raise _ReportCancelled("report generation cancelled")
        parts.append(chunk)
        size += len(chunk)
        if size >= 65536:
            yield "".join(parts)
            parts = []
            size = 0
    if parts:
        yield "".join(parts)


#: SQL severity rank, mirroring the legacy ORDER BY exactly.
def _severity_rank_sql(column: str) -> str:
    return (f"CASE UPPER({column}) WHEN 'CRITICAL' THEN 0 "
            f"WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 "
            f"WHEN 'LOW' THEN 3 ELSE 4 END")


class _StreamingReportData:
    """Paginated, streaming report data over a read-only connection.

    PERF-02: one aggregate pass computes every scalar (counts, Risk
    Index inputs, recommendations, SARIF rules, gate counts); each
    output format then re-streams its rows from the database in
    ``REPORT_PAGE_SIZE`` pages. The database is the spool — findings,
    hosts and report text are never materialized as a whole. Memory
    scales with the page size plus per-distinct-title grouping state
    (recommendation targets, SARIF rules), not the inventory.

    Ordering matches the materializing path exactly, with primary-key
    tiebreakers where the legacy ORDER BY left ties unspecified.
    """

    def __init__(self, generator, scan_id, scan_data, db_path,
                 cancel_event=None):
        self._generator = generator
        self.scan_id = scan_id
        self.scan_data = scan_data
        self._db_path = db_path
        self._cancel_event = cancel_event
        self._connection = None
        self._vuln_cache = {}
        self._online_available = True
        self._derived_available = True
        self._connections_available = True
        self.summary = None
        self.recommendations = []
        self.rules = []
        self.gate_counts = {severity: 0 for severity in _SEVERITIES}
        self.findings_count = 0
        self._counts = {}

    def __enter__(self):
        # Read-only second connection (precedent: migration backup
        # verification). The caller commits the async connection first
        # so every stored row is visible here.
        # check_same_thread=False only so an abandoned page generator
        # can be closed by GC on another thread after a failure; all
        # queries run on the single worker thread.
        self._connection = sqlite3.connect(
            f"file:{quote(str(self._db_path))}?mode=ro", uri=True,
            check_same_thread=False)
        self._connection.execute("PRAGMA busy_timeout = 5000")
        return self

    def __exit__(self, *exc_info):
        if self._connection is not None:
            self._connection.close()
            self._connection = None
        return False

    # -- paginated primitives -------------------------------------------
    def _check_cancelled(self):
        if (self._cancel_event is not None
                and self._cancel_event.is_set()):
            raise _ReportCancelled("report generation cancelled")

    def _pages(self, query, params=()):
        cursor = self._connection.execute(query, params)
        try:
            while True:
                self._check_cancelled()
                rows = cursor.fetchmany(REPORT_PAGE_SIZE)
                if not rows:
                    return
                yield rows
        finally:
            cursor.close()

    def _rows(self, query, params, mapper):
        for page in self._pages(query, params):
            for row in page:
                yield mapper(row)

    def _scalar_row(self, query, params=()):
        cursor = self._connection.execute(query, params)
        try:
            return cursor.fetchone()
        finally:
            cursor.close()

    # -- row streams ------------------------------------------------------
    def ports_iter(self):
        return self._rows(
            """
            SELECT p.id, p.port_number, p.protocol, p.service_name,
                   p.banner, p.service_info, h.ip_address
            FROM ports p
            JOIN hosts h ON p.host_id = h.id
            WHERE h.scan_id = ?
            ORDER BY p.port_number, p.id
            """, (self.scan_id,), _port_row)

    def vulns_iter(self):
        return self._rows(
            f"""
            SELECT v.title, v.severity, v.description, v.remediation,
                   CASE WHEN v.target_host IS NOT NULL THEN v.target_ip ELSE COALESCE(v.target_ip, h.ip_address) END, v.port, v.protocol,
                   v.target_host, v.target_ip, v.target_url,
                   v.original_url, v.final_url
            FROM vulnerabilities v
            JOIN hosts h ON v.host_id = h.id
            WHERE h.scan_id = ?
            ORDER BY {_severity_rank_sql('v.severity')},
                     CASE WHEN v.target_host IS NOT NULL THEN v.target_ip ELSE COALESCE(v.target_ip, h.ip_address) END, v.port, v.id
            """, (self.scan_id,), _vuln_row)

    def grouped_vulns_items(self):
        """(ip, row iterator) in legacy first-appearance group order.

        Groups sort by (the host's best severity rank, ip) — exactly
        where each host first appears in the flat severity/ip/port
        ordering the materializing path grouped by insertion.
        """
        rows = self._rows(
            f"""
            SELECT v.title, v.severity, v.description, v.remediation,
                   CASE WHEN v.target_host IS NOT NULL THEN v.target_ip ELSE COALESCE(v.target_ip, h.ip_address) END, v.port, v.protocol,
                   v.target_host, v.target_ip, v.target_url,
                   v.original_url, v.final_url
            FROM vulnerabilities v
            JOIN hosts h ON v.host_id = h.id
            JOIN (
                SELECT CASE WHEN v2.target_host IS NOT NULL THEN v2.target_ip ELSE COALESCE(v2.target_ip, h2.ip_address) END AS ip,
                       MIN({_severity_rank_sql('v2.severity')}) AS min_rank
                FROM vulnerabilities v2
                JOIN hosts h2 ON v2.host_id = h2.id
                WHERE h2.scan_id = ?
                GROUP BY CASE WHEN v2.target_host IS NOT NULL THEN v2.target_ip ELSE COALESCE(v2.target_ip, h2.ip_address) END
            ) g ON g.ip IS CASE WHEN v.target_host IS NOT NULL THEN v.target_ip ELSE COALESCE(v.target_ip, h.ip_address) END
            WHERE h.scan_id = ?
            ORDER BY g.min_rank, CASE WHEN v.target_host IS NOT NULL THEN v.target_ip ELSE COALESCE(v.target_ip, h.ip_address) END,
                     {_severity_rank_sql('v.severity')}, v.port, v.id
            """, (self.scan_id, self.scan_id),
            lambda row: _vuln_row(row, target_display=True))
        iterator = iter(rows)
        peek = next(iterator, None)
        while peek is not None:
            ip_address = peek["ip_address"]

            def host_rows(ip_address=ip_address):
                nonlocal peek
                while peek is not None and peek["ip_address"] == ip_address:
                    row = peek
                    peek = next(iterator, None)
                    yield row

            inner = host_rows()
            yield ip_address, inner
            # Drain if the consumer stopped early, so the next group
            # starts at its own first row.
            for _row in inner:
                pass

    def cve_iter(self):
        """Offline CVE rows, banner matches cached per report (PERF-01)."""
        for port_info in self.ports_iter():
            cache_key = (port_info['service_name'], port_info['banner'])
            if cache_key not in self._vuln_cache:
                self._vuln_cache[cache_key] = get_vulns_for_service(
                    *cache_key)
            for vuln in self._vuln_cache[cache_key]:
                yield _cve_row_from_port(port_info, vuln)

    def exposure_iter(self):
        """Deduplicated port-exposure findings, in legacy order.

        Legacy order is first occurrence in (port, insertion) port
        order; grouping by (ip, port) and ordering by
        (port, first row id) reproduces it without a seen-set.
        """
        port_signatures = _port_signatures(self._generator.signatures)
        if not port_signatures:
            return
        placeholders = ", ".join("?" for _ in port_signatures)
        rows = self._rows(
            f"""
            SELECT h.ip_address, p.port_number, MIN(p.id) AS first_id
            FROM ports p
            JOIN hosts h ON p.host_id = h.id
            WHERE h.scan_id = ? AND p.port_number IN ({placeholders})
            GROUP BY h.ip_address, p.port_number
            ORDER BY p.port_number, first_id
            """,
            (self.scan_id, *port_signatures),
            lambda row: (row[0], row[1]))
        for ip_address, port in rows:
            yield _exposure_finding(
                ip_address, port, port_signatures[port])

    def findings_iter(self):
        """Canonical findings: web, then offline CVE, then exposure."""
        for row in self.vulns_iter():
            yield _web_finding(row)
        for row in self.cve_iter():
            yield _cve_finding(row)
        yield from self.exposure_iter()

    def online_raw_iter(self):
        if not self._online_available:
            return iter(())
        return self._rows(
            f"""
            SELECT h.ip_address, o.cve_id, o.summary, o.severity,
                   o.cvss_score, o.match_type, o.confidence, o.kev,
                   o.kev_date_added, o.epss_score, o.epss_percentile
            FROM online_cves o
            JOIN hosts h ON o.host_id = h.id
            WHERE h.scan_id = ?
            ORDER BY CASE WHEN o.kev = 1 THEN 0 ELSE 1 END,
                     {_severity_rank_sql('o.severity')},
                     h.ip_address, o.epss_score DESC, o.cvss_score DESC,
                     o.id
            """, (self.scan_id,), _online_row)

    def annotated_online_iter(self):
        for row in self.online_raw_iter():
            yield _annotate_online(row)

    def gate_iter(self):
        """Gate findings: canonical plus high-confidence online (CVE-01)."""
        yield from self.findings_iter()
        for row in self.online_raw_iter():
            if _is_gate_online(row):
                yield _online_gate_finding(row)

    def connections_iter(self):
        if not self._connections_available:
            return iter(())
        return self._rows(
            """
            SELECT ac.local_address, ac.remote_address,
                   ac.remote_classification, ac.pid, ac.process_name,
                   ac.status, ac.collection_status, ac.timestamp,
                   h.ip_address
            FROM active_connections ac
            LEFT JOIN hosts h ON ac.host_id = h.id
            WHERE ac.scan_id = ?
              AND ac.collection_status IN ('success', 'success_empty')
              AND NOT (COALESCE(ac.local_address, '') = 'N/A'
                       AND COALESCE(ac.status, '') = 'N/A')
            ORDER BY ac.id
            """, (self.scan_id,), _connection_row)

    def derived_iter(self):
        if not self._derived_available:
            return iter(())
        return self._rows(
            """
            SELECT ip_address, port, service_name, timestamp
            FROM derived_ports
            WHERE scan_id = ?
            ORDER BY ip_address, port, id
            """, (self.scan_id,), _derived_row)

    def hosts_inventory_iter(self):
        """JSON host inventory: hosts in id order, ports nested by IP.

        Ports nest by IP address (not host row), matching the legacy
        builder: duplicate-IP host rows each carry the IP's ports.
        One page of hosts is held at a time.
        """
        for page in self._pages(
                """
                SELECT h.id, h.ip_address, h.hostname, h.is_alive,
                       COUNT(p.id) AS open_ports_count
                FROM hosts h
                LEFT JOIN ports p ON h.id = p.host_id
                WHERE h.scan_id = ?
                GROUP BY h.id, h.ip_address, h.hostname, h.is_alive
                ORDER BY h.id
                """, (self.scan_id,)):
            ips = list(dict.fromkeys(row[1] for row in page))
            placeholders = ", ".join("?" for _ in ips)
            ports_by_ip = {}
            for port_page in self._pages(
                    f"""
                    SELECT p.port_number, p.protocol, p.service_name,
                           p.banner, h.ip_address
                    FROM ports p
                    JOIN hosts h ON p.host_id = h.id
                    WHERE h.scan_id = ?
                      AND h.ip_address IN ({placeholders})
                    ORDER BY p.port_number, p.id
                    """, (self.scan_id, *ips)):
                for row in port_page:
                    ports_by_ip.setdefault(row[4], []).append({
                        "port": row[0],
                        "protocol": row[1],
                        "service_name": row[2],
                        "banner": row[3],
                    })
            for row in page:
                yield {
                    "ip_address": row[1],
                    "hostname": row[2],
                    "is_alive": bool(row[3]),
                    "open_ports_count": row[4],
                    "ports": ports_by_ip.get(row[1], []),
                }

    # -- aggregate pass ---------------------------------------------------
    def prepare(self, formats) -> dict:
        """Compute every scalar; stream findings exactly once here."""
        scan_data = self.scan_data
        hosts_row = self._scalar_row(
            "SELECT COUNT(*), COALESCE(SUM(is_alive), 0) "
            "FROM hosts WHERE scan_id = ?", (self.scan_id,))
        total_hosts, total_hosts_alive = hosts_row[0], hosts_row[1]
        total_hosts_probed = scan_data.get("hosts_probed")
        if total_hosts_probed is None:
            total_hosts_probed = total_hosts
        total_open_ports = self._scalar_row(
            "SELECT COUNT(*) FROM ports p "
            "JOIN hosts h ON p.host_id = h.id WHERE h.scan_id = ?",
            (self.scan_id,))[0]
        vuln_total = self._scalar_row(
            "SELECT COUNT(*) FROM vulnerabilities v "
            "JOIN hosts h ON v.host_id = h.id WHERE h.scan_id = ?",
            (self.scan_id,))[0]

        accumulator = (_RecommendationAccumulator()
                       if {"html", "json"} & set(formats) else None)
        want_rules = "sarif" in formats
        seen_rules = set()
        vuln_counts = {severity: 0 for severity in _SEVERITIES}
        exposure_breakdown = {severity: 0 for severity in _SEVERITIES}
        weighted_score = 0
        cve_count = 0
        for finding in self.findings_iter():
            self.findings_count += 1
            vuln_counts[finding["severity"]] += 1
            weighted_score += RISK_INDEX_WEIGHTS[finding["severity"]]
            if finding.get("source") == "exposure":
                exposure_breakdown[finding["severity"]] += 1
            elif finding.get("source") == "cve":
                cve_count += 1
            if accumulator is not None:
                accumulator.add(finding)
            if want_rules:
                rule_id = _rule_id(finding.get("title"))
                if rule_id not in seen_rules:
                    seen_rules.add(rule_id)
                    self.rules.append(_sarif_rule(finding))
        self.gate_counts = dict(vuln_counts)
        if accumulator is not None:
            self.recommendations = accumulator.finalize()

        online_total, online_confirmed, online_product_only = \
            self._prepare_online(want_rules, seen_rules)
        connection_status, connection_count = self._prepare_connections()
        derived_count = self._prepare_derived()

        coverage = scan_data.get("coverage")
        completeness_text = completeness_summary(
            coverage, probed=total_hosts_probed, alive=total_hosts_alive,
            cve_mode=scan_data.get("cve_mode") or "offline",
            status=scan_data.get("status"))
        scan_notes, db_info = _base_scan_notes(
            scan_data,
            getattr(self._generator, 'signature_errors', []), coverage)
        enrichment_status = _enrichment_status_and_notes(
            scan_data, scan_notes)

        self._counts = {
            "ports": total_open_ports,
            "vulns": vuln_total,
            "cve": cve_count,
            "online": online_total,
            "connections": connection_count,
            "derived": derived_count,
        }
        self.summary = _summary_fields(
            scan_id=self.scan_id, scan_data=scan_data,
            total_hosts=total_hosts,
            total_hosts_alive=total_hosts_alive,
            total_hosts_probed=total_hosts_probed,
            total_open_ports=total_open_ports,
            total_vulnerabilities=self.findings_count,
            vuln_counts=vuln_counts, weighted_score=weighted_score,
            exposure_breakdown=exposure_breakdown,
            online_confirmed=online_confirmed,
            online_product_only=online_product_only,
            online_total=online_total,
            connection_status=connection_status, scan_notes=scan_notes,
            coverage=coverage, completeness_text=completeness_text,
            db_info=db_info, enrichment_status=enrichment_status,
            recommendations=self.recommendations,
            report_generated_date=datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"))
        return self.summary

    def _prepare_online(self, want_rules, seen_rules):
        """Online counts + gate additions; failure means no online data.

        Mirrors the legacy never-fails-the-report contract: on error
        the online section is empty and counts/rules/gate additions
        from the partial pass are rolled back, never half-reported.
        """
        rules_before = len(self.rules)
        seen_before = set(seen_rules)
        gate_before = dict(self.gate_counts)
        total = confirmed = product_only = 0
        try:
            for row in self.online_raw_iter():
                total += 1
                if _annotate_online(row)["informational"]:
                    product_only += 1
                else:
                    confirmed += 1
                if _is_gate_online(row):
                    finding = _online_gate_finding(row)
                    self.gate_counts[finding["severity"]] += 1
                    if want_rules:
                        rule_id = _rule_id(finding.get("title"))
                        if rule_id not in seen_rules:
                            seen_rules.add(rule_id)
                            self.rules.append(_sarif_rule(finding))
        except _ReportCancelled:
            raise
        except Exception as e:
            logger.error(
                f"Failed to retrieve online CVEs for scan "
                f"{self.scan_id}: {e}")
            self._online_available = False
            del self.rules[rules_before:]
            seen_rules.clear()
            seen_rules.update(seen_before)
            self.gate_counts = gate_before
            return 0, 0, 0
        return total, confirmed, product_only

    def _prepare_connections(self):
        try:
            statuses = set()
            total_rows = 0
            for page in self._pages(
                    "SELECT collection_status, COUNT(*) "
                    "FROM active_connections WHERE scan_id = ? "
                    "GROUP BY collection_status", (self.scan_id,)):
                for status, count in page:
                    statuses.add(status)
                    total_rows += count
            observed = self._scalar_row(
                "SELECT COUNT(*) FROM active_connections "
                "WHERE scan_id = ? "
                "AND collection_status IN ('success', 'success_empty') "
                "AND NOT (COALESCE(local_address, '') = 'N/A' "
                "AND COALESCE(status, '') = 'N/A')",
                (self.scan_id,))[0]
        except _ReportCancelled:
            raise
        except Exception as e:
            logger.error(
                f"Failed to retrieve active connections for scan "
                f"{self.scan_id}: {e}")
            self._connections_available = False
            return "error", 0
        return _collection_status(statuses, total_rows, observed), observed

    def _prepare_derived(self):
        try:
            return self._scalar_row(
                "SELECT COUNT(*) FROM derived_ports WHERE scan_id = ?",
                (self.scan_id,))[0]
        except _ReportCancelled:
            raise
        except Exception as e:
            logger.error(
                f"Failed to retrieve derived ports for scan "
                f"{self.scan_id}: {e}")
            self._derived_available = False
            return 0

    # -- format chunks ------------------------------------------------------
    def html_data(self) -> dict:
        """Template data: scalars plus lazy paginated iterables."""
        data = dict(self.summary)
        css_path = resource_path("reporting/templates/style.css")
        data["css_content"] = css_path.read_text(encoding="utf-8")
        data["ports"] = _LazyList(self._counts["ports"], self.ports_iter)
        data["cve_findings"] = _LazyList(self._counts["cve"], self.cve_iter)
        data["online_cves"] = _LazyList(
            self._counts["online"], self.annotated_online_iter)
        data["vulnerabilities_by_host"] = _LazyGroupedVulns(
            self._counts["vulns"], self.grouped_vulns_items)
        data["active_connections"] = _LazyList(
            self._counts["connections"], self.connections_iter)
        data["derived_ports"] = _LazyList(
            self._counts["derived"], self.derived_iter)
        return data

    def json_chunks(self, tool_version: str):
        scan, summary = _json_scan_and_summary(self.summary)
        structure = {
            "schema_version": 1,
            "tool": {"name": "SecAppliance", "version": tool_version},
            "generated_at": self.summary.get("report_generated_date"),
            "scan": scan,
            "summary": summary,
            "findings": _StreamedList(self.findings_iter()),
            "gate_findings": _StreamedList(self.gate_iter()),
            "recommendations": self.recommendations,
            "offline_signature_db": self.summary.get(
                "offline_signature_db"),
            "offline_cve_findings": _StreamedList(self.cve_iter()),
            "online_cve_findings": _StreamedList(
                self.annotated_online_iter()),
            "scan_limitations": list(self.summary.get("scan_notes") or []),
            "collection_status": self.summary.get("connection_status"),
            "active_connections": _StreamedList(self.connections_iter()),
            "derived_ports": _StreamedList(self.derived_iter()),
            "hosts": _StreamedList(self.hosts_inventory_iter()),
        }
        yield from _json_chunks(structure)
        yield "\n"

    def sarif_chunks(self, tool_version: str):
        structure = {
            "$schema": "https://json.schemastore.org/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "SecAppliance",
                        "version": tool_version,
                        "informationUri":
                            "https://github.com/KyrilosKamal/SecAppliance",
                        "rules": self.rules,
                    },
                },
                "results": _StreamedList(
                    _sarif_result(finding)
                    for finding in self.gate_iter()),
                "properties": _sarif_properties(self.summary),
            }],
        }
        yield from _json_chunks(structure)
        yield "\n"




def _with_trailing_newline(chunks):
    yield from chunks
    yield "\n"


class HTMLReportGenerator:
    def __init__(self, db_manager, template_dir: str = "reporting/templates", reports_dir: str = "reports"):
        """
        Initialize the HTML report generator.
        """
        self.db = db_manager
        # Use resource_path to handle both development and PyInstaller bundles
        base_path = resource_path("")
        self.template_dir = base_path / template_dir
        self.reports_dir = Path(reports_dir)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.signature_errors = []
        self.signatures = self._load_signatures("config/signatures.json")

        # Set up Jinja2 environment
        self.env = Environment(
            loader=FileSystemLoader(str(self.template_dir)),
            autoescape=True
        )

    def _load_signatures(self, signatures_path: str) -> Dict[str, Any]:
        """Load signatures through the shared validator (INV-05).

        Errors are kept on ``signature_errors`` and added to the
        report's scan limitations; invalid rules never run silently.
        """
        cleaned, errors = load_signatures_file(
            resource_path(signatures_path))
        self.signature_errors = errors
        return cleaned

    async def _get_scan_data(self, scan_id: int) -> dict:
        """
        Retrieve scan information from the database.

        Args:
            scan_id: The ID of the scan to retrieve.

        Returns:
            Dictionary containing scan details.
        """
        scan = await self.db.get_scan(scan_id)
        if not scan:
            raise ValueError(f"Scan with ID {scan_id} not found.")
        return scan

    async def _get_hosts_data(self, scan_id: int) -> list:
        """
        Retrieve host information for a given scan.

        Args:
            scan_id: The ID of the scan.

        Returns:
            List of dictionaries containing host details.
        """
        query = """
            SELECT h.id, h.ip_address, h.hostname, h.is_alive,
                   COUNT(p.id) as open_ports_count,
                   GROUP_CONCAT(p.port_number || '/' || p.protocol, ', ') as open_ports_list
            FROM hosts h
            LEFT JOIN ports p ON h.id = p.host_id
            WHERE h.scan_id = ?
            GROUP BY h.id, h.ip_address, h.hostname, h.is_alive
            ORDER BY h.id
        """
        cursor = await self.db.connection.execute(query, (scan_id,))
        return [_host_row(row) async for row in _fetch_pages(cursor)]

    async def _get_vulnerabilities_data(self, scan_id: int) -> tuple:
        """
        Retrieve vulnerability information for a given scan.

        Args:
            scan_id: The ID of the scan.

        Returns:
            Tuple of (grouped_vulnerabilities_by_host, flat_vulnerabilities_list)
        """
        query = """
            SELECT v.title, v.severity, v.description, v.remediation,
                   CASE WHEN v.target_host IS NOT NULL THEN v.target_ip ELSE COALESCE(v.target_ip, h.ip_address) END, v.port, v.protocol,
                   v.target_host, v.target_ip, v.target_url,
                   v.original_url, v.final_url
            FROM vulnerabilities v
            JOIN hosts h ON v.host_id = h.id
            WHERE h.scan_id = ?
            ORDER BY CASE UPPER(v.severity)
                         WHEN 'CRITICAL' THEN 0
                         WHEN 'HIGH' THEN 1
                         WHEN 'MEDIUM' THEN 2
                         WHEN 'LOW' THEN 3
                         ELSE 4
                     END,
                     CASE WHEN v.target_host IS NOT NULL THEN v.target_ip ELSE COALESCE(v.target_ip, h.ip_address) END,
                     v.port,
                     v.id
        """
        cursor = await self.db.connection.execute(query, (scan_id,))

        # Group by host (insertion order = first appearance above).
        vulnerabilities_by_host = {}
        flat_vulnerabilities = []
        async for row in _fetch_pages(cursor):
            vuln_data = _vuln_row(row, target_display=True)
            flat_vulnerabilities.append(vuln_data)
            vulnerabilities_by_host.setdefault(
                row[4], []).append(vuln_data)

        return vulnerabilities_by_host, flat_vulnerabilities

    async def _get_active_connections_data(self, scan_id: int) -> tuple:
        """
        Retrieve active network connections for a given scan and their collection status.
        """
        try:
            cursor = await self.db.connection.execute(
                """
                SELECT ac.local_address, ac.remote_address, ac.remote_classification,
                       ac.pid, ac.process_name, ac.status, ac.collection_status,
                       ac.timestamp, h.ip_address
                FROM active_connections ac
                LEFT JOIN hosts h ON ac.host_id = h.id
                WHERE ac.scan_id = ?
                ORDER BY ac.id
                """,
                (scan_id,)
            )
            connections = []
            statuses = set()
            total_rows = 0
            async for row in _fetch_pages(cursor):
                total_rows += 1
                statuses.add(row[6])
                if _is_observed_connection(row[6], row[0], row[5]):
                    connections.append(_connection_row(row))
            return connections, _collection_status(
                statuses, total_rows, len(connections))
        except Exception as e:
            logger.error(f"Failed to retrieve active connections for scan {scan_id}: {e}")
            return [], "error"

    async def _get_online_cves_data(self, scan_id: int) -> list:
        """Retrieve OSINT CVE findings (CIRCL) for a scan; never fails the report."""
        try:
            return await self.db.get_online_cves(scan_id)
        except Exception as e:
            logger.error(f"Failed to retrieve online CVEs for scan {scan_id}: {e}")
            return []

    async def _get_derived_ports_data(self, scan_id: int) -> list:
        """
        Retrieve derived port rows (open-port scan results, not observed traffic).
        """
        try:
            return await self.db.get_derived_ports(scan_id)
        except Exception as e:
            logger.error(f"Failed to retrieve derived ports for scan {scan_id}: {e}")
            return []

    async def _prepare_template_data(self, scan_id: int) -> dict:
        """
        Prepare all data needed for the report template.

        Materializing compatibility/reference path (PERF-02):
        ``generate_reports`` streams from a file-backed database
        instead; this remains for in-memory/fake databases and for
        callers that need the whole template data dict. Retrieval is
        paginated either way.

        Args:
            scan_id: The ID of the scan to generate a report for.

        Returns:
            Dictionary containing all data for the template.
        """
        scan_data = await self._get_scan_data(scan_id)
        hosts_data = await self._get_hosts_data(scan_id)
        (vulnerabilities_by_host,
         flat_vulnerabilities) = await self._get_vulnerabilities_data(scan_id)
        active_connections, conn_status = \
            await self._get_active_connections_data(scan_id)
        derived_ports = await self._get_derived_ports_data(scan_id)
        online_cves = await self._get_online_cves_data(scan_id)
        port_data = await self.db.get_ports(scan_id)

        # Populate CVE findings first (CVE severities feed the counts).
        # PERF-01: identical banners (the common fleet case) are matched
        # against the offline DB once per report, not once per host.
        cve_findings = []
        vuln_cache = {}
        for port_info in port_data:
            cache_key = (port_info['service_name'], port_info['banner'])
            if cache_key not in vuln_cache:
                vuln_cache[cache_key] = get_vulns_for_service(*cache_key)
            for vuln in vuln_cache[cache_key]:
                cve_findings.append(_cve_row_from_port(port_info, vuln))

        total_hosts = len(hosts_data)
        # "Alive" is what discovery actually established; "probed" can be
        # much larger for a CIDR. Old databases have no hosts_probed:
        # fall back to the number of stored hosts.
        total_hosts_alive = sum(1 for host in hosts_data if host["is_alive"])
        total_hosts_probed = scan_data.get("hosts_probed")
        if total_hosts_probed is None:
            total_hosts_probed = total_hosts
        total_open_ports = sum(h['open_ports_count'] for h in hosts_data)
        # One findings list drives the total, the breakdown and the
        # Risk Index. Online CVEs are deliberately excluded from
        # totals/score (OSINT context, not observed findings);
        # high-confidence online matches join SARIF and the --fail-on
        # gate via gate_findings (CVE-01).
        findings = build_findings(
            flat_vulnerabilities, cve_findings, port_data, self.signatures)
        vuln_counts = {severity: 0 for severity in _SEVERITIES}
        exposure_breakdown = {severity: 0 for severity in _SEVERITIES}
        weighted_score = 0
        for finding in findings:
            vuln_counts[finding["severity"]] += 1
            weighted_score += RISK_INDEX_WEIGHTS[finding["severity"]]
            if finding.get("source") == "exposure":
                exposure_breakdown[finding["severity"]] += 1

        # CVE-04: product-only online matches are informational; the
        # KPI counts confirmed (version-matched) findings only.
        online_cves = [_annotate_online(row) for row in online_cves]
        online_product_only = sum(
            1 for c in online_cves if c["informational"])
        online_confirmed = len(online_cves) - online_product_only

        # RISK-02 completeness beside score; limitations + enrichment.
        coverage = scan_data.get("coverage")
        completeness_text = completeness_summary(
            coverage, probed=total_hosts_probed, alive=total_hosts_alive,
            cve_mode=scan_data.get("cve_mode") or "offline",
            status=scan_data.get("status"))
        scan_notes, db_info = _base_scan_notes(
            scan_data, getattr(self, 'signature_errors', []), coverage)
        enrichment_status = _enrichment_status_and_notes(
            scan_data, scan_notes)

        template_data = _summary_fields(
            scan_id=scan_id, scan_data=scan_data,
            total_hosts=total_hosts,
            total_hosts_alive=total_hosts_alive,
            total_hosts_probed=total_hosts_probed,
            total_open_ports=total_open_ports,
            total_vulnerabilities=len(findings),
            vuln_counts=vuln_counts, weighted_score=weighted_score,
            exposure_breakdown=exposure_breakdown,
            online_confirmed=online_confirmed,
            online_product_only=online_product_only,
            online_total=len(online_cves),
            connection_status=conn_status, scan_notes=scan_notes,
            coverage=coverage, completeness_text=completeness_text,
            db_info=db_info, enrichment_status=enrichment_status,
            # Recommendations are a grouped view of the findings; they
            # neither add to the total nor change the risk score.
            recommendations=build_recommendations(findings),
            report_generated_date=datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"))
        template_data.update({
            "findings": findings,
            "gate_findings": build_gate_findings(findings, online_cves),
            "hosts": hosts_data,
            "vulnerabilities_by_host": vulnerabilities_by_host,
            "active_connections": active_connections,
            "derived_ports": derived_ports,
            "ports": port_data,
            "cve_findings": cve_findings,
            "online_cves": online_cves,
        })
        return template_data

    def _streaming_db_path(self):
        """File-backed database path for streaming, or None to fall back.

        Streaming reads through a second read-only connection, so it
        needs a real database file; in-memory and fake databases use
        the materializing path instead.
        """
        db_path = getattr(self.db, "db_path", None)
        if db_path is None or getattr(self.db, "connection", None) is None:
            return None
        if str(db_path) in ("", ":memory:") or \
                str(db_path).startswith("file::memory:"):
            return None
        path = Path(db_path)
        return path if path.is_file() else None

    @staticmethod
    def _validate_formats(formats) -> None:
        for fmt in formats:
            if fmt not in ("html", "json", "sarif"):
                raise ValueError(f"unknown report format: {fmt!r}")

    def _generate_streaming(self, scan_id, scan_data, formats,
                            tool_version, db_path, cancel_event) -> dict:
        """Synchronous streaming generation; runs in a worker thread."""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        stem = self.reports_dir / f"Report_{scan_id}_{timestamp}"
        paths = {}
        with _StreamingReportData(
                self, scan_id, scan_data, db_path,
                cancel_event=cancel_event) as data:
            data.prepare(formats)
            for fmt in formats:
                if fmt == "html":
                    template = self.env.get_template(
                        "executive_report.html")
                    chunks = template.generate(**data.html_data())
                elif fmt == "json":
                    chunks = data.json_chunks(tool_version)
                else:  # sarif (validated by the caller)
                    chunks = data.sarif_chunks(tool_version)
                path = stem.with_suffix(f".{fmt}")
                # Atomic + owner-only (DATA-01): a failed or cancelled
                # stream never leaves a truncated final report.
                atomic_write_stream(
                    path, _checked_chunks(chunks, cancel_event))
                paths[fmt] = str(path)
                logger.info(f"{fmt.upper()} report generated: {path}")
            return {"paths": paths,
                    "findings_count": data.findings_count,
                    "gate_counts": data.gate_counts}

    async def generate_reports(self, scan_id: int, formats,
                               tool_version: str = "") -> dict:
        """Generate reports in the requested formats.

        File-backed databases stream (PERF-02): paginated retrieval,
        streaming JSON/SARIF encoding and chunked HTML rendering in a
        worker thread, so peak memory does not scale with the
        inventory. Report content, schema and ordering are identical
        to the materializing builders. In-memory/fake databases fall
        back to that materializing path. Formats are validated before
        any file is written.

        Args:
            scan_id: The ID of the scan to generate reports for.
            formats: Iterable containing any of "html", "json", "sarif".
            tool_version: Version recorded in the JSON/SARIF reports.

        Returns:
            ``{"paths": {format: path}, "findings_count": int,
            "gate_counts": {severity: count}}`` where every file
            shares the ``Report_<scan_id>_<timestamp>`` stem. Gate
            counts (canonical findings plus high-confidence online
            matches, CVE-01) replace the former materialized findings
            lists; use :func:`gate_count_at_or_above` for ``--fail-on``.
        """
        formats = list(formats)
        try:
            db_path = self._streaming_db_path()
            if db_path is not None:
                scan_data = await self._get_scan_data(scan_id)
                self._validate_formats(formats)
                # Flush any pending writes so the read-only streaming
                # connection sees every stored row.
                await self.db.connection.commit()
                cancel_event = threading.Event()
                try:
                    return await asyncio.to_thread(
                        self._generate_streaming, scan_id, scan_data,
                        formats, tool_version, db_path, cancel_event)
                except asyncio.CancelledError:
                    # The worker checks the event between pages/chunks
                    # and removes its partial temp file.
                    cancel_event.set()
                    raise

            template_data = await self._prepare_template_data(scan_id)
            self._validate_formats(formats)
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            stem = self.reports_dir / f"Report_{scan_id}_{timestamp}"
            paths = {}
            for fmt in formats:
                if fmt == "html":
                    css_path = resource_path(
                        "reporting/templates/style.css")
                    template_data["css_content"] = css_path.read_text(
                        encoding="utf-8")
                    template = self.env.get_template(
                        "executive_report.html")
                    chunks = template.generate(**template_data)
                elif fmt == "json":
                    chunks = _json_chunks(build_json_report(
                        template_data, tool_version))
                    chunks = _with_trailing_newline(chunks)
                else:  # sarif (validated above)
                    chunks = _json_chunks(build_sarif_report(
                        template_data, tool_version))
                    chunks = _with_trailing_newline(chunks)
                path = stem.with_suffix(f".{fmt}")
                atomic_write_stream(path, chunks)
                paths[fmt] = str(path)
                logger.info(f"{fmt.upper()} report generated: {path}")

            gate_counts = {severity: 0 for severity in _SEVERITIES}
            for finding in template_data.get("gate_findings") or []:
                gate_counts[normalize_severity(
                    finding.get("severity"))] += 1
            return {"paths": paths,
                    "findings_count": len(template_data["findings"]),
                    "gate_counts": gate_counts}

        except Exception as e:
            logger.error(f"Failed to generate report for scan {scan_id}: {e}")
            raise

    async def generate_report(self, scan_id: int) -> str:
        """
        Generate an HTML report for the specified scan ID.

        Args:
            scan_id: The ID of the scan to generate a report for.

        Returns:
            The file path of the generated HTML report.
        """
        result = await self.generate_reports(scan_id, ["html"])
        return result["paths"]["html"]