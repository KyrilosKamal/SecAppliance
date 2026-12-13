import json
import ipaddress
import re
import sys
from pathlib import Path
from datetime import datetime, timezone
from typing import Dict, Any
from jinja2 import Environment, FileSystemLoader

from utils.fs_permissions import atomic_write_text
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

    Case-insensitive and whitespace tolerant; None, empty and unknown values
    are treated as INFO so no finding can silently escape a count.

    Args:
        value: A stored severity string (``"High"``, ``"CRITICAL"``, ...).

    Returns:
        "CRITICAL", "HIGH", "MEDIUM", "LOW" or "INFO".
    """
    text = str(value).strip().upper() if value is not None else ""
    return text if text in _SEVERITIES else "INFO"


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
    findings = []

    for row in vulnerabilities or []:
        findings.append({
            "source": "web",
            "ip": row.get("ip_address"),
            "port": row.get("port"),
            # Final-endpoint protocol attribution (WEB-01) travels
            # into JSON/SARIF instead of being dropped here.
            "protocol": row.get("protocol"),
            "title": row.get("title"),
            "severity": normalize_severity(row.get("severity")),
            "description": row.get("description", ""),
            "remediation": row.get("remediation", ""),
        })

    for row in cve_findings or []:
        findings.append({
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
        })

    # Port-exposure findings keep the signature text so the recommendation
    # cards can show description and remediation.
    port_signatures = {
        sig["port"]: sig
        for sig in (signatures or {}).get("ports", [])
        if isinstance(sig, dict) and isinstance(sig.get("port"), int)
        and sig.get("title") and sig.get("severity")
    }
    seen = set()
    for row in port_data or []:
        signature = port_signatures.get(row.get("port"))
        if signature is None:
            continue
        key = (row.get("ip_address"), row.get("port"), signature["title"])
        if key in seen:
            continue
        seen.add(key)
        findings.append({
            # RISK-01: exposure is its own source, with its own subtotal.
            # Reachability was observed; protocol configuration (SMB
            # dialect, RDP NLA, ...) was not verified and is not claimed.
            "source": "exposure",
            "ip": row.get("ip_address"),
            "port": row.get("port"),
            "title": signature["title"],
            "severity": normalize_severity(signature["severity"]),
            "description": (
                f"{signature.get('description', '')} Exposure only: "
                "the port was reachable; protocol configuration (for "
                "example SMB dialect or RDP NLA) was not verified."
            ).strip(),
            "remediation": signature.get("remediation", ""),
        })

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


def build_recommendations(findings) -> list:
    """Group findings into one recommendation per title.

    Args:
        findings: Output of :func:`build_findings`.

    Returns:
        Dicts with title, severity, description, remediation, ``targets``
        ("ip:port", numeric order, capped at 20) and ``extra_targets`` (how many
        were cut). Groups are ordered by severity rank, then title.
    """
    groups = {}
    for finding in findings or []:
        # Web titles embed the port ("... on Port 443/HTTPS"); group by the
        # issue, not the port, so one card lists every affected target.
        title = re.sub(r"\s+on\s+port\s+\d+(?:/\w+)?\s*$", "",
                       str(finding.get("title") or ""), flags=re.IGNORECASE)
        key = (title, finding.get("severity"))
        group = groups.setdefault(key, {
            "title": title,
            "source": finding.get("source"),
            "severity": finding.get("severity"),
            "description": finding.get("description", ""),
            "remediation": finding.get("remediation", ""),
            "targets": [],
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
        target = format_target(finding.get('ip'), finding.get('port'))
        if target not in group["_targets_seen"]:
            group["_targets_seen"].add(target)
            group["targets"].append(target)

    rank = {severity: index for index, severity in enumerate(_SEVERITIES)}
    ordered = sorted(
        groups.values(),
        key=lambda group: (0 if group.get("kev") else 1,
                           rank.get(group["severity"], len(_SEVERITIES)),
                           -(group.get("epss_score") or 0.0),
                           group["title"] or ""),
    )
    recommendations = []
    for group in ordered:
        targets = sorted(group["targets"], key=_target_sort_key)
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
    return recommendations


#: Online match types that confirm an affected version (CVE-01). A
#: product-only match does not, and must never trip a security gate.
_GATE_MATCH_TYPES = frozenset({"range", "cpe", "exact", "version"})


def build_gate_findings(findings, online_cves) -> list:
    """Findings for SARIF and the ``--fail-on`` gate (CVE-01).

    The canonical findings list drives totals, breakdown and risk score,
    and online CVEs stay out of those (documented design). But a
    high-confidence online version-range match is a real finding: it
    belongs in SARIF and must trip ``--fail-on``. Low-confidence
    product-only matches stay informational (HTML/JSON only).
    """
    gate = list(findings or [])
    for row in online_cves or []:
        if str(row.get("confidence") or "").lower() != "high":
            continue
        if str(row.get("match_type") or "").lower() not in _GATE_MATCH_TYPES:
            continue
        gate.append({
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
        })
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


def build_json_report(template_data: dict, tool_version: str) -> dict:
    """Build the versioned JSON report from the HTML template data.

    The findings, totals, breakdown and Risk Index come from the same
    template data the HTML report renders, so the formats can never
    disagree. No credentials exist anywhere in the template data, so none
    can leak into this report.
    """
    breakdown = template_data.get("vulnerability_breakdown") or {}
    return {
        "schema_version": 1,
        "tool": {"name": "SecAppliance", "version": tool_version},
        "generated_at": template_data.get("report_generated_date"),
        "scan": {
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
        },
        "summary": {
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
        },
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
    text = re.sub(r"\s+on\s+port\s+\d+(?:/\w+)?\s*$", "",
                  str(title or "finding"), flags=re.IGNORECASE)
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return slug or "finding"


def build_sarif_report(template_data: dict, tool_version: str) -> dict:
    """Build a SARIF 2.1.0 report from the HTML template data.

    Network findings have no source file, so each result's location is the
    affected ``ip:port`` as the artifactLocation URI, with no region (no
    fabricated file paths or line numbers). Rules are deduplicated by
    finding title; the severity travels in rule/result properties because
    SARIF levels only have error/warning/note.
    """
    # SARIF carries the gate list: canonical findings plus high-confidence
    # online CVE matches (CVE-01). Fall back to canonical for old data.
    findings = list(
        template_data.get("gate_findings")
        or template_data.get("findings") or [])

    rules = []
    seen_rules = {}
    for finding in findings:
        rule_id = _rule_id(finding.get("title"))
        if rule_id in seen_rules:
            continue
        severity = normalize_severity(finding.get("severity"))
        rule = {
            "id": rule_id,
            "name": re.sub(r"[^A-Za-z0-9]+", "", str(finding.get("title") or "Finding")),
            "shortDescription": {"text": str(finding.get("title") or "Finding")},
            "defaultConfiguration": {"level": _SARIF_LEVELS[severity]},
            "properties": {"severity": severity, "source": finding.get("source")},
        }
        if finding.get("description"):
            rule["fullDescription"] = {"text": finding["description"]}
        if finding.get("remediation"):
            rule["help"] = {"text": finding["remediation"]}
        seen_rules[rule_id] = rule
        rules.append(rule)

    results = []
    for finding in findings:
        severity = normalize_severity(finding.get("severity"))
        target = format_target(finding.get('ip'), finding.get('port'))
        message = f"{finding.get('title')} on {target} ({severity})"
        if finding.get("description"):
            message += f": {finding['description']}"
        results.append({
            "ruleId": _rule_id(finding.get("title")),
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
            },
        })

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
            "results": results,
            "properties": {
                "scanId": template_data.get("scan_id"),
                "target": template_data.get("target_range"),
                "operator": template_data.get("operator"),
                "scanLimitations": list(template_data.get("scan_notes") or []),
                "coverage": template_data.get("coverage"),
                "completeness": template_data.get("completeness_text"),
                "exposureFindingsCount": template_data.get(
                    "exposure_findings_count"),
                "enrichmentStatus": template_data.get("enrichment_status"),
            },
        }],
    }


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
        """
        cursor = await self.db.connection.execute(query, (scan_id,))
        rows = await cursor.fetchall()
        return [
            {
                "id": row[0],
                "ip_address": row[1],
                "hostname": row[2],
                "is_alive": bool(row[3]),
                "open_ports_count": row[4],
                "open_ports_list": row[5] if row[5] else ""
            }
            for row in rows
        ]

    async def _get_vulnerabilities_data(self, scan_id: int) -> tuple:
        """
        Retrieve vulnerability information for a given scan.

        Args:
            scan_id: The ID of the scan.

        Returns:
            Tuple of (grouped_vulnerabilities_by_host, flat_vulnerabilities_list)
        """
        query = """
            SELECT v.title, v.severity, v.description, v.remediation, h.ip_address, v.port, v.protocol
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
                     h.ip_address,
                     v.port
        """
        cursor = await self.db.connection.execute(query, (scan_id,))
        rows = await cursor.fetchall()

        # Group by host
        vulnerabilities_by_host = {}
        flat_vulnerabilities = []

        for row in rows:
            vuln_data = {
                "title": row[0],
                "severity": row[1],
                "description": row[2] or "No description provided.",
                "remediation": row[3] or "No remediation provided.",
                "ip_address": row[4],
                "port": row[5],
                "protocol": row[6]
            }
            flat_vulnerabilities.append(vuln_data)

            ip_address = row[4]
            if ip_address not in vulnerabilities_by_host:
                vulnerabilities_by_host[ip_address] = []
            vulnerabilities_by_host[ip_address].append(vuln_data)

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
                """,
                (scan_id,)
            )
            rows = await cursor.fetchall()
            connections = [
                {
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
                # Placeholder rows (empty result + a status) are not
                # observed connections, whatever the status.
                for row in rows
                if row[6] in ("success", "success_empty")
                and not (row[0] == "N/A" and row[5] == "N/A")
            ]
            
            # Distinguish a real collection failure from a deliberate skip (no
            # credentials for a remote target) and from missing privileges. All
            # three previously collapsed into "failed".
            statuses = {row[6] for row in rows}
            if not rows:
                collection_status = "no_data"
            else:
                # Most specific failure wins; success-zero is its own
                # status and never collapses into failed (REL-02).
                collection_status = "success"
                for candidate in (
                        "auth_failure", "timeout", "connection_failure",
                        "parse_error", "unsupported", "command_failure",
                        "failed", "permission_denied", "no_service", "not_scanned",
                        "skipped"):
                    if candidate in statuses:
                        collection_status = candidate
                        break
                else:
                    if not connections and "success_empty" in statuses:
                        collection_status = "success_empty"

            return connections, collection_status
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

        Args:
            scan_id: The ID of the scan to generate a report for.

        Returns:
            Dictionary containing all data for the template.
        """
        # Get basic data
        scan_data = await self._get_scan_data(scan_id)
        hosts_data = await self._get_hosts_data(scan_id)
        vulnerabilities_by_host, flat_vulnerabilities = await self._get_vulnerabilities_data(scan_id)
        for host_ip, rows in vulnerabilities_by_host.items():
            for row in rows:
                row["target_display"] = format_target(
                    host_ip, row.get("port"))
        active_connections, conn_status = await self._get_active_connections_data(scan_id)
        derived_ports = await self._get_derived_ports_data(scan_id)
        online_cves = await self._get_online_cves_data(scan_id)
        port_data = await self.db.get_ports(scan_id)

        # 1. Populate CVE findings first (CVE severities feed the counts)
        cve_findings = []
        # PERF-01 safe win: identical banners (the common fleet case)
        # are matched against the offline DB once per report, not once
        # per host. Totals are unchanged; the report still materializes
        # hosts/findings in memory (pagination deferred, see TODO).
        vuln_cache = {}
        for port_info in port_data:
            banner = port_info['banner']
            service = port_info['service_name']

            cache_key = (service, banner)
            if cache_key not in vuln_cache:
                vuln_cache[cache_key] = get_vulns_for_service(service, banner)
            vulns = vuln_cache[cache_key]
            for v in vulns:
                cve_findings.append({
                    "ip": port_info['ip_address'],
                    "port": port_info['port'],
                    "service": f"{service} ({banner})",
                    "cve": v['cve'],
                    "title": v.get('title'),
                    "severity": v['severity'],
                    "description": v.get('description', ''),
                    "remediation": v['remediation'],
                    "match_type": v.get('match_type'),
                    "confidence": v.get('confidence'),
                    "matched_version": v.get('matched_version'),
                })

        # Calculate summary statistics
        total_hosts = len(hosts_data)
        # "Alive" is what discovery actually established; "probed" can be much
        # larger for a CIDR. Old databases have no hosts_probed: fall back to the
        # number of stored hosts so they still report sensibly.
        total_hosts_alive = sum(1 for host in hosts_data if host["is_alive"])
        total_hosts_probed = scan_data.get("hosts_probed")
        if total_hosts_probed is None:
            total_hosts_probed = total_hosts
        total_open_ports = sum(h['open_ports_count'] for h in hosts_data)
        # One findings list drives the total, the breakdown and the risk score.
        # Port-exposure findings are included here for the first time, so totals
        # differ from reports produced before this change.
        findings = build_findings(flat_vulnerabilities, cve_findings, port_data, self.signatures)
        total_vulnerabilities = len(findings)

        # Recommendations are a grouped view of the findings; they neither
        # add to the total nor change the risk score.
        recommendations = build_recommendations(findings)

        # Calculate vulnerability breakdown by severity
        vuln_counts = {severity: 0 for severity in _SEVERITIES}
        for finding in findings:
            vuln_counts[finding["severity"]] += 1

        # Calculate percentages for vulnerability breakdown chart
        vulnerability_breakdown = {}
        for severity, count in vuln_counts.items():
            if total_vulnerabilities > 0:
                percentage = round((count / total_vulnerabilities) * 100, 1)
            else:
                percentage = 0.0

            # Map severity to color
            color_map = {
                "CRITICAL": "#EF4444",
                "HIGH": "#F97316",
                "MEDIUM": "#F59E0B",
                "LOW": "#10B981",
                "INFO": "#0EA5E9"
            }

            vulnerability_breakdown[severity] = {
                "count": count,
                "percentage": percentage,
                "color": color_map.get(severity, "#6B7280")
            }

        # 2. Weighted risk score from the SAME findings list. Online CVEs are
        # deliberately excluded from totals/score: they are OSINT context,
        # not observed findings. High-confidence online matches DO join
        # SARIF and the --fail-on gate via gate_findings (CVE-01).
        weights = RISK_INDEX_WEIGHTS
        total_score = sum(weights[finding["severity"]] for finding in findings)

        # Calculate score (cap at 100)
        risk_score = min(int(total_score * 1.5), 100)
        risk_percentage = risk_score

        # Determine Grade and Level based on score
        if risk_score >= 80:
            risk_grade = "F"
            risk_level = "Critical"
        elif risk_score >= 60:
            risk_grade = "D"
            risk_level = "High"
        elif risk_score >= 40:
            risk_grade = "C"
            risk_level = "Medium"
        elif risk_score >= 20:
            risk_grade = "B"
            risk_level = "Low"
        else:
            risk_grade = "A"
            risk_level = "Low"

        # Calculate scan duration. Scan timestamps are stored as naive UTC ISO
        # strings, so attach UTC before subtracting instead of assuming local time.
        scan_duration = "N/A"
        if scan_data.get("start_time") and scan_data.get("end_time"):
            try:
                scan_start = datetime.fromisoformat(scan_data["start_time"].replace("Z", "+00:00"))
                if scan_start.tzinfo is None:
                    scan_start = scan_start.replace(tzinfo=timezone.utc)
                scan_end = datetime.fromisoformat(scan_data["end_time"].replace("Z", "+00:00"))
                if scan_end.tzinfo is None:
                    scan_end = scan_end.replace(tzinfo=timezone.utc)
                scan_duration_delta = (
                    scan_end.astimezone(timezone.utc) - scan_start.astimezone(timezone.utc)
                )

                # Format duration as HH:MM:SS or MM:SS
                total_seconds = int(scan_duration_delta.total_seconds())
                hours = total_seconds // 3600
                minutes = (total_seconds % 3600) // 60
                seconds = total_seconds % 60

                if hours > 0:
                    scan_duration = f"{hours:02d}:{minutes:02d}:{seconds:02d}"
                else:
                    scan_duration = f"{minutes:02d}:{seconds:02d}"
            except (TypeError, ValueError) as exc:
                logger.warning(f"Could not compute scan duration for scan {scan_id}: {exc}")

        # Operator and recorded scope. Old scans have neither; the report says so
        # rather than inventing values.
        raw_scope = scan_data.get("scope")
        scope_view = None
        if raw_scope:
            insecure = [
                name for name in (
                    "accept_invalid_certs",
                    "accept_unknown_hosts",
                    "allow_insecure_winrm_http",
                )
                if raw_scope.get(name)
            ]
            scope_view = {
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

        # CVE-04: product-only online matches are informational. The
        # KPI counts confirmed (version-matched) findings only; the
        # product-only subtotal is reported separately and its severity
        # tag says the version was not confirmed. Phase F: wildcard-CPE
        # and other low-confidence matches are informational the same
        # way — only high-confidence version evidence is confirmed.
        annotated_online = []
        for row in online_cves:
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
            annotated_online.append(item)
        online_cves = annotated_online
        online_product_only = sum(
            1 for c in online_cves if c["informational"])
        online_confirmed = len(online_cves) - online_product_only

        # RISK-01 exposure subtotal; RISK-02 completeness beside score.
        exposure_findings = [f for f in findings
                             if f.get("source") == "exposure"]
        exposure_breakdown = {severity: 0 for severity in _SEVERITIES}
        for finding in exposure_findings:
            exposure_breakdown[finding["severity"]] += 1
        coverage = scan_data.get("coverage")
        completeness_text = completeness_summary(
            coverage, probed=total_hosts_probed, alive=total_hosts_alive,
            cve_mode=scan_data.get("cve_mode") or "offline",
            status=scan_data.get("status"))

        # Limitations: stored notes + signature validation (INV-05) +
        # coverage failures (REL-01) + static web coverage (WEB-04).
        scan_notes = list(scan_data.get("notes") or [])
        db_info = signature_db_info()
        for note in (
                [db_info["error"]] if db_info["error"] else []
        ) + [
            f"Signature validation failed (config/signatures.json): "
            f"{error}. The affected checks were not run."
            for error in getattr(self, 'signature_errors', [])
        ] + list(failure_notes(coverage)) + [WEB_COVERAGE_NOTE]:
            if note not in scan_notes:
                scan_notes.append(note)

        # ENRICH-01: per-source online status. Old scans have none
        # recorded; offline scans are disabled by construction, and
        # an online scan without a record says so rather than
        # implying every source answered.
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

        # Prepare template data
        template_data = {
            "scan_id": scan_id,
            "operator": scan_data.get("operator") or "not recorded",
            "scope": scope_view,
            # Raw scope record + timestamps + the findings list, for the
            # JSON/SARIF builders (the HTML template ignores these keys).
            "scope_record": raw_scope,
            "scan_start_time": scan_data.get("start_time"),
            "scan_end_time": scan_data.get("end_time"),
            "findings": findings,
            "gate_findings": build_gate_findings(findings, online_cves),
            "target_range": scan_data["target_range"],
            "scan_date": scan_data["start_time"][:10] if scan_data["start_time"] else "Unknown",
            "total_hosts": total_hosts,
            "total_hosts_alive": total_hosts_alive,
            "total_hosts_probed": total_hosts_probed,
            "total_open_ports": total_open_ports,
            "alive_hosts_count": total_hosts_alive,
            "open_ports_total": total_open_ports,
            "scan_status": scan_data.get("status"),
            # Checks that could not run; shown so a skipped check never reads as clean.
            "scan_notes": scan_notes,
            "coverage": coverage,
            "completeness_text": completeness_text,
            "exposure_findings_count": len(exposure_findings),
            "exposure_breakdown": exposure_breakdown,
            "offline_signature_db": db_info,
            "report_state": report_state(
                total_vulnerabilities, total_hosts_alive, total_open_ports
            ),
            "total_vulnerabilities": total_vulnerabilities,
            "risk_level": risk_level,
            "risk_grade": risk_grade,
            "risk_score": risk_score,
            "risk_percentage": risk_percentage,  # For the gauge display (same value as risk_score)
            "vulnerability_breakdown": vulnerability_breakdown,
            "scan_duration": scan_duration,
            "hosts": hosts_data,
            "vulnerabilities_by_host": vulnerabilities_by_host,
            "active_connections": active_connections,
            "derived_ports": derived_ports,
            "connection_status": conn_status,
            "ports": port_data,
            "cve_findings": cve_findings,
            "online_cves": online_cves,
            # KPI = confirmed version matches only (CVE-04); product-only
            # matches are a separate informational subtotal. Neither
            # inflates the offline total or the risk score.
            "online_cves_count": online_confirmed,
            "online_product_only_count": online_product_only,
            "online_cves_total_count": len(online_cves),
            # Which CVE source produced this report: offline signatures are the
            # default (v3.0.0); online lookups happen only with --online.
            "cve_mode": scan_data.get("cve_mode") or "offline",
            "online_status": scan_data.get("online_status"),
            "enrichment_status": enrichment_status,
            "risk_index_note": RISK_INDEX_NOTE,
            "recommendations": recommendations,
            "report_generated_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "assessor": "SecAppliance Automated Scanner"
        }

        return template_data

    async def generate_reports(self, scan_id: int, formats,
                               tool_version: str = "") -> dict:
        """Generate reports in the requested formats from one data pass.

        Args:
            scan_id: The ID of the scan to generate reports for.
            formats: Iterable containing any of "html", "json", "sarif".
            tool_version: Version recorded in the JSON/SARIF reports.

        Returns:
            ``{"paths": {format: path}, "findings": findings}`` where every
            file shares the ``Report_<scan_id>_<timestamp>`` stem and the
            findings are the single list behind every format's totals.
        """
        try:
            template_data = await self._prepare_template_data(scan_id)
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            stem = self.reports_dir / f"Report_{scan_id}_{timestamp}"
            paths = {}

            for fmt in formats:
                if fmt == "html":
                    # Read CSS content for embedding (dev and frozen alike)
                    css_path = resource_path("reporting/templates/style.css")
                    with open(css_path, "r", encoding="utf-8") as f:
                        template_data["css_content"] = f.read()
                    template = self.env.get_template("executive_report.html")
                    content = template.render(**template_data)
                    path = stem.with_suffix(".html")
                    # Atomic + owner-only (DATA-01): a failed write
                    # never leaves a truncated final report.
                    atomic_write_text(path, content)
                elif fmt == "json":
                    path = stem.with_suffix(".json")
                    atomic_write_text(
                        path,
                        json.dumps(
                            build_json_report(template_data, tool_version),
                            indent=2) + "\n")
                elif fmt == "sarif":
                    path = stem.with_suffix(".sarif")
                    atomic_write_text(
                        path,
                        json.dumps(
                            build_sarif_report(template_data, tool_version),
                            indent=2) + "\n")
                else:
                    raise ValueError(f"unknown report format: {fmt!r}")
                paths[fmt] = str(path)
                logger.info(f"{fmt.upper()} report generated: {path}")

            return {"paths": paths, "findings": template_data["findings"],
                    "gate_findings": template_data.get(
                        "gate_findings", template_data["findings"])}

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