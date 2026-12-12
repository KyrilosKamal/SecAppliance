"""Tests for JSON/SARIF output formats and the --fail-on exit code (Phase 2)."""
import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from core.report_generator import (
    HTMLReportGenerator,
    build_findings,
    build_json_report,
    build_recommendations,
    build_sarif_report,
    findings_at_or_above,
)
from main import app, parse_fail_on, parse_output_format
from tests.helpers import open_db, run

runner = CliRunner()

FINDINGS = [
    {"source": "web", "ip": "10.0.0.1", "port": 443,
     "title": "SSL Certificate Expired", "severity": "HIGH",
     "description": "expired", "remediation": "renew"},
    {"source": "web", "ip": "10.0.0.2", "port": 443,
     "title": "SSL Certificate Expired", "severity": "HIGH",
     "description": "expired", "remediation": "renew"},
    {"source": "cve", "ip": "10.0.0.1", "port": 22,
     "title": "CVE-2016-6210", "severity": "MEDIUM",
     "description": "user enumeration", "remediation": "upgrade"},
    {"source": "port", "ip": "10.0.0.1", "port": 445,
     "title": "SMB Exposure", "severity": "CRITICAL",
     "description": "smb", "remediation": "block"},
    {"source": "web", "ip": "10.0.0.1", "port": 80,
     "title": "Missing Header", "severity": "LOW",
     "description": "", "remediation": ""},
]


def _template_data(findings=None):
    findings = FINDINGS if findings is None else findings
    counts = {s: 0 for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    for finding in findings:
        counts[finding["severity"]] += 1
    return {
        "scan_id": 7,
        "operator": "A. Analyst",
        "scope": {"target": "10.0.0.0/24"},
        "scope_record": {"target": "10.0.0.0/24", "offline": True,
                         "credentialed": True},
        "target_range": "10.0.0.0/24",
        "scan_start_time": "2026-12-12T10:00:00",
        "scan_end_time": "2026-12-12T10:01:00",
        "scan_status": "completed",
        "scan_notes": ["SSLv3 is not tested"],
        "report_state": "has_findings",
        "total_hosts": 2,
        "total_hosts_alive": 2,
        "total_hosts_probed": 254,
        "total_open_ports": 5,
        "total_vulnerabilities": len(findings),
        "risk_level": "High",
        "risk_grade": "D",
        "risk_score": 61,
        "vulnerability_breakdown": {
            s: {"count": c, "percentage": 0.0, "color": "#000"}
            for s, c in counts.items()
        },
        "scan_duration": "01:00",
        "hosts": [
            {"id": 1, "ip_address": "10.0.0.1", "hostname": "h1",
             "is_alive": True, "open_ports_count": 4,
             "open_ports_list": "22/tcp, 80/tcp, 443/tcp, 445/tcp"},
        ],
        "ports": [
            {"id": 1, "port": 22, "protocol": "tcp", "service_name": "SSH",
             "banner": "OpenSSH_7.2p2", "service_info": None,
             "ip_address": "10.0.0.1"},
        ],
        "findings": findings,
        "recommendations": build_recommendations(findings),
        "cve_findings": [{"ip": "10.0.0.1", "cve": "CVE-2016-6210",
                          "severity": "MEDIUM", "remediation": "upgrade"}],
        "online_cves": [{"ip_address": "10.0.0.1", "cve_id": "CVE-2020-0001",
                         "summary": "s", "severity": "HIGH", "cvss_score": 8.0}],
        "online_cves_count": 1,
        "cve_mode": "offline",
        "online_status": None,
        "active_connections": [],
        "derived_ports": [],
        "connection_status": "skipped",
        "report_generated_date": "2026-12-12 10:02:00",
    }


# --------------------------------------------------------------------------
# CLI parsing
# --------------------------------------------------------------------------
@pytest.mark.parametrize("value,expected", [
    ("html", ["html"]),
    ("JSON", ["json"]),
    (" sarif ", ["sarif"]),
    ("all", ["html", "json", "sarif"]),
    ("ALL", ["html", "json", "sarif"]),
])
def test_parse_output_format_valid(value, expected):
    assert parse_output_format(value) == expected


@pytest.mark.parametrize("value", ["", "xml", "html,json", "csv", None])
def test_parse_output_format_invalid(value):
    with pytest.raises(ValueError):
        parse_output_format(value)


@pytest.mark.parametrize("value,expected", [
    (None, None),
    ("critical", "CRITICAL"),
    ("High", "HIGH"),
    (" medium ", "MEDIUM"),
    ("LOW", "LOW"),
])
def test_parse_fail_on_valid(value, expected):
    assert parse_fail_on(value) == expected


@pytest.mark.parametrize("value", ["", "info", "severe", "high,low"])
def test_parse_fail_on_invalid(value):
    with pytest.raises(ValueError):
        parse_fail_on(value)


def test_invalid_format_rejected_before_filesystem(workdir, monkeypatch):
    """Bad --format/--fail-on must fail before the output dir is created."""
    out = workdir / "should-not-exist"
    result = runner.invoke(
        app, ["-t", "127.0.0.1", "--format", "xml", "-o", str(out)])
    assert result.exit_code == 1
    assert not out.exists()

    result = runner.invoke(
        app, ["-t", "127.0.0.1", "--fail-on", "severe", "-o", str(out)])
    assert result.exit_code == 1
    assert not out.exists()


# --------------------------------------------------------------------------
# --fail-on thresholds
# --------------------------------------------------------------------------
@pytest.mark.parametrize("threshold,expected", [
    ("CRITICAL", 1),
    ("HIGH", 3),
    ("MEDIUM", 4),
    ("LOW", 5),
])
def test_findings_at_or_above(threshold, expected):
    assert len(findings_at_or_above(FINDINGS, threshold)) == expected


def test_findings_at_or_above_empty():
    assert findings_at_or_above([], "LOW") == []


# --------------------------------------------------------------------------
# JSON report
# --------------------------------------------------------------------------
def test_json_report_structure_and_totals():
    report = build_json_report(_template_data(), tool_version="2.6.0")

    assert report["schema_version"] == 1
    assert report["tool"] == {"name": "SecAppliance", "version": "2.6.0"}
    assert report["scan"]["id"] == 7
    assert report["scan"]["target"] == "10.0.0.0/24"
    assert report["scan"]["operator"] == "A. Analyst"
    assert report["scan"]["scope"]["offline"] is True
    assert report["scan"]["start_time"] == "2026-12-12T10:00:00"
    assert report["scan"]["end_time"] == "2026-12-12T10:01:00"
    assert report["scan"]["status"] == "completed"

    summary = report["summary"]
    assert summary["hosts_alive"] == 2
    assert summary["hosts_probed"] == 254
    assert summary["open_ports"] == 5
    assert summary["total_findings"] == len(FINDINGS)
    assert summary["severity_breakdown"] == {
        "CRITICAL": 1, "HIGH": 2, "MEDIUM": 1, "LOW": 1, "INFO": 0}
    assert summary["risk_score"] == 61
    assert summary["risk_grade"] == "D"

    # Same findings list that drives the HTML totals.
    assert report["findings"] == FINDINGS
    assert report["recommendations"]
    assert report["online_cve_findings"][0]["cve_id"] == "CVE-2020-0001"
    assert report["scan_limitations"] == ["SSLv3 is not tested"]
    assert report["collection_status"] == "skipped"
    assert report["hosts"][0]["ip_address"] == "10.0.0.1"
    assert report["hosts"][0]["ports"][0]["port"] == 22
    json.dumps(report)  # must be JSON-serializable as built


def test_json_and_sarif_carry_no_credentials():
    data = _template_data()
    for payload in (build_json_report(data, tool_version="2.6.0"),
                    build_sarif_report(data, tool_version="2.6.0")):
        text = json.dumps(payload).lower()
        assert "password" not in text
        assert "username" not in text


# --------------------------------------------------------------------------
# SARIF report
# --------------------------------------------------------------------------
def test_sarif_structure_rules_and_levels():
    sarif = build_sarif_report(_template_data(), tool_version="2.6.0")

    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"].endswith("sarif-schema-2.1.0.json")
    run_ = sarif["runs"][0]
    driver = run_["tool"]["driver"]
    assert driver["name"] == "SecAppliance"
    assert driver["version"] == "2.6.0"

    rules = driver["rules"]
    rule_ids = [rule["id"] for rule in rules]
    assert len(rule_ids) == len(set(rule_ids))  # deduplicated
    assert "ssl-certificate-expired" in rule_ids
    assert "cve-2016-6210" in rule_ids
    expired = next(r for r in rules if r["id"] == "ssl-certificate-expired")
    assert expired["properties"]["severity"] == "HIGH"
    assert expired["defaultConfiguration"]["level"] == "error"

    results = run_["results"]
    assert len(results) == len(FINDINGS)
    by_title = {}
    for result in results:
        by_title.setdefault(result["ruleId"], []).append(result)
    assert len(by_title["ssl-certificate-expired"]) == 2
    assert by_title["smb-exposure"][0]["level"] == "error"       # CRITICAL
    assert by_title["cve-2016-6210"][0]["level"] == "warning"    # MEDIUM
    assert by_title["missing-header"][0]["level"] == "note"      # LOW

    first = by_title["ssl-certificate-expired"][0]
    assert "10.0.0.1:443" in first["message"]["text"]
    location = first["locations"][0]
    uri = location["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "10.0.0.1:443"
    # No fabricated file positions for network findings.
    assert "region" not in location["physicalLocation"]
    assert run_["properties"]["scanLimitations"] == ["SSLv3 is not tested"]
    json.dumps(sarif)


def test_sarif_rule_ids_strip_port_suffix_from_web_titles():
    """Web titles embed the port ("... on Port 443/HTTPS"); rules must not."""
    data = _template_data(findings=[
        {"source": "web", "ip": "10.0.0.1", "port": 443,
         "title": "SSL Certificate Expired on Port 443/HTTPS",
         "severity": "HIGH", "description": "", "remediation": ""},
        {"source": "web", "ip": "10.0.0.1", "port": 8443,
         "title": "SSL Certificate Expired on Port 8443/HTTPS",
         "severity": "HIGH", "description": "", "remediation": ""},
    ])
    run_ = build_sarif_report(data, tool_version="2.6.0")["runs"][0]
    assert [r["id"] for r in run_["tool"]["driver"]["rules"]] == [
        "ssl-certificate-expired"]
    assert len(run_["results"]) == 2


def test_sarif_empty_findings_still_valid_shape():
    sarif = build_sarif_report(_template_data(findings=[]),
                               tool_version="2.6.0")
    run_ = sarif["runs"][0]
    assert run_["results"] == []
    assert run_["tool"]["driver"]["rules"] == []


# --------------------------------------------------------------------------
# recommendations cover web/CVE findings too (sample-report quirk)
# --------------------------------------------------------------------------
def test_recommendations_cover_web_and_cve_findings():
    groups = build_recommendations(FINDINGS)
    titles = [group["title"] for group in groups]
    assert "SSL Certificate Expired" in titles
    assert "CVE-2016-6210" in titles
    expired = next(g for g in groups if g["title"] == "SSL Certificate Expired")
    assert expired["targets"] == ["10.0.0.1:443", "10.0.0.2:443"]
    assert expired["remediation"] == "renew"


def test_build_findings_carries_description_and_remediation():
    web = [{"ip_address": "10.0.0.1", "port": 443, "title": "Expired",
            "severity": "High", "description": "d", "remediation": "r"}]
    cve = [{"ip": "10.0.0.1", "port": 22, "cve": "CVE-2016-6210",
            "severity": "MEDIUM", "description": "d2", "remediation": "r2"}]
    findings = build_findings(web, cve, [], {})
    assert findings[0]["description"] == "d"
    assert findings[0]["remediation"] == "r"
    assert findings[1]["description"] == "d2"
    assert findings[1]["remediation"] == "r2"
    assert findings[1]["port"] == 22


# --------------------------------------------------------------------------
# generate_reports: files on disk, consistent naming, totals match HTML data
# --------------------------------------------------------------------------
async def _seeded_generator(workdir):
    db = await open_db(workdir / "fmt.db")
    scan_id = await db.create_scan(
        "10.0.0.1", cve_mode="offline", operator="A. Analyst",
        scope={"target": "10.0.0.1", "offline": True, "credentialed": False},
    )
    host_id = await db.add_host_with_ports(
        scan_id, "10.0.0.1", True, "host1",
        [
            {"port_number": 445, "protocol": "tcp",
             "service_name": "SMB", "banner": "SMB"},
            {"port_number": 22, "protocol": "tcp",
             "service_name": "SSH", "banner": "OpenSSH_7.2p2"},
        ],
    )
    await db.add_vulnerabilities_batch(host_id, [
        {"title": "SSL Certificate Expired", "severity": "High",
         "description": "expired", "remediation": "renew",
         "port": 443, "protocol": "tcp"},
    ])
    await db.record_scan_notes(scan_id, ["SSLv3 is not tested"])
    await db.update_scan_status(scan_id, "completed")
    generator = HTMLReportGenerator(db, reports_dir=str(workdir / "reports"))
    return db, scan_id, generator


def test_generate_reports_all_formats(workdir):
    async def scenario():
        db, scan_id, generator = await _seeded_generator(workdir)
        try:
            result = await generator.generate_reports(
                scan_id, ["html", "json", "sarif"], tool_version="2.6.0")
            data = await generator._prepare_template_data(scan_id)
            return result, data
        finally:
            await db.close()

    result, data = run(scenario())
    paths = result["paths"]
    assert set(paths) == {"html", "json", "sarif"}
    stems = {Path(path).stem for path in paths.values()}
    assert len(stems) == 1  # same scan id/timestamp stem
    assert Path(paths["html"]).suffix == ".html"
    assert Path(paths["json"]).suffix == ".json"
    assert Path(paths["sarif"]).suffix == ".sarif"
    for path in paths.values():
        assert Path(path).exists()

    report = json.loads(Path(paths["json"]).read_text(encoding="utf-8"))
    assert report["summary"]["total_findings"] == data["total_vulnerabilities"]
    assert len(report["findings"]) == data["total_vulnerabilities"]
    assert report["scan_limitations"][0] == "SSLv3 is not tested"
    assert any("SQL injection" in n for n in report["scan_limitations"])
    titles = {finding["title"] for finding in report["findings"]}
    assert "SSL Certificate Expired" in titles
    assert "CVE-2016-6210" in titles
    assert "SMB Exposure" in titles
    # Recommendations now cover the web/CVE findings, not just port exposure.
    rec_titles = {rec["title"] for rec in report["recommendations"]}
    assert "SSL Certificate Expired" in rec_titles

    sarif = json.loads(Path(paths["sarif"]).read_text(encoding="utf-8"))
    assert len(sarif["runs"][0]["results"]) == data["total_vulnerabilities"]

    html = Path(paths["html"]).read_text(encoding="utf-8")
    assert "No specific recommendations identified" not in html


def test_generate_report_default_is_html_only(workdir):
    """Backwards compatibility: generate_report still returns one HTML path."""
    async def scenario():
        db, scan_id, generator = await _seeded_generator(workdir)
        try:
            return await generator.generate_report(scan_id)
        finally:
            await db.close()

    path = run(scenario())
    assert path.endswith(".html")
    assert Path(path).exists()
    siblings = list(Path(path).parent.iterdir())
    assert [p.suffix for p in siblings] == [".html"]
