"""Tests that one findings list drives totals, breakdown and risk score (3.4a)."""
import json

import pytest

from core.report_generator import HTMLReportGenerator, build_findings, normalize_severity
from core.vuln_lookup import get_vulns_for_service
from tests.helpers import open_db, run

WEIGHTS = {"CRITICAL": 15, "HIGH": 8, "MEDIUM": 4, "LOW": 1, "INFO": 0.5}
SIGNATURES = json.loads(
    (__import__("pathlib").Path(__file__).resolve().parent.parent / "config/signatures.json")
    .read_text(encoding="utf-8")
)


@pytest.mark.parametrize(
    "value,expected",
    [
        ("High", "HIGH"),
        ("HIGH", "HIGH"),
        (" high ", "HIGH"),
        ("critical", "CRITICAL"),
        ("Medium", "MEDIUM"),
        ("low", "LOW"),
        ("info", "INFO"),
        (None, "INFO"),
        ("", "INFO"),
        ("weird", "LOW"),  # row 20: unknown fails safe
    ],
)
def test_normalize_severity(value, expected):
    assert normalize_severity(value) == expected


def _port(ip, port, banner="", service="unknown"):
    return {"ip_address": ip, "port": port, "protocol": "tcp",
            "service_name": service, "banner": banner}


def _cves_from_ports(ports):
    found = []
    for row in ports:
        for hit in get_vulns_for_service(row["service_name"], row["banner"]):
            found.append({"ip": row["ip_address"], "cve": hit["cve"],
                          "severity": hit["severity"], "remediation": hit["remediation"]})
    return found


def _expected_score(findings):
    weighted = sum(WEIGHTS[f["severity"]] for f in findings)
    return min(int(weighted * 1.5), 100)


def _web(**kwargs):
    rows = []
    for severity, title in kwargs.get("titles", []):
        rows.append({"title": title, "severity": severity, "ip_address": "10.0.0.1", "port": 80})
    return rows


MIXES = {
    "web_only": ([("High", "a"), ("Low", "b")], []),
    "cve_only": ([], [_port("10.0.0.1", 22, "SSH-2.0-OpenSSH_7.2p2", "SSH")]),
    "port_only": ([], [_port("10.0.0.1", 445, "SMB", "SMB"), _port("10.0.0.2", 3389, "RDP", "RDP")]),
    "all_three": ([("Critical", "a")], [
        _port("10.0.0.1", 22, "SSH-2.0-OpenSSH_7.2p2", "SSH"),
        _port("10.0.0.1", 445, "SMB", "SMB"),
    ]),
    "mixed_case": ([("critical", "a"), ("High", "b")], []),
    "unknown": ([("weird", "a"), ("", "b")], []),
}


@pytest.mark.parametrize("mix", sorted(MIXES))
def test_invariant_breakdown_total_and_score_agree(workdir, mix):
    web_rows, port_rows = MIXES[mix]

    async def scenario():
        db = await open_db(workdir / f"{mix}.db")
        try:
            scan_id = await db.create_scan("10.0.0.0/24", cve_mode="offline")
            ports = []
            for ip in {row["ip_address"] for row in port_rows} | {"10.0.0.1"}:
                host_ports = [
                    {"port_number": row["port"], "protocol": "tcp",
                     "service_name": row["service_name"], "banner": row["banner"]}
                    for row in port_rows if row["ip_address"] == ip
                ]
                await db.add_host_with_ports(scan_id, ip, True, ip, host_ports)
                ports.extend(_port(ip, p["port_number"], p.get("banner", ""),
                                   p.get("service_name", "unknown")) for p in host_ports)
            if web_rows:
                cursor = await db.connection.execute(
                    "SELECT id FROM hosts WHERE scan_id = ? AND ip_address = ?",
                    (scan_id, "10.0.0.1"),
                )
                host_id = (await cursor.fetchone())[0]
                await db.add_vulnerabilities_batch(host_id, [
                    {"title": title, "severity": severity,
                     "description": "d", "remediation": "r", "port": 80, "protocol": "tcp"}
                    for severity, title in web_rows
                ])
            generator = HTMLReportGenerator(db, reports_dir=str(workdir / "r"))
            data = await generator._prepare_template_data(scan_id)
            return data, ports
        finally:
            await db.close()

    data, ports = run(scenario())

    web_input = [
        {"ip_address": "10.0.0.1", "port": 80, "title": title, "severity": severity}
        for severity, title in web_rows
    ]
    findings = build_findings(web_input, _cves_from_ports(ports), ports, SIGNATURES)

    assert set(f["severity"] for f in findings) <= {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
    assert data["total_vulnerabilities"] == len(findings)

    counts = data["vulnerability_breakdown"]
    assert sum(entry["count"] for entry in counts.values()) == data["total_vulnerabilities"]
    total_pct = sum(entry["percentage"] for entry in counts.values())
    if data["total_vulnerabilities"] > 0:
        assert abs(total_pct - 100.0) <= 0.5
    else:
        assert total_pct == 0.0

    assert data["risk_score"] == _expected_score(findings)


def test_two_hosts_with_445_count_twice(workdir):
    ports = [_port("10.0.0.1", 445, "SMB", "SMB"), _port("10.0.0.2", 445, "SMB", "SMB")]

    findings = build_findings([], [], ports, SIGNATURES)

    port_findings = [f for f in findings if f["source"] == "exposure"]
    assert len(port_findings) == 2


def test_same_ip_port_title_twice_is_one_finding():
    ports = [_port("10.0.0.1", 445, "SMB", "SMB"), _port("10.0.0.1", 445, "SMB", "SMB")]

    findings = build_findings([], [], ports, SIGNATURES)

    assert len([f for f in findings if f["source"] == "exposure"]) == 1


def test_online_cves_do_not_change_total_breakdown_or_score(workdir):
    async def scenario(with_online):
        db = await open_db(workdir / ("online.db" if with_online else "plain.db"))
        try:
            scan_id = await db.create_scan("10.0.0.1", cve_mode="offline")
            host_id = await db.add_host_with_ports(
                scan_id, "10.0.0.1", True, "h",
                [{"port_number": 445, "protocol": "tcp", "service_name": "SMB", "banner": "SMB"}],
            )
            await db.add_vulnerabilities_batch(host_id, [
                {"title": "a", "severity": "HIGH", "description": "d", "remediation": "r"},
            ])
            if with_online:
                await db.add_online_cves(host_id, [
                    {"cve_id": "CVE-2024-0001", "summary": "s",
                     "severity": "CRITICAL", "cvss_score": 9.8},
                    {"cve_id": "CVE-2024-0002", "summary": "s",
                     "severity": "HIGH", "cvss_score": 7.5},
                ])
            generator = HTMLReportGenerator(db, reports_dir=str(workdir / "r"))
            return await generator._prepare_template_data(scan_id)
        finally:
            await db.close()

    plain = run(scenario(False))
    online = run(scenario(True))

    assert plain["total_vulnerabilities"] == online["total_vulnerabilities"]
    assert plain["vulnerability_breakdown"] == online["vulnerability_breakdown"]
    assert plain["risk_score"] == online["risk_score"]
    assert online["online_cves_count"] == 2
    assert plain["online_cves_count"] == 0


def test_a_port_finding_raises_the_total(workdir):
    async def scenario():
        db = await open_db(workdir / "portonly.db")
        try:
            scan_id = await db.create_scan("10.0.0.1", cve_mode="offline")
            await db.add_host_with_ports(
                scan_id, "10.0.0.1", True, "h",
                [{"port_number": 445, "protocol": "tcp", "service_name": "SMB", "banner": "SMB"}],
            )
            generator = HTMLReportGenerator(db, reports_dir=str(workdir / "r"))
            return await generator._prepare_template_data(scan_id)
        finally:
            await db.close()

    data = run(scenario())

    assert data["total_vulnerabilities"] == 1
    # SMB exposure is a HIGH port signature: 8 * 1.5 = 12.
    assert data["risk_score"] == min(int(WEIGHTS["HIGH"] * 1.5), 100)