"""Tests for grouped recommendations with affected targets (fix 3.4b)."""
import json
from pathlib import Path

from core.report_generator import (
    HTMLReportGenerator,
    build_findings,
    build_recommendations,
)
from tests.helpers import open_db, run

SIGNATURES = json.loads(
    (Path(__file__).resolve().parent.parent / "config" / "signatures.json")
    .read_text(encoding="utf-8")
)


def _port(ip, port, service="unknown", banner=""):
    return {"ip_address": ip, "port": port, "protocol": "tcp",
            "service_name": service, "banner": banner}


def _findings_for(ports, web=None, cves=None):
    return build_findings(web or [], cves or [], ports, SIGNATURES)


async def _render(workdir, name, hosts):
    """hosts: list of (ip, [ports]); renders the report and returns its HTML."""
    db = await open_db(workdir / name)
    try:
        scan_id = await db.create_scan("10.0.0.0/24", cve_mode="offline")
        for ip, ports in hosts:
            await db.add_host_with_ports(
                scan_id, ip, True, ip,
                [{"port_number": p, "protocol": "tcp",
                  "service_name": "unknown", "banner": ""} for p in ports],
            )
        generator = HTMLReportGenerator(db, reports_dir=str(workdir / f"{name}-reports"))
        html = Path(await generator.generate_report(scan_id)).read_text(encoding="utf-8")
        data = await generator._prepare_template_data(scan_id)
        return html, data
    finally:
        await db.close()


# --------------------------------------------------------------------------
# pure grouping
# --------------------------------------------------------------------------
def test_two_hosts_one_card_with_both_targets():
    findings = _findings_for([_port("10.0.0.1", 445), _port("10.0.0.2", 445)])

    groups = build_recommendations(findings)

    assert len(groups) == 1
    assert groups[0]["title"] == "SMB Exposure"
    assert groups[0]["targets"] == ["10.0.0.1:445", "10.0.0.2:445"]
    assert groups[0]["extra_targets"] == 0


def test_targets_sort_numerically_not_as_strings():
    findings = _findings_for([
        _port("10.0.0.10", 445), _port("10.0.0.2", 445), _port("10.0.0.9", 445),
    ])

    group = build_recommendations(findings)[0]

    assert group["targets"] == ["10.0.0.2:445", "10.0.0.9:445", "10.0.0.10:445"]


def test_same_host_sorts_by_port():
    # One title is required for a single group, so the findings are built by
    # hand: port 445 must be listed before 3389 even when inserted last.
    findings = [
        {"source": "port", "ip": "10.0.0.1", "port": 3389,
         "title": "Exposure", "severity": "HIGH"},
        {"source": "port", "ip": "10.0.0.1", "port": 445,
         "title": "Exposure", "severity": "HIGH"},
    ]

    group = build_recommendations(findings)[0]

    assert group["targets"] == ["10.0.0.1:445", "10.0.0.1:3389"]


def test_different_titles_are_separate_cards():
    findings = _findings_for([_port("10.0.0.1", 445), _port("10.0.0.1", 3389)])

    groups = build_recommendations(findings)

    # Both signatures are HIGH; ties are broken by title.
    assert [g["title"] for g in groups] == ["RDP Exposure", "SMB Exposure"]
    assert all(g["severity"] == "HIGH" for g in groups)


def test_cap_at_twenty_targets_with_extra_count():
    ports = [_port(f"10.0.0.{i}", 445) for i in range(1, 31)]

    group = build_recommendations(_findings_for(ports))[0]

    assert len(group["targets"]) == 20
    assert group["extra_targets"] == 10


def test_unparseable_ip_sorts_after_real_addresses():
    findings = _findings_for([_port("example.host", 445), _port("10.0.0.5", 445)])

    group = build_recommendations(findings)[0]

    assert group["targets"] == ["10.0.0.5:445", "example.host:445"]


def test_web_and_cve_findings_create_cards():
    """Regression: recommendations used to cover port findings only, so a
    scan with web/CVE findings showed "No specific recommendations"."""
    web = [{"ip_address": "10.0.0.1", "port": 80, "title": "Missing Header",
            "severity": "HIGH", "description": "d", "remediation": "r"}]
    cve = [{"ip": "10.0.0.1", "port": 22, "cve": "CVE-2016-6210",
            "severity": "MEDIUM", "description": "d2", "remediation": "r2"}]

    groups = build_recommendations(_findings_for([], web=web, cves=cve))

    assert [g["title"] for g in groups] == ["Missing Header", "CVE-2016-6210"]
    assert groups[0]["targets"] == ["10.0.0.1:80"]
    assert groups[1]["targets"] == ["10.0.0.1:22"]
    assert groups[1]["remediation"] == "r2"


def test_port_findings_carry_description_and_remediation():
    signature = next(s for s in SIGNATURES["ports"] if s["port"] == 445)

    finding = _findings_for([_port("10.0.0.1", 445)])[0]

    # RISK-01: signature text plus the exposure-only honesty suffix.
    assert finding["description"].startswith(signature["description"])
    assert "not verified" in finding["description"]
    assert finding["source"] == "exposure"
    assert finding["remediation"] == signature["remediation"]


# --------------------------------------------------------------------------
# rendered report
# --------------------------------------------------------------------------
def test_rendered_report_has_one_card_per_group(workdir):
    html, _data = run(_render(workdir, "two.db", [
        ("10.0.0.1", [445]), ("10.0.0.2", [445]),
    ]))

    assert html.count("SMB Exposure") == 1
    assert "10.0.0.1:445" in html
    assert "10.0.0.2:445" in html


def test_rendered_report_shows_remediation_text(workdir):
    signature = next(s for s in SIGNATURES["ports"] if s["port"] == 445)

    html, _data = run(_render(workdir, "rem.db", [("10.0.0.1", [445])]))

    assert signature["remediation"] in html


def test_rendered_report_caps_and_counts_targets(workdir):
    hosts = [(f"10.0.0.{i}", [445]) for i in range(1, 31)]

    html, _data = run(_render(workdir, "many.db", hosts))

    assert "Affected targets (30)" in html
    assert "and 10 more" in html
    assert "10.0.0.21:445" not in html


def test_rendered_report_without_port_findings(workdir):
    html, _data = run(_render(workdir, "none.db", [("10.0.0.1", [80])]))

    assert "No specific recommendations identified based on current findings." in html
    assert "Affected targets" not in html