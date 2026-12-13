"""Tests for honest empty states, partial notice and the online CVE note (3.4c)."""
from pathlib import Path

import pytest

from core.report_generator import HTMLReportGenerator, report_state
from tests.helpers import open_db, run

REPO = Path(__file__).resolve().parent.parent

NO_HOSTS = "No hosts responded. Nothing was assessed."
NO_PORTS = ("No open ports were found in the scanned port range. "
            "This is not evidence that the hosts are free of vulnerabilities.")
NO_FINDINGS = ("No findings were produced by the checks SecAppliance ran. "
               "Coverage is limited to the scanned ports and the built-in checks.")
PARTIAL = "This scan did not complete; results are partial."
# Phase G (RISK-01): "risk score" presentation renamed Risk Index.
ONLINE_NOTE = ("Online CVE matches are shown for context and are not included in "
               "the Risk Index (heuristic) or vulnerability totals.")
EMPTY_TEXTS = (NO_HOSTS, NO_PORTS, NO_FINDINGS)


@pytest.mark.parametrize(
    "total,alive,ports,expected",
    [
        (3, 2, 5, "has_findings"),
        (0, 0, 0, "no_hosts"),
        (0, 2, 0, "no_ports"),
        (0, 2, 4, "no_findings"),
        (1, 0, 0, "has_findings"),
    ],
)
def test_report_state_table(total, alive, ports, expected):
    assert report_state(total, alive, ports) == expected


async def _render(workdir, name, hosts, vulns=None, online=None,
                  status="completed", cve_mode="offline"):
    """hosts: (ip, is_alive, [ports]); vulns: (ip, row); online: (ip, [cve])."""
    db = await open_db(workdir / f"{name}.db")
    try:
        scan_id = await db.create_scan("10.0.0.0/24", cve_mode=cve_mode)
        ids = {}
        for ip, alive, ports in hosts:
            ids[ip] = await db.add_host_with_ports(
                scan_id, ip, alive, ip,
                [{"port_number": port, "protocol": "tcp"} for port in ports],
            )
        for ip, row in (vulns or []):
            await db.add_vulnerabilities_batch(ids[ip], [row])
        for ip, cves in (online or []):
            await db.add_online_cves(ids[ip], cves)
        if status is not None:
            await db.update_scan_status(scan_id, status)
        generator = HTMLReportGenerator(db, reports_dir=str(workdir / f"{name}-r"))
        html = Path(await generator.generate_report(scan_id)).read_text(encoding="utf-8")
        data = await generator._prepare_template_data(scan_id)
        return html, data
    finally:
        await db.close()


def _assert_only(html, wanted):
    for text in EMPTY_TEXTS:
        if text == wanted:
            assert text in html, f"missing: {text}"
        else:
            assert text not in html, f"unexpected state text: {text}"


def test_no_alive_hosts_renders_no_hosts(workdir):
    html, data = run(_render(workdir, "nohost", [("10.0.0.1", False, [])]))

    assert data["report_state"] == "no_hosts"
    _assert_only(html, NO_HOSTS)


def test_alive_host_without_ports_renders_no_ports(workdir):
    html, data = run(_render(workdir, "noports", [("10.0.0.1", True, [])]))

    assert data["report_state"] == "no_ports"
    _assert_only(html, NO_PORTS)


def test_open_port_without_findings_renders_no_findings(workdir):
    html, data = run(_render(workdir, "nofind", [("10.0.0.1", True, [8080])]))

    assert data["report_state"] == "no_findings"
    _assert_only(html, NO_FINDINGS)


def test_a_port_finding_shows_no_empty_state(workdir):
    html, data = run(_render(workdir, "hasfind", [("10.0.0.1", True, [445])]))

    assert data["report_state"] == "has_findings"
    for text in EMPTY_TEXTS:
        assert text not in html


def test_web_finding_without_open_ports_is_has_findings(workdir):
    html, data = run(_render(
        workdir, "webonly", [("10.0.0.1", True, [])],
        vulns=[("10.0.0.1", {"title": "Missing Header", "severity": "High",
                             "description": "d", "remediation": "r"})],
    ))

    assert data["total_vulnerabilities"] == 1
    assert data["report_state"] == "has_findings"
    for text in EMPTY_TEXTS:
        assert text not in html


def test_no_encouragement_wording_anywhere(workdir):
    scenarios = [
        ("s1", [("10.0.0.1", False, [])]),
        ("s2", [("10.0.0.1", True, [])]),
        ("s3", [("10.0.0.1", True, [8080])]),
        ("s4", [("10.0.0.1", True, [445])]),
    ]
    for name, hosts in scenarios:
        html, _data = run(_render(workdir, name, hosts))
        assert "Excellent" not in html
        assert "effective" not in html

    template = (REPO / "reporting" / "templates" / "executive_report.html").read_text(
        encoding="utf-8"
    )
    assert "Excellent" not in template
    assert "effective" not in template


@pytest.mark.parametrize("status,expected", [("failed", True), ("running", True),
                                             ("completed", False)])
def test_partial_scan_notice(workdir, status, expected):
    html, data = run(_render(workdir, f"status_{status}",
                             [("10.0.0.1", True, [445])], status=status))

    assert data["scan_status"] == status
    assert (PARTIAL in html) is expected


def test_online_cve_note_always_present(workdir):
    online_row = [{"cve_id": "CVE-2024-0001", "summary": "s",
                   "severity": "CRITICAL", "cvss_score": 9.8}]

    with_rows, _ = run(_render(workdir, "online_yes", [("10.0.0.1", True, [445])],
                               online=[("10.0.0.1", online_row)]))
    without_rows, _ = run(_render(workdir, "online_no", [("10.0.0.1", True, [445])]))
    offline_mode, _ = run(_render(workdir, "online_offline", [("10.0.0.1", True, [445])],
                                  cve_mode="offline", status="completed"))

    assert ONLINE_NOTE in with_rows
    assert ONLINE_NOTE in without_rows
    assert ONLINE_NOTE in offline_mode


def test_legacy_scan_without_hosts_renders(workdir):
    async def scenario():
        db = await open_db(workdir / "legacy.db")
        try:
            scan_id = await db.create_scan("10.0.0.0/24", cve_mode="offline")
            generator = HTMLReportGenerator(db, reports_dir=str(workdir / "legacy-r"))
            return Path(await generator.generate_report(scan_id)).read_text(encoding="utf-8")
        finally:
            await db.close()

    html = run(scenario())

    assert NO_HOSTS in html
    assert "Findings Summary" in html