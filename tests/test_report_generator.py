"""Tests for HTMLReportGenerator: risk scoring, vulnerability totals, scan
duration, provenance separation and end-to-end HTML rendering."""
from datetime import datetime, timedelta, timezone

import pytest

from core.report_generator import HTMLReportGenerator, resource_path
from tests.helpers import open_db, run


async def _seed(db, *, target="10.0.0.1", start=None, end=None):
    """Create a scan with a host, ports and findings; return the scan id."""
    scan_id = await db.create_scan(target)
    if start is not None:
        await db.connection.execute(
            "UPDATE scans SET start_time = ? WHERE id = ?", (start, scan_id)
        )
    host_id = await db.add_host_with_ports(
        scan_id, "10.0.0.1", True, "host1",
        [
            {"port_number": 445, "protocol": "tcp", "service_name": "SMB", "banner": "SMB"},
            {"port_number": 22, "protocol": "tcp", "service_name": "SSH", "banner": "OpenSSH_7.2p2"},
        ],
    )
    if end is not None:
        await db.connection.execute(
            "UPDATE scans SET end_time = ? WHERE id = ?", (end, scan_id)
        )
    await db.connection.commit()
    return scan_id, host_id


def test_resource_path_points_at_project_root():
    assert (resource_path("config/signatures.json")).exists()


def test_templates_and_signatures_load():
    gen = HTMLReportGenerator.__new__(HTMLReportGenerator)
    assert gen._load_signatures("config/signatures.json")["headers"]


# --------------------------------------------------------------------------
# totals and risk scoring
# --------------------------------------------------------------------------
def test_totals_and_counts(workdir):
    async def scenario():
        db = await open_db(workdir / "r.db")
        try:
            scan_id, host_id = await _seed(db)
            await db.add_vulnerabilities_batch(host_id, [
                {"title": "critical one", "severity": "Critical"},
                {"title": "low one", "severity": "Low"},
            ])
            gen = HTMLReportGenerator(db, reports_dir=str(workdir / "reports"))
            return await gen._prepare_template_data(scan_id)
        finally:
            await db.close()

    data = run(scenario())
    assert data["total_hosts"] == 1
    assert data["total_open_ports"] == 2
    # 2 DB findings + CVE findings derived from the OpenSSH_7.2p2 banner
    assert data["total_vulnerabilities"] >= 2
    assert data["vulnerability_breakdown"]["CRITICAL"]["count"] >= 1
    assert data["vulnerability_breakdown"]["LOW"]["count"] >= 1


def test_cve_findings_affect_risk_score(workdir):
    """A banner matching an offline CVE must raise the score and the counts."""
    async def scenario():
        db = await open_db(workdir / "r2.db")
        try:
            scan_id, _ = await _seed(db)
            gen = HTMLReportGenerator(db, reports_dir=str(workdir / "reports"))
            return await gen._prepare_template_data(scan_id)
        finally:
            await db.close()

    data = run(scenario())
    assert data["cve_findings"], "expected an offline CVE match for OpenSSH_7.2p2"
    assert data["risk_score"] > 0
    assert data["risk_grade"] in {"A", "B", "C", "D", "F"}


def test_risk_score_is_capped_at_100(workdir):
    async def scenario():
        db = await open_db(workdir / "r3.db")
        try:
            scan_id, host_id = await _seed(db)
            await db.add_vulnerabilities_batch(host_id, [
                {"title": f"crit {i}", "severity": "CRITICAL"} for i in range(20)
            ])
            gen = HTMLReportGenerator(db, reports_dir=str(workdir / "reports"))
            return await gen._prepare_template_data(scan_id)
        finally:
            await db.close()

    data = run(scenario())
    assert data["risk_score"] == 100
    assert data["risk_grade"] == "F"


def test_breakdown_percentages_sum_to_about_100(workdir):
    async def scenario():
        db = await open_db(workdir / "r4.db")
        try:
            scan_id, host_id = await _seed(db)
            await db.add_vulnerabilities_batch(host_id, [
                {"title": "a", "severity": "High"},
                {"title": "b", "severity": "Medium"},
                {"title": "c", "severity": "Low"},
            ])
            gen = HTMLReportGenerator(db, reports_dir=str(workdir / "reports"))
            return await gen._prepare_template_data(scan_id)
        finally:
            await db.close()

    data = run(scenario())
    total = sum(v["percentage"] for v in data["vulnerability_breakdown"].values())
    assert 99.0 <= total <= 100.1


def test_port_exposure_recommendations(workdir):
    async def scenario():
        db = await open_db(workdir / "r5.db")
        try:
            scan_id, _ = await _seed(db)  # host exposes SMB on 445
            gen = HTMLReportGenerator(db, reports_dir=str(workdir / "reports"))
            return await gen._prepare_template_data(scan_id)
        finally:
            await db.close()

    titles = {rec["title"] for rec in run(scenario())["recommendations"]}
    assert "SMB Exposure" in titles


# --------------------------------------------------------------------------
# provenance: derived ports are not observed connections
# --------------------------------------------------------------------------
def test_derived_ports_kept_separate_from_connections(workdir):
    async def scenario():
        db = await open_db(workdir / "r6.db")
        try:
            scan_id, _ = await _seed(db)
            await db.add_derived_ports(scan_id, [
                {"ip_address": "10.0.0.1", "port": 445, "service_name": "SMB"},
            ])
            await db.add_active_connections(scan_id, [], status="skipped")
            gen = HTMLReportGenerator(db, reports_dir=str(workdir / "reports"))
            return await gen._prepare_template_data(scan_id)
        finally:
            await db.close()

    data = run(scenario())
    assert len(data["derived_ports"]) == 1
    assert data["active_connections"] == []
    assert data["connection_status"] == "skipped"


@pytest.mark.parametrize(
    "statuses,expected",
    [
    (
        ["success"],
        "no_data",
    ),  # a successful collection with zero rows records nothing
        (["skipped"], "skipped"),
        (["failed"], "failed"),
        (["permission_denied"], "permission_denied"),
        (["success", "failed"], "failed"),
        (["skipped", "permission_denied"], "permission_denied"),
        ([], "no_data"),
    ],
)
def test_connection_status_is_distinguished(workdir, statuses, expected):
    """'failed', 'skipped' and 'permission_denied' must not collapse together."""
    async def scenario():
        db = await open_db(workdir / "r7.db")
        try:
            scan_id, _ = await _seed(db)
            for status in statuses:
                await db.add_active_connections(scan_id, [], status=status)
            gen = HTMLReportGenerator(db, reports_dir=str(workdir / "reports"))
            data = await gen._prepare_template_data(scan_id)
            return data["connection_status"]
        finally:
            await db.close()

    assert run(scenario()) == expected


def test_active_connection_timestamp_is_observation_time(workdir):
    async def scenario():
        db = await open_db(workdir / "r8.db")
        try:
            scan_id, _ = await _seed(db)
            await db.add_active_connections(scan_id, [{
                "local_address": "10.0.0.1:5000",
                "remote_address": "8.8.8.8:443",
                "remote_classification": "WAN",
                "pid": 42,
                "process_name": "chrome",
                "status": "ESTABLISHED",
            }], status="success")
            gen = HTMLReportGenerator(db, reports_dir=str(workdir / "reports"))
            data = await gen._prepare_template_data(scan_id)
            return data["active_connections"][0]
        finally:
            await db.close()

    conn = run(scenario())
    assert conn["local_address"] == "10.0.0.1:5000"
    assert conn["remote_classification"] == "WAN"
    # The stored observation timestamp is an ISO string, not a reformatted "now".
    assert "T" in conn["timestamp"]


# --------------------------------------------------------------------------
# scan duration
# --------------------------------------------------------------------------
def test_scan_duration_formats_minutes_and_seconds(workdir):
    async def scenario():
        db = await open_db(workdir / "r9.db")
        try:
            start = datetime(2024, 1, 1, 10, 0, 0, tzinfo=timezone.utc)
            end = start + timedelta(minutes=1, seconds=30)
            scan_id, _ = await _seed(db, start=start.isoformat(), end=end.isoformat())
            gen = HTMLReportGenerator(db, reports_dir=str(workdir / "reports"))
            return await gen._prepare_template_data(scan_id)
        finally:
            await db.close()

    assert run(scenario())["scan_duration"] == "01:30"


def test_scan_duration_includes_hours(workdir):
    async def scenario():
        db = await open_db(workdir / "r10.db")
        try:
            start = datetime(2024, 1, 1, 10, 0, 0, tzinfo=timezone.utc)
            end = start + timedelta(hours=2, minutes=5, seconds=9)
            scan_id, _ = await _seed(db, start=start.isoformat(), end=end.isoformat())
            gen = HTMLReportGenerator(db, reports_dir=str(workdir / "reports"))
            return await gen._prepare_template_data(scan_id)
        finally:
            await db.close()

    assert run(scenario())["scan_duration"] == "02:05:09"


def test_missing_end_time_yields_na(workdir):
    async def scenario():
        db = await open_db(workdir / "r11.db")
        try:
            scan_id, _ = await _seed(db)
            gen = HTMLReportGenerator(db, reports_dir=str(workdir / "reports"))
            return await gen._prepare_template_data(scan_id)
        finally:
            await db.close()

    assert run(scenario())["scan_duration"] == "N/A"


def test_naive_timestamps_are_treated_as_utc(workdir):
    """A naive start/end pair must still produce the same delta."""
    async def scenario():
        db = await open_db(workdir / "r12.db")
        try:
            scan_id, _ = await _seed(
                db,
                start="2024-01-01T10:00:00",
                end="2024-01-01T10:00:45",
            )
            gen = HTMLReportGenerator(db, reports_dir=str(workdir / "reports"))
            return await gen._prepare_template_data(scan_id)
        finally:
            await db.close()

    assert run(scenario())["scan_duration"] == "00:45"


# --------------------------------------------------------------------------
# end-to-end rendering
# --------------------------------------------------------------------------
def test_generate_report_writes_html(workdir):
    async def scenario():
        db = await open_db(workdir / "r13.db")
        try:
            scan_id, host_id = await _seed(db)
            await db.add_vulnerabilities_batch(host_id, [
                {"title": "Missing Header", "severity": "Medium",
                 "description": "d", "remediation": "r", "port": 80, "protocol": "http"},
            ])
            out = workdir / "reports"
            gen = HTMLReportGenerator(db, reports_dir=str(out))
            path = await gen.generate_report(scan_id)
            from pathlib import Path
            return Path(path), scan_id
        finally:
            await db.close()

    path, scan_id = run(scenario())
    assert path.exists()
    content = path.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in content
    assert "Security Assessment Report" in content
    assert str(scan_id) in content
    assert "Missing Header" in content


def test_report_embeds_css_inline(workdir):
    async def scenario():
        db = await open_db(workdir / "r14.db")
        try:
            scan_id, _ = await _seed(db)
            gen = HTMLReportGenerator(db, reports_dir=str(workdir / "reports"))
            from pathlib import Path
            return Path(await gen.generate_report(scan_id))
        finally:
            await db.close()

    content = run(scenario()).read_text(encoding="utf-8")
    assert ":root" in content or ".report" in content


def test_scan_derived_text_is_html_escaped(workdir):
    """A hostile banner/finding must not become live markup in the report."""
    async def scenario():
        db = await open_db(workdir / "r15.db")
        try:
            scan_id = await db.create_scan("10.0.0.1")
            host_id = await db.add_host_with_ports(
                scan_id, "10.0.0.1", True,
                "<script>alert(1)</script>",
                [{"port_number": 80, "protocol": "tcp",
                  "service_name": "<img src=x onerror=alert(1)>",
                  "banner": "<b>x</b>"}],
            )
            await db.add_vulnerabilities_batch(host_id, [{
                "title": "<script>alert('xss')</script>",
                "severity": "High",
                "description": "<iframe src=evil>",
                "remediation": "update",
            }])
            gen = HTMLReportGenerator(db, reports_dir=str(workdir / "reports"))
            from pathlib import Path
            return Path(await gen.generate_report(scan_id))
        finally:
            await db.close()

    content = run(scenario()).read_text(encoding="utf-8")
    assert "<script>alert('xss')</script>" not in content
    assert "<iframe src=evil>" not in content
    assert "&lt;script&gt;" in content


def test_unknown_scan_raises(workdir):
    async def scenario():
        db = await open_db(workdir / "r16.db")
        try:
            gen = HTMLReportGenerator(db, reports_dir=str(workdir / "reports"))
            await gen.generate_report(9999)
        finally:
            await db.close()

    with pytest.raises(ValueError):
        run(scenario())


def test_no_vulnerability_state_rendered(workdir):
    """A clean scan must render the matching 'Findings Summary' state."""
    async def scenario():
        db = await open_db(workdir / "r17.db")
        try:
            scan_id = await db.create_scan("10.9.9.9")
            await db.add_host_with_ports(scan_id, "10.9.9.9", True, "clean", [])
            gen = HTMLReportGenerator(db, reports_dir=str(workdir / "reports"))
            from pathlib import Path
            return Path(await gen.generate_report(scan_id))
        finally:
            await db.close()

    html = run(scenario()).read_text(encoding="utf-8")
    # 3.4c removed the "Excellent Security Posture" block; the alive host with
    # no open ports now reports the no_ports state.
    assert "Excellent Security Posture" not in html
    assert "Findings Summary" in html
    assert "No open ports were found in the scanned port range." in html


# --------------------------------------------------------------------------
# SLA text is case-insensitive and the CVE tables carry one legend (fix 5)
# --------------------------------------------------------------------------
async def _report_html(db_path, *, severity=None, seed=True):
    """Render a report and return its HTML.

    The legend deliberately uses "24h/72h/30d/90d" while the per-finding callout
    uses "24-hour SLA" etc., so a per-finding assertion cannot be satisfied by
    the legend alone.
    """
    from pathlib import Path

    db = await open_db(db_path)
    try:
        if seed:
            scan_id, host_id = await _seed(db)
            if severity is not None:
                await db.add_vulnerabilities_batch(host_id, [{
                    "title": "Test finding",
                    "severity": severity,
                    "description": "d",
                    "remediation": "r",
                    "port": 22,
                    "protocol": "tcp",
                }])
        else:
            scan_id = await db.create_scan("10.9.9.9")
            await db.add_host_with_ports(scan_id, "10.9.9.9", True, "clean", [])

        gen = HTMLReportGenerator(db, reports_dir=str(db_path.parent / "reports"))
        return Path(await gen.generate_report(scan_id)).read_text(encoding="utf-8")
    finally:
        await db.close()


@pytest.mark.parametrize(
    "severity,expected",
    [
        ("Critical", "24-hour SLA"),
        ("CRITICAL", "24-hour SLA"),
        ("critical", "24-hour SLA"),
        ("High", "72-hour SLA"),
        ("HIGH", "72-hour SLA"),
        ("Medium", "30-day"),
        ("MEDIUM", "30-day"),
        ("Low", "90-day"),
    ],
)
def test_sla_text_is_case_insensitive(workdir, severity, expected):
    html = run(_report_html(workdir / f"sla_{severity}.db", severity=severity))

    assert expected in html


def test_cve_report_contains_sla_legend(workdir):
    html = run(_report_html(workdir / "legend.db"))

    assert "SLA legend" in html


def test_report_without_findings_has_no_sla_legend(workdir):
    html = run(_report_html(workdir / "clean.db", seed=False))

    assert "SLA legend" not in html