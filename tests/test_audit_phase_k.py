"""Audit-3 Phase K: report streaming (PERF-02).

Report generation must not materialize complete datasets: paginated
database retrieval, streaming JSON/SARIF writers and chunked HTML
rendering, with byte-identical report content (modulo the generation
timestamp) to the materializing builders, which stay as the
compatibility/reference path. No live network: synthetic databases in
the pytest workdir only.
"""
import json
import os
import re
import sqlite3
import stat
import subprocess
import sys
from pathlib import Path

import pytest

import core.report_generator as rg
from core.database import DatabaseManager
from core.report_generator import (
    HTMLReportGenerator,
    build_json_report,
    build_sarif_report,
    gate_count_at_or_above,
    resource_path,
)
from tests.helpers import open_db, run
from utils.fs_permissions import atomic_write_stream


def _normalize(text):
    """Blank the only legitimately variable bytes: generation time."""
    text = re.sub(r'"generated_at": "[^"]*"', '"generated_at": "X"', text)
    text = re.sub(r"Generated: [^<]*", "Generated: X", text)
    return text


async def _seed_rich(db):
    """A scan exercising every report section and ordering rule."""
    scan_id = await db.create_scan(
        "10.0.0.0/24", cve_mode="online", operator="A. Analyst",
        scope={"target": "10.0.0.0/24", "exclude": ["10.0.0.9"],
               "max_hosts": 256, "rate": 100, "discovery": True,
               "offline": False, "credentialed": True,
               "authorized": True, "ports": [22, 80, 443, 445],
               "force": False, "resolved_addresses": [],
               "dns_timeout": 2.0})
    h1 = await db.add_host_with_ports(scan_id, "10.0.0.1", True, "host1", [
        {"port_number": 445, "protocol": "tcp", "service_name": "SMB",
         "banner": "SMB"},
        {"port_number": 22, "protocol": "tcp", "service_name": "SSH",
         "banner": "OpenSSH_7.2p2"},
        {"port_number": 80, "protocol": "tcp", "service_name": "HTTP",
         "banner": "Apache/2.4.49"},
    ])
    h2 = await db.add_host_with_ports(scan_id, "10.0.0.2", True, None, [
        {"port_number": 22, "protocol": "tcp", "service_name": "SSH",
         "banner": "OpenSSH_7.2p2"},
        {"port_number": 443, "protocol": "tcp", "service_name": "HTTPS",
         "banner": "nginx"},
    ])
    # Duplicate-IP host row: JSON inventory nests the IP's ports under
    # both rows and exposure findings dedupe per (ip, port, title).
    await db.add_host_with_ports(scan_id, "10.0.0.1", True, "host1-dup", [
        {"port_number": 445, "protocol": "tcp", "service_name": "SMB",
         "banner": "SMB"},
    ])
    await db.add_host_with_ports(scan_id, "10.0.0.3", False, "dead", [])
    await db.add_vulnerabilities_batch(h1, [
        {"title": "SSL Certificate Expired on Port 443/HTTPS",
         "severity": "High", "description": "expired <b>cert</b>",
         "remediation": "renew", "port": 443, "protocol": "https"},
        {"title": "Missing Security Header", "severity": "Low",
         "description": "", "remediation": "", "port": 80,
         "protocol": "http"},
        {"title": "Weak Cipher", "severity": "critical",
         "description": "rc4", "remediation": "disable", "port": 443,
         "protocol": "https"},
    ])
    await db.add_vulnerabilities_batch(h2, [
        {"title": "SSL Certificate Expired on Port 8443/HTTPS",
         "severity": "HIGH", "description": "expired2",
         "remediation": "renew", "port": 8443, "protocol": "https"},
        {"title": "Info Disclosure", "severity": "weird",
         "description": None, "remediation": None, "port": 443,
         "protocol": "https"},
    ])
    await db.add_online_cves(h1, [
        {"cve_id": "CVE-2099-0001", "summary": "gate me",
         "severity": "CRITICAL", "cvss_score": 9.8,
         "match_type": "range", "confidence": "high", "kev": True,
         "kev_date_added": "2026-01-01", "epss_score": 0.9,
         "epss_percentile": 0.99},
        {"cve_id": "CVE-2099-0002", "summary": "product only",
         "severity": "HIGH", "cvss_score": 7.0,
         "match_type": "product", "confidence": "low", "kev": False,
         "epss_score": 0.1, "epss_percentile": 0.5},
    ])
    await db.add_derived_ports(scan_id, [
        {"ip_address": "10.0.0.1", "port": 445, "service_name": "SMB"},
        {"ip_address": "10.0.0.2", "port": 22, "service_name": "SSH"},
    ])
    await db.add_active_connections(scan_id, [
        {"local_address": "10.0.0.1:22", "remote_address": "10.0.0.5:5000",
         "remote_classification": "private", "pid": 42,
         "process_name": "sshd", "status": "ESTABLISHED",
         "timestamp": "2026-12-12T10:00:30"},
    ], "success", host_id=h1)
    await db.record_scan_notes(scan_id, ["SSLv3 is not tested"])
    await db.record_hosts_probed(scan_id, 254)
    await db.record_enrichment_status(
        scan_id, {"circl": "ok", "kev": "unavailable", "epss": "ok"})
    await db.update_scan_status(
        scan_id, "partial", end_time="2026-12-12T10:01:00+00:00")
    await db.connection.execute(
        "UPDATE scans SET start_time='2026-12-12T10:00:00+00:00' "
        "WHERE id=?", (scan_id,))
    await db.connection.commit()
    return scan_id


def _legacy_texts(generator, scan_id):
    """Reference bytes from the materializing builders/template."""
    async def scenario():
        return await generator._prepare_template_data(scan_id)
    data = run(scenario())
    data["css_content"] = resource_path(
        "reporting/templates/style.css").read_text(encoding="utf-8")
    template = generator.env.get_template("executive_report.html")
    return {
        "html": template.render(**data),
        "json": json.dumps(build_json_report(data, "9.9.9"), indent=2) + "\n",
        "sarif": json.dumps(build_sarif_report(data, "9.9.9"), indent=2) + "\n",
    }, data


def test_streamed_reports_byte_match_legacy_builders(workdir):
    async def scenario():
        db = await open_db(workdir / "rich.db")
        try:
            scan_id = await _seed_rich(db)
            generator = HTMLReportGenerator(
                db, reports_dir=str(workdir / "reports"))
            result = await generator.generate_reports(
                scan_id, ["html", "json", "sarif"], tool_version="9.9.9")
            return generator, scan_id, result, db
        except BaseException:
            await db.close()
            raise

    generator, scan_id, result, db = run(scenario())
    try:
        expected, data = _legacy_texts(generator, scan_id)
    finally:
        run(db.close())

    for fmt in ("html", "json", "sarif"):
        actual = Path(result["paths"][fmt]).read_text(encoding="utf-8")
        assert _normalize(actual) == _normalize(expected[fmt]), fmt
        if os.name != "nt":
            mode = stat.S_IMODE(Path(result["paths"][fmt]).stat().st_mode)
            assert mode == 0o600, fmt
    # The gate is reported as counts, not a materialized findings list.
    assert "findings" not in result and "gate_findings" not in result
    gate = data["gate_findings"]
    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        assert result["gate_counts"][severity] == sum(
            1 for f in gate if f["severity"] == severity), severity
    assert result["findings_count"] == data["total_vulnerabilities"]
    assert gate_count_at_or_above(result["gate_counts"], "CRITICAL") == \
        result["gate_counts"]["CRITICAL"] > 0


def test_streamed_reports_byte_match_legacy_empty_scan(workdir):
    async def scenario():
        db = await open_db(workdir / "empty.db")
        try:
            scan_id = await db.create_scan("10.0.0.1")
            await db.update_scan_status(scan_id, "completed")
            generator = HTMLReportGenerator(
                db, reports_dir=str(workdir / "reports"))
            result = await generator.generate_reports(
                scan_id, ["html", "json", "sarif"], tool_version="9.9.9")
            return generator, scan_id, result, db
        except BaseException:
            await db.close()
            raise

    generator, scan_id, result, db = run(scenario())
    try:
        expected, _data = _legacy_texts(generator, scan_id)
    finally:
        run(db.close())
    for fmt in ("html", "json", "sarif"):
        actual = Path(result["paths"][fmt]).read_text(encoding="utf-8")
        assert _normalize(actual) == _normalize(expected[fmt]), fmt
    assert result["findings_count"] == 0
    assert gate_count_at_or_above(result["gate_counts"], "LOW") == 0


def test_streamed_reports_survive_missing_optional_tables(workdir):
    """Online/derived/connection retrieval failure never fails the
    report (legacy contract): sections are empty, counts rolled back,
    and output still byte-matches the materializing path."""
    async def scenario():
        db = await open_db(workdir / "rich.db")
        try:
            scan_id = await _seed_rich(db)
            for table in ("online_cves", "derived_ports",
                          "active_connections"):
                await db.connection.execute(f"DROP TABLE {table}")
            await db.connection.commit()
            generator = HTMLReportGenerator(
                db, reports_dir=str(workdir / "reports"))
            result = await generator.generate_reports(
                scan_id, ["html", "json", "sarif"], tool_version="9.9.9")
            return generator, scan_id, result, db
        except BaseException:
            await db.close()
            raise

    generator, scan_id, result, db = run(scenario())
    try:
        expected, data = _legacy_texts(generator, scan_id)
    finally:
        run(db.close())
    for fmt in ("html", "json", "sarif"):
        actual = Path(result["paths"][fmt]).read_text(encoding="utf-8")
        assert _normalize(actual) == _normalize(expected[fmt]), fmt
    # The high-confidence online CVE no longer gates: its table is gone.
    gate = data["gate_findings"]
    assert result["gate_counts"]["CRITICAL"] == sum(
        1 for f in gate if f["severity"] == "CRITICAL")


class _RecordingCursor:
    def __init__(self, cursor, record):
        self._cursor = cursor
        self._record = record

    def fetchall(self):
        self._record.append(("fetchall", None))
        return self._cursor.fetchall()

    def fetchmany(self, size=1):
        self._record.append(("fetchmany", size))
        return self._cursor.fetchmany(size)

    def fetchone(self):
        return self._cursor.fetchone()

    def __iter__(self):
        return iter(self._cursor)

    def __getattr__(self, name):
        return getattr(self._cursor, name)


class _RecordingConnection:
    def __init__(self, connection, record):
        self._connection = connection
        self._record = record

    def execute(self, *args, **kwargs):
        return _RecordingCursor(
            self._connection.execute(*args, **kwargs), self._record)

    def cursor(self, *args, **kwargs):
        return _RecordingCursor(
            self._connection.cursor(*args, **kwargs), self._record)

    def __getattr__(self, name):
        return getattr(self._connection, name)


def test_report_generation_paginates_and_never_fetchall(
        monkeypatch, workdir):
    record = []
    real_connect = sqlite3.connect

    def recording_connect(*args, **kwargs):
        record.append(("connect", None))
        return _RecordingConnection(real_connect(*args, **kwargs), record)

    monkeypatch.setattr(rg, "sqlite3",
                        type("FakeSqlite", (), {"connect": recording_connect}))
    monkeypatch.setattr(rg, "REPORT_PAGE_SIZE", 2)

    async def scenario():
        db = await open_db(workdir / "rich.db")
        try:
            scan_id = await _seed_rich(db)
            generator = HTMLReportGenerator(
                db, reports_dir=str(workdir / "reports"))
            record.clear()  # only report generation is measured
            result = await generator.generate_reports(
                scan_id, ["html", "json", "sarif"], tool_version="9.9.9")
            return generator, scan_id, result, db
        except BaseException:
            await db.close()
            raise

    generator, scan_id, result, db = run(scenario())
    try:
        expected, _data = _legacy_texts(generator, scan_id)
    finally:
        run(db.close())

    # A read-only streaming connection was used, every bulk read was a
    # bounded fetchmany page, and fetchall never materialized a table.
    assert ("connect", None) in record
    assert not [entry for entry in record if entry[0] == "fetchall"]
    pages = [size for kind, size in record if kind == "fetchmany"]
    assert pages and max(pages) <= 2
    # Tiny pages still produce byte-identical reports.
    for fmt in ("html", "json", "sarif"):
        actual = Path(result["paths"][fmt]).read_text(encoding="utf-8")
        assert _normalize(actual) == _normalize(expected[fmt]), fmt


def test_atomic_write_stream_failure_keeps_previous_and_no_temp(workdir):
    target = workdir / "Report_1.json"
    target.write_text("previous complete report", encoding="utf-8")

    def chunks():
        yield "partial "
        raise OSError("simulated mid-stream failure")

    with pytest.raises(OSError):
        atomic_write_stream(target, chunks())
    assert target.read_text(encoding="utf-8") == "previous complete report"
    assert [p.name for p in workdir.iterdir()] == [target.name]

    atomic_write_stream(target, iter(["a", "b", "c"]))
    assert target.read_text(encoding="utf-8") == "abc"
    if os.name != "nt":
        assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert [p.name for p in workdir.iterdir()] == [target.name]


def test_checked_chunks_abort_on_cancellation():
    import threading

    cancel = threading.Event()

    def chunks():
        yield "x" * 70000  # flushes one buffered block
        cancel.set()
        yield "never written"

    stream = rg._checked_chunks(chunks(), cancel)
    assert next(stream) == "x" * 70000
    with pytest.raises(rg._ReportCancelled):
        next(stream)


def test_memory_database_falls_back_and_still_reports_counts(workdir):
    async def scenario():
        db = DatabaseManager(":memory:")
        await db.connect()
        await db.initialize_tables()
        try:
            scan_id = await db.create_scan("10.0.0.1")
            host_id = await db.add_host_with_ports(
                scan_id, "10.0.0.1", True, "h",
                [{"port_number": 445, "protocol": "tcp",
                  "service_name": "SMB", "banner": "SMB"}])
            assert host_id
            await db.update_scan_status(scan_id, "completed")
            generator = HTMLReportGenerator(
                db, reports_dir=str(workdir / "reports"))
            return await generator.generate_reports(
                scan_id, ["html", "json", "sarif"], tool_version="9.9.9")
        finally:
            await db.close()

    result = run(scenario())
    report = json.loads(
        Path(result["paths"]["json"]).read_text(encoding="utf-8"))
    assert report["summary"]["total_findings"] == 1  # SMB exposure
    assert result["findings_count"] == 1
    assert result["gate_counts"]["HIGH"] == 1


def test_large_inventory_report_memory_is_bounded(workdir):
    """5k hosts / 50k findings: completes with bounded peak memory."""
    hosts, vulns_per_host = 5000, 10
    db_path = workdir / "large.db"

    async def seed():
        db = await open_db(db_path)
        try:
            scan_id = await db.create_scan("10.0.0.0/16")
            await db.update_scan_status(scan_id, "completed")
            return scan_id
        finally:
            await db.close()

    scan_id = run(seed())
    severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    connection = sqlite3.connect(str(db_path))
    try:
        connection.executemany(
            "INSERT INTO hosts (scan_id, ip_address, hostname, is_alive) "
            "VALUES (?, ?, ?, 1)",
            [(scan_id, f"10.{i // 256}.{i % 256}.1", f"host-{i}")
             for i in range(hosts)])
        connection.executemany(
            "INSERT INTO ports (host_id, port_number, protocol, "
            "service_name, banner) VALUES (?, 22, 'tcp', 'SSH', "
            "'OpenSSH_9.6')",
            [(i + 1,) for i in range(hosts)])
        connection.executemany(
            "INSERT INTO vulnerabilities (host_id, title, severity, "
            "description, remediation, port, protocol) "
            "VALUES (?, ?, ?, 'description text', 'remediation text', "
            "443, 'https')",
            [(host + 1, f"Finding Type {slot}",
              severities[slot % len(severities)])
             for host in range(hosts) for slot in range(vulns_per_host)])
        connection.commit()
    finally:
        connection.close()

    # Generate in a subprocess so peak RSS measures report generation
    # alone (tracemalloc would also work but slows this fixture ~6x).
    script = """
import asyncio, json, sys
sys.path.insert(0, sys.argv[3])
from core.database import DatabaseManager
from core.report_generator import HTMLReportGenerator

async def main():
    db = DatabaseManager(sys.argv[1])
    await db.connect()
    try:
        generator = HTMLReportGenerator(db, reports_dir=sys.argv[2])
        result = await generator.generate_reports(
            1, ["html", "json", "sarif"], tool_version="9.9.9")
    finally:
        await db.close()
    try:
        import resource
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        peak_bytes = peak if sys.platform == "darwin" else peak * 1024
    except ImportError:  # Windows: current RSS via psutil (a dependency)
        import psutil
        peak_bytes = psutil.Process().memory_info().rss
    print("RESULT=" + json.dumps(
        {"result": result, "peak_rss": peak_bytes}))

asyncio.run(main())
"""
    root = Path(__file__).resolve().parent.parent
    proc = subprocess.run(
        [sys.executable, "-c", script, str(db_path),
         str(workdir / "reports"), str(root)],
        capture_output=True, text=True, timeout=180, cwd=root)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    payload = json.loads(next(
        line[len("RESULT="):] for line in proc.stdout.splitlines()
        if line.startswith("RESULT=")))
    result = payload["result"]

    assert result["findings_count"] == hosts * vulns_per_host
    assert sum(result["gate_counts"].values()) == hosts * vulns_per_host
    for fmt in ("html", "json", "sarif"):
        assert Path(result["paths"][fmt]).stat().st_size > 1_000_000, fmt
    # Generous but meaningful: the whole subprocess (interpreter +
    # imports + generation) peaks far below this, while materializing
    # 50k findings plus three whole-report strings peaks near 1 GB.
    assert payload["peak_rss"] < 256 * 1024 * 1024, payload["peak_rss"]
