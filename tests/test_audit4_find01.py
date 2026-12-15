"""Audit-4 FIND-01: redirect endpoint target attribution.

scan_host() stored every finding under the original host_id, so a
final redirect endpoint's TLS/header findings inherited the original
host's IP in the database join and in HTML/JSON/SARIF. Findings must
carry the actual endpoint identity (host, IP, port, original/final
URL) through storage and every report format. Legacy rows (NULL
target columns, pre-migration-8 databases) keep the host identity.

No live network: loopback servers (127.0.0.1 original, ::1 final —
distinct IPs on every platform), scripted resolver, certificates
generated in the pytest workdir.
"""
import json
import sqlite3

import pytest

from aiohttp import web

import core.web_scanner as ws
from core.database import SCHEMA_VERSION, DatabaseManager
from core.report_generator import HTMLReportGenerator
from tests.helpers import ipv6_loopback_available, open_db, run
from tests.test_audit_phase_i import (
    _ScriptedResolver, _app, _serve, _server_context, _write_cert)

pytestmark = pytest.mark.skipif(
    not ipv6_loopback_available(), reason="no IPv6 loopback (::1)")


async def _serve_v6(app, ssl_context):
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "::1", 0, ssl_context=ssl_context)
    await site.start()
    return runner, site._server.sockets[0].getsockname()[1]


def test_find01_redirect_findings_keep_final_endpoint_identity(workdir):
    cert_a = _write_cert(workdir, "a", sans=("a.example.test",))
    cert_b = _write_cert(workdir, "b", sans=("b.example.test",),
                         days_after=-1)  # expired on the final endpoint

    async def scenario():
        async def landing_b(request):
            return web.Response(text="ok", headers={"Server": "nginx"})

        runner_b, port_b = await _serve_v6(
            _app(landing_b), _server_context(cert_b[0], cert_b[1]))

        async def redirect_a(request):
            raise web.HTTPFound(f"https://b.example.test:{port_b}/landing")

        runner_a, port_a = await _serve(
            _app(redirect_a), _server_context(cert_a[0], cert_a[1]))
        db = await open_db(workdir / "f.db")
        try:
            scan_id = await db.create_scan("a.example.test")
            await db.add_host_with_ports(
                scan_id, "a.example.test", True, "h", [])
            resolver = _ScriptedResolver({
                "a.example.test": [["127.0.0.1"]],
                "b.example.test": [["::1"]],
            })
            scanner = ws.WebScanner(
                db, offline=True, resolver=resolver,
                authorized_targets=["a.example.test", "b.example.test"])
            scanner._authorized_ports = {port_a, port_b}
            async with scanner:
                await scanner.scan_host("a.example.test", [port_a], scan_id)
            cursor = await db.connection.execute(
                "SELECT title, port, target_host, target_ip, target_url,"
                " original_url, final_url FROM vulnerabilities"
                " ORDER BY id")
            rows = [dict(zip(
                ("title", "port", "target_host", "target_ip",
                 "target_url", "original_url", "final_url"), row,
                strict=True))
                for row in await cursor.fetchall()]
            gen = HTMLReportGenerator(db, reports_dir=str(workdir / "r"))
            result = await gen.generate_reports(
                scan_id, ["html", "json", "sarif"], tool_version="test")
            paths = result["paths"]
            html = open(paths["html"], encoding="utf-8").read()
            report = json.loads(open(paths["json"], encoding="utf-8").read())
            sarif = json.loads(open(paths["sarif"], encoding="utf-8").read())
            return rows, port_a, port_b, html, report, sarif
        finally:
            await db.close()
            await runner_a.cleanup()
            await runner_b.cleanup()

    rows, port_a, port_b, html, report, sarif = run(scenario())
    original_url = f"https://a.example.test:{port_a}"
    final_url = f"https://b.example.test:{port_b}/landing"

    # Database: final endpoint findings carry the final IP/host/URLs.
    expired = [r for r in rows if "Expired" in r["title"]]
    assert len(expired) == 1, rows
    assert expired[0]["target_ip"] == "::1", expired
    assert expired[0]["target_host"] == "b.example.test"
    assert expired[0]["port"] == port_b
    assert expired[0]["original_url"] == original_url
    assert expired[0]["final_url"] == final_url
    assert expired[0]["target_url"] == final_url

    # Original endpoint findings keep the original identity.
    self_signed_a = [r for r in rows if "Self-Signed" in r["title"]
                     and r["port"] == port_a]
    assert len(self_signed_a) == 1, rows
    assert self_signed_a[0]["target_ip"] == "127.0.0.1", self_signed_a
    assert self_signed_a[0]["target_host"] == "a.example.test"
    assert self_signed_a[0]["original_url"] == original_url

    # Header findings were served by the final endpoint too.
    header_rows = [r for r in rows if r["port"] == port_b
                   and "Expired" not in r["title"]
                   and "Self-Signed" not in r["title"]]
    assert header_rows, rows
    assert all(r["target_ip"] == "::1" for r in header_rows), header_rows

    # No duplicates from the two assessments.
    keys = [(r["title"], r["target_ip"], r["port"]) for r in rows]
    assert len(keys) == len(set(keys)), rows

    # JSON: canonical findings identify the actual endpoint.
    findings = report["findings"]
    expired_j = [f for f in findings if "Expired" in f["title"]]
    assert len(expired_j) == 1, findings
    assert expired_j[0]["ip"] == "::1", expired_j
    assert expired_j[0]["target_host"] == "b.example.test"
    assert expired_j[0]["original_url"] == original_url
    assert expired_j[0]["final_url"] == final_url
    self_signed_j = [f for f in findings if "Self-Signed" in f["title"]
                     and f["port"] == port_a]
    assert len(self_signed_j) == 1, findings
    assert self_signed_j[0]["ip"] == "127.0.0.1", self_signed_j

    # SARIF: location + properties carry the final endpoint.
    results = sarif["runs"][0]["results"]
    expired_s = [r for r in results
                 if "Expired" in r["message"]["text"]]
    assert len(expired_s) == 1, results
    assert expired_s[0]["properties"]["ip"] == "::1", expired_s
    assert expired_s[0]["properties"]["targetHost"] == "b.example.test"
    assert expired_s[0]["properties"]["originalUrl"] == original_url
    assert expired_s[0]["properties"]["finalUrl"] == final_url
    uri = expired_s[0]["locations"][0]["physicalLocation"][
        "artifactLocation"]["uri"]
    assert uri == f"[::1]:{port_b}", uri

    # HTML: final endpoint target shown, original/final URLs preserved.
    assert f"[::1]:{port_b}" in html
    assert original_url in html and final_url in html


def test_find01_legacy_database_migration_preserves_findings(workdir):
    """A v7 database (no target columns) migrates additively; legacy
    rows keep working and report under the host identity."""
    db_path = workdir / "legacy.db"
    conn = sqlite3.connect(db_path)
    conn.executescript("""
        CREATE TABLE scans (id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_range TEXT NOT NULL, status TEXT NOT NULL,
            start_time TEXT NOT NULL, end_time TEXT, operator TEXT,
            scope_json TEXT, notes_json TEXT, coverage_json TEXT,
            enrichment_status_json TEXT, cve_mode TEXT,
            online_status TEXT, hosts_probed INTEGER);
        CREATE TABLE hosts (id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL, ip_address TEXT NOT NULL,
            is_alive BOOLEAN NOT NULL, hostname TEXT);
        CREATE TABLE vulnerabilities (id INTEGER PRIMARY KEY AUTOINCREMENT,
            host_id INTEGER NOT NULL, title TEXT NOT NULL,
            severity TEXT NOT NULL, description TEXT, remediation TEXT,
            port INTEGER, protocol TEXT);
        CREATE TABLE schema_version (version INTEGER NOT NULL);
        INSERT INTO schema_version VALUES (7);
        INSERT INTO scans (target_range, status, start_time)
            VALUES ('10.0.0.1', 'completed', '2026-12-13T00:00:00+00:00');
        INSERT INTO hosts (scan_id, ip_address, is_alive, hostname)
            VALUES (1, '10.0.0.1', 1, 'legacy');
        INSERT INTO vulnerabilities
            (host_id, title, severity, description, remediation, port,
             protocol)
            VALUES (1, 'Legacy Finding', 'High', 'old', 'fix', 443,
                    'https');
    """)
    conn.commit()
    conn.close()

    async def scenario():
        db = DatabaseManager(str(db_path))
        await db.connect()
        try:
            await db.initialize_tables()
            cursor = await db.connection.execute(
                "SELECT version FROM schema_version")
            version = (await cursor.fetchone())[0]
            cursor = await db.connection.execute(
                "SELECT title, target_ip, target_host FROM vulnerabilities")
            rows = await cursor.fetchall()
            gen = HTMLReportGenerator(db, reports_dir=str(workdir / "r"))
            result = await gen.generate_reports(
                1, ["html", "json", "sarif"], tool_version="test")
            paths = result["paths"]
            html = open(paths["html"], encoding="utf-8").read()
            report = json.loads(open(paths["json"], encoding="utf-8").read())
            sarif = json.loads(open(paths["sarif"], encoding="utf-8").read())
            return version, rows, html, report, sarif
        finally:
            await db.close()

    version, rows, html, report, sarif = run(scenario())
    assert version == SCHEMA_VERSION == 8
    assert rows == [("Legacy Finding", None, None)]
    legacy = [f for f in report["findings"]
              if f["title"] == "Legacy Finding"]
    assert len(legacy) == 1, report["findings"]
    assert legacy[0]["ip"] == "10.0.0.1", legacy
    assert "10.0.0.1:443" in html
    results = sarif["runs"][0]["results"]
    legacy_s = [r for r in results if "Legacy Finding" in
                r["message"]["text"]]
    assert legacy_s and legacy_s[0]["properties"]["ip"] == "10.0.0.1"
