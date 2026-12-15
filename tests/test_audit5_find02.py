"""Audit-5 FIND-02: actual connected peer IP attribution.

FIND-01 stored ``validated[0]`` as target_ip: the first scope-validated
DNS answer, not necessarily the address that answered. Findings must
carry the actual peer of the connection that produced them (HTTP
transport / TLS writer peername), unknown stays NULL/explicit, and no
other endpoint's IP is ever substituted. Loopback/mocks only.
"""
import asyncio
import json
import sqlite3
import ssl

import pytest

from aiohttp import web

import core.tls_scanner as tls_scanner
import core.web_scanner as ws
from core.database import SCHEMA_VERSION, DatabaseManager
from core.report_generator import HTMLReportGenerator
from tests.helpers import ipv6_loopback_available, open_db, run
from tests.test_audit4_find01 import _serve_v6
from tests.test_audit_phase_i import (
    _ScriptedResolver, _app, _serve, _server_context, _write_cert)

_requires_v6 = pytest.mark.skipif(
    not ipv6_loopback_available(), reason="no IPv6 loopback (::1)")


async def _plain_server():
    async def handler(request):
        return web.Response(text="ok", headers={"Server": "nginx"})
    return await _serve(_app(handler))


def _scanner(db, resolver, targets):
    return ws.WebScanner(db, offline=True, resolver=resolver,
                         authorized_targets=targets, timeout=5)


def test_find02_http_ipv4_first_refuses_second_is_peer(workdir):
    async def scenario():
        runner, port = await _plain_server()
        db = await open_db(workdir / "f.db")
        try:
            resolver = _ScriptedResolver(
                {"app.example.test": [["127.0.0.2", "127.0.0.1"]]})
            scanner = _scanner(db, resolver, ["app.example.test"])
            async with scanner:
                findings, _ = await scanner.check_headers(
                    "app.example.test", port, False)
            return findings
        finally:
            await db.close()
            await runner.cleanup()
    findings = run(scenario())
    assert findings
    assert all(f["target_ip"] == "127.0.0.1" for f in findings), findings
    assert all(f["target_host"] == "app.example.test" for f in findings)


@_requires_v6
def test_find02_http_ipv6_fallback_peer(workdir, monkeypatch):
    # Real HTTP over ::1 records the ::1 peer; the v6 fallback itself
    # (first address refuses, second answers) is exercised at the
    # pinned-connect layer with a controlled connect, since a second
    # unbound IPv6 loopback address is not portable across platforms.
    async def scenario():
        async def handler(request):
            return web.Response(text="ok", headers={"Server": "nginx"})
        runner, port = await _serve_v6(_app(handler), None)
        db = await open_db(workdir / "f.db")
        try:
            resolver = _ScriptedResolver(
                {"app.example.test": [["::1"]]})
            scanner = _scanner(db, resolver, ["app.example.test"])
            async with scanner:
                findings, _ = await scanner.check_headers(
                    "app.example.test", port, False)
            return findings
        finally:
            await db.close()
            await runner.cleanup()
    findings = run(scenario())
    assert findings
    assert all(f["target_ip"] == "::1" for f in findings), findings

    class FakeWriter:
        def get_extra_info(self, key):
            return ("::1", 443, 0, 0) if key == "peername" else None
        def close(self):
            pass
        async def wait_closed(self):
            pass

    async def fake_open(address, port, **kwargs):
        if address == "::2":
            raise ConnectionRefusedError("refused")
        return object(), FakeWriter()

    monkeypatch.setattr(asyncio, "open_connection", fake_open)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    async def fallback():
        _reader, writer = await tls_scanner.pinned_connect(
            "app.example.test", 443, context, ["::2", "::1"], timeout=2)
        return tls_scanner.peer_ip_from_writer(writer)
    assert run(fallback()) == "::1"


def test_find02_tls_peer_is_answering_address(workdir):
    cert = _write_cert(workdir, "a", sans=("app.example.test",),
                       days_after=-1)

    async def scenario():
        async def handler(request):
            return web.Response(text="ok")
        runner, port = await _serve(
            _app(handler), _server_context(cert[0], cert[1]))
        db = await open_db(workdir / "f.db")
        try:
            resolver = _ScriptedResolver(
                {"app.example.test": [["127.0.0.2", "127.0.0.1"]]})
            scanner = _scanner(db, resolver, ["app.example.test"])
            async with scanner:
                findings = await scanner.check_ssl(
                    "app.example.test", port,
                    addresses=["127.0.0.2", "127.0.0.1"])
            return findings
        finally:
            await db.close()
            await runner.cleanup()
    findings = run(scenario())
    expired = [f for f in findings if f.get("detail")
               and "Expired" in f["detail"]]
    assert expired, findings
    assert all(f["target_ip"] == "127.0.0.1" for f in findings), findings


def test_find02_pinned_connect_timeout_fallback_peer(monkeypatch):
    class FakeWriter:
        def get_extra_info(self, key):
            return ("127.0.0.1", 443) if key == "peername" else None
        def close(self):
            pass
        async def wait_closed(self):
            pass

    async def fake_open(address, port, **kwargs):
        if address == "127.0.0.2":
            await asyncio.sleep(10)
        return object(), FakeWriter()

    monkeypatch.setattr(asyncio, "open_connection", fake_open)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    async def scenario():
        _reader, writer = await tls_scanner.pinned_connect(
            "app.example.test", 443, context,
            ["127.0.0.2", "127.0.0.1"], timeout=0.4)
        return tls_scanner.peer_ip_from_writer(writer)
    assert run(scenario()) == "127.0.0.1"


def test_find02_probe_results_carry_peer():
    class FakeWriter:
        def get_extra_info(self, key):
            if key == "peername":
                return ("::1", 443, 0, 0)
            return None
        def close(self):
            pass
        async def wait_closed(self):
            pass

    async def connect(host, port, context):
        return object(), FakeWriter()

    probe = run(tls_scanner.probe_protocol(
        "app.example.test", 443, "TLSv1.2", 1, connect=connect))
    assert probe["state"] == "accepted"
    assert probe["peer_ip"] == "::1"
    result = run(tls_scanner.scan_protocols(
        "app.example.test", 443, 1, connect=connect))
    assert result["peers"]["TLSv1.2"] == "::1"
    findings = tls_scanner.protocol_findings(
        {"baseline_ok": True,
         "results": {"TLSv1.0": "accepted"},
         "peers": {"TLSv1.0": "127.0.0.1"}})
    assert findings[0]["extra"]["peer_ip"] == "127.0.0.1"


def test_find02_redirect_multi_address_and_reports(workdir):
    cert_a = _write_cert(workdir, "a", sans=("a.example.test",))
    cert_b = _write_cert(workdir, "b", sans=("b.example.test",),
                         days_after=-1)

    async def scenario():
        async def landing(request):
            return web.Response(text="ok", headers={"Server": "nginx"})
        runner_b, port_b = await _serve(
            _app(landing), _server_context(cert_b[0], cert_b[1]))

        async def redirect(request):
            raise web.HTTPFound(f"https://b.example.test:{port_b}/landing")
        runner_a, port_a = await _serve(
            _app(redirect), _server_context(cert_a[0], cert_a[1]))
        db = await open_db(workdir / "f.db")
        try:
            scan_id = await db.create_scan("a.example.test")
            await db.add_host_with_ports(
                scan_id, "a.example.test", True, "h", [])
            resolver = _ScriptedResolver({
                "a.example.test": [["127.0.0.1"]],
                "b.example.test": [["127.0.0.2", "127.0.0.1"]],
            })
            scanner = _scanner(db, resolver,
                               ["a.example.test", "b.example.test"])
            scanner._authorized_ports = {port_a, port_b}
            async with scanner:
                await scanner.scan_host("a.example.test", [port_a], scan_id)
                # Second run: dedup, no duplicated findings.
                await scanner.scan_host("a.example.test", [port_a], scan_id)
            cursor = await db.connection.execute(
                "SELECT title, port, target_host, target_ip, original_url,"
                " final_url FROM vulnerabilities ORDER BY id")
            rows = [dict(zip(
                ("title", "port", "target_host", "target_ip",
                 "original_url", "final_url"), row, strict=True))
                for row in await cursor.fetchall()]
            gen = HTMLReportGenerator(db, reports_dir=str(workdir / "r"))
            result = await gen.generate_reports(
                scan_id, ["html", "json", "sarif"], tool_version="test")
            paths = result["paths"]
            return (rows, port_b,
                    open(paths["html"], encoding="utf-8").read(),
                    json.loads(open(paths["json"], encoding="utf-8").read()),
                    json.loads(open(paths["sarif"], encoding="utf-8").read()))
        finally:
            await db.close()
            await runner_a.cleanup()
            await runner_b.cleanup()

    rows, port_b, html, report, sarif = run(scenario())
    final_rows = [r for r in rows if r["target_host"] == "b.example.test"]
    assert final_rows, rows
    # Actual peer, never validated[0] (127.0.0.2 refused).
    assert all(r["target_ip"] == "127.0.0.1" for r in final_rows), rows
    assert all(r["port"] == port_b for r in final_rows)
    assert all("a.example.test" in r["original_url"]
               and "b.example.test" in r["final_url"] for r in final_rows)
    keys = [(r["title"], r["target_ip"], r["port"]) for r in rows]
    assert len(keys) == len(set(keys)), rows

    expired = [f for f in report["findings"] if "Expired" in f["title"]]
    assert len(expired) == 1
    assert expired[0]["ip"] == expired[0]["target_ip"] == "127.0.0.1"
    assert expired[0]["target_host"] == "b.example.test"
    results = [r for r in sarif["runs"][0]["results"]
               if "Expired" in r["message"]["text"]]
    assert len(results) == 1
    assert results[0]["properties"]["ip"] == "127.0.0.1"
    assert results[0]["properties"]["targetIp"] == "127.0.0.1"
    assert results[0]["properties"]["targetHost"] == "b.example.test"
    assert f"127.0.0.1:{port_b}" in html
    assert "127.0.0.2" not in html


@_requires_v6
def test_find02_different_peers_keep_separate_findings(workdir):
    cert = _write_cert(workdir, "a", sans=("app.example.test",),
                       days_after=-1)

    async def scenario():
        async def handler(request):
            return web.Response(text="ok")
        runner4, port = await _serve(
            _app(handler), _server_context(cert[0], cert[1]))
        # Same port number on ::1.
        from aiohttp import web as _web
        runner6 = _web.AppRunner(_app(handler))
        await runner6.setup()
        site = _web.TCPSite(runner6, "::1", port,
                            ssl_context=_server_context(cert[0], cert[1]))
        await site.start()
        db = await open_db(workdir / "f.db")
        try:
            scanner = _scanner(db, _ScriptedResolver({}),
                               ["app.example.test"])
            async with scanner:
                first = await scanner.check_ssl(
                    "app.example.test", port, addresses=["127.0.0.1"])
                second = await scanner.check_ssl(
                    "app.example.test", port, addresses=["::1"])
            return first, second
        finally:
            await db.close()
            await runner4.cleanup()
            await runner6.cleanup()

    first, second = run(scenario())
    expired1 = [f for f in first if "Expired" in f.get("detail", "")]
    expired2 = [f for f in second if "Expired" in f.get("detail", "")]
    assert expired1 and expired1[0]["target_ip"] == "127.0.0.1"
    assert expired2 and expired2[0]["target_ip"] == "::1"


def test_find02_unknown_peer_stays_unknown_everywhere(workdir):
    async def scenario():
        db = await open_db(workdir / "f.db")
        try:
            scan_id = await db.create_scan("app.example.test")
            host_id = await db.add_host_with_ports(
                scan_id, "10.9.9.9", True, "h", [])
            await db.add_vulnerabilities_batch(host_id, [{
                "title": "Missing Header on Port 80/HTTP",
                "severity": "Low", "description": "d", "remediation": "r",
                "port": 80, "protocol": "http",
                "target_host": "app.example.test", "target_ip": None,
                "target_url": "http://app.example.test:80",
                "original_url": "http://app.example.test:80",
                "final_url": "http://app.example.test:80",
            }])
            gen = HTMLReportGenerator(db, reports_dir=str(workdir / "r"))
            result = await gen.generate_reports(
                scan_id, ["html", "json", "sarif"], tool_version="test")
            paths = result["paths"]
            return (open(paths["html"], encoding="utf-8").read(),
                    json.loads(open(paths["json"], encoding="utf-8").read()),
                    json.loads(open(paths["sarif"], encoding="utf-8").read()))
        finally:
            await db.close()

    html, report, sarif = run(scenario())
    finding = [f for f in report["findings"]
               if "Missing Header" in f["title"]][0]
    assert finding["ip"] is None and finding["target_ip"] is None
    assert finding["target_host"] == "app.example.test"
    result = [r for r in sarif["runs"][0]["results"]
              if "Missing Header" in r["message"]["text"]][0]
    assert result["properties"]["ip"] is None
    assert result["properties"]["targetIp"] is None
    assert "unknown" in html.lower()
    assert "10.9.9.9:80" not in html


def test_find02_single_address_and_legacy_unchanged(workdir):
    async def scenario():
        runner, port = await _plain_server()
        db = await open_db(workdir / "f.db")
        try:
            scanner = _scanner(
                db, _ScriptedResolver(
                    {"app.example.test": [["127.0.0.1"]]}),
                ["app.example.test"])
            async with scanner:
                findings, _ = await scanner.check_headers(
                    "app.example.test", port, False)
            return findings
        finally:
            await db.close()
            await runner.cleanup()
    findings = run(scenario())
    assert findings
    assert all(f["target_ip"] == "127.0.0.1" for f in findings)

    # Legacy v7 rows: no guessed backfill, host identity in reports.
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

    async def legacy():
        db = DatabaseManager(str(db_path))
        await db.connect()
        try:
            await db.initialize_tables()
            cursor = await db.connection.execute(
                "SELECT version FROM schema_version")
            version = (await cursor.fetchone())[0]
            cursor = await db.connection.execute(
                "SELECT target_ip, target_host FROM vulnerabilities")
            row = await cursor.fetchone()
            gen = HTMLReportGenerator(db, reports_dir=str(workdir / "r2"))
            result = await gen.generate_reports(
                1, ["json"], tool_version="test")
            report = json.loads(open(
                result["paths"]["json"], encoding="utf-8").read())
            return version, row, report
        finally:
            await db.close()

    version, row, report = run(legacy())
    assert version == SCHEMA_VERSION == 8
    assert row == (None, None)
    legacy_finding = [f for f in report["findings"]
                      if f["title"] == "Legacy Finding"][0]
    assert legacy_finding["ip"] == "10.0.0.1"
    assert "target_ip" not in legacy_finding
