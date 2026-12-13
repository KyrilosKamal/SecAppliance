"""Audit-7 FIND-04: operator hostname identity preserved in web scan."""
import ssl

from aiohttp import web

import core.web_scanner as ws
from tests.helpers import open_db, run
from tests.test_audit_phase_i import _write_cert


async def _serve(app):
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    return runner, site._server.sockets[0].getsockname()[1]


def test_find04_http_vhost_host_header_and_attribution(workdir):
    async def scenario():
        seen_hosts = []

        async def handler(request):
            seen_hosts.append(request.headers.get("Host"))
            # Vhost-only behaviour: only the named vhost lacks HSTS etc.
            return web.Response(text="ok", headers={"Server": "Vhost/1.0"})

        app = web.Application()
        app.router.add_get("/{tail:.*}", handler)
        runner, port = await _serve(app)
        db = await open_db(workdir / "s.db")
        try:
            scan_id = await db.create_scan("app.example.test")
            await db.add_host_with_ports(
                scan_id, "127.0.0.1", True, "reverse.example.test",
                [{"port_number": port, "protocol": "tcp",
                  "service_name": "http", "banner": "",
                  "service_info": None}])
            scanner = ws.WebScanner(
                db, offline=True,
                authorized_targets=["app.example.test", "127.0.0.1"],
                authorized_hostname_addresses={
                    "app.example.test": ["127.0.0.1"]})
            async with scanner:
                await scanner.scan_targets(
                    ["app.example.test"], ports=[port], scan_id=scan_id,
                    scanned_ports={port})
            cursor = await db.connection.execute(
                "SELECT v.target_host, v.target_ip, v.target_url "
                "FROM vulnerabilities v JOIN hosts h ON h.id=v.host_id "
                "WHERE h.scan_id=?", (scan_id,))
            rows = await cursor.fetchall()
            return seen_hosts, rows, port
        finally:
            await db.close()
            await runner.cleanup()

    seen_hosts, rows, port = run(scenario())
    assert seen_hosts and all(
        h == f"app.example.test:{port}" for h in seen_hosts), seen_hosts
    assert rows, "vhost findings expected"
    assert all(r[0] == "app.example.test" for r in rows), rows
    assert all(r[1] == "127.0.0.1" for r in rows), rows
    assert all("app.example.test" in r[2] for r in rows), rows


def test_find04_reverse_dns_never_substituted(workdir):
    async def scenario():
        seen_hosts = []

        async def handler(request):
            seen_hosts.append(request.headers.get("Host"))
            return web.Response(text="ok")

        app = web.Application()
        app.router.add_get("/{tail:.*}", handler)
        runner, port = await _serve(app)
        db = await open_db(workdir / "s.db")
        try:
            scan_id = await db.create_scan("127.0.0.1")
            await db.add_host_with_ports(
                scan_id, "127.0.0.1", True, "evil.example.test",
                [{"port_number": port, "protocol": "tcp",
                  "service_name": "http", "banner": "",
                  "service_info": None}])
            scanner = ws.WebScanner(
                db, offline=True, authorized_targets=["127.0.0.1"])
            async with scanner:
                await scanner.scan_targets(
                    ["127.0.0.1"], ports=[port], scan_id=scan_id,
                    scanned_ports={port})
            return seen_hosts, port
        finally:
            await db.close()
            await runner.cleanup()

    seen_hosts, port = run(scenario())
    assert seen_hosts and all(
        h == f"127.0.0.1:{port}" for h in seen_hosts), seen_hosts


def test_find04_tls_sni_and_cert_hostname_use_operator_name(workdir):
    cert_path, key_path = _write_cert(
        workdir, "vhost", sans=("app.example.test",))
    sni_seen = []

    def sni_callback(_sslobj, server_name, _ctx):
        sni_seen.append(server_name)

    async def scenario():
        async def handler(request):
            return web.Response(text="ok", headers={
                "Strict-Transport-Security": "max-age=31536000"})

        app = web.Application()
        app.router.add_get("/{tail:.*}", handler)
        runner = web.AppRunner(app)
        await runner.setup()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(cert_path), str(key_path))
        context.sni_callback = sni_callback
        site = web.TCPSite(runner, "127.0.0.1", 0, ssl_context=context)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        db = await open_db(workdir / "s.db")
        try:
            scan_id = await db.create_scan("app.example.test")
            await db.add_host_with_ports(
                scan_id, "127.0.0.1", True, "reverse.example.test",
                [{"port_number": port, "protocol": "tcp",
                  "service_name": "https", "banner": "",
                  "service_info": None}])
            scanner = ws.WebScanner(
                db, offline=True,
                authorized_targets=["app.example.test", "127.0.0.1"],
                authorized_hostname_addresses={
                    "app.example.test": ["127.0.0.1"]})
            async with scanner:
                await scanner.scan_targets(
                    ["app.example.test"], ports=[port], scan_id=scan_id,
                    scanned_ports={port})
            cursor = await db.connection.execute(
                "SELECT v.title, v.target_host, v.target_ip "
                "FROM vulnerabilities v JOIN hosts h ON h.id=v.host_id "
                "WHERE h.scan_id=?", (scan_id,))
            rows = await cursor.fetchall()
            return rows
        finally:
            await db.close()
            await runner.cleanup()

    rows = run(scenario())
    assert "app.example.test" in sni_seen, sni_seen
    assert not any("mismatch" in r[0].lower() for r in rows), rows
    assert all(r[1] == "app.example.test" for r in rows), rows


def test_integration_audit7_find04_cli_localhost(monkeypatch, workdir):
    import json as _json

    from typer.testing import CliRunner

    from main import app
    from tests.test_integration_phase_a import _ThreadedServer, _read_request

    runner = CliRunner()
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(workdir / "data"))
    requests = []

    def handler(conn, hits):
        request = _read_request(conn)
        hits.append(request)
        requests.append(request)
        if request.startswith(b"GET "):
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nServer: nginx\r\n"
                b"Content-Length: 0\r\nConnection: close\r\n\r\n")

    with _ThreadedServer(handler) as server:
        out_dir = workdir / "reports"
        result = runner.invoke(app, [
            "-t", "localhost", "-p", str(server.port),
            "-w", str(server.port), "--offline",
            "--operator", "smoke", "--format", "all",
            "--fail-on", "low", "-o", str(out_dir)])
    assert result.exit_code == 2, result.output
    assert any(b"Host: localhost" in r for r in requests), requests
    reports = list(out_dir.glob("*.json"))
    assert len(reports) == 1
    report = _json.loads(reports[0].read_text(encoding="utf-8"))
    findings = report.get("findings") or []
    assert findings and all(
        f.get("target_host") == "localhost" for f in findings), findings
