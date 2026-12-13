"""Audit-7 FIND-06/FIND-07: every TLS backend + cancellation cleanup."""
import asyncio
import ssl

import pytest
from aiohttp import web

import core.network_scanner as ns
import core.web_scanner as ws
from tests.helpers import run
from tests.test_audit_phase_i import _write_cert


async def _tls_server(workdir, name, ip, port, *, days_after=30):
    cert_path, key_path = _write_cert(
        workdir, name, sans=("app.example.test",), days_after=days_after)

    async def handler(request):
        return web.Response(text="ok")

    app = web.Application()
    app.router.add_get("/{tail:.*}", handler)
    runner = web.AppRunner(app)
    await runner.setup()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert_path), str(key_path))
    site = web.TCPSite(runner, ip, port, ssl_context=context)
    await site.start()
    return runner, site._server.sockets[0].getsockname()[1]


def test_find06_every_validated_backend_assessed(workdir):
    async def scenario():
        good_runner, port = await _tls_server(
            workdir, "good", "127.0.0.1", 0)
        try:
            bad_runner, _ = await _tls_server(
                workdir, "bad", "127.0.0.2", port, days_after=-1)
        except OSError:
            # macOS does not bind 127.0.0.2 by default (no loopback alias);
            # the two-backend behaviour is covered on Linux/Windows CI.
            await good_runner.cleanup()
            pytest.skip("127.0.0.2 not bindable on this platform")
        try:
            scanner = ws.WebScanner(None, offline=True)
            findings = await scanner.check_ssl(
                "app.example.test", port,
                addresses=["127.0.0.1", "127.0.0.2"])
            return findings, scanner
        finally:
            await good_runner.cleanup()
            await bad_runner.cleanup()

    findings, _scanner = run(scenario())
    expired = [f for f in findings
               if "expired" in (f.get("detail") or "").lower()]
    assert expired, findings
    assert all(f.get("target_ip") == "127.0.0.2" for f in expired), expired
    assert all(f.get("target_host") == "app.example.test"
               for f in expired)


def test_find06_unassessed_backend_is_limitation(workdir):
    async def scenario():
        runner, port = await _tls_server(workdir, "only", "127.0.0.1", 0)
        try:
            scanner = ws.WebScanner(None, offline=True)
            await scanner.check_ssl(
                "app.example.test", port,
                addresses=["127.0.0.1", "127.0.0.3"])
            return scanner
        finally:
            await runner.cleanup()

    scanner = run(scenario())
    assert any("127.0.0.3" in note and "not tested" in note
               for note in scanner.limitations), scanner.limitations


def test_find07_banner_read_cancellation_closes_writer(monkeypatch):
    closed = []

    class _Reader:
        async def read(self, _n):
            await asyncio.sleep(60)

    class _Writer:
        def close(self):
            closed.append(True)

        async def wait_closed(self):
            return None

    async def fake_open_connection(ip, port):
        return _Reader(), _Writer()

    monkeypatch.setattr(ns.asyncio, "open_connection",
                        fake_open_connection)

    async def scenario():
        scanner = ns.NetworkScanner.__new__(ns.NetworkScanner)
        scanner.rate_limiter = None
        scanner.semaphore = asyncio.Semaphore(1)
        scanner.timeout = 5.0
        task = asyncio.create_task(scanner.scan_port("127.0.0.1", 22))
        await asyncio.sleep(0.1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    run(scenario())
    assert closed == [True]


def test_integration_audit7_phase3_cli(monkeypatch, workdir):
    import json as _json

    from typer.testing import CliRunner

    from main import app
    from tests.test_integration_phase_a import _ThreadedServer, _read_request

    runner = CliRunner()
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(workdir / "data"))

    def handler(conn, hits):
        request = _read_request(conn)
        hits.append(request)
        if request.startswith(b"GET "):
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nServer: nginx\r\n"
                b"Content-Length: 0\r\nConnection: close\r\n\r\n")

    with _ThreadedServer(handler) as server:
        out_dir = workdir / "reports"
        result = runner.invoke(app, [
            "-t", "127.0.0.1", "-p", str(server.port),
            "-w", str(server.port), "--offline",
            "--operator", "smoke", "--format", "all",
            "--fail-on", "low", "-o", str(out_dir)])
    assert result.exit_code == 2, result.output
    assert len(list(out_dir.glob("*.html"))) == 1
    reports = list(out_dir.glob("*.json"))
    assert len(reports) == 1 and len(list(out_dir.glob("*.sarif"))) == 1
    assert _json.loads(reports[0].read_text())["summary"][
        "total_findings"] >= 1
