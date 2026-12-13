"""Audit-7 FIND-03/FIND-05: redirect rebinding + mapped-address exclusions."""
import pytest
from aiohttp import web

import core.web_scanner as ws
from tests.helpers import run
from utils.scope import (count_hosts, filter_excluded_addresses,
                         is_excluded, is_internal_target, parse_excludes)


# FIND-05 -----------------------------------------------------------------
@pytest.mark.parametrize("address,excluded", [
    ("::ffff:10.20.30.40", "10.0.0.0/8"),
    ("::ffff:0a14:1e28", "10.0.0.0/8"),
    ("10.20.30.40", "::ffff:10.0.0.0/104"),
    ("::ffff:10.20.30.40", "::ffff:10.20.30.40"),
    ("2002:0a14:1e28::1", "10.0.0.0/8"),  # 6to4 embedding 10.20.30.40
])
def test_find05_mapped_addresses_cannot_bypass_exclusion(address, excluded):
    assert is_excluded(address, parse_excludes([excluded]))


def test_find05_mapped_not_excluded_when_v4_not_excluded():
    assert not is_excluded("::ffff:192.0.2.1", parse_excludes(["10.0.0.0/8"]))
    assert not is_excluded("2001:db8::1", parse_excludes(["10.0.0.0/8"]))


def test_find05_mixed_a_aaaa_filter():
    allowed, excluded = filter_excluded_addresses(
        ["192.0.2.1", "::ffff:10.1.2.3", "2001:db8::1"],
        parse_excludes(["10.0.0.0/8"]))
    assert allowed == ["192.0.2.1", "2001:db8::1"]
    assert excluded == ["::ffff:10.1.2.3"]


def test_find05_mapped_internal_and_count():
    assert is_internal_target("::ffff:10.20.30.40")
    assert is_internal_target("::ffff:127.0.0.1")
    assert count_hosts("::ffff:10.0.0.1",
                       parse_excludes(["10.0.0.0/8"])) == 0


# FIND-03 -----------------------------------------------------------------
async def _serve(app):
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    return runner, site._server.sockets[0].getsockname()[1]


class _Resolver:
    def __init__(self, answers):
        self.answers = {k: list(v) for k, v in answers.items()}
        self.calls = []

    async def __call__(self, hostname):
        self.calls.append(hostname)
        seq = self.answers[hostname]
        return list(seq.pop(0) if len(seq) > 1 else seq[0])


def _app(location, hits):
    async def handler(request):
        hits.append(request.path)
        if request.path == "/landing":
            return web.Response(text="ok",
                                headers={"Server": "Landing/1.0"})
        raise web.HTTPFound(
            location(request) if callable(location) else location)
    app = web.Application()
    app.router.add_get("/{tail:.*}", handler)
    return app


async def _check(location, resolver, **kwargs):
    hits = []
    runner, port = await _serve(_app(location, hits))
    scanner = ws.WebScanner(None, offline=True, resolver=resolver, **kwargs)
    try:
        async with scanner:
            _f, server = await scanner.check_headers(
                "app.example.test", port, False)
    finally:
        await runner.cleanup()
    return scanner, server, hits


def test_find03_authorized_hostname_dns_change_outside_approved_rejected():
    # other.example.test was approved at 127.0.0.1 (pinned set passed in,
    # as main does from network-scan resolution); at redirect time DNS
    # answers a different, non-excluded address. Hostname equality alone
    # must not authorize it.
    resolver = _Resolver({
        "app.example.test": [["127.0.0.1"]],
        "other.example.test": [["127.0.0.2"]],
    })

    async def scenario():
        return await _check(
            lambda r: f"http://other.example.test:{r.url.port}/landing",
            resolver,
            authorized_targets=["app.example.test", "other.example.test",
                                "127.0.0.1"],
            authorized_hostname_addresses={
                "app.example.test": ["127.0.0.1"],
                "other.example.test": ["127.0.0.1"]},
        )
    scanner, server, hits = run(scenario())
    assert hits == ["/"]
    assert server != "Landing/1.0"
    assert any("outside the authorized scope" in n
               for n in scanner.limitations)


def test_find03_same_host_dns_change_outside_approved_rejected():
    resolver = _Resolver({
        "app.example.test": [["127.0.0.1"], ["127.0.0.2"]],
    })

    async def scenario():
        return await _check(
            "/landing", resolver,
            authorized_targets=["app.example.test", "127.0.0.1"],
            authorized_hostname_addresses={
                "app.example.test": ["127.0.0.1"]},
        )
    scanner, server, hits = run(scenario())
    assert hits == ["/"]
    assert server != "Landing/1.0"
    assert any("outside the authorized scope" in n
               for n in scanner.limitations)


def test_find03_redirect_within_approved_set_still_followed():
    resolver = _Resolver({
        "app.example.test": [["127.0.0.1"]],
        "other.example.test": [["127.0.0.1"]],
    })

    async def scenario():
        return await _check(
            lambda r: f"http://other.example.test:{r.url.port}/landing",
            resolver,
            authorized_targets=["app.example.test", "other.example.test",
                                "127.0.0.1"],
            authorized_hostname_addresses={
                "app.example.test": ["127.0.0.1"],
                "other.example.test": ["127.0.0.1"]},
        )
    _scanner, server, hits = run(scenario())
    assert hits == ["/", "/landing"]
    assert server == "Landing/1.0"


def test_find03_mapped_redirect_address_checked_against_approved():
    # ::ffff:127.0.0.1 is the approved 127.0.0.1 in mapped form: allowed
    # by scope comparison (connection pinning uses the validated form).
    async def scenario():
        scanner = ws.WebScanner(
            None, offline=True,
            resolver=_Resolver({"other.example.test": [["::ffff:127.0.0.1"]]}),
            authorized_targets=["other.example.test", "127.0.0.1"],
            authorized_hostname_addresses={
                "other.example.test": ["127.0.0.1"]})
        scanner._authorized_ports = {8080}
        return await scanner._redirect_allowed(
            "http://app.example.test:8080/", "http://other.example.test:8080/",
            8080)
    allowed, _reason, addresses = run(scenario())
    assert allowed and addresses == ["::ffff:127.0.0.1"]


def test_find05_redirect_to_mapped_excluded_never_contacted():
    resolver = _Resolver({
        "app.example.test": [["127.0.0.1"]],
        "other.example.test": [["::ffff:10.9.9.9"]],
    })

    async def scenario():
        return await _check(
            lambda r: f"http://other.example.test:{r.url.port}/landing",
            resolver,
            exclude=parse_excludes(["10.0.0.0/8"]),
            authorized_targets=["app.example.test", "other.example.test"],
        )
    scanner, server, hits = run(scenario())
    assert hits == ["/"]
    assert server != "Landing/1.0"
    assert any("excluded" in n for n in scanner.limitations)


# Integration: real CLI pipeline -------------------------------------------
def test_integration_audit7_phase1_cli(monkeypatch, workdir):
    import json as _json

    from typer.testing import CliRunner

    from main import app
    from tests.test_integration_phase_a import _ThreadedServer, _read_request

    runner = CliRunner()
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(workdir / "data"))

    # Mapped-form exclusion of the loopback target refuses the scan.
    refused = runner.invoke(app, [
        "-t", "127.0.0.1", "--exclude", "::ffff:127.0.0.1",
        "-o", str(workdir / "refused")])
    assert refused.exit_code == 1, refused.output
    assert "target is excluded" in refused.output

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
    report = _json.loads(reports[0].read_text(encoding="utf-8"))
    assert report["summary"]["total_findings"] >= 1
