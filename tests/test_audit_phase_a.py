"""Regression tests for audit Phase A (scope enforcement).

SEC-03 IPv6 range size, SEC-04 host counting, SEC-01 redirect scope,
SEC-02 hostname resolution/pinning/exclusions, NET-02 web-only single target.
No live network: loopback servers on port 0 and injected resolvers only.
"""
import asyncio
import ipaddress
import time

import pytest
from aiohttp import web

import core.network_scanner as ns
import core.web_scanner as ws
from tests.helpers import open_db, run
from utils.scope import count_hosts, parse_excludes


# --------------------------------------------------------------------------
# SEC-03: range-size validation is host-count based, both families
# --------------------------------------------------------------------------
def _scanner(**kwargs):
    return ns.NetworkScanner(None, offline=True, **kwargs)


@pytest.mark.parametrize("target", ["10.0.0.0/16", "2001:db8::/120", "2001:db8::/112",
                                    "10.0.0.1", "2001:db8::1", "example.com"])
def test_sec03_reasonable_ranges_allowed(target):
    _scanner()._validate_target_sizes([target])  # must not raise


@pytest.mark.parametrize("target", ["10.0.0.0/8", "10.0.0.0/15",
                                    "2001:db8::/64", "2001:db8::/48",
                                    "2001:db8::/32", "2001:db8::/111"])
def test_sec03_oversized_ranges_rejected(target):
    with pytest.raises(ValueError) as excinfo:
        _scanner()._validate_target_sizes([target])
    assert "--force" in str(excinfo.value)


def test_sec03_force_overrides():
    _scanner(force=True)._validate_target_sizes(["2001:db8::/64", "10.0.0.0/8"])


def test_sec03_error_shows_estimated_count():
    with pytest.raises(ValueError) as excinfo:
        _scanner()._validate_target_sizes(["2001:db8::/64"])
    assert "18446744073709551616" in str(excinfo.value).replace(",", "")


# --------------------------------------------------------------------------
# SEC-04: count_hosts uses range arithmetic, never enumerates
# --------------------------------------------------------------------------
def test_sec04_fully_excluded_large_ranges_count_fast():
    for target, exclude in [("10.0.0.0/8", ["10.0.0.0/8"]),
                            ("2001:db8::/64", ["2001:db8::/64"]),
                            ("2001:db8::/64", ["2001:db8::/32"])]:
        started = time.monotonic()
        assert count_hosts(target, parse_excludes(exclude), 100) == 0
        assert time.monotonic() - started < 1.0


def test_sec04_partial_exclusion_large_range_capped_fast():
    started = time.monotonic()
    counted = count_hosts("2001:db8::/64", parse_excludes(["2001:db8::/65"]), 100)
    assert counted == 101  # capped at limit + 1
    assert time.monotonic() - started < 1.0


@pytest.mark.parametrize("target,excludes", [
    ("10.0.0.0/28", ["10.0.0.0/29"]),
    ("10.0.0.0/28", ["10.0.0.4/30", "10.0.0.6/31", "10.0.0.20/32"]),
    ("10.0.0.0/30", []),
    ("10.0.0.0/31", ["10.0.0.0/32"]),
    ("10.0.0.5/32", ["10.0.0.5/32"]),
    ("2001:db8::/126", ["2001:db8::2/127"]),
    ("2001:db8::/127", []),
    ("2001:db8::1/128", []),
    ("10.0.0.0/24", ["2001:db8::/64"]),  # other family: no effect
])
def test_sec04_count_matches_brute_force(target, excludes):
    networks = parse_excludes(excludes)
    network = ipaddress.ip_network(target, strict=False)
    expected = sum(
        1 for host in network.hosts()
        if not any(host in net for net in networks if net.version == host.version)
    )
    assert count_hosts(target, networks, 0) == expected
    assert count_hosts(target, networks, 3) == min(expected, 4)


# --------------------------------------------------------------------------
# SEC-02: hostname targets are resolved once, filtered, and pinned
# --------------------------------------------------------------------------
class RecordingDB:
    def __init__(self):
        self.rows = []

    async def add_host_with_ports(self, scan_id, ip_address, is_alive, hostname, ports):
        self.rows.append({"ip": ip_address, "hostname": hostname, "alive": is_alive})
        return len(self.rows)

    async def add_online_cves(self, host_id, cves):
        pass

    async def record_online_lookup(self, *args, **kwargs):
        return "ok"

    async def record_hosts_probed(self, scan_id, count):
        pass

    async def get_ports(self, scan_id):
        return []

    async def add_derived_ports(self, scan_id, rows):
        pass

    async def add_active_connections(self, scan_id, connections, status, host_id=None):
        pass

    async def get_open_port_numbers(self, scan_id):
        return {}


def _pinned_scanner(db, answers, **kwargs):
    """Scanner whose resolver replays `answers` (list per call)."""
    calls = []

    async def resolver(hostname):
        calls.append(hostname)
        return list(answers[min(len(calls) - 1, len(answers) - 1)])

    scanner = ns.NetworkScanner(db, offline=True, resolver=resolver, **kwargs)
    scanner._resolver_calls = calls
    # No port actually scanned: record hosts without touching the network.
    async def fake_scan_ports(ip, ports):
        return []
    scanner._scan_ports = fake_scan_ports
    return scanner


def test_sec02_excluded_resolved_address_never_scanned():
    db = RecordingDB()
    scanner = _pinned_scanner(
        db, [["10.10.10.20", "10.10.10.50"]],
        exclude=parse_excludes(["10.10.10.50"]), discovery=False,
    )
    run(scanner.scan_targets(["app.example.com"], 1, ports=[80]))

    assert [row["ip"] for row in db.rows] == ["10.10.10.20"]
    assert db.rows[0]["hostname"] == "app.example.com"
    assert any("10.10.10.50" in note for note in scanner.limitations)


def test_sec02_all_resolved_addresses_excluded_is_rejected():
    db = RecordingDB()
    scanner = _pinned_scanner(
        db, [["10.10.10.50"]],
        exclude=parse_excludes(["10.10.10.0/24"]), discovery=False,
    )
    with pytest.raises(ValueError, match="excluded"):
        run(scanner.scan_targets(["app.example.com"], 1, ports=[80]))
    assert db.rows == []


def test_sec02_dns_change_mid_scan_has_no_effect():
    db = RecordingDB()
    # Second resolution would return a different (excluded) address; the
    # scanner must resolve exactly once and pin the first answer.
    scanner = _pinned_scanner(
        db, [["10.10.10.20"], ["10.10.10.50"]],
        exclude=parse_excludes(["10.10.10.50"]), discovery=False,
    )
    run(scanner.scan_targets(["app.example.com"], 1, ports=[80, 443]))

    assert scanner._resolver_calls == ["app.example.com"]
    assert [row["ip"] for row in db.rows] == ["10.10.10.20"]


def test_sec02_unresolvable_hostname_is_a_limitation_not_a_crash():
    db = RecordingDB()

    async def resolver(hostname):
        raise OSError("no such host")

    scanner = ns.NetworkScanner(db, offline=True, resolver=resolver, discovery=False)
    run(scanner.scan_targets(["missing.example.com"], 1, ports=[80]))

    assert db.rows == []
    assert any("missing.example.com" in note for note in scanner.limitations)


# --------------------------------------------------------------------------
# SEC-01: redirects are scope-checked hop by hop
# --------------------------------------------------------------------------
async def _serve(app):
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    return runner, port


def _redirect_app(location, hits):
    async def handler(request):
        hits.append(request.path)
        if request.path == "/landing":
            return web.Response(text="ok", headers={"Server": "LandingServer/1.0"})
        raise web.HTTPFound(location)
    app = web.Application()
    app.router.add_get("/{tail:.*}", handler)
    return app


async def _check_headers(port, **scanner_kwargs):
    scanner = ws.WebScanner(None, offline=True, **scanner_kwargs)
    async with scanner:
        findings, server = await scanner.check_headers("127.0.0.1", port, False)
    return scanner, findings, server


def test_sec01_same_host_redirect_followed_and_attributed():
    async def scenario():
        hits = []
        runner, port = await _serve(_redirect_app("/landing", hits))
        try:
            return await _check_headers(port)
        finally:
            await runner.cleanup()

    scanner, findings, server = run(scenario())
    assert server == "LandingServer/1.0"
    assert findings and all("/landing" in f["url"] for f in findings)


def test_sec01_redirect_to_other_port_rejected_and_never_hit():
    async def scenario():
        target_hits, source_hits = [], []
        target_runner, target_port = await _serve(_redirect_app("/landing", target_hits))
        source_runner, source_port = await _serve(
            _redirect_app(f"http://127.0.0.1:{target_port}/landing", source_hits))
        try:
            scanner, findings, server = await _check_headers(source_port)
            return scanner, target_hits
        finally:
            await source_runner.cleanup()
            await target_runner.cleanup()

    scanner, target_hits = run(scenario())
    assert target_hits == [], "redirect destination must never be contacted"
    assert any("redirect" in note.lower() for note in scanner.limitations)


def test_sec01_redirect_to_excluded_ip_rejected():
    async def scenario():
        hits = []
        runner, port = await _serve(_redirect_app("http://10.99.99.99/landing", hits))
        try:
            return await _check_headers(
                port, exclude=parse_excludes(["10.99.99.0/24"]),
                authorized_targets=["10.99.99.0/24"])
        finally:
            await runner.cleanup()

    scanner, _findings, _server = run(scenario())
    assert any("redirect" in note.lower() for note in scanner.limitations)


def test_sec01_redirect_loop_terminates():
    async def scenario():
        hits = []
        runner, port = await _serve(_redirect_app("/", hits))
        try:
            scanner, _f, _s = await asyncio.wait_for(_check_headers(port), timeout=10)
            return scanner, hits
        finally:
            await runner.cleanup()

    scanner, hits = run(scenario())
    assert len(hits) <= 6
    assert any("redirect" in note.lower() for note in scanner.limitations)


# --------------------------------------------------------------------------
# NET-02: single-target web-only service still gets a web assessment
# --------------------------------------------------------------------------
def test_net02_not_alive_host_with_uncovered_web_port_is_web_scanned(workdir):
    async def scenario():
        hits = []

        async def handler(request):
            hits.append(request.path)
            return web.Response(text="ok", headers={"Server": "WebOnly/1.0"})

        app = web.Application()
        app.router.add_get("/{tail:.*}", handler)
        runner, port = await _serve(app)
        db = await open_db(workdir / "net02.db")
        try:
            scan_id = await db.create_scan("127.0.0.1", cve_mode="offline")
            # Port scan covered only 22 (closed): host stored not-alive, no
            # open ports. The web port was never covered by the port scan.
            await db.add_host_with_ports(scan_id, "127.0.0.1", False, "127.0.0.1", [])
            async with ws.WebScanner(db, offline=True) as scanner:
                await scanner.scan_targets(
                    ["127.0.0.1"], ports=[port], scan_id=scan_id,
                    scanned_ports={22})
            cursor = await db.connection.execute(
                "SELECT COUNT(*) FROM vulnerabilities")
            return hits, (await cursor.fetchone())[0]
        finally:
            await db.close()
            await runner.cleanup()

    hits, findings = run(scenario())
    assert hits, "web port must be requested despite is_alive=False"
    assert findings > 0


def test_net02_no_open_ports_host_handled_gracefully(workdir):
    async def scenario():
        db = await open_db(workdir / "net02b.db")
        try:
            scan_id = await db.create_scan("127.0.0.1", cve_mode="offline")
            await db.add_host_with_ports(scan_id, "127.0.0.1", False, "127.0.0.1", [])
            async with ws.WebScanner(db, offline=True, timeout=2) as scanner:
                # Port 1 on loopback: connection refused, no findings, no crash.
                await scanner.scan_targets(
                    ["127.0.0.1"], ports=[1], scan_id=scan_id, scanned_ports={22})
            cursor = await db.connection.execute(
                "SELECT COUNT(*) FROM vulnerabilities")
            return (await cursor.fetchone())[0]
        finally:
            await db.close()

    assert run(scenario()) == 0
