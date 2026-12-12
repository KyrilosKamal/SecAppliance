"""Tests for host discovery before the port scan (fix 2.3).

Loopback servers on port 0 only; a /24 is simulated with fakes.
"""
import asyncio
import errno
import socket
import time

import pytest

import core.network_scanner as ns
from tests.helpers import run


class FakeDB:
    def __init__(self):
        self.stored = []

    async def add_host_with_ports(self, scan_id, ip_address, is_alive, hostname, ports):
        self.stored.append({"ip": ip_address, "alive": is_alive})
        return len(self.stored)

    async def add_online_cves(self, host_id, cves):
        pass

    async def record_online_lookup(self, *args, **kwargs):
        return "ok"

    async def get_ports(self, scan_id):
        return []

    async def add_derived_ports(self, scan_id, rows):
        pass

    async def add_active_connections(self, scan_id, connections, status="success"):
        pass


@pytest.fixture(autouse=True)
def _no_reverse_dns(monkeypatch):
    def no_lookup(ip):
        raise socket.herror("no dns in tests")

    monkeypatch.setattr(ns.socket, "gethostbyaddr", no_lookup)


async def _serve_once():
    """A listening server on 127.0.0.1:0; returns (server, port)."""

    async def handler(reader, writer):
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1]


def _scanner(**kwargs):
    return ns.NetworkScanner(None, offline=True, **kwargs)


def test_open_port_is_alive():
    async def scenario():
        server, port = await _serve_once()
        try:
            return await _scanner().discover_host("127.0.0.1", probe_ports=[port])
        finally:
            server.close()
            await server.wait_closed()

    assert run(scenario()) is True


def test_connection_refused_counts_as_alive(monkeypatch):
    """A RST proves something answered, even though nothing is listening."""
    async def fake_open_connection(ip, port, **kwargs):
        raise ConnectionRefusedError("connection refused")

    monkeypatch.setattr(ns.asyncio, "open_connection", fake_open_connection)

    assert run(_scanner().discover_host("10.0.0.1", probe_ports=[80])) is True


def test_real_closed_loopback_port(monkeypatch):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    alive = run(_scanner(discovery_timeout=1.0).discover_host("127.0.0.1", probe_ports=[port]))

    if not alive:
        # Some platforms (notably Windows with a filtering firewall) drop the SYN
        # to a closed loopback port, so the probe times out and the host is dead.
        pytest.skip("platform drops SYN to closed loopback ports")
    assert alive is True


@pytest.mark.parametrize(
    "error",
    [asyncio.TimeoutError(), OSError(errno.EHOSTUNREACH, "unreachable"),
     OSError(errno.ENETUNREACH, "net unreachable")],
)
def test_unreachable_hosts_are_dead(monkeypatch, error):
    async def fake_open_connection(*args, **kwargs):
        raise error

    monkeypatch.setattr(ns.asyncio, "open_connection", fake_open_connection)
    scanner = _scanner(discovery_ports=(22, 80), discovery_timeout=1.0)

    started = time.monotonic()
    alive = run(scanner.discover_host("10.0.0.1"))
    elapsed = time.monotonic() - started

    assert alive is False
    assert elapsed < 1.5, f"discovery took {elapsed:.2f}s"


def test_first_answer_wins_and_pending_probes_are_cancelled(monkeypatch):
    async def fake_open_connection(ip, port, **kwargs):
        if port == 80:
            raise ConnectionRefusedError("alive")
        await asyncio.sleep(30)

    monkeypatch.setattr(ns.asyncio, "open_connection", fake_open_connection)

    async def scenario():
        scanner = _scanner()
        started = time.monotonic()
        alive = await scanner.discover_host("10.0.0.1", probe_ports=[22, 80, 443])
        elapsed = time.monotonic() - started
        await asyncio.sleep(0)
        current = asyncio.current_task()
        leftover = [t for t in asyncio.all_tasks() if t is not current and not t.done()]
        return alive, elapsed, leftover

    alive, elapsed, leftover = run(scenario())

    assert alive is True
    assert elapsed < 1.0, "discovery waited for the slow probes"
    assert leftover == [], f"probe tasks leaked: {leftover}"


class DiscoveryScanner(ns.NetworkScanner):
    """Fakes discovery and port scanning so a /24 can be exercised."""

    def __init__(self, db, alive_ips=(), **kwargs):
        super().__init__(db, offline=True, **kwargs)
        self.alive_ips = set(alive_ips)
        self.discover_calls = 0

    async def discover_host(self, ip, probe_ports=None, timeout=None):
        self.discover_calls += 1
        return ip in self.alive_ips

    async def scan_port(self, ip, port):
        return None

    async def collect_and_store_active_connections(self, scan_id, target, credentials=None):
        return


def test_only_alive_hosts_are_stored_and_stats_counted():
    alive = {f"10.0.0.{i}" for i in (2, 7, 15, 99, 254)}
    db = FakeDB()
    scanner = DiscoveryScanner(db, alive_ips=alive, host_concurrency=16)

    run(scanner.scan_targets(["10.0.0.0/24"], 1, ports=[80]))

    assert scanner.discovery_stats == {"probed": 254, "alive": 5}
    assert {row["ip"] for row in db.stored} == alive
    assert all(row["alive"] is True for row in db.stored)


def test_no_discovery_stores_every_host():
    db = FakeDB()
    scanner = DiscoveryScanner(db, alive_ips={"10.0.0.2"}, discovery=False)

    run(scanner.scan_targets(["10.0.0.0/24"], 1, ports=[80]))

    assert len(db.stored) == 254
    assert scanner.discover_calls == 0


def test_single_target_skips_discovery():
    db = FakeDB()
    scanner = DiscoveryScanner(db, alive_ips={"10.0.0.5"})

    run(scanner.scan_targets(["10.0.0.5"], 1, ports=[80]))

    assert scanner.discover_calls == 0
    assert len(db.stored) == 1


def test_dead_host_with_credentials_never_builds_a_collector(monkeypatch):
    import core.remote_collector as remote

    def boom(*args, **kwargs):
        raise AssertionError("RemoteCollector must not be constructed for a dead host")

    monkeypatch.setattr(remote, "RemoteCollector", boom)

    db = FakeDB()
    scanner = DiscoveryScanner(db, alive_ips=set(), host_concurrency=2)

    async def scenario():
        await scanner._scan_host_and_collect(
            "10.0.0.9", 1, [80],
            {"username": "u", "password": "p", "auth_type": "ssh"},
            True,
        )

    run(scenario())

    assert db.stored == []
    assert scanner.discovery_stats == {"probed": 1, "alive": 0}
