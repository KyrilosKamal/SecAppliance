"""Tests for bounded port scanning and host fan-out (fix 2.2).

NetworkScanner is subclassed so scan_port / _scan_host_and_collect are fakes:
no sockets are opened and nothing is scanned.
"""
import asyncio
import socket

import pytest

import core.network_scanner as ns
from tests.helpers import run


class FakeDB:
    """Records what scan_host would have stored."""

    def __init__(self):
        self.hosts = []

    async def add_host_with_ports(self, scan_id, ip_address, is_alive, hostname, ports):
        self.hosts.append({"ip": ip_address, "ports": ports})
        return len(self.hosts)

    async def add_online_cves(self, host_id, cves):
        pass

    async def record_online_lookup(self, *args, **kwargs):
        return "ok"


@pytest.fixture(autouse=True)
def _no_reverse_dns(monkeypatch):
    """scan_host resolves hostnames; make that fail instantly instead of hanging."""

    def no_lookup(ip):
        # socket.herror is what a failed reverse lookup raises in practice.
        raise socket.herror("no dns in tests")

    monkeypatch.setattr(ns.socket, "gethostbyaddr", no_lookup)


def _result(port):
    return (port, "tcp", "fake", {"service_name": "fake", "port": port, "protocol": "tcp", "banner": "x"})


class PortRecordingScanner(ns.NetworkScanner):
    """Counts concurrent scan_port calls and the peak task count."""

    def __init__(self, db=None, fail_ports=(), **kwargs):
        super().__init__(db, offline=True, **kwargs)
        self.calls = 0
        self.in_flight = 0
        self.max_in_flight = 0
        self.max_tasks = 0
        self.fail_ports = set(fail_ports)

    async def scan_port(self, ip, port):
        self.calls += 1
        self.in_flight += 1
        self.max_in_flight = max(self.max_in_flight, self.in_flight)
        # len(asyncio.all_tasks()) walks every task, so sample it sparsely: at
        # 65535 ports sampling each call is quadratic and dominates the run.
        if self.calls % 128 == 0:
            self.max_tasks = max(self.max_tasks, len(asyncio.all_tasks()))
        try:
            await asyncio.sleep(0)
            if port in self.fail_ports:
                raise RuntimeError(f"port {port} exploded")
            return _result(port)
        finally:
            self.in_flight -= 1


class HostRecordingScanner(ns.NetworkScanner):
    """Counts how many hosts are being scanned at the same time."""

    def __init__(self, **kwargs):
        super().__init__(None, offline=True, **kwargs)
        self.in_progress = 0
        self.max_in_progress = 0
        self.started = []

    async def _scan_host_and_collect(self, ip, scan_id, ports, credentials=None, *args, **kwargs):
        self.in_progress += 1
        self.max_in_progress = max(self.max_in_progress, self.in_progress)
        try:
            await asyncio.sleep(0)
            self.started.append(ip)
        finally:
            self.in_progress -= 1


def test_port_fanout_is_bounded_for_a_full_range(monkeypatch):
    db = FakeDB()
    scanner = PortRecordingScanner(db=db, per_host_workers=32, host_concurrency=16)

    run(scanner.scan_host("10.0.0.1", 1, list(range(1, 65536))))

    assert scanner.calls == 65535, "every port must be scanned"
    assert scanner.max_in_flight <= 32, f"concurrency {scanner.max_in_flight} exceeded per_host_workers"
    assert scanner.max_tasks <= 16 * 32 + 10, f"too many live tasks: {scanner.max_tasks}"


def test_host_fanout_is_bounded(monkeypatch):
    scanner = HostRecordingScanner(host_concurrency=4, per_host_workers=2)
    targets = [f"10.0.0.{i}" for i in range(1, 41)]

    run(scanner.scan_targets(targets, 1, ports=[80]))

    assert len(scanner.started) == 40, "all hosts must be processed"
    assert scanner.max_in_progress <= 4, f"concurrency {scanner.max_in_progress} exceeded host_concurrency"


def test_one_failing_port_does_not_lose_the_others(monkeypatch):
    db = FakeDB()
    scanner = PortRecordingScanner(db=db, per_host_workers=4, fail_ports={7})

    run(scanner.scan_host("10.0.0.1", 1, list(range(1, 11))))

    assert scanner.calls == 10
    stored_ports = [p["port_number"] for p in db.hosts[0]["ports"]]
    assert stored_ports == [1, 2, 3, 4, 5, 6, 8, 9, 10]


# --------------------------------------------------------------------------
# cancellation: workers must not outlive the scan
# --------------------------------------------------------------------------
class SlowPortScanner(ns.NetworkScanner):
    """A scan that hangs inside scan_port until it is cancelled."""

    def __init__(self, **kwargs):
        super().__init__(None, offline=True, **kwargs)

    async def scan_port(self, ip, port):
        await asyncio.sleep(10)
        return _result(port)


class SlowHostScanner(ns.NetworkScanner):
    """A scan that hangs inside the per-host step until it is cancelled."""

    def __init__(self, **kwargs):
        super().__init__(None, offline=True, **kwargs)
        self.started = 0

    async def _scan_host_and_collect(self, ip, scan_id, ports, credentials=None, *args, **kwargs):
        self.started += 1
        await asyncio.sleep(10)


def _leftover_tasks():
    current = asyncio.current_task()
    return [task for task in asyncio.all_tasks() if task is not current and not task.done()]


def test_cancelling_a_port_scan_leaves_no_running_workers():
    async def scenario():
        scanner = SlowPortScanner(per_host_workers=4)
        task = asyncio.create_task(scanner.scan_targets(["10.0.0.1"], 1, ports=[80, 81]))
        await asyncio.sleep(0.1)

        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        await asyncio.sleep(0)  # let cancellation callbacks settle
        return scanner, _leftover_tasks()

    scanner, leftover = run(scenario())

    assert leftover == [], f"leaked tasks after cancel: {leftover}"
    # finally in scan_targets must have run, so the HTTP session is gone/closed.
    assert scanner.session is None or scanner.session.closed


def test_cancelling_during_host_fanout_leaves_no_running_tasks():
    async def scenario():
        scanner = SlowHostScanner(host_concurrency=4)
        targets = [f"10.0.1.{i}" for i in range(1, 21)]
        task = asyncio.create_task(scanner.scan_targets(targets, 1, ports=[80]))
        await asyncio.sleep(0.1)

        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        await asyncio.sleep(0)
        return _leftover_tasks()

    assert run(scenario()) == []
