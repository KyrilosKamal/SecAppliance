"""Tests for web-scan port selection and host concurrency (fix 2.5).

WebScanner.scan_host is overridden with a fake, so no HTTP is issued. The
database is a real temporary SQLite file.
"""
import asyncio

import core.web_scanner as ws
from tests.helpers import open_db, run

WEB_PORTS = [80, 443, 8080, 8443]


async def _seed(db, spec):
    """spec: list of (ip, is_alive, [open ports]); returns the scan id."""
    scan_id = await db.create_scan("10.0.0.0/24", cve_mode="offline")
    for ip, alive, ports in spec:
        await db.add_host_with_ports(
            scan_id, ip, alive, ip,
            [{"port_number": port, "protocol": "tcp"} for port in ports],
        )
    return scan_id


class RecordingScanner(ws.WebScanner):
    def __init__(self, db, fail_hosts=(), **kwargs):
        super().__init__(db, offline=True, **kwargs)
        self.session = object()  # scan_targets only checks that a session exists
        self.calls = []
        self.in_flight = 0
        self.max_in_flight = 0
        self.fail_hosts = set(fail_hosts)

    async def scan_host(self, host, ports, scan_id):
        self.in_flight += 1
        self.max_in_flight = max(self.max_in_flight, self.in_flight)
        try:
            self.calls.append((host, list(ports)))
            await asyncio.sleep(0)
            if host in self.fail_hosts:
                raise RuntimeError(f"boom {host}")
            cursor = await self.db.connection.execute(
                "SELECT id FROM hosts WHERE scan_id = ? AND ip_address = ?",
                (scan_id, host),
            )
            row = await cursor.fetchone()
            if row:
                await self.db.add_vulnerabilities_batch(row[0], [{
                    "title": f"web-{host}", "severity": "Low",
                    "description": "d", "remediation": "r",
                }])
        finally:
            self.in_flight -= 1


async def _scan(workdir, name, spec, ports, scanned_ports=None, **kwargs):
    db = await open_db(workdir / name)
    try:
        scan_id = await _seed(db, spec)
        scanner = RecordingScanner(db, **kwargs)
        await scanner.scan_targets(
            ["10.0.0.0/24"], ports=ports, scan_id=scan_id, scanned_ports=scanned_ports
        )
        cursor = await db.connection.execute("SELECT COUNT(*) FROM vulnerabilities")
        findings = (await cursor.fetchone())[0]
        return scanner, findings
    finally:
        await db.close()


def test_only_open_and_uncovered_ports_are_tested(workdir):
    scanner, _ = run(_scan(workdir, "a.db", [("10.0.0.1", True, [80, 8080])],
                           WEB_PORTS, {80, 443, 8080, 8443}))

    assert scanner.calls == [("10.0.0.1", [80, 8080])]


def test_ports_not_covered_by_the_port_scan_are_still_tested(workdir):
    scanner, _ = run(_scan(workdir, "b.db", [("10.0.0.1", True, [80, 8080])],
                           WEB_PORTS, {80, 8080}))

    # Requested order is preserved; 443/8443 were never port-scanned so they
    # are tested even though nothing is known to listen on them.
    assert scanner.calls == [("10.0.0.1", [80, 443, 8080, 8443])]


def test_dead_hosts_and_hosts_without_candidates_are_skipped(workdir):
    spec = [
        ("10.0.0.1", False, [80]),   # dead
        ("10.0.0.2", True, [22]),    # alive, no open web port, all covered
    ]
    scanner, _ = run(_scan(workdir, "c.db", spec, WEB_PORTS, {80, 443, 8080, 8443}))

    assert scanner.calls == []


def test_scanned_ports_none_tests_every_requested_port(workdir):
    scanner, _ = run(_scan(workdir, "d.db", [("10.0.0.1", True, [])], WEB_PORTS, None))

    assert scanner.calls == [("10.0.0.1", WEB_PORTS)]


def test_hosts_are_scanned_concurrently_but_bounded(workdir):
    spec = [(f"10.0.0.{i}", True, [80]) for i in range(1, 31)]
    scanner, _ = run(_scan(workdir, "e.db", spec, [80], {80}, web_concurrency=4))

    assert len(scanner.calls) == 30
    assert scanner.max_in_flight <= 4, f"{scanner.max_in_flight} hosts at once"


def test_one_failing_host_does_not_stop_the_others(workdir):
    spec = [(f"10.0.0.{i}", True, [80]) for i in range(1, 31)]
    scanner, findings = run(_scan(workdir, "f.db", spec, [80], {80},
                                  web_concurrency=4, fail_hosts={"10.0.0.7"}))

    assert len(scanner.calls) == 30, "the failing host must not cancel the others"
    assert findings == 29, f"expected 29 findings, got {findings}"


def test_get_open_port_numbers_returns_a_set_per_host(workdir):
    async def scenario():
        db = await open_db(workdir / "open.db")
        try:
            scan_id = await _seed(db, [
                ("10.0.0.1", True, [80, 8080]),
                ("10.0.0.2", True, [22]),
            ])
            return await db.get_open_port_numbers(scan_id)
        finally:
            await db.close()

    mapping = run(scenario())
    assert sorted(mapping.keys()) == [1, 2]
    assert mapping[1] == {80, 8080}
    assert mapping[2] == {22}