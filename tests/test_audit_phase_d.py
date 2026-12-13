"""Audit Phase D — polish (NET-01/03/05, PERF-01/02, INV-04).

Deterministic, offline: fakes only.
"""
import asyncio
import json

from typer.testing import CliRunner

import main as main_module
from core.network_scanner import DISCOVERY_PORTS, NetworkScanner
from core.report_generator import (
    build_findings,
    build_recommendations,
    build_sarif_report,
)
from main import app
from tests.helpers import open_db, run

runner = CliRunner()


class _DB:
    async def record_hosts_probed(self, scan_id, count):
        pass

    async def record_online_lookup(self, *a, **k):
        return "disabled"


# ---------------------------------------------------------------- NET-01
def test_net01_web_ports_unioned_into_discovery():
    scanner = NetworkScanner(_DB(), web_ports=[8080, 80])
    assert 8080 in scanner.discovery_ports
    for port in DISCOVERY_PORTS:
        assert port in scanner.discovery_ports
    assert len(scanner.discovery_ports) == len(set(scanner.discovery_ports))


def test_net01_8080_only_host_discovered_in_range():
    scanner = NetworkScanner(_DB(), web_ports=[8080],
                             discovery_timeout=0.1)
    probed = []

    async def fake_probe(ip, port, timeout):
        probed.append(port)
        return port == 8080          # only the web port answers

    scanner._probe_connection = fake_probe
    assert run(scanner.discover_host("10.0.0.5")) is True
    assert 8080 in probed


def test_net01_discovery_ports_cli_option(monkeypatch, workdir):
    seen = {}

    class _Net:
        def __init__(self, *a, **k):
            seen.update(k)
            self.limitations = set()
            self.coverage = None
            self.resolved_hostnames = {}

        async def scan_targets(self, *a, **k):
            return None

    class _Web:
        def __init__(self, *a, **k):
            self.limitations = set()
            self.coverage = None

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def scan_targets(self, *a, **k):
            return None

    monkeypatch.setattr(main_module, "NetworkScanner", _Net)
    monkeypatch.setattr(main_module, "WebScanner", _Web)
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(workdir / "data"))
    result = runner.invoke(app, [
        "-t", "127.0.0.0/30", "-p", "8080", "-w", "8080",
        "--discovery-ports", "2222,8080",
        "-o", str(workdir / "reports"),
    ])
    assert result.exit_code == 0, result.output
    assert 2222 in seen["discovery_ports"]
    assert 8080 in seen["discovery_ports"]
    assert "Workload estimate" in result.output     # PERF-02 printed


def test_net01_non_answering_is_not_dead_limitation():
    scanner = NetworkScanner(_DB(), discovery=True,
                             discovery_timeout=0.1)

    async def dead(ip, probe_ports=None, timeout=None):
        return False

    scanner.discover_host = dead
    run(scanner.scan_targets(["10.0.0.0/30"], 1, ports=[80]))
    notes = " ".join(scanner.limitations)
    assert "does not prove" in notes and "dead" in notes
    assert "--no-discovery" in notes


# ---------------------------------------------------------------- NET-03
def test_net03_overlapping_ranges_scan_each_ip_once():
    scanner = NetworkScanner(_DB(), discovery=False)
    hosts = list(scanner._iter_hosts(
        ["10.0.0.0/24", "10.0.0.0/25", "10.0.0.1", "10.0.0.0/24"]))
    assert len(hosts) == 254
    assert len(set(hosts)) == 254
    assert hosts[0] == "10.0.0.1"


def test_net03_dedup_preserves_exclusions_and_hostnames():
    from utils.scope import parse_excludes
    scanner = NetworkScanner(_DB(), discovery=False,
                             exclude=parse_excludes(["10.0.0.2"]))
    hosts = list(scanner._iter_hosts(
        ["10.0.0.0/30", "example.com", "example.com", "10.0.0.1"]))
    assert hosts == ["10.0.0.1", "example.com"]


# ---------------------------------------------------------------- NET-05
def test_net05_web_scheduling_bounds_live_tasks(workdir):
    from core.web_scanner import WebScanner

    async def scenario():
        db = await open_db(workdir / "many.db")
        try:
            scan_id = await db.create_scan("10.0.0.0/16")
            for i in range(200):
                await db.add_host_with_ports(
                    scan_id, f"10.0.1.{i}", True, "h",
                    [{"port_number": 80, "protocol": "tcp",
                      "service_name": "HTTP", "banner": "HTTP"}])
            scanner = WebScanner(db, web_concurrency=4)
            scanner.session = object()
            live = {"max": 0, "done": 0}

            async def fake_scan_host(host, ports, sid):
                live["max"] = max(live["max"], len(asyncio.all_tasks()))
                await asyncio.sleep(0)
                live["done"] += 1

            scanner.scan_host = fake_scan_host
            await scanner.scan_targets(["10.0.0.0/16"], ports=[80],
                                       scan_id=scan_id,
                                       scanned_ports={80})
            return live
        finally:
            await db.close()

    live = run(scenario())
    assert live["done"] == 200
    # Bounded: concurrency + main task + slack, not 200 host tasks.
    assert live["max"] <= 10


# --------------------------------------------------------------- PERF-02
def test_perf02_estimate_math_and_rate():
    from main import estimate_workload
    est = estimate_workload(hosts=254, ports=1024, web_ports=4,
                            discovery_ports=5, rate=100.0)
    assert est["port_attempts"] == 254 * 1024
    assert est["discovery_attempts"] == 254 * 5
    assert est["web_attempts"] == 254 * 4
    # Phase G (PERF-01): redirect hops (5/web port) and TLS fan-out
    # (11/web port) are counted too; the estimate is approximate.
    assert est["redirect_attempts"] == 254 * 4 * 5
    assert est["tls_attempts"] == 254 * 4 * 11
    assert est["total_attempts"] == 254 * (1024 + 5 + 4 + 20 + 44)
    assert est["min_seconds_at_rate"] == est["total_attempts"] / 100.0
    assert estimate_workload(1, 10, 0, 0, 0)["min_seconds_at_rate"] is None


def test_perf02_refuses_over_10m_without_force(workdir, monkeypatch):
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(workdir / "data"))
    out = workdir / "reports"
    result = runner.invoke(app, [
        "-t", "10.0.0.0/16", "-p", "1-1000", "-o", str(out),
    ])
    assert result.exit_code == 1
    assert "Workload estimate" in result.output
    assert "10,000,000" in result.output or "10000000" in result.output
    assert "--force" in result.output
    assert not out.exists()          # refused before filesystem work


# ---------------------------------------------------------------- INV-04
def test_inv04_format_target_brackets_ipv6():
    from utils.net_utils import format_target
    assert format_target("2001:db8::1", 443) == "[2001:db8::1]:443"
    assert format_target("10.0.0.1", 443) == "10.0.0.1:443"
    assert format_target("example.com", 80) == "example.com:80"
    assert format_target("fe80::1%eth0", 80) == "[fe80::1%25eth0]:80"
    assert format_target("2001:db8::1", None) == "2001:db8::1"
    assert format_target("[2001:db8::1]", 443) == "[2001:db8::1]:443"


def test_inv04_recommendations_and_sarif_bracket_ipv6():
    findings = build_findings(
        [{"ip_address": "2001:db8::1", "port": 443, "title": "Missing HSTS",
          "severity": "MEDIUM", "description": "d", "remediation": "r"}],
        [], [{"ip_address": "2001:db8::1", "port": 445}],
        json.loads(open("config/signatures.json").read()))
    recs = build_recommendations(findings)
    targets = [t for rec in recs for t in rec["targets"]]
    assert "[2001:db8::1]:443" in targets
    assert "[2001:db8::1]:445" in targets
    # Raw fields unchanged.
    assert findings[0]["ip"] == "2001:db8::1" and findings[0]["port"] == 443

    sarif = build_sarif_report(
        {"findings": findings, "gate_findings": findings,
         "scan_notes": []}, "3.0.0")
    results = sarif["runs"][0]["results"]
    uris = [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            for r in results]
    assert "[2001:db8::1]:443" in uris
    assert all("2001:db8::1]:" in r["message"]["text"] for r in results)
    assert results[0]["properties"]["ip"] == "2001:db8::1"


# --------------------------------------------------------------- PERF-01
def test_perf01_duplicate_banners_looked_up_once_totals_unchanged(
        workdir, monkeypatch):
    import core.report_generator as rg

    calls = {"n": 0}
    real = rg.get_vulns_for_service

    def counting(service, banner):
        calls["n"] += 1
        return real(service, banner)

    monkeypatch.setattr(rg, "get_vulns_for_service", counting)

    async def scenario():
        db = await open_db(workdir / "perf.db")
        try:
            scan_id = await db.create_scan("10.0.0.0/30")
            for ip in ("10.0.0.1", "10.0.0.2", "10.0.0.3"):
                await db.add_host_with_ports(
                    scan_id, ip, True, "h",
                    [{"port_number": 22, "protocol": "tcp",
                      "service_name": "SSH",
                      "banner": "SSH-2.0-OpenSSH_7.2p2"}])
            gen = rg.HTMLReportGenerator(db, reports_dir=str(workdir / "r"))
            return await gen._prepare_template_data(scan_id)
        finally:
            await db.close()

    data = run(scenario())
    assert calls["n"] == 1                       # one lookup, cached
    assert len(data["cve_findings"]) == 3        # totals unchanged
    assert data["total_vulnerabilities"] == 3
