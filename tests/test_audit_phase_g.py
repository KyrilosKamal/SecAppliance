"""Audit-2 Phase G — reliability fixes.

Cancellation, bounded forward DNS, data/report permissions, scope
record completeness, atomic report writes, enrichment single-flight +
per-source status, Risk Index (heuristic) presentation, honest
workload estimate. No live network: resolvers/sessions are fakes.
"""
import asyncio
import json
import os
import socket
import stat

import pytest

import main as main_module
from core.database import DatabaseManager
from core.enrichment import enrich_findings
from core.network_scanner import NetworkScanner
from core.online_cve import lookup_with_cache
from core.report_generator import HTMLReportGenerator, build_json_report
from core.web_scanner import WebScanner
from tests.helpers import FakeCacheDB, FakeResponse, cve_record, open_db, run
from tests.test_cli import _invoke
from utils.scope import build_scope

POSIX_ONLY = pytest.mark.skipif(os.name == "nt", reason="POSIX mode bits only")


def _mode(path):
    return stat.S_IMODE(path.stat().st_mode)


# ----------------------------------------------------------------------
# 1. Cancellation: status cancelled, coverage/limitations kept, exit 130,
#    no report implying completion.
# ----------------------------------------------------------------------
class _CancellingNetworkScanner:
    exc = KeyboardInterrupt

    def __init__(self, *args, **kwargs):
        self.limitations = {"a limitation known before cancellation"}
        self.coverage = {
            "hosts": {"attempted": 3, "succeeded": 1, "failed": 0,
                      "skipped": 0},
            "web": {"attempted": 0, "succeeded": 0, "failed": 0,
                    "skipped": 0},
            "failures": [],
        }
        self.resolved_hostnames = {}

    async def scan_targets(self, *args, **kwargs):
        raise self.exc()


class _UnusedWebScanner:
    def __init__(self, *args, **kwargs):
        self.limitations = set()
        self.coverage = None

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def scan_targets(self, *args, **kwargs):
        raise AssertionError("web scan must not run after cancellation")


@pytest.mark.parametrize("exc", [KeyboardInterrupt, asyncio.CancelledError])
def test_cancelled_scan_persists_cancelled_and_exits_130(
        monkeypatch, workdir, exc):
    data_dir = workdir / "data"
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(data_dir))
    scanner_cls = type("S", (_CancellingNetworkScanner,), {"exc": exc})
    monkeypatch.setattr(main_module, "NetworkScanner", scanner_cls)
    monkeypatch.setattr(main_module, "WebScanner", _UnusedWebScanner)
    out_dir = workdir / "reports"

    result, captured = _invoke(
        ["-t", "127.0.0.1", "-p", "80", "-w", "80", "-o", str(out_dir)],
        monkeypatch)

    assert result.exit_code == 130, captured
    assert "cancelled" in captured.lower()
    # No report is generated for a cancelled scan.
    assert not list(out_dir.glob("Report_*"))

    async def scenario():
        db = DatabaseManager(str(data_dir / "secappliance.db"))
        await db.connect()
        try:
            cursor = await db.connection.execute(
                "SELECT id FROM scans ORDER BY id DESC LIMIT 1")
            scan_id = (await cursor.fetchone())[0]
            return await db.get_scan(scan_id)
        finally:
            await db.close()

    scan = run(scenario())
    assert scan["status"] == "cancelled"
    assert scan["end_time"]
    assert scan["coverage"]["hosts"]["attempted"] == 3
    notes = " ".join(scan["notes"] or [])
    assert "cancelled" in notes.lower()
    assert "a limitation known before cancellation" in notes


def test_cancelled_during_web_scan_also_persists_cancelled(
        monkeypatch, workdir):
    data_dir = workdir / "data"
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(data_dir))

    class _OkNetworkScanner(_CancellingNetworkScanner):
        async def scan_targets(self, *args, **kwargs):
            return None

    class _CancellingWebScanner(_UnusedWebScanner):
        async def scan_targets(self, *args, **kwargs):
            raise asyncio.CancelledError()

    monkeypatch.setattr(main_module, "NetworkScanner", _OkNetworkScanner)
    monkeypatch.setattr(main_module, "WebScanner", _CancellingWebScanner)
    out_dir = workdir / "reports"
    result, captured = _invoke(
        ["-t", "127.0.0.1", "-p", "80", "-w", "80", "-o", str(out_dir)],
        monkeypatch)
    assert result.exit_code == 130, captured
    assert not list(out_dir.glob("Report_*"))

    async def scenario():
        db = DatabaseManager(str(data_dir / "secappliance.db"))
        await db.connect()
        try:
            cursor = await db.connection.execute(
                "SELECT status FROM scans ORDER BY id DESC LIMIT 1")
            return (await cursor.fetchone())[0]
        finally:
            await db.close()

    assert run(scenario()) == "cancelled"


# ----------------------------------------------------------------------
# 2. NET-01: bounded forward DNS everywhere, distinct failure wording.
# ----------------------------------------------------------------------
def test_forward_dns_timeout_is_bounded_and_named():
    from utils.net_utils import dns_failure_reason, resolve_forward_addresses

    async def slow(hostname):
        await asyncio.sleep(5)
        return ["10.0.0.1"]

    async def scenario():
        with pytest.raises((asyncio.TimeoutError, TimeoutError)):
            await resolve_forward_addresses(
                "slow.example.test", timeout=0.05, resolver=slow)

    run(scenario())
    reason = dns_failure_reason(TimeoutError(), timeout=0.05)
    assert "timed out" in reason


def test_dns_failure_wording_distinguishes_causes():
    from utils.net_utils import dns_failure_reason

    nxdomain = socket.gaierror(socket.EAI_NONAME, "Name or service not known")
    assert "does not exist" in dns_failure_reason(nxdomain)
    # Windows has no EAI_NODATA and its gaierror constructor remaps
    # unknown codes to 11001; set errno directly (WSANO_DATA = 11004).
    no_data = socket.gaierror(0, "No address associated")
    no_data.errno = getattr(socket, "EAI_NODATA", 11004)
    assert "no address records" in dns_failure_reason(no_data)
    again = socket.gaierror(
        getattr(socket, "EAI_AGAIN", 11002), "Temporary failure")
    assert "resolver" in dns_failure_reason(again)
    other = socket.gaierror(-999, "boom")
    assert "resolver" in dns_failure_reason(other)


def test_network_scanner_forward_dns_timeout_limitation():
    async def slow(hostname):
        await asyncio.sleep(5)
        return ["10.0.0.1"]

    scanner = NetworkScanner(None, offline=True, dns_timeout=0.05,
                             resolver=slow)
    pinned = run(scanner._pin_hostname_targets(["slow.example.test"]))
    assert pinned == []
    notes = " ".join(scanner.limitations)
    assert "timed out" in notes
    assert scanner.coverage["hosts"]["skipped"] == 1


def test_network_scanner_nxdomain_wording():
    async def nxdomain(hostname):
        raise socket.gaierror(socket.EAI_NONAME, "not known")

    scanner = NetworkScanner(None, offline=True, resolver=nxdomain)
    assert run(scanner._pin_hostname_targets(["nope.example.test"])) == []
    assert "does not exist" in " ".join(scanner.limitations)


def test_network_scanner_no_records_wording():
    async def empty(hostname):
        return []

    scanner = NetworkScanner(None, offline=True, resolver=empty)
    assert run(scanner._pin_hostname_targets(["empty.example.test"])) == []
    assert "no address records" in " ".join(scanner.limitations)


def test_web_scanner_forward_dns_bounded_and_distinct():
    async def slow(hostname):
        await asyncio.sleep(5)
        return ["10.0.0.1"]

    scanner = WebScanner(None, offline=True, dns_timeout=0.05,
                         resolver=slow)
    with pytest.raises((asyncio.TimeoutError, TimeoutError)):
        run(scanner._resolve_for_scope("slow.example.test"))

    async def scenario():
        with pytest.raises(ValueError) as excinfo:
            await scanner._validated_addresses("slow.example.test")
        return str(excinfo.value)

    assert "timed out" in run(scenario())


def test_cli_pre_resolution_timeout_and_nxdomain_wording(monkeypatch, workdir):
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(workdir / "data"))

    async def timed_out(hostname, timeout=None):
        raise TimeoutError()

    monkeypatch.setattr(
        main_module, "resolve_hostname_addresses_async", timed_out)
    result, captured = _invoke(
        ["-t", "slow.example.test", "--i-have-authorization",
         "--exclude", "10.0.0.9", "--dns-timeout", "0.5"], monkeypatch)
    assert result.exit_code == 1
    assert "timed out" in captured

    async def nxdomain(hostname, timeout=None):
        raise socket.gaierror(socket.EAI_NONAME, "not known")

    monkeypatch.setattr(
        main_module, "resolve_hostname_addresses_async", nxdomain)
    result, captured = _invoke(
        ["-t", "nope.example.test", "--i-have-authorization",
         "--exclude", "10.0.0.9"], monkeypatch)
    assert result.exit_code == 1
    assert "does not exist" in captured


def test_dns_timeout_flag_validated(monkeypatch, workdir):
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(workdir / "data"))
    result, captured = _invoke(
        ["-t", "127.0.0.1", "--dns-timeout", "0"], monkeypatch)
    assert result.exit_code == 1
    assert "--dns-timeout" in captured


# ----------------------------------------------------------------------
# 3. DATA-01: permissions tightened best-effort with warnings.
# ----------------------------------------------------------------------
@POSIX_ONLY
def test_existing_data_dir_tightened_to_0700(monkeypatch, workdir):
    target = workdir / "data"
    target.mkdir()
    target.chmod(0o755)
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(target))
    resolved = main_module.get_app_data_dir()
    assert _mode(resolved) == 0o700


@POSIX_ONLY
def test_data_dir_chmod_failure_warns_but_returns(monkeypatch, workdir, caplog):
    import logging
    from pathlib import Path

    target = workdir / "data"
    target.mkdir()
    target.chmod(0o755)
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(target))
    real_chmod = Path.chmod

    def denied(self, mode, *args, **kwargs):
        if str(self) == str(target.resolve()):
            raise PermissionError(13, "denied")
        return real_chmod(self, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "chmod", denied)
    with caplog.at_level(logging.WARNING, logger="secappliance"):
        resolved = main_module.get_app_data_dir()
    assert resolved == target.resolve()
    warnings = " ".join(r.getMessage() for r in caplog.records)
    assert "permission" in warnings.lower()


@POSIX_ONLY
def test_db_and_report_files_are_0600(workdir):
    async def scenario():
        db = await open_db(workdir / "scan.db")
        try:
            scan_id = await db.create_scan("127.0.0.1")
            await db.update_scan_status(scan_id, "completed")
            generator = HTMLReportGenerator(
                db, reports_dir=str(workdir / "reports"))
            result = await generator.generate_reports(
                scan_id, ["html", "json", "sarif"], tool_version="test")
            return result["paths"]
        finally:
            await db.close()

    paths = run(scenario())
    assert _mode(workdir / "scan.db") == 0o600
    for path in paths.values():
        from pathlib import Path
        assert _mode(Path(path)) == 0o600, path


def test_ensure_private_helpers_noop_on_windows(monkeypatch, workdir):
    import utils.fs_permissions as perms

    target = workdir / "data"
    target.mkdir()
    monkeypatch.setattr(perms.os, "name", "nt")
    assert perms.ensure_private_dir(target) is True
    assert perms.ensure_private_file(target / "missing") is True


@POSIX_ONLY
def test_ensure_private_file_chmod_failure_warns(monkeypatch, workdir, caplog):
    import logging
    from pathlib import Path

    import utils.fs_permissions as perms

    target = workdir / "secret.txt"
    target.write_text("x", encoding="utf-8")
    target.chmod(0o644)
    real_chmod = Path.chmod

    def denied(self, mode, *args, **kwargs):
        raise PermissionError(13, "denied")

    monkeypatch.setattr(Path, "chmod", denied)
    with caplog.at_level(logging.WARNING, logger="secappliance"):
        assert perms.ensure_private_file(target) is False
    assert "permission" in " ".join(
        r.getMessage() for r in caplog.records).lower()
    monkeypatch.setattr(Path, "chmod", real_chmod)


# ----------------------------------------------------------------------
# 4. SCOPE-01: full port list, force flag, resolved addresses always.
# ----------------------------------------------------------------------
def test_build_scope_stores_full_ports_and_force():
    scope = build_scope(
        target="host.example.test", exclude=[], max_hosts=0, rate=0.0,
        discovery=True, discovery_timeout=2.0, offline=True,
        credentialed=False, auth_type=None, creds_all_hosts=False,
        authorized=True, web_ports=[80, 443], ports_count=3,
        ports=[22, 80, 443], force=True,
        allow_insecure_winrm_http=False, accept_invalid_certs=False,
        accept_unknown_hosts=False,
        resolved_addresses=["10.0.0.1"])
    assert scope["ports"] == [22, 80, 443]
    assert scope["ports_count"] == 3
    assert scope["force"] is True
    assert scope["resolved_addresses"] == ["10.0.0.1"]


def test_cli_scope_records_scanner_resolved_addresses(monkeypatch, workdir):
    """No CLI pre-resolution (no exclude/max-hosts/creds): the pinned
    addresses from the scanner must still land in the scope record."""
    data_dir = workdir / "data"
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(data_dir))

    class _FakeNetworkScanner:
        def __init__(self, *args, **kwargs):
            self.limitations = set()
            self.coverage = None
            self.resolved_hostnames = {}

        async def scan_targets(self, *args, **kwargs):
            self.resolved_hostnames = {"host.example.test": ["127.0.0.1"]}

    class _FakeWebScanner(_UnusedWebScanner):
        async def scan_targets(self, *args, **kwargs):
            return None

    monkeypatch.setattr(main_module, "NetworkScanner", _FakeNetworkScanner)
    monkeypatch.setattr(main_module, "WebScanner", _FakeWebScanner)
    out_dir = workdir / "reports"
    result, captured = _invoke(
        ["-t", "host.example.test", "--i-have-authorization",
         "-p", "22,80,443", "-w", "80", "--force",
         "-o", str(out_dir)], monkeypatch)
    assert result.exit_code == 0, captured

    report = json.loads(
        next(out_dir.glob("*.json")).read_text(encoding="utf-8")
        if list(out_dir.glob("*.json")) else "{}")
    # HTML is the default format; read the scope from the DB instead.
    async def scenario():
        db = DatabaseManager(str(data_dir / "secappliance.db"))
        await db.connect()
        try:
            cursor = await db.connection.execute(
                "SELECT id FROM scans ORDER BY id DESC LIMIT 1")
            return await db.get_scan((await cursor.fetchone())[0])
        finally:
            await db.close()

    scope = run(scenario())["scope"]
    assert scope["resolved_addresses"] == ["127.0.0.1"]
    assert scope["ports"] == [22, 80, 443]
    assert scope["ports_count"] == 3
    assert scope["force"] is True
    assert report == {}  # html default; scope asserted from DB above


# ----------------------------------------------------------------------
# 5. Atomic report writes.
# ----------------------------------------------------------------------
def test_atomic_write_failure_leaves_no_truncated_final(monkeypatch, workdir):
    import utils.fs_permissions as perms

    target = workdir / "Report_1.json"
    target.write_text("previous complete report", encoding="utf-8")

    def boom(src, dst):
        raise OSError("simulated replace failure")

    monkeypatch.setattr(perms.os, "replace", boom)
    with pytest.raises(OSError):
        perms.atomic_write_text(target, "partial new content")
    assert target.read_text(encoding="utf-8") == "previous complete report"
    leftovers = [p.name for p in workdir.iterdir() if p.name != target.name]
    assert leftovers == [], leftovers


def test_generate_reports_failure_leaves_no_final_file(monkeypatch, workdir):
    import utils.fs_permissions as perms

    def boom(src, dst):
        raise OSError("simulated write failure")

    monkeypatch.setattr(perms.os, "replace", boom)

    async def scenario():
        db = await open_db(workdir / "scan.db")
        try:
            scan_id = await db.create_scan("127.0.0.1")
            generator = HTMLReportGenerator(
                db, reports_dir=str(workdir / "reports"))
            with pytest.raises(OSError):
                await generator.generate_reports(
                    scan_id, ["html", "json", "sarif"], tool_version="test")
        finally:
            await db.close()

    run(scenario())
    reports = workdir / "reports"
    assert not list(reports.glob("Report_*"))
    assert list(reports.iterdir()) == []


# ----------------------------------------------------------------------
# 6. ENRICH-01: single-flight dedup + per-source status + rate limiting.
# ----------------------------------------------------------------------
class _SlowRoutingSession:
    """Fake session: counts calls per route, answers after a delay."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def get(self, url, params=None, **kwargs):
        self.calls.append(url)
        payload, status = None, 503
        for needle, value in self.routes.items():
            if needle in url:
                payload, status = value, 200

        class _Response(FakeResponse):
            async def __aenter__(self):
                await asyncio.sleep(0.02)
                return self

        return _Response(payload, status)


KEV_PAYLOAD = {"vulnerabilities": [{"cveID": "CVE-2021-41773",
                                    "dateAdded": "2021-11-03"}]}
EPSS_PAYLOAD = {"data": [{"cve": "CVE-2021-41773", "epss": "0.975",
                          "percentile": "0.999"}]}


def test_concurrent_same_banner_one_circl_call(workdir):
    session = _SlowRoutingSession({
        "vulnerability": [cve_record("CVE-2021-41773", versions=("2.4.49",))],
        "known_exploited": KEV_PAYLOAD,
        "epss": EPSS_PAYLOAD,
    })
    db = FakeCacheDB()
    db.db_path = workdir / "scan.db"
    stats = {"calls": 0, "errors": 0}

    async def scenario():
        return await asyncio.gather(*(
            lookup_with_cache(session, db, "Apache/2.4.49", stats=stats)
            for _ in range(5)))

    results = run(scenario())
    circl_calls = [u for u in session.calls if "vulnerability" in u]
    assert len(circl_calls) == 1, session.calls
    assert all(len(r) == 1 for r in results)
    assert stats["source_status"] == {
        "circl": "ok", "kev": "ok", "epss": "ok"}


def test_concurrent_kev_epss_single_flight(workdir):
    session = _SlowRoutingSession({
        "known_exploited": KEV_PAYLOAD, "epss": EPSS_PAYLOAD})
    status = {}

    async def scenario():
        return await asyncio.gather(*(
            enrich_findings(
                session, [{"cve_id": "CVE-2021-41773"}],
                cache_dir=workdir, source_status=status)
            for _ in range(4)))

    run(scenario())
    assert len([u for u in session.calls if "known_exploited" in u]) == 1
    assert len([u for u in session.calls if "epss" in u]) == 1
    assert status == {"kev": "ok", "epss": "ok"}


def test_enrichment_source_status_unavailable(workdir):
    session = _SlowRoutingSession({})  # everything 503
    status = {}
    out = run(enrich_findings(
        session, [{"cve_id": "CVE-2021-41773"}],
        cache_dir=workdir, source_status=status))
    assert out[0]["kev"] is None and out[0]["epss_score"] is None
    assert status == {"kev": "unavailable", "epss": "unavailable"}


def test_enrichment_requests_acquire_rate_limiter(workdir):
    session = _SlowRoutingSession({
        "vulnerability": [cve_record("CVE-2021-41773", versions=("2.4.49",))],
        "known_exploited": KEV_PAYLOAD,
        "epss": EPSS_PAYLOAD,
    })
    db = FakeCacheDB()
    db.db_path = workdir / "scan.db"

    class _Limiter:
        def __init__(self):
            self.acquired = 0

        async def acquire(self):
            self.acquired += 1

    limiter = _Limiter()
    run(lookup_with_cache(session, db, "Apache/2.4.49",
                          rate_limiter=limiter))
    # CIRCL + KEV + EPSS each acquire once.
    assert limiter.acquired == 3
    assert len(session.calls) == 3


def test_enrichment_status_persisted_and_reported(workdir):
    async def scenario():
        db = await open_db(workdir / "scan.db")
        try:
            scan_id = await db.create_scan("127.0.0.1", cve_mode="online")
            await db.record_enrichment_status(scan_id, {
                "circl": "ok", "kev": "unavailable", "epss": "ok"})
            await db.update_scan_status(scan_id, "completed")
            scan = await db.get_scan(scan_id)
            generator = HTMLReportGenerator(
                db, reports_dir=str(workdir / "reports"))
            result = await generator.generate_reports(
                scan_id, ["html", "json"], tool_version="test")
            return scan, result["paths"]
        finally:
            await db.close()

    scan, paths = run(scenario())
    assert scan["enrichment_status"] == {
        "circl": "ok", "kev": "unavailable", "epss": "ok"}
    from pathlib import Path
    report = json.loads(Path(paths["json"]).read_text(encoding="utf-8"))
    assert report["summary"]["enrichment_status"]["kev"] == "unavailable"
    limitations = " ".join(report["scan_limitations"])
    assert "KEV" in limitations and "unavailable" in limitations
    html = Path(paths["html"]).read_text(encoding="utf-8")
    assert "KEV" in html and "unavailable" in html


# ----------------------------------------------------------------------
# 7. RISK-01: Risk Index (heuristic) presentation, JSON alias.
# ----------------------------------------------------------------------
def test_json_risk_index_alias_and_html_label(workdir):
    report = build_json_report(
        {"risk_score": 42, "vulnerability_breakdown": {}}, "test")
    assert report["summary"]["risk_score"] == 42
    assert report["summary"]["risk_index"] == 42

    async def scenario():
        db = await open_db(workdir / "scan.db")
        try:
            scan_id = await db.create_scan("127.0.0.1")
            await db.update_scan_status(scan_id, "completed")
            generator = HTMLReportGenerator(
                db, reports_dir=str(workdir / "reports"))
            result = await generator.generate_reports(
                scan_id, ["html"], tool_version="test")
            from pathlib import Path
            return Path(result["paths"]["html"]).read_text(encoding="utf-8")
        finally:
            await db.close()

    html = run(scenario())
    assert "Risk Index (heuristic)" in html
    assert "Risk Score:" not in html
    # Formula + weights are stated in the report.
    assert "CRITICAL 15" in html and "HIGH 8" in html
    assert "MEDIUM 4" in html and "LOW 1" in html and "INFO 0.5" in html


def test_readme_publishes_risk_index_formula():
    from pathlib import Path

    readme = (Path(__file__).resolve().parent.parent / "README.md").read_text(
        encoding="utf-8")
    assert "Risk Index (heuristic)" in readme
    assert "CRITICAL 15" in readme and "min(100" in readme


# ----------------------------------------------------------------------
# 8. PERF-01: honest workload estimate incl. TLS/redirect/credentialed/
#    enrichment classes; --rate covers enrichment.
# ----------------------------------------------------------------------
def test_workload_estimate_includes_all_request_classes():
    estimate = main_module.estimate_workload(
        hosts=10, ports=100, web_ports=4, discovery_ports=5, rate=50.0,
        credentialed=True, online=True)
    assert estimate["port_attempts"] == 1000
    assert estimate["discovery_attempts"] == 50
    assert estimate["web_attempts"] == 40
    assert estimate["tls_attempts"] > 0
    assert estimate["redirect_attempts"] > 0
    assert estimate["credentialed_attempts"] == 10
    assert estimate["enrichment_attempts"] > 0
    component_sum = sum(estimate[key] for key in (
        "port_attempts", "discovery_attempts", "web_attempts",
        "tls_attempts", "redirect_attempts", "credentialed_attempts",
        "enrichment_attempts"))
    assert estimate["total_attempts"] == component_sum
    assert estimate["min_seconds_at_rate"] == estimate["total_attempts"] / 50.0
    doc = main_module.estimate_workload.__doc__ or ""
    assert "not an upper bound" in doc.lower()


def test_workload_estimate_offline_uncredentialed_zero_classes():
    estimate = main_module.estimate_workload(
        hosts=2, ports=10, web_ports=2, discovery_ports=0, rate=0)
    assert estimate["credentialed_attempts"] == 0
    assert estimate["enrichment_attempts"] == 0
    assert estimate["tls_attempts"] > 0
    assert estimate["redirect_attempts"] > 0


def test_rate_help_covers_enrichment_requests():
    import inspect

    option = inspect.signature(main_module.scan).parameters["rate"].default
    assert "enrichment" in option.help.lower()
