"""Offline-by-default (v3.0.0) / online opt-in behaviour of the CVE layer.

Covers the `--offline` switch, the request counters that distinguish "no
matches" from "online layer down", and the provenance note in the report.
"""
import json

import pytest

import core.network_scanner as network_scanner_module
import core.web_scanner as web_scanner_module
from core.network_scanner import NetworkScanner
from core.online_cve import lookup_online_cves, lookup_with_cache
from core.report_generator import HTMLReportGenerator
from core.web_scanner import WebScanner
from tests.helpers import FakeCacheDB, FakeSession, cve_record, open_db, run


# --------------------------------------------------------------------------
# schema / request-mode
# --------------------------------------------------------------------------
def test_new_scan_defaults_to_offline_mode(workdir):
    async def scenario():
        db = await open_db(workdir / "m1.db")
        try:
            scan_id = await db.create_scan("10.0.0.1")
            return await db.get_scan(scan_id)
        finally:
            await db.close()

    scan = run(scenario())
    assert scan["cve_mode"] == "offline"
    assert scan["online_status"] is None


def test_scan_records_offline_mode(workdir):
    async def scenario():
        db = await open_db(workdir / "m2.db")
        try:
            scan_id = await db.create_scan("10.0.0.1", cve_mode="offline")
            return await db.get_scan(scan_id)
        finally:
            await db.close()

    assert run(scenario())["cve_mode"] == "offline"


# --------------------------------------------------------------------------
# status transitions
# --------------------------------------------------------------------------
@pytest.mark.parametrize(
    "calls,errors,disabled,expected",
    [
        (1, 0, False, "ok"),
        (3, 1, False, "ok"),
        (2, 2, False, "unavailable"),
        (1, 1, True, "disabled"),
        (0, 0, True, "disabled"),
        (0, 0, False, "ok"),
    ],
)
def test_record_online_lookup_transitions(workdir, calls, errors, disabled, expected):
    async def scenario():
        db = await open_db(workdir / f"s{calls}{errors}{int(disabled)}.db")
        try:
            scan_id = await db.create_scan("10.0.0.1")
            status = await db.record_online_lookup(
                scan_id, calls=calls, errors=errors, disabled=disabled
            )
            stored = (await db.get_scan(scan_id))["online_status"]
            return status, stored
        finally:
            await db.close()

    assert run(scenario()) == (expected, expected)


def test_later_success_does_not_hide_an_outage(workdir):
    """A second scanner with nothing to look up must not upgrade 'unavailable'."""
    async def scenario():
        db = await open_db(workdir / "m3.db")
        try:
            scan_id = await db.create_scan("10.0.0.1")
            await db.record_online_lookup(scan_id, calls=1, errors=1)
            await db.record_online_lookup(scan_id, calls=0, errors=0)
            return (await db.get_scan(scan_id))["online_status"]
        finally:
            await db.close()

    assert run(scenario()) == "unavailable"


def test_success_after_failure_upgrades_status(workdir):
    async def scenario():
        db = await open_db(workdir / "m4.db")
        try:
            scan_id = await db.create_scan("10.0.0.1")
            await db.record_online_lookup(scan_id, calls=1, errors=1)
            await db.record_online_lookup(scan_id, calls=1, errors=0)
            return (await db.get_scan(scan_id))["online_status"]
        finally:
            await db.close()

    assert run(scenario()) == "ok"


# --------------------------------------------------------------------------
# request counters
# --------------------------------------------------------------------------
def test_stats_count_failed_request():
    stats = {"calls": 0, "errors": 0}
    findings = run(lookup_online_cves(FakeSession(payload=None, status=503), "Apache/2.4.52", stats=stats))
    assert findings == []
    # Phase F (CVE-03): stats also record records returned (0 here).
    assert stats == {"calls": 1, "errors": 1, "records_returned": 0}


def test_stats_count_successful_request():
    stats = {"calls": 0, "errors": 0}
    payload = [cve_record("CVE-1", ("2.4.52",))]
    run(lookup_online_cves(FakeSession(payload=payload), "Apache/2.4.52", stats=stats))
    # Phase F (CVE-03): stats also record records returned.
    assert stats == {"calls": 1, "errors": 0, "records_returned": 1}


def test_cache_hit_is_not_a_request():
    stats = {"calls": 0, "errors": 0}
    cached = [{"cve_id": "X", "summary": "s", "severity": "HIGH", "cvss_score": 7.0}]
    run(lookup_with_cache(FakeSession(payload=[]), FakeCacheDB(cached=json.dumps(cached)),
                          "Apache/2.4.52", stats=stats))
    # Phase G (ENRICH-01): a cache hit counts no request but records
    # the per-source status the cached data was produced under.
    assert stats == {"calls": 0, "errors": 0,
                     "_distinct_lookup_keys": {"apache/2.4.52"},
                     "source_status": {
                         "circl": "ok", "kev": "ok", "epss": "ok"}}


def test_unparseable_banner_is_not_a_request():
    stats = {"calls": 0, "errors": 0}
    run(lookup_with_cache(FakeSession(payload=[]), FakeCacheDB(), "nonsense", stats=stats))
    assert stats == {"calls": 0, "errors": 0}


# --------------------------------------------------------------------------
# scanners: offline must not emit traffic
# --------------------------------------------------------------------------
def test_network_scanner_offline_skips_every_lookup(workdir, monkeypatch):
    calls = []
    monkeypatch.setattr(
        network_scanner_module, "lookup_with_cache",
        lambda *a, **k: calls.append(a) or [],
    )

    async def scenario():
        db = await open_db(workdir / "n1.db")
        try:
            scan_id = await db.create_scan("10.0.0.1", cve_mode="offline")
            host_id = await db.add_host_with_ports(scan_id, "10.0.0.1", True, "h", [])
            scanner = NetworkScanner(db, offline=True)
            await scanner._enrich_online_cves(
                host_id, [(22, "tcp", "SSH-2.0-OpenSSH_7.2p2", {})]
            )
            await scanner._record_lookup_status(scan_id)
            return await db.get_scan(scan_id), await db.get_online_cves(scan_id)
        finally:
            await db.close()

    scan, online = run(scenario())
    assert calls == [], "offline mode must not call the CIRCL layer"
    assert online == []
    assert scan["online_status"] == "disabled"


def test_network_scanner_online_stores_findings(workdir, monkeypatch):
    finding = {"cve_id": "CVE-X", "summary": "s", "severity": "HIGH", "cvss_score": 7.5}

    async def fake_lookup(*args, **kwargs):
        return [finding]

    monkeypatch.setattr(network_scanner_module, "lookup_with_cache", fake_lookup)

    async def scenario():
        db = await open_db(workdir / "n2.db")
        try:
            scan_id = await db.create_scan("10.0.0.1")
            host_id = await db.add_host_with_ports(scan_id, "10.0.0.1", True, "h", [])
            scanner = NetworkScanner(db, offline=False)  # explicit --online
            await scanner._enrich_online_cves(
                host_id, [(22, "tcp", "SSH-2.0-OpenSSH_7.2p2", {})]
            )
            await scanner._record_lookup_status(scan_id)
            return await db.get_online_cves(scan_id), await db.get_scan(scan_id)
        finally:
            await db.close()

    online, scan = run(scenario())
    assert [c["cve_id"] for c in online] == ["CVE-X"]
    assert scan["online_status"] == "ok"


def test_web_scanner_offline_skips_lookup(workdir, monkeypatch):
    calls = []
    monkeypatch.setattr(
        web_scanner_module, "lookup_with_cache",
        lambda *a, **k: calls.append(a) or [],
    )

    async def scenario():
        db = await open_db(workdir / "w1.db")
        try:
            scan_id = await db.create_scan("10.0.0.1", cve_mode="offline")
            await db.add_host_with_ports(scan_id, "10.0.0.1", True, "h", [])
            scanner = WebScanner(db, offline=True)
            scanner.session = FakeSession(headers={"Server": "Apache/2.4.49"})
            scanner._is_tls_port = lambda host, port: _false()
            await scanner.scan_host("10.0.0.1", [80], scan_id)
            await scanner.scan_targets(["10.0.0.1"], ports=[80], scan_id=scan_id)
            return calls, await db.get_online_cves(scan_id), await db.get_scan(scan_id)
        finally:
            await db.close()

    calls, online, scan = run(scenario())
    assert calls == []
    assert online == []
    assert scan["online_status"] == "disabled"


async def _false():
    return False


# --------------------------------------------------------------------------
# report provenance note
# --------------------------------------------------------------------------
def _report_data(build):
    async def scenario():
        db = await open_db(build["path"])
        try:
            scan_id = await db.create_scan("10.0.0.1", cve_mode=build.get("mode", "online"))
            await db.add_host_with_ports(scan_id, "10.0.0.1", True, "h", [])
            if build.get("status"):
                await db.connection.execute(
                    "UPDATE scans SET online_status = ? WHERE id = ?",
                    (build["status"], scan_id),
                )
                await db.connection.commit()
            gen = HTMLReportGenerator(db, reports_dir=str(build["path"].parent / "reports"))
            data = await gen._prepare_template_data(scan_id)
            from pathlib import Path
            html = Path(await gen.generate_report(scan_id)).read_text(encoding="utf-8")
            return data, html
        finally:
            await db.close()

    return run(scenario())


def test_report_exposes_mode_and_status(workdir):
    data, _ = _report_data({"path": workdir / "r1.db", "mode": "offline", "status": "disabled"})
    assert data["cve_mode"] == "offline"
    assert data["online_status"] == "disabled"


def test_report_states_offline_mode(workdir):
    _, html = _report_data({"path": workdir / "r2.db", "mode": "offline", "status": "disabled"})
    assert "Offline mode." in html


def test_report_states_online_fallback_on_outage(workdir):
    _, html = _report_data({"path": workdir / "r3.db", "mode": "online", "status": "unavailable"})
    assert "Online lookup unavailable." in html


def test_report_has_no_note_when_online_worked(workdir):
    _, html = _report_data({"path": workdir / "r4.db", "mode": "online", "status": "ok"})
    assert "Offline mode." not in html
    assert "Online lookup unavailable." not in html