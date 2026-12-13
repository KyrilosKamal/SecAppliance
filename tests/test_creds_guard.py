"""Tests for the credential guard and auth-port check (fix 3.2)."""
import pytest

import core.network_scanner as ns
import core.remote_collector as remote_module
from core.report_generator import HTMLReportGenerator
from tests.helpers import open_db, run
from tests.test_cli import _error_lines, _invoke, _make_platform_dir_unwritable

CONN = {
    "local_address": "10.0.0.1:22",
    "remote_address": "10.0.0.9:50000",
    "remote_classification": "LAN",
    "pid": 1,
    "process_name": "sshd",
    "status": "ESTABLISHED",
}
SSH_CREDS = {"username": "u", "password": "p", "auth_type": "ssh"}
WINRM_CREDS = {"username": "u", "password": "p", "auth_type": "winrm"}


class FakeCollector:
    instances = []

    def __init__(self, *args, **kwargs):
        FakeCollector.instances.append(self)

    def collect_connections(self, *args, **kwargs):
        return [CONN]


async def _seed(db, hosts):
    scan_id = await db.create_scan("10.0.0.0/30", cve_mode="offline")
    ids = {}
    for ip, ports in hosts:
        ids[ip] = await db.add_host_with_ports(
            scan_id, ip, True, ip,
            [{"port_number": port, "protocol": "tcp"} for port in ports],
        )
    return scan_id, ids


def _run_collects(workdir, name, hosts, scanned_ports, creds,
                  allow_insecure_winrm_http=False):
    """Run collection for every host and return (statuses, ids)."""

    async def scenario():
        db = await open_db(workdir / name)
        try:
            scan_id, ids = await _seed(db, hosts)
            scanner = ns.NetworkScanner(
                db, offline=True,
                allow_insecure_winrm_http=allow_insecure_winrm_http,
            )
            scanner.scanned_ports = set(scanned_ports)
            scanner.auth_port_guard = True
            for ip in ids:
                await scanner.collect_and_store_active_connections(
                    scan_id, ip, creds, host_id=ids[ip]
                )
            cursor = await db.connection.execute(
                "SELECT host_id, collection_status FROM active_connections "
                "WHERE scan_id = ? ORDER BY host_id",
                (scan_id,),
            )
            statuses = dict(await cursor.fetchall())
            return statuses, ids
        finally:
            await db.close()

    return run(scenario())


@pytest.fixture()
def fake_collector(monkeypatch):
    FakeCollector.instances = []
    monkeypatch.setattr(remote_module, "RemoteCollector", FakeCollector)
    return FakeCollector


# --------------------------------------------------------------------------
# CLI guard
# --------------------------------------------------------------------------
def _prevent_prompt(monkeypatch):
    def boom(*args, **kwargs):
        raise AssertionError("the password prompt must not run when the guard fires")

    monkeypatch.setattr("typer.prompt", boom)


def test_range_with_username_requires_the_flag(monkeypatch, workdir):
    _prevent_prompt(monkeypatch)
    _make_platform_dir_unwritable(monkeypatch, workdir)

    result, captured = _invoke(["-t", "10.0.0.0/30", "-u", "admin"], monkeypatch)

    assert result.exit_code == 1
    errors = _error_lines(captured)
    assert len(errors) == 1, errors
    assert "--creds-all-hosts" in errors[0]


def test_single_host_with_username_still_scans(monkeypatch, workdir):
    import main as main_module

    _make_platform_dir_unwritable(monkeypatch, workdir)
    reached = {}

    class _FakeScanner:
        def __init__(self, *args, **kwargs):
            reached["constructed"] = True
            raise RuntimeError("stop here")

    monkeypatch.setattr(main_module, "NetworkScanner", _FakeScanner)
    monkeypatch.setenv("SECAPPLIANCE_PASSWORD", "secret")

    _invoke(["-t", "10.0.0.1", "-u", "admin"], monkeypatch)

    assert reached.get("constructed") is True


def test_creds_all_hosts_flag_is_passed_to_the_scanner(monkeypatch, workdir):
    import main as main_module

    _make_platform_dir_unwritable(monkeypatch, workdir)
    captured = {}

    class _FakeScanner:
        def __init__(self, *args, **kwargs):
            captured.update(kwargs)
            raise RuntimeError("stop here")

    monkeypatch.setattr(main_module, "NetworkScanner", _FakeScanner)
    monkeypatch.setenv("SECAPPLIANCE_PASSWORD", "secret")

    _invoke(["-t", "10.0.0.0/30", "-u", "admin", "--creds-all-hosts"], monkeypatch)

    assert captured.get("creds_all_hosts") is True


# --------------------------------------------------------------------------
# auth-port check
# --------------------------------------------------------------------------
def test_only_hosts_with_the_auth_port_open_are_contacted(fake_collector, workdir):
    statuses, ids = _run_collects(
        workdir, "ssh.db",
        hosts=[("10.0.0.1", [22]), ("10.0.0.2", [])],
        scanned_ports={22},
        creds=SSH_CREDS,
    )

    assert len(fake_collector.instances) == 1, "only host A exposes SSH"
    assert statuses[ids["10.0.0.1"]] == "success"
    assert statuses[ids["10.0.0.2"]] == "no_service"


def test_unscanned_auth_port_is_not_attempted_for_any_host(fake_collector, workdir):
    # SEC-02 (audit-2 Phase E): fail-closed. This test previously asserted
    # the old behaviour — credentials attempted when the auth port was
    # never scanned — which is exactly the insecure case now removed.
    statuses, ids = _run_collects(
        workdir, "unscanned.db",
        hosts=[("10.0.0.1", []), ("10.0.0.2", [])],
        scanned_ports={80},
        creds=SSH_CREDS,
    )

    assert len(fake_collector.instances) == 0
    assert statuses[ids["10.0.0.1"]] == "not_scanned"
    assert statuses[ids["10.0.0.2"]] == "not_scanned"


def test_winrm_defaults_to_5986(fake_collector, workdir):
    statuses, ids = _run_collects(
        workdir, "winrm.db",
        hosts=[("10.0.0.1", [5986]), ("10.0.0.2", [5985])],
        scanned_ports={5985, 5986},
        creds=WINRM_CREDS,
    )

    assert len(fake_collector.instances) == 1, "only 5986 counts by default"
    assert statuses[ids["10.0.0.1"]] == "success"
    assert statuses[ids["10.0.0.2"]] == "no_service"


def test_insecure_http_winrm_counts_5985(fake_collector, workdir):
    statuses, ids = _run_collects(
        workdir, "winrm_http.db",
        hosts=[("10.0.0.1", [5985])],
        scanned_ports={5985},
        creds=WINRM_CREDS,
        allow_insecure_winrm_http=True,
    )

    assert len(fake_collector.instances) == 1
    assert statuses[ids["10.0.0.1"]] == "success"


def test_report_renders_the_no_service_text(workdir):
    async def scenario():
        db = await open_db(workdir / "report.db")
        try:
            scan_id, ids = await _seed(db, [("10.0.0.2", [])])
            await db.add_active_connections(scan_id, [], "no_service",
                                            host_id=ids["10.0.0.2"])
            generator = HTMLReportGenerator(db, reports_dir=str(workdir / "reports"))
            data = await generator._prepare_template_data(scan_id)
            from pathlib import Path
            html = Path(await generator.generate_report(scan_id)).read_text(encoding="utf-8")
            return data, html
        finally:
            await db.close()

    data, html = run(scenario())

    assert data["connection_status"] == "no_service"
    assert "the SSH/WinRM service was not reachable on this host" in html
    assert "no credentials were supplied" not in html