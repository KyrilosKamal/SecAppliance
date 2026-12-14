"""Audit Phase C — reliability & honesty (REL/INV/RISK/WEB/DOC/CVE-04).

Deterministic, offline: fakes and temp files only, no live network.
"""
import json
import socket
from pathlib import Path

import pytest

import core.remote_collector as rc
from core.network_scanner import NetworkScanner
from core.report_generator import (
    HTMLReportGenerator,
    build_findings,
    build_json_report,
)
from core.vuln_lookup import load_signature_db
from core.web_scanner import WebScanner
from tests.helpers import open_db, run

ROOT = Path(__file__).resolve().parent.parent
SIGNATURES = json.loads((ROOT / "config" / "signatures.json").read_text(encoding="utf-8"))


# ---------------------------------------------------------------- REL-01
class _FakeDB:
    def __init__(self):
        self.probed = None
        self.notes = None

    async def record_hosts_probed(self, scan_id, count):
        self.probed = count

    async def record_online_lookup(self, *a, **k):
        return "disabled"

    async def get_hosts(self, scan_id):
        return [{"id": 1, "ip_address": "10.0.0.1", "is_alive": True},
                {"id": 2, "ip_address": "10.0.0.2", "is_alive": True}]

    async def get_open_port_numbers(self, scan_id):
        return {1: {80}, 2: {80}}


def test_rel01_raising_host_counted_others_continue():
    scanner = NetworkScanner(_FakeDB(), discovery=False)
    done = []

    async def fake_collect(ip, scan_id, ports, credentials=None,
                           use_discovery=False):
        if ip == "10.0.0.2":
            raise RuntimeError("boom-host")
        done.append(ip)
        return "succeeded"

    scanner._scan_host_and_collect = fake_collect
    run(scanner.scan_targets(["10.0.0.1", "10.0.0.2"], 1, ports=[80]))
    hosts = scanner.coverage["hosts"]
    assert done == ["10.0.0.1"]                      # other host continued
    assert hosts["attempted"] == 2
    assert hosts["failed"] == 1 and hosts["succeeded"] == 1
    failures = scanner.coverage["failures"]
    assert failures and failures[0]["target"] == "10.0.0.2"
    assert "boom-host" in failures[0]["reason"]
    assert any("10.0.0.2" in n and "boom-host" in n
               for n in scanner.limitations)


def test_rel01_raising_web_assessment_counted(workdir):
    async def scenario():
        db = await open_db(workdir / "w.db")
        try:
            scan_id = await db.create_scan("10.0.0.0/30")
            for ip in ("10.0.0.1", "10.0.0.2"):
                await db.add_host_with_ports(
                    scan_id, ip, True, "h",
                    [{"port_number": 80, "protocol": "tcp",
                      "service_name": "HTTP", "banner": "HTTP"}])
            scanner = WebScanner(db)
            scanner.session = object()

            async def fake_scan_host(host, ports, sid):
                # Exercise the real per-port accounting via check_headers.
                raise RuntimeError("boom-web") if host.endswith(".2") else None

            # Use real scan_host accounting with a raising check_headers.
            async def raising_headers(host, port, is_https):
                if host.endswith(".2"):
                    raise RuntimeError("boom-web")
                return [], None

            scanner.check_headers = raising_headers
            scanner._is_tls_port = lambda h, p: _false()
            await scanner.scan_targets(["10.0.0.0/30"], ports=[80],
                                       scan_id=scan_id,
                                       scanned_ports={80})
            return scanner
        finally:
            await db.close()

    async def _false():
        return False

    scanner = run(scenario())
    web = scanner.coverage["web"]
    assert web["attempted"] == 2
    assert web["succeeded"] == 1 and web["failed"] == 1
    assert any(f["target"] == "10.0.0.2:80" and "boom-web" in f["reason"]
               for f in scanner.coverage["failures"])
    assert any("10.0.0.2:80" in n for n in scanner.limitations)


def test_rel01_status_partial_only_on_failure():
    from core.coverage import new_coverage, scan_status_for_coverage
    cov = new_coverage()
    assert scan_status_for_coverage(cov) == "completed"
    cov["hosts"]["skipped"] = 5          # discovery-dead skips are normal
    assert scan_status_for_coverage(cov) == "completed"
    cov["web"]["failed"] = 1
    assert scan_status_for_coverage(cov) == "partial"


def test_rel01_coverage_persisted_and_reported(workdir):
    from core.coverage import new_coverage
    cov = new_coverage()
    cov["hosts"].update(attempted=2, succeeded=1, failed=1, skipped=0)
    cov["web"].update(attempted=1, succeeded=0, failed=1, skipped=0)
    cov["failures"] = [{"kind": "host", "target": "10.0.0.2",
                        "reason": "RuntimeError: boom"}]

    async def scenario():
        db = await open_db(workdir / "c.db")
        try:
            scan_id = await db.create_scan("10.0.0.0/30")
            await db.add_host_with_ports(scan_id, "10.0.0.1", True, "h", [])
            await db.record_scan_coverage(scan_id, cov)
            await db.update_scan_status(scan_id, "partial")
            scan = await db.get_scan(scan_id)
            gen = HTMLReportGenerator(db, reports_dir=str(workdir / "r"))
            data = await gen._prepare_template_data(scan_id)
            return scan, data
        finally:
            await db.close()

    scan, data = run(scenario())
    assert scan["status"] == "partial"
    assert scan["coverage"]["hosts"]["failed"] == 1
    assert data["scan_status"] == "partial"
    assert data["coverage"]["web"]["failed"] == 1
    report = build_json_report(data, "3.0.0")
    assert report["scan"]["status"] == "partial"
    assert report["summary"]["coverage"]["hosts"]["attempted"] == 2


# ------------------------------------------------------- REL-02 / INV-03
class _Stream:
    def __init__(self, text="", status=0):
        self._text = text
        self.channel = type("C", (), {
            "recv_exit_status": lambda self_: status})()

    def read(self):
        return self._text.encode()


class _SSH:
    instances = []
    script = {}

    def __init__(self):
        self.closed = 0
        _SSH.instances.append(self)

    def set_missing_host_key_policy(self, p):
        pass

    def load_system_host_keys(self):
        pass

    def load_host_keys(self, p):
        pass

    def connect(self, target, **kw):
        err = _SSH.script.get("connect_error")
        if err:
            raise err

    def exec_command(self, command, timeout=None):
        out, err, status = _SSH.script.get(
            command, ("", "", 0))
        return None, _Stream(out, status), _Stream(err, status)

    def close(self):
        self.closed += 1


@pytest.fixture()
def fake_ssh(monkeypatch):
    _SSH.instances = []
    _SSH.script = {}
    monkeypatch.setattr(rc.paramiko, "SSHClient", _SSH)
    return _SSH


SS_ONE = ("Netid State Recv-Q Send-Q Local Peer Process\n"
          "tcp ESTAB 0 0 10.0.0.5:22 10.0.0.9:52134\n")
SS_EMPTY = "Netid State Recv-Q Send-Q Local Peer Process\n"


def test_rel02_ssh_success_records_and_zero(fake_ssh):
    fake_ssh.script = {"ss -tunp": (SS_ONE, "", 0)}
    result = rc.RemoteCollector().collect_connections(
        "10.0.0.5", "u", "p", auth_type="ssh")
    assert result.status == "success" and len(result) == 1
    fake_ssh.script = {"ss -tunp": (SS_EMPTY, "", 0)}
    result = rc.RemoteCollector().collect_connections(
        "10.0.0.5", "u", "p", auth_type="ssh")
    assert result.status == "success_empty" and result == []


@pytest.mark.parametrize("error,status", [
    (rc.paramiko.AuthenticationException("denied"), "auth_failure"),
    (socket.timeout("timed out"), "timeout"),
    (ConnectionRefusedError("refused"), "connection_failure"),
    (PermissionError("not permitted"), "permission_denied"),
])
def test_rel02_ssh_failure_classes(fake_ssh, error, status):
    fake_ssh.script = {"connect_error": error}
    result = rc.RemoteCollector().collect_connections(
        "10.0.0.5", "u", "p", auth_type="ssh")
    assert result.status == status and result == []
    assert result.detail


def test_inv03_ssh_missing_ss_netstat_fallback(fake_ssh):
    netstat = ("Proto Recv-Q Send-Q Local Address Foreign Address "
               "State PID/Program name\n"
               "tcp 0 0 10.0.0.5:22 10.0.0.9:52134 ESTABLISHED 812/sshd\n"
               "udp 0 0 0.0.0.0:68 0.0.0.0:* 123/dhclient\n")
    fake_ssh.script = {
        "ss -tunp": ("", "bash: ss: command not found", 127),
        "netstat -tunp": (netstat, "", 0),
    }
    result = rc.RemoteCollector().collect_connections(
        "10.0.0.5", "u", "p", auth_type="ssh")
    assert result.status == "success" and len(result) == 2
    assert result[0]["pid"] == 812 and result[0]["process_name"] == "sshd"
    assert "netstat" in result.detail


def test_inv03_ssh_missing_ss_and_netstat_unsupported(fake_ssh):
    fake_ssh.script = {
        "ss -tunp": ("", "ss: command not found", 127),
        "netstat -tunp": ("", "netstat: command not found", 127),
    }
    result = rc.RemoteCollector().collect_connections(
        "10.0.0.5", "u", "p", auth_type="ssh")
    assert result.status == "unsupported" and result == []


def test_inv03_ssh_ss_permission_and_garbage(fake_ssh):
    fake_ssh.script = {"ss -tunp": ("", "Operation not permitted", 1)}
    result = rc.RemoteCollector().collect_connections(
        "10.0.0.5", "u", "p", auth_type="ssh")
    assert result.status == "permission_denied"
    fake_ssh.script = {"ss -tunp": ("total garbage\nmore junk\n", "", 0)}
    result = rc.RemoteCollector().collect_connections(
        "10.0.0.5", "u", "p", auth_type="ssh")
    assert result.status == "parse_error"


class _WinRMResult:
    def __init__(self, status=0, out=b"", err=b""):
        self.status_code = status
        self.std_out = out
        self.std_err = err


class _WinRMSession:
    result = None
    error = None
    scripts = []

    def __init__(self, *a, **k):
        pass

    def run_ps(self, script):
        _WinRMSession.scripts.append(script)
        if _WinRMSession.error:
            raise _WinRMSession.error
        return _WinRMSession.result


@pytest.fixture()
def fake_winrm(monkeypatch):
    _WinRMSession.result = None
    _WinRMSession.error = None
    _WinRMSession.scripts = []
    monkeypatch.setattr(rc.winrm, "Session", _WinRMSession)
    return _WinRMSession


def _winrm(fake_winrm, payload, status=0, err=b""):
    out = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    fake_winrm.result = _WinRMResult(status, out, err)
    return rc.RemoteCollector().collect_connections(
        "10.0.0.5", "u", "p", auth_type="winrm")


def test_rel02_winrm_null_and_single_object(fake_winrm):
    # INV-03: null connections/processes -> success-zero, not a crash.
    result = _winrm(fake_winrm, {"connections": None, "processes": None})
    assert result.status == "success_empty" and result == []
    result = _winrm(fake_winrm, b"null")
    assert result.status == "success_empty"
    conn = {"LocalAddress": "10.0.0.5", "LocalPort": 445,
            "RemoteAddress": "10.0.0.9", "RemotePort": 50000,
            "State": "Established", "OwningProcess": 42}
    result = _winrm(fake_winrm, {"connections": conn,
                                 "processes": {"Id": 42, "Name": "System"}})
    assert result.status == "success" and len(result) == 1
    assert result[0]["process_name"] == "System"
    # Script forces arrays and stops on error (no silent null).
    assert "@(Get-NetTCPConnection" in fake_winrm.scripts[-1]
    assert "ErrorActionPreference" in fake_winrm.scripts[-1]


@pytest.mark.parametrize("err,status", [
    (b"Get-NetTCPConnection : Access is denied", "permission_denied"),
    (b"The term 'Get-NetTCPConnection' is not recognized", "unsupported"),
    (b"401 Unauthorized", "auth_failure"),
    (b"Get-NetTCPConnection failed mysteriously", "command_failure"),
])
def test_inv03_winrm_command_failure_classified(fake_winrm, err, status):
    result = _winrm(fake_winrm, b"", status=1, err=err)
    assert result.status == status and result == []
    assert result.detail


def test_rel02_winrm_parse_error_and_unsupported_auth(fake_winrm):
    assert _winrm(fake_winrm, b"{not json").status == "parse_error"
    assert _winrm(fake_winrm, {"connections": "nope"}).status == "parse_error"
    result = rc.RemoteCollector().collect_connections(
        "10.0.0.5", "u", "p", auth_type="telnet")
    assert result.status == "unsupported"


def test_rel02_caller_success_zero_not_failed(workdir, monkeypatch):
    """Caller: success-zero stores success_empty; auth failure stores its
    own status — the two are never collapsed."""

    async def scenario(result):
        db = await open_db(workdir / f"{result.status}.db")
        try:
            scan_id = await db.create_scan("10.0.0.5")
            host_id = await db.add_host_with_ports(
                scan_id, "10.0.0.5", True, "h",
                [{"port_number": 22, "protocol": "tcp"}])
            scanner = NetworkScanner(db, discovery=False)
            # SEC-02: fail-closed collection needs the auth port scanned
            # and open before the (faked) collector may run.
            scanner.scanned_ports = {22}
            monkeypatch.setattr(
                rc.RemoteCollector, "collect_connections",
                lambda self, *a, **k: result)
            await scanner.collect_and_store_active_connections(
                scan_id, "10.0.0.5",
                {"username": "u", "password": "p", "auth_type": "ssh"},
                host_id=host_id)
            cursor = await db.connection.execute(
                "SELECT collection_status FROM active_connections")
            rows = [r[0] for r in await cursor.fetchall()]
            gen = HTMLReportGenerator(db, reports_dir=str(workdir / "r"))
            data = await gen._prepare_template_data(scan_id)
            return rows, data, scanner
        finally:
            await db.close()

    rows, data, _ = run(scenario(rc.CollectionResult("success_empty", [])))
    assert rows == ["success_empty"]
    assert data["connection_status"] == "success_empty"
    assert data["active_connections"] == []

    rows, data, scanner = run(scenario(rc.CollectionResult(
        "auth_failure", [], detail="authentication failed")))
    assert rows == ["auth_failure"]
    assert data["connection_status"] == "auth_failure"
    assert any("auth_failure" in n for n in scanner.limitations)


# ---------------------------------------------------------------- INV-05
def test_inv05_valid_signatures_pass():
    from core.signatures import validate_signatures
    cleaned, errors = validate_signatures(SIGNATURES)
    assert errors == []
    assert len(cleaned["ports"]) == len(SIGNATURES["ports"])


@pytest.mark.parametrize("mutate,needle", [
    (lambda d: d["headers"][0].pop("severity"), "severity"),
    (lambda d: d["headers"][0].update(severity="Severe"), "severity"),
    (lambda d: d["ports"].append(dict(d["ports"][0])), "duplicate"),
    (lambda d: d["ports"][0].update(port=99999), "port"),
    (lambda d: d["ssl_errors"].append(dict(d["ssl_errors"][0])), "duplicate"),
    (lambda d: d.pop("headers"), "headers"),
    (lambda d: d["headers"][0].update(type="sometimes"), "type"),
])
def test_inv05_invalid_signatures_dropped_with_errors(mutate, needle):
    from core.signatures import validate_signatures
    data = json.loads(json.dumps(SIGNATURES))
    mutate(data)
    cleaned, errors = validate_signatures(data)
    assert errors and any(needle in e.lower() for e in errors)
    # Invalid-severity entry is dropped, never silently INFO.
    assert all(str(e.get("severity", "")).lower() != "severe"
               for section in cleaned.values() for e in section)


def test_inv05_missing_and_malformed_signature_file(workdir):
    from core.signatures import load_signatures_file
    cleaned, errors = load_signatures_file(workdir / "nope.json")
    assert errors and cleaned == {"headers": [], "ports": [],
                                  "ssl_errors": []}
    bad = workdir / "bad.json"
    bad.write_text("{oops", encoding="utf-8")
    cleaned, errors = load_signatures_file(bad)
    assert errors


def test_inv05_web_scanner_records_signature_limitation(workdir):
    bad = workdir / "sig.json"
    data = json.loads(json.dumps(SIGNATURES))
    data["headers"][0]["severity"] = "Severe"
    bad.write_text(json.dumps(data), encoding="utf-8")

    async def scenario():
        db = await open_db(workdir / "s.db")
        try:
            scanner = WebScanner(db, signatures_path=str(bad))
            return scanner
        finally:
            await db.close()

    scanner = run(scenario())
    assert scanner.signature_errors
    assert any("signature" in n.lower() for n in scanner.limitations)
    assert all(h["name"] != "Strict-Transport-Security"
               for h in scanner.signatures["headers"])


def test_inv05_cve_signature_validation(workdir):
    from core.signatures import validate_cve_signatures
    good = {"signatures": [{
        "cve": "CVE-2000-0001", "product": "x", "aliases": ["x"],
        "affected": {"fixed": "2.0"}, "severity": "HIGH",
        "title": "t", "description": "d", "remediation": "r"}]}
    cleaned, errors = validate_cve_signatures(good)
    assert errors == [] and len(cleaned) == 1
    for mutate in (
            lambda d: d["signatures"][0].update(severity="Severe"),
            lambda d: d["signatures"][0].pop("affected"),
            lambda d: d["signatures"][0].update(affected={"fixed": "banana"}),
            lambda d: d["signatures"].append(dict(d["signatures"][0])),
            lambda d: d["signatures"][0].update(aliases="x"),
    ):
        data = json.loads(json.dumps(good))
        mutate(data)
        cleaned, errors = validate_cve_signatures(data)
        assert errors, mutate
    # load_signature_db surfaces validation as error (report limitation),
    # keeping the valid entries.
    mixed = json.loads(json.dumps(good))
    mixed["signatures"].append({"cve": "CVE-2000-0002"})
    path = workdir / "cve.json"
    path.write_text(json.dumps(mixed), encoding="utf-8")
    db = load_signature_db(path)
    assert db["error"] and len(db["signatures"]) == 1


# ------------------------------------------------------------- RISK-01/02
def test_risk01_exposure_source_and_honest_wording():
    findings = build_findings([], [], [
        {"ip_address": "10.0.0.1", "port": 445},
        {"ip_address": "10.0.0.1", "port": 3389},
    ], SIGNATURES)
    assert [f["source"] for f in findings] == ["exposure", "exposure"]
    assert [f["severity"] for f in findings] == ["HIGH", "HIGH"]  # unchanged
    blob = json.dumps(findings).lower()
    assert "smbv1 is enabled" not in blob
    assert "nla is disabled" not in blob
    assert "not verified" in blob or "does not" in blob


def test_risk01_02_exposure_subtotal_and_completeness(workdir):
    from core.coverage import new_coverage

    async def scenario(with_coverage):
        db = await open_db(workdir / ("cov.db" if with_coverage else "plain.db"))
        try:
            scan_id = await db.create_scan("10.0.0.0/30", cve_mode="offline")
            await db.add_host_with_ports(
                scan_id, "10.0.0.1", True, "h",
                [{"port_number": 445, "protocol": "tcp",
                  "service_name": "SMB", "banner": "SMB"}])
            if with_coverage:
                cov = new_coverage()
                cov["hosts"].update(attempted=2, succeeded=1, failed=1)
                cov["web"].update(attempted=1, succeeded=0, failed=1)
                await db.record_scan_coverage(scan_id, cov)
                await db.update_scan_status(scan_id, "partial")
            gen = HTMLReportGenerator(db, reports_dir=str(workdir / "r"))
            return await gen._prepare_template_data(scan_id)
        finally:
            await db.close()

    plain = run(scenario(False))
    partial = run(scenario(True))
    assert partial["exposure_findings_count"] == 1
    assert partial["exposure_breakdown"]["HIGH"] == 1
    assert partial["risk_score"] == plain["risk_score"]   # score unchanged
    text = partial["completeness_text"]
    assert "partial" in text.lower() and "failed" in text.lower()
    assert "offline" in text.lower()
    report = build_json_report(partial, "3.0.0")
    assert report["summary"]["exposure_findings_count"] == 1
    assert report["summary"]["completeness"] == text


# ---------------------------------------------------------------- WEB-04
def test_web04_coverage_note_in_report_limitations(workdir):
    async def scenario():
        db = await open_db(workdir / "web.db")
        try:
            scan_id = await db.create_scan("10.0.0.1", cve_mode="offline")
            await db.add_host_with_ports(scan_id, "10.0.0.1", True, "h", [])
            gen = HTMLReportGenerator(db, reports_dir=str(workdir / "r"))
            data = await gen._prepare_template_data(scan_id)
            paths = await gen.generate_reports(scan_id, ["html", "json"],
                                               tool_version="3.0.0")
            return data, paths
        finally:
            await db.close()

    data, paths = run(scenario())
    notes = " ".join(data["scan_notes"])
    for needle in ("SQL injection", "XSS", "authentication bypass", "SSRF",
                   "file upload", "business logic", "DAST"):
        assert needle in notes
    html = Path(paths["paths"]["html"]).read_text(encoding="utf-8")
    assert "SQL injection" in html and "business logic" in html
    report = json.loads(Path(paths["paths"]["json"]).read_text(encoding="utf-8"))
    assert "SSRF" in " ".join(report["scan_limitations"])


def test_web04_docs_state_untested_classes():
    for name in ("README.md", "docs/index.html"):
        text = (ROOT / name).read_text(encoding="utf-8")
        for needle in ("SQL injection", "XSS", "SSRF", "business logic"):
            assert needle in text, (name, needle)


# ---------------------------------------------------------------- CVE-04
def test_cve04_product_only_separate_count_and_label(workdir):
    async def scenario():
        db = await open_db(workdir / "cve.db")
        try:
            scan_id = await db.create_scan("10.0.0.1", cve_mode="online")
            host_id = await db.add_host_with_ports(scan_id, "10.0.0.1",
                                                   True, "h", [])
            await db.add_online_cves(host_id, [
                {"cve_id": "CVE-2099-1", "summary": "confirmed",
                 "severity": "CRITICAL", "cvss_score": 9.8,
                 "match_type": "range", "confidence": "high"},
                {"cve_id": "CVE-2099-2", "summary": "maybe",
                 "severity": "CRITICAL", "cvss_score": 9.8,
                 "match_type": "product", "confidence": "low"},
            ])
            gen = HTMLReportGenerator(db, reports_dir=str(workdir / "r"))
            data = await gen._prepare_template_data(scan_id)
            paths = await gen.generate_reports(scan_id, ["html"],
                                               tool_version="3.0.0")
            return data, Path(paths["paths"]["html"]).read_text("utf-8")
        finally:
            await db.close()

    data, html = run(scenario())
    assert data["online_cves_count"] == 1                 # KPI excludes it
    assert data["online_product_only_count"] == 1
    assert data["online_cves_total_count"] == 2
    product = [c for c in data["online_cves"]
               if c["cve_id"] == "CVE-2099-2"][0]
    assert product["informational"] is True
    assert "product-only" in product["severity_label"].lower()
    assert "informational" in html.lower()
    report = build_json_report(data, "3.0.0")
    assert report["summary"]["online_cve_findings_count"] == 1
    assert report["summary"]["online_product_only_count"] == 1


# ------------------------------------------------------------------ DOCs
def test_doc01_security_policy_matches_implementation():
    text = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    for needle in ("3.4.x", "--online", "vulnerability.circl.lu",
                   "known_exploited_vulnerabilities.json",
                   "api.first.org", "7 days", "SECAPPLIANCE_DATA_DIR",
                   "SECAPPLIANCE_PASSWORD", "--accept-unknown-hosts",
                   "--accept-invalid-certs", "--allow-insecure-winrm-http",
                   "5986"):
        assert needle in text, needle
    assert "on by default" not in text
    assert "2.6.x" not in text


def test_doc02_todo_no_stale_ci_line():
    text = (ROOT / "docs" / "TODO.md").read_text(encoding="utf-8")
    assert "CI quality gates" not in text
    assert "Audit Phases" in text


def test_rel01_web_connection_refused_is_skipped_not_failed(workdir):
    """A closed uncovered web port is not-testable/skipped, not a
    failure that makes every such scan partial."""
    async def scenario():
        db = await open_db(workdir / "refused.db")
        try:
            scan_id = await db.create_scan("10.0.0.1")
            await db.add_host_with_ports(
                scan_id, "10.0.0.1", True, "h",
                [{"port_number": 80, "protocol": "tcp",
                  "service_name": "HTTP", "banner": "HTTP"}])
            scanner = WebScanner(db)
            scanner.session = object()

            async def refused(url, ssl_context, port):
                raise ConnectionRefusedError("refused")

            scanner._fetch_headers = refused
            scanner._is_tls_port = lambda h, p: _false()
            await scanner.scan_host("10.0.0.1", [80], scan_id)
            return scanner
        finally:
            await db.close()

    async def _false():
        return False

    scanner = run(scenario())
    web = scanner.coverage["web"]
    assert web == {"attempted": 1, "succeeded": 0, "failed": 0,
                   "skipped": 1}
    assert scanner.coverage["failures"] == []
