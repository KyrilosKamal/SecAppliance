"""Audit-9 NEW-04 (mapped counting) + NEW-05 (TLS failure states)."""
import ipaddress

import pytest

import core.web_scanner as ws
from tests.helpers import run
from utils.scope import count_hosts, parse_excludes


# NEW-04 -------------------------------------------------------------------
@pytest.mark.parametrize("prefix,expected", [
    (120, 255), (126, 3), (127, 2), (128, 1),
])
def test_new04_mapped_count_matches_scanner_hosts(prefix, expected):
    target = f"::ffff:192.0.2.0/{prefix}"
    # Ground truth: what NetworkScanner expands via network.hosts().
    assert len(list(ipaddress.ip_network(target).hosts())) == expected
    assert count_hosts(target) == expected


def test_new04_mapped_exclusions_translated():
    target = "::ffff:192.0.2.0/120"  # hosts .1-.255 (255)
    # IPv4 exclusion covering .0-.127 cuts .1-.127 -> 128 remain.
    assert count_hosts(target, parse_excludes(["192.0.2.0/25"])) == 128
    # Same exclusion written in mapped form.
    assert count_hosts(
        target, parse_excludes(["::ffff:192.0.2.0/121"])) == 128
    # Broadcast-equivalent .255 IS a scanned host in IPv6 form.
    assert count_hosts(target, parse_excludes(["192.0.2.255"])) == 254
    # .0 is the excluded anycast address: excluding it changes nothing.
    assert count_hosts(target, parse_excludes(["192.0.2.0"])) == 255
    # Whole embedded range excluded.
    assert count_hosts(target, parse_excludes(["192.0.2.0/24"])) == 0
    # /126 hosts .1-.3; excluding .2 leaves 2.
    assert count_hosts("::ffff:192.0.2.0/126",
                       parse_excludes(["192.0.2.2"])) == 2


def test_new04_max_hosts_exact_boundary():
    target = "::ffff:192.0.2.0/120"
    assert count_hosts(target, [], limit=254) == 255  # exceeds 254
    assert count_hosts(target, [], limit=255) == 255  # exactly fits


def test_new04_cli_max_hosts_boundary(monkeypatch, workdir):
    import main as main_module
    from tests.test_cli import _error_lines, _invoke

    reached = {}

    class _FakeScanner:
        def __init__(self, *args, **kwargs):
            reached["constructed"] = True
            raise RuntimeError("stop here")

    monkeypatch.setattr(main_module, "NetworkScanner", _FakeScanner)
    # ::ffff:10.0.0.0/126 expands to 3 hosts, not the IPv4 /30 count of 2.
    result, captured = _invoke(
        ["-t", "::ffff:10.0.0.0/126", "--max-hosts", "2"], monkeypatch)
    assert result.exit_code == 1
    assert any("more than 2" in line for line in _error_lines(captured))
    assert "constructed" not in reached

    _invoke(["-t", "::ffff:10.0.0.0/126", "--max-hosts", "3"], monkeypatch)
    assert reached.get("constructed") is True


# NEW-05 -------------------------------------------------------------------
class _FakeSSLObject:
    def __init__(self, der):
        self._der = der

    def getpeercert(self, binary_form=False):
        return self._der


class _FakeWriter:
    def __init__(self, ssl_obj, peer="127.0.0.1"):
        self._ssl_obj = ssl_obj
        self._peer = peer

    def get_extra_info(self, name):
        if name == "ssl_object":
            return self._ssl_obj
        if name == "peername":
            return (self._peer, 443)
        return None

    def close(self):
        pass

    async def wait_closed(self):
        return None


def _scanner(monkeypatch, connect):
    scanner = ws.WebScanner(None, offline=True)

    async def fake_protocols(host, port, addresses=None):
        return {"baseline_ok": True,
                "results": {"TLSv1.2": "accepted"}, "peers": {},
                "details": {}}

    async def fake_ciphers(host, port, protocol_result, addresses=None):
        return {"results": {}, "ciphers": {}, "peers": {}, "details": {}}

    monkeypatch.setattr(ws, "pinned_connect", connect)
    scanner.scan_protocols = fake_protocols
    scanner.scan_ciphers = fake_ciphers
    return scanner


def _connect_returning(writer):
    async def connect(host, port, context, validated, timeout=None):
        return None, writer
    return connect


def _backend_notes(scanner):
    return [n for n in scanner.limitations if "127.0.0.1" in n
            and "not tested" in n]


@pytest.mark.parametrize("ssl_obj", [None, _FakeSSLObject(None),
                                     _FakeSSLObject(b"")])
def test_new05_missing_certificate_is_not_connection_failure(
        monkeypatch, ssl_obj):
    scanner = _scanner(monkeypatch,
                       _connect_returning(_FakeWriter(ssl_obj)))
    run(scanner.check_ssl("app.example.test", 443,
                          addresses=["127.0.0.1"]))
    notes = _backend_notes(scanner)
    assert any("no peer certificate" in n for n in notes), notes
    assert not any("could not connect" in n for n in notes), notes


def test_new05_analysis_exception_is_not_connection_failure(monkeypatch):
    scanner = _scanner(
        monkeypatch,
        _connect_returning(_FakeWriter(_FakeSSLObject(b"der-bytes"))))

    def boom(der, host):
        raise RuntimeError("unexpected analyser failure")

    monkeypatch.setattr(ws, "analyze_certificate", boom)
    run(scanner.check_ssl("app.example.test", 443,
                          addresses=["127.0.0.1"]))
    notes = _backend_notes(scanner)
    assert any("analysis failed" in n for n in notes), notes
    assert not any("could not connect" in n for n in notes), notes
    assert not any("could not be parsed" in n for n in notes), notes


def test_new05_unparseable_and_connect_states_stay_distinct(monkeypatch):
    scanner = _scanner(
        monkeypatch,
        _connect_returning(_FakeWriter(_FakeSSLObject(b"garbage"))))
    run(scanner.check_ssl("app.example.test", 443,
                          addresses=["127.0.0.1"]))
    notes = _backend_notes(scanner)
    assert any("could not be parsed" in n for n in notes), notes
    assert not any("could not connect" in n for n in notes), notes

    async def failing(host, port, context, validated, timeout=None):
        raise ConnectionRefusedError("refused")

    scanner = _scanner(monkeypatch, failing)
    run(scanner.check_ssl("app.example.test", 443,
                          addresses=["127.0.0.1"]))
    notes = _backend_notes(scanner)
    assert any("could not connect" in n for n in notes), notes


def test_new05_inspected_certificate_has_no_limitation(monkeypatch):
    scanner = _scanner(
        monkeypatch,
        _connect_returning(_FakeWriter(_FakeSSLObject(b"der-bytes"))))
    monkeypatch.setattr(ws, "analyze_certificate",
                        lambda der, host: {"facts": True})
    monkeypatch.setattr(ws, "certificate_findings", lambda facts: [])
    run(scanner.check_ssl("app.example.test", 443,
                          addresses=["127.0.0.1"]))
    assert _backend_notes(scanner) == [], scanner.limitations


def test_new05_inspect_certificate_returns_explicit_states(monkeypatch):
    scanner = ws.WebScanner(None, offline=True)
    assert scanner._inspect_certificate(
        [], "app.example.test", 443, b"garbage") == \
        "certificate_unparseable"

    def boom(der, host):
        raise RuntimeError("boom")

    monkeypatch.setattr(ws, "analyze_certificate", boom)
    assert scanner._inspect_certificate(
        [], "app.example.test", 443, b"der") == \
        "certificate_analysis_failed"

    monkeypatch.setattr(ws, "analyze_certificate",
                        lambda der, host: {"facts": True})
    monkeypatch.setattr(ws, "certificate_findings", lambda facts: [])
    assert scanner._inspect_certificate(
        [], "app.example.test", 443, b"der") == "certificate_inspected"


def test_integration_audit9_cli(monkeypatch, workdir):
    import json as _json

    from typer.testing import CliRunner

    from main import app
    from tests.test_integration_phase_a import _ThreadedServer, _read_request

    runner = CliRunner()
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(workdir / "data"))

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
    assert result.exit_code in (0, 2), result.output
    reports = list(out_dir.glob("*.json"))
    assert reports, result.output
    payload = _json.loads(reports[0].read_text())
    assert payload["scan"]["status"] == "completed"
    assert list(out_dir.glob("*.html")) and list(out_dir.glob("*.sarif"))
