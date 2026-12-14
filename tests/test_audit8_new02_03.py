"""Audit-8 NEW-02 (6to4 scope consistency) + NEW-03 (TLS cert reporting)."""
import ipaddress

import pytest

import core.web_scanner as ws
from tests.helpers import run
from utils.scope import (count_hosts, filter_excluded_addresses,
                         is_internal_target, normalize_network,
                         parse_excludes)


# NEW-02 -------------------------------------------------------------------
def test_new02_normalize_network_unwraps_6to4():
    assert normalize_network(
        ipaddress.ip_network("2002:0a00::/24")) == ipaddress.ip_network(
            "10.0.0.0/8")
    assert normalize_network(
        ipaddress.ip_network("2002:0a14:1e28::1/128")) == \
        ipaddress.ip_network("10.20.30.40/32")
    assert normalize_network(
        ipaddress.ip_network("2002::/16")) == ipaddress.ip_network(
            "0.0.0.0/0")
    # Prefix inside the embedded IPv4: /40 -> embedded /24.
    assert normalize_network(
        ipaddress.ip_network("2002:0a14:1e00::/40")) == \
        ipaddress.ip_network("10.20.30.0/24")
    # Non-6to4 and broader-than-6to4 networks pass through unchanged.
    assert normalize_network(
        ipaddress.ip_network("2001:db8::/32")) == ipaddress.ip_network(
            "2001:db8::/32")
    assert normalize_network(
        ipaddress.ip_network("2000::/15")) == ipaddress.ip_network(
            "2000::/15")


@pytest.mark.parametrize("target,expected", [
    ("2002:0a14:1e28::1", True),    # embeds 10.20.30.40
    ("2002:7f00:0001::1", True),    # embeds 127.0.0.1
    ("2002:c0a8:0101::1", True),    # embeds 192.168.1.1
    ("2002:cb00:7101::1", False),   # embeds 203.0.113.1 (public)
    ("2002:0a00::/24", True),       # whole embedded 10.0.0.0/8
    ("2002:0a00::/23", False),      # embedded 10.0.0.0/7 spills outside
    ("2002::/16", False),           # embeds all of IPv4
])
def test_new02_is_internal_target_6to4(target, expected):
    assert is_internal_target(target) is expected


def test_new02_count_hosts_6to4_with_ipv4_exclusions():
    excludes = parse_excludes(["10.0.0.0/8"])
    # Single 6to4 host embedding an excluded IPv4: not counted.
    assert count_hosts("2002:0a14:1e28::1", excludes) == 0
    # Every host in the 6to4 range embeds 10.x: all excluded.
    assert count_hosts("2002:0a00::/24", excludes) == 0
    # Small 6to4 range, all embedding the excluded address.
    assert count_hosts("2002:0a14:1e28::/127", excludes) == 0
    assert count_hosts("2002:0a14:1e28::/127", []) == 2
    # Partial exclusion: half the embedded space excluded, rest counted
    # (capped by limit, proving it is neither 0 nor fully excluded).
    assert count_hosts("2002:0a00::/24",
                       parse_excludes(["10.0.0.0/9"]), limit=10) == 11
    # Public embedded address is not cut by a private exclusion.
    assert count_hosts("2002:cb00:7101::1", excludes) == 1


def test_new02_count_hosts_ipv4_target_with_6to4_exclusion():
    assert count_hosts("10.0.0.0/24",
                       parse_excludes(["2002:0a00::/24"])) == 0
    assert count_hosts("10.20.30.40",
                       parse_excludes(["2002:0a14:1e28::/64"])) == 0
    assert count_hosts("10.20.30.0/24",
                       parse_excludes(["2002:0a14:1e00::/40"])) == 0
    assert count_hosts("192.168.1.0/24",
                       parse_excludes(["2002:0a00::/24"])) == 254


def test_new02_filter_excluded_6to4():
    allowed, excluded = filter_excluded_addresses(
        ["2002:0a14:1e28::1", "2002:cb00:7101::1"],
        parse_excludes(["10.0.0.0/8"]))
    assert allowed == ["2002:cb00:7101::1"]
    assert excluded == ["2002:0a14:1e28::1"]


# NEW-03 -------------------------------------------------------------------
class _FakeSSLObject:
    def __init__(self, der):
        self._der = der

    def getpeercert(self, binary_form=False):
        return self._der


class _FakeWriter:
    def __init__(self, der, peer):
        self._der = der
        self._peer = peer

    def get_extra_info(self, name):
        if name == "ssl_object":
            return _FakeSSLObject(self._der)
        if name == "peername":
            return (self._peer, 443)
        return None

    def close(self):
        pass

    async def wait_closed(self):
        return None


def _scanner_with_fake_tls(monkeypatch, der):
    scanner = ws.WebScanner(None, offline=True)

    async def fake_pinned_connect(host, port, context, validated,
                                  timeout=None):
        return None, _FakeWriter(der, validated[0])

    async def fake_protocols(host, port, addresses=None):
        return {"baseline_ok": True,
                "results": {"TLSv1.0": "accepted", "TLSv1.2": "accepted",
                            "TLSv1.3": "accepted"},
                "peers": {"TLSv1.0": addresses[0]},
                "details": {}}

    async def fake_ciphers(host, port, protocol_result, addresses=None):
        return {"results": {}, "ciphers": {}, "peers": {}, "details": {}}

    monkeypatch.setattr(ws, "pinned_connect", fake_pinned_connect)
    scanner.scan_protocols = fake_protocols
    scanner.scan_ciphers = fake_ciphers
    return scanner


def test_new03_unparseable_certificate_is_not_tested(monkeypatch):
    scanner = _scanner_with_fake_tls(monkeypatch, b"not a certificate")
    findings = run(scanner.check_ssl(
        "app.example.test", 443, addresses=["127.0.0.1"]))
    notes = [n for n in scanner.limitations if "127.0.0.1" in n]
    assert any("not tested" in n and "certificate" in n.lower()
               and "pars" in n.lower() for n in notes), scanner.limitations
    # Protocol probing still ran and is reported accurately: the TLS 1.0
    # finding exists and no limitation claims protocol/cipher checks
    # were not assessed for this backend.
    assert any("TLS 1.0" in (f.get("description") or "")
               for f in findings), findings
    assert not any("protocol/cipher" in n and "not" in n
                   for n in scanner.limitations), scanner.limitations


def test_new03_inspect_certificate_reports_success(monkeypatch):
    scanner = ws.WebScanner(None, offline=True)
    findings = []
    # NEW-05: explicit state instead of a bare False.
    assert scanner._inspect_certificate(
        findings, "app.example.test", 443, b"garbage") == \
        "certificate_unparseable"
    assert findings == []


def test_new03_connect_failure_limitation_is_precise(monkeypatch):
    scanner = ws.WebScanner(None, offline=True)

    async def failing_connect(host, port, context, validated,
                              timeout=None):
        raise ConnectionRefusedError("refused")

    async def fake_protocols(host, port, addresses=None):
        return {"baseline_ok": False, "results": {}, "peers": {},
                "details": {}}

    monkeypatch.setattr(ws, "pinned_connect", failing_connect)
    scanner.scan_protocols = fake_protocols
    run(scanner.check_ssl("app.example.test", 443,
                          addresses=["127.0.0.1"]))
    notes = [n for n in scanner.limitations if "127.0.0.1" in n]
    assert any("not tested" in n and "certificate" in n.lower()
               for n in notes), scanner.limitations
    # The certificate-inspection limitation must not overstate that
    # protocol/cipher configuration was not assessed; those probes
    # run independently and report their own limitations.
    assert not any("protocol/cipher configuration was not assessed" in n
                   for n in scanner.limitations), scanner.limitations


def test_integration_audit8_cli(monkeypatch, workdir):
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
