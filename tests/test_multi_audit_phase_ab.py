"""Multi-model audit Phase A+B (v3.3.5): rows 1,3,26,35,13,27,46 + 4,9,11,12,10,16,2."""
import asyncio
import errno
import ipaddress
import logging
import time

import pytest

import core.network_scanner as ns
import core.web_scanner as ws
from core.online_cve import parse_banner
from core.versioning import compare_versions, parse_version
from core.vuln_lookup import get_vulns_for_service
from tests.helpers import run
from utils.logger import ColoredFormatter, sanitize_log_value
from utils.scope import (
    count_hosts, filter_excluded_addresses, is_excluded, is_internal_target,
    normalize_address, normalize_network, parse_excludes,
)


# Row 1 + 46: NAT64 / IPv4-compatible unwrapping ---------------------------
@pytest.mark.parametrize("address,embedded", [
    ("64:ff9b::10.0.0.1", "10.0.0.1"),          # NAT64 well-known prefix
    ("64:ff9b:1:a00:1::", "10.0.0.1"),          # NAT64 local-use /48
    ("::10.0.0.1", "10.0.0.1"),                 # IPv4-compatible
    ("::ffff:10.0.0.1", "10.0.0.1"),
    ("2002:0a00:0001::", "10.0.0.1"),
])
def test_row1_transition_forms_unwrap(address, embedded):
    assert str(normalize_address(ipaddress.ip_address(address))) == embedded
    assert is_excluded(address, parse_excludes(["10.0.0.0/8"]))
    # Reverse: transition-form exclusion catches the plain IPv4 address.
    assert is_excluded(embedded, parse_excludes([address]))


def test_row1_loopback_and_unspecified_not_unwrapped():
    assert str(normalize_address(ipaddress.ip_address("::1"))) == "::1"
    assert str(normalize_address(ipaddress.ip_address("::"))) == "::"
    assert not is_excluded("0.0.0.1", parse_excludes(["::1"]))


@pytest.mark.parametrize("network,expected", [
    ("64:ff9b::a00:0/104", "10.0.0.0/8"),
    ("64:ff9b:1:a00::/56", "10.0.0.0/8"),
    ("::a00:0/104", "10.0.0.0/8"),
    ("64:ff9b::a00:1/128", "10.0.0.1/32"),
])
def test_row1_normalize_network(network, expected):
    assert str(normalize_network(ipaddress.ip_network(network))) == expected


def test_row1_count_hosts_nat64_and_compat():
    # IPv6 hosts() semantics preserved; IPv4 exclusion translated in.
    for target in ("64:ff9b::c000:200/120", "::c000:200/120"):
        assert count_hosts(target) == 255
        assert count_hosts(target, parse_excludes(["192.0.2.0/25"])) == 128
        assert count_hosts(target, parse_excludes(["192.0.2.0/24"])) == 0
    # Local-use NAT64: embedded field at bits 48-80.
    target = "64:ff9b:1:c000:200::/72"  # embedded 192.0.2.0/24, suffix varies
    total = count_hosts(target)
    assert total > 0
    assert count_hosts(target, parse_excludes(["192.0.2.0/24"])) == 0
    assert count_hosts(target, parse_excludes(["192.0.2.0/25"])) == (total + 1) // 2


def test_row1_internal_classification_and_filter():
    assert is_internal_target("64:ff9b::a00:1")
    assert is_internal_target("::a00:1")
    assert not is_internal_target("64:ff9b::808:808")
    allowed, dropped = filter_excluded_addresses(
        ["64:ff9b::10.0.0.1", "8.8.8.8"], parse_excludes(["10.0.0.0/8"]))
    assert allowed == ["8.8.8.8"] and dropped == ["64:ff9b::10.0.0.1"]


def test_row46_scope_property_sweep():
    # Every transition form of an excluded address is excluded, and the
    # same form of a public address is not (prefix/zone variations incl.).
    forms = ["::ffff:{ip}", "2002:{hex}::", "64:ff9b::{ip}",
             "64:ff9b:1:{hex}::", "::{ip}"]
    for ip in ("10.1.2.3", "172.16.0.9", "192.168.1.1"):
        hexform = format(int(ipaddress.ip_address(ip)), "08x")
        hexform = f"{hexform[:4]}:{hexform[4:]}"
        for form in forms:
            addr = form.format(ip=ip, hex=hexform)
            assert is_excluded(addr, parse_excludes([ip])), addr
            assert not is_excluded(addr, parse_excludes(["8.8.8.0/24"])), addr


# Row 3: banner ReDoS cap ---------------------------------------------------
def test_row3_parse_banner_caps_hostile_input():
    hostile = "a." * 4000
    start = time.perf_counter()
    assert parse_banner(hostile) is None
    assert time.perf_counter() - start < 0.05
    # Real banners still parse; a product beyond the cap is not chased.
    assert parse_banner("nginx/1.18.0") == ("nginx", "1.18.0")
    assert parse_banner("x" * 300 + " nginx/1.18.0") is None


# Row 26: digit cap ----------------------------------------------------------
def test_row26_huge_digit_version_rejected_not_raised():
    huge = "1." + "9" * 5000
    assert parse_version(huge) is None
    assert compare_versions(huge, "1.0") is None
    assert compare_versions("1.0-rc" + "9" * 5000, "1.0") is None
    assert compare_versions("2.4.49", "2.4.50") == -1


# Row 35: alias left boundary -------------------------------------------------
def test_row35_alias_needs_left_boundary():
    assert get_vulns_for_service("HTTP", "xnginx/1.18.0") == []
    assert get_vulns_for_service("HTTP", "notapache/2.4.49") == []
    hits = get_vulns_for_service("HTTP", "Apache/2.4.49")
    assert hits  # genuine match still works


# Row 13: log sanitization -----------------------------------------------------
def test_row13_sanitize_log_value():
    out = sanitize_log_value("banner\x1b[2J\x1b]8;;http://evil\x07x\r\nFAKE LOG")
    assert "\x1b" not in out and "\r" not in out and "\n" not in out
    assert "FAKE LOG" in out
    record = logging.LogRecord(
        "t", logging.INFO, __file__, 1, "got %s", ("a\x1b[31mb\nc",), None)
    line = ColoredFormatter(fmt="%(message)s").format(record)
    assert "\x1b" not in line and "\n" not in line


# Row 27: Rich markup escape ---------------------------------------------------
def test_row27_rich_markup_in_operator_input_does_not_crash(monkeypatch, workdir):
    from tests.test_cli import _invoke
    result, _captured = _invoke(
        ["-t", "127.0.0.1", "-p", "[/foo]"], monkeypatch)
    assert result.exit_code == 1
    assert result.exception is None or isinstance(
        result.exception, SystemExit)


# Row 9: port dedup --------------------------------------------------------------
def test_row9_parse_ports_dedupes_sorted():
    import main as main_module
    assert main_module.parse_ports("80,80-82,81,443,80") == [80, 81, 82, 443]


# Row 4: port-error classification ------------------------------------------------
def _scanner(**kwargs):
    return ns.NetworkScanner(db_manager=None, **kwargs)


def test_row4_resource_error_retried_then_recorded(monkeypatch):
    scanner = _scanner()
    calls = {"n": 0}

    async def flaky(ip, port):
        calls["n"] += 1
        raise OSError(errno.EMFILE, "too many open files")

    monkeypatch.setattr(ns.asyncio, "open_connection", flaky)
    assert run(scanner.scan_port("127.0.0.1", 80)) is None
    assert calls["n"] > 1  # retried with backoff, not one-shot "closed"
    assert scanner.coverage["failures"]  # partial, not silent clean
    assert any("not tested" in n or "could not" in n
               for n in scanner.limitations)


def test_row4_refused_is_closed_without_failure(monkeypatch):
    scanner = _scanner()

    async def refused(ip, port):
        raise ConnectionRefusedError(errno.ECONNREFUSED, "refused")

    monkeypatch.setattr(ns.asyncio, "open_connection", refused)
    assert run(scanner.scan_port("127.0.0.1", 80)) is None
    assert scanner.coverage["failures"] == []


def test_row4_concurrency_clamped_to_fd_limit(monkeypatch):
    # resource is Unix-only; FD-limit clamping is covered on Linux/macOS.
    resource = pytest.importorskip("resource")
    monkeypatch.setattr(
        resource, "getrlimit", lambda _what: (128, 1024))
    scanner = _scanner(max_concurrent=200)
    assert scanner.max_concurrent <= 64


# Rows 16 + 2: pre-resolved re-filter + special-use DNS guard ----------------------
def test_row16_preresolved_addresses_refiltered():
    scanner = _scanner(
        exclude=parse_excludes(["10.0.0.0/8"]),
        resolved_targets={"app.example.test": ["10.0.0.5", "192.0.2.7"]})
    pinned = run(scanner._pin_hostname_targets(["app.example.test"]))
    assert pinned == ["192.0.2.7"]
    assert scanner.resolved_hostnames["app.example.test"] == ["192.0.2.7"]


@pytest.mark.parametrize("answers", [
    ["169.254.169.254"], ["127.0.0.1"], ["::1"], ["fe80::1"],
    ["224.0.0.1"], ["0.0.0.0"], ["192.0.2.7", "169.254.169.254"],
    ["64:ff9b::a9fe:a9fe"],  # NAT64-embedded metadata address
])
def test_row2_hostname_special_use_answers_dropped(answers):
    async def resolver(hostname):
        return list(answers)

    scanner = _scanner(resolver=resolver)
    if "192.0.2.7" in answers:
        pinned = run(scanner._pin_hostname_targets(["app.example.test"]))
        assert pinned == ["192.0.2.7"]  # mixed: special dropped, rest kept
    else:
        with pytest.raises(ValueError):
            run(scanner._pin_hostname_targets(["app.example.test"]))


def test_row2_localhost_and_private_answers_allowed():
    async def resolver(hostname):
        return ["127.0.0.1"] if hostname == "localhost" else ["10.0.0.5"]

    scanner = _scanner(resolver=resolver)
    assert run(scanner._pin_hostname_targets(["localhost"])) == ["127.0.0.1"]
    assert run(scanner._pin_hostname_targets(
        ["internal.example.test"])) == ["10.0.0.5"]


def test_row2_web_validated_addresses_special_use_rejected():
    async def resolver(hostname):
        return ["169.254.169.254"]

    scanner = ws.WebScanner(db_manager=None, resolver=resolver)
    with pytest.raises(ValueError):
        run(scanner._validated_addresses("app.example.test"))
    # IP-literal destination is the operator's explicit choice: unchanged.
    assert run(scanner._validated_addresses("169.254.169.254")) == [
        "169.254.169.254"]


# Row 11: TLS probe timeout ---------------------------------------------------------
def test_row11_tls_probe_timeout_limitation_not_cached(monkeypatch):
    scanner = ws.WebScanner(db_manager=None, tls_probe_timeout=0.01)
    calls = {"n": 0}

    async def hang(host, port, context, addresses, timeout=None):
        calls["n"] += 1
        raise asyncio.TimeoutError()

    monkeypatch.setattr(ws, "pinned_connect", hang)
    assert run(scanner._is_tls_port("127.0.0.1", 9443)) is False
    assert any("not tested" in n and "timed out" in n
               for n in scanner.limitations)
    assert ("127.0.0.1", 9443) not in scanner._tls_cache
    run(scanner._is_tls_port("127.0.0.1", 9443))
    assert calls["n"] == 2  # timeout was not cached as "not TLS"


def test_row11_tls_probe_refused_cached_no_limitation(monkeypatch):
    scanner = ws.WebScanner(db_manager=None)

    async def refused(host, port, context, addresses, timeout=None):
        raise ConnectionRefusedError(errno.ECONNREFUSED, "refused")

    monkeypatch.setattr(ws, "pinned_connect", refused)
    assert run(scanner._is_tls_port("127.0.0.1", 9443)) is False
    assert scanner._tls_cache[("127.0.0.1", 9443)] is False
    assert not scanner.limitations


# Row 12: trust-handshake limitation --------------------------------------------------
def test_row12_trust_handshake_failure_stated(monkeypatch):
    scanner = ws.WebScanner(db_manager=None)
    attempts = {"n": 0}

    class _Writer:
        def get_extra_info(self, name):
            return None

        def close(self):
            pass

        async def wait_closed(self):
            pass

    async def fake_connect(host, port, context, addresses, timeout=None):
        attempts["n"] += 1
        if attempts["n"] == 1:
            writer = _Writer()
            # Inspection succeeds via a stubbed analyser path below.
            return object(), writer
        raise OSError(errno.ECONNRESET, "reset during verify handshake")

    monkeypatch.setattr(ws, "pinned_connect", fake_connect)
    # Cert inspection "succeeded": stub the state by patching _inspect path —
    # simpler: give the writer an ssl_object whose DER the scanner accepts
    # through a monkeypatched _inspect_certificate.
    monkeypatch.setattr(
        ws.WebScanner, "_inspect_certificate",
        lambda self, findings, host, port, der, peer_ip=None: ws.CERT_INSPECTED)

    class _SSLObj:
        def getpeercert(self, binary_form=False):
            return b"\x30\x00"

    _Writer.get_extra_info = lambda self, name: _SSLObj()

    async def no_protocols(host, port, addresses=None):
        return None

    monkeypatch.setattr(scanner, "scan_protocols", no_protocols)
    findings = []
    run(scanner._check_ssl_pinned("app.example.test", 443,
                                  ["192.0.2.7"], findings))
    assert any("trust" in n and "not assessed" in n
               for n in scanner.limitations)


# Row 10: https->http downgrade ---------------------------------------------------------
def test_row10_downgrade_limitation_and_finding(monkeypatch):
    scanner = ws.WebScanner(db_manager=None)
    scanner.session = object()  # non-aiohttp test seam

    async def fake_fetch(url, ssl_context, original_port):
        scanner._note_downgrade(url, "http://app.example.test:80/")
        return {}, "http://app.example.test:80/", "192.0.2.7"

    monkeypatch.setattr(scanner, "_fetch_headers", fake_fetch)
    findings, _server = run(scanner.check_headers("app.example.test", 443, True))
    assert any(f["type"] == "https_downgrade_redirect" for f in findings)
    assert any("downgrade" in n.lower() or "plaintext" in n.lower()
               for n in scanner.limitations)


def test_integration_phase_ab_cli(monkeypatch, workdir):
    """End-to-end: duplicate ports, hostile banner, all formats, gate."""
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
                b"HTTP/1.1 200 OK\r\nServer: xnginx/1.18.0\x1b[2J\r\n"
                b"Content-Length: 0\r\nConnection: close\r\n\r\n")

    with _ThreadedServer(handler) as server:
        out_dir = workdir / "reports"
        result = runner.invoke(app, [
            "-t", "127.0.0.1",
            "-p", f"{server.port},{server.port}",
            "-w", str(server.port), "--offline",
            "--operator", "smoke", "--format", "all",
            "--fail-on", "low", "-o", str(out_dir)])
    assert result.exit_code in (0, 2), result.output
    assert "\x1b[2J" not in result.output
    reports = list(out_dir.glob("*.json"))
    assert reports, result.output
    payload = _json.loads(reports[0].read_text())
    assert payload["scan"]["status"] in ("completed", "partial")
    assert list(out_dir.glob("*.html")) and list(out_dir.glob("*.sarif"))
