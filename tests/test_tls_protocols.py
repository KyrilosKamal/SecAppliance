"""Tests for TLS protocol probing with three-state results (fix 4.1b).

No external network: fakes for the connect coroutine, and loopback servers on
port 0 (closed in finally) where a real handshake is needed.
"""
import asyncio
import datetime as dt
import ssl

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import core.tls_scanner as tls_scanner
from core.tls_scanner import (
    PROTOCOLS,
    classify_handshake_error,
    probe_protocol,
    protocol_findings,
    reset_capability_cache,
    scan_protocols,
)
from core.web_scanner import WebScanner
from tests.helpers import run

NOW = dt.datetime.now(dt.timezone.utc)
NAMES = {
    ssl.TLSVersion.TLSv1: "TLSv1.0",
    ssl.TLSVersion.TLSv1_1: "TLSv1.1",
    ssl.TLSVersion.TLSv1_2: "TLSv1.2",
    ssl.TLSVersion.TLSv1_3: "TLSv1.3",
}


class FakeWriter:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True

    async def wait_closed(self):
        pass


def fake_connect(accepts=(), baseline_ok=True, calls=None, fail_value=None):
    """A connect coroutine that accepts the named protocols."""

    async def connect(host, port, ctx):
        if ctx.maximum_version == ssl.TLSVersion.MAXIMUM_SUPPORTED:
            if not baseline_ok:
                raise ssl.SSLError(1, "[SSL: WRONG_VERSION_NUMBER] wrong version")
            return None, FakeWriter()
        name = NAMES[ctx.maximum_version]
        if calls is not None:
            calls.append(name)
        if fail_value and name == fail_value:
            raise ValueError("backend cannot build this context")
        if name in accepts:
            return None, FakeWriter()
        raise ssl_error("TLSV1_ALERT_PROTOCOL_VERSION")

    return connect


async def timeout_connect(host, port, ctx):
    raise asyncio.TimeoutError()


def ssl_error(reason):
    error = ssl.SSLError(1, f"[SSL: {reason}] boom")
    try:
        error.reason = reason
    except AttributeError:
        pass
    return error


@pytest.fixture(autouse=True)
def _clear_capability_cache():
    reset_capability_cache()
    yield
    reset_capability_cache()


def allow_legacy(monkeypatch, allow=("TLSv1.0", "TLSv1.1")):
    """Pretend the local OpenSSL can speak the legacy versions."""
    async def self_test(protocol):
        return protocol in allow

    monkeypatch.setattr(tls_scanner, "_capability_self_test", self_test)


# 1 --------------------------------------------------------------------------
@pytest.mark.parametrize(
    "error,expected",
    [
        (ssl_error("TLSV1_ALERT_PROTOCOL_VERSION"), "rejected"),
        (ssl_error("SSLV3_ALERT_HANDSHAKE_FAILURE"), "rejected"),
        (ssl_error("TLSV1_ALERT_INSUFFICIENT_SECURITY"), "rejected"),
        (ConnectionResetError("reset"), "unknown"),  # INV-01: reset proves nothing
        (EOFError("eof"), "unknown"),
        (ValueError("bad version"), "local"),
        (ssl_error("NO_PROTOCOLS_AVAILABLE"), "local"),
        (ssl_error("NO_CIPHERS_AVAILABLE"), "local"),
        (ssl_error("UNSUPPORTED_PROTOCOL"), "local"),
        (asyncio.TimeoutError(), "unknown"),
        (OSError("boom"), "unknown"),
        (ssl_error("WRONG_VERSION_NUMBER"), "unknown"),
        (ssl_error("SOMETHING_ELSE"), "unknown"),
    ],
)
def test_classify_handshake_error(error, expected):
    assert classify_handshake_error(error) == expected


# 2 --------------------------------------------------------------------------
def test_probe_protocol_states():
    accepted = run(probe_protocol(
        "h", 443, "TLSv1.2", 1, connect=fake_connect(accepts=("TLSv1.2",))))
    rejected = run(probe_protocol(
        "h", 443, "TLSv1.2", 1, connect=fake_connect(accepts=())))
    local = run(probe_protocol(
        "h", 443, "TLSv1.2", 1, connect=fake_connect(fail_value="TLSv1.2")))
    timed_out = run(probe_protocol("h", 443, "TLSv1.2", 1, connect=timeout_connect))

    assert accepted["state"] == "accepted"
    assert rejected["state"] == "rejected"
    assert local["state"] == "not_testable"
    assert timed_out["state"] == "not_testable"


def test_probe_protocol_closes_the_writer():
    writers = []

    async def connect(host, port, ctx):
        writer = FakeWriter()
        writers.append(writer)
        return None, writer

    result = run(probe_protocol("h", 443, "TLSv1.2", 1, connect=connect))

    assert result["state"] == "accepted"
    assert writers[0].closed is True


# 3 --------------------------------------------------------------------------
def test_baseline_failure_yields_only_untestable_and_no_findings():
    calls = []
    result = run(scan_protocols(
        "h", 443, 1, connect=fake_connect(baseline_ok=False, calls=calls)))

    assert result["baseline_ok"] is False
    assert set(result["results"]) == set(PROTOCOLS)
    assert set(result["results"].values()) == {"not_testable"}
    assert protocol_findings(result) == []
    assert calls == [], "no probe may run after a failed baseline"


# 4 --------------------------------------------------------------------------
def test_only_tls12_accepted(monkeypatch):
    allow_legacy(monkeypatch)
    result = run(scan_protocols(
        "h", 443, 1, connect=fake_connect(accepts=("TLSv1.2",))))

    assert result["baseline_ok"] is True
    assert result["results"]["TLSv1.2"] == "accepted"
    # INV-01: a reset/EOF during the 1.3 probe is not_testable, not
    # proof of rejection; either non-accepted state is correct here.
    assert result["results"]["TLSv1.3"] in {"rejected", "not_testable"}
    assert protocol_findings(result) == []


# 5 --------------------------------------------------------------------------
def test_tls10_and_tls12_accepted(monkeypatch):
    allow_legacy(monkeypatch)
    result = run(scan_protocols(
        "h", 443, 1, connect=fake_connect(accepts=("TLSv1.0", "TLSv1.2"))))

    assert [f["type"] for f in protocol_findings(result)] == ["tls_1_0_enabled"]


# 6 --------------------------------------------------------------------------
def test_no_modern_tls_when_12_and_13_rejected(monkeypatch):
    allow_legacy(monkeypatch)
    result = run(scan_protocols(
        "h", 443, 1, connect=fake_connect(accepts=("TLSv1.0",))))

    types = {f["type"] for f in protocol_findings(result)}

    assert "tls_1_0_enabled" in types
    assert "no_modern_tls" in types


# 7 --------------------------------------------------------------------------
def test_no_modern_tls_not_reported_when_13_is_untestable(monkeypatch):
    allow_legacy(monkeypatch)
    result = run(scan_protocols(
        "h", 443, 1, connect=fake_connect(accepts=(), fail_value="TLSv1.3")))

    assert result["results"]["TLSv1.2"] == "rejected"
    assert result["results"]["TLSv1.3"] == "not_testable"
    assert "no_modern_tls" not in {f["type"] for f in protocol_findings(result)}


# 8 --------------------------------------------------------------------------
def test_local_capability_skips_the_target_and_is_cached(monkeypatch):
    calls = []

    async def self_test(protocol):
        calls.append(protocol)
        return protocol != "TLSv1.0"

    monkeypatch.setattr(tls_scanner, "_capability_self_test", self_test)
    connect_calls = []
    connect = fake_connect(accepts=("TLSv1.2",), calls=connect_calls)

    first = run(scan_protocols("h", 443, 1, connect=connect))
    second = run(scan_protocols("h", 443, 1, connect=connect))

    assert first["results"]["TLSv1.0"] == "not_testable"
    assert "TLSv1.0" not in connect_calls
    assert calls.count("TLSv1.0") == 1, "capability must be cached"
    assert second["results"]["TLSv1.0"] == "not_testable"

    reset_capability_cache()
    third = run(scan_protocols("h", 443, 1, connect=connect))
    assert third["results"]["TLSv1.0"] == "not_testable"
    assert calls.count("TLSv1.0") == 2, "reset must re-run the self-test"


# 9 --------------------------------------------------------------------------
def test_limiter_acquires_once_per_probe_plus_baseline(monkeypatch):
    allow_legacy(monkeypatch)

    class CountingLimiter:
        def __init__(self):
            self.count = 0

        async def acquire(self):
            self.count += 1

    limiter = CountingLimiter()
    run(scan_protocols("h", 443, 1, connect=fake_connect(accepts=()), limiter=limiter))

    assert limiter.count == len(PROTOCOLS) + 1


# 10 -------------------------------------------------------------------------
def _self_signed_der_pair():
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - dt.timedelta(days=1))
        .not_valid_after(NOW + dt.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    return (cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM,
                              serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()))


def _server_context(version, directory):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = version
    context.maximum_version = version
    context.set_ciphers("ALL:@SECLEVEL=0")
    cert_pem, key_pem = _self_signed_der_pair()
    context.load_cert_chain(_cert_file(cert_pem, directory), _key_file(key_pem, directory))
    return context


def _cert_file(pem, directory):
    path = directory / "server.pem"
    path.write_bytes(pem)
    return str(path)


def _key_file(pem, directory):
    path = directory / "server.key"
    path.write_bytes(pem)
    return str(path)


def test_real_loopback_server_pinned_to_tls12(workdir):
    async def scenario():
        try:
            context = _server_context(ssl.TLSVersion.TLSv1_2, workdir)
        except ssl.SSLError:  # pragma: no cover - machine specific
            return None
        async def handler(reader, writer):
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
        server = await asyncio.start_server(handler, "127.0.0.1", 0, ssl=context)
        try:
            port = server.sockets[0].getsockname()[1]
            return await scan_protocols("127.0.0.1", port, 2)
        finally:
            server.close()
            await server.wait_closed()

    result = run(scenario())
    if result is None:
        pytest.skip("the local backend cannot serve a TLS 1.2 server")

    assert result["baseline_ok"] is True
    assert result["results"]["TLSv1.2"] == "accepted"
    # INV-01: a reset/EOF during the 1.3 probe is not_testable, not
    # proof of rejection; either non-accepted state is correct here.
    assert result["results"]["TLSv1.3"] in {"rejected", "not_testable"}
    for legacy in ("TLSv1.0", "TLSv1.1"):
        assert result["results"][legacy] in {"rejected", "not_testable"}


# 12 -------------------------------------------------------------------------
def test_protocol_findings_are_deduplicated_by_host_port(monkeypatch):
    async def fake_scan(self, host, port, addresses=None):
        return {
            "results": {"TLSv1.0": "accepted", "TLSv1.1": "rejected",
                        "TLSv1.2": "accepted", "TLSv1.3": "accepted"},
            "baseline_ok": True,
            "details": {},
        }

    monkeypatch.setattr(WebScanner, "scan_protocols", fake_scan)
    scanner = WebScanner(None)

    async def scenario():
        await scanner.check_ssl("10.0.0.1", 443)
        await scanner.check_ssl("10.0.0.1", 443)

    run(scenario())

    assert sum(1 for f in scanner.processed_vulns if f[-1] == "tls_1_0_enabled") == 1