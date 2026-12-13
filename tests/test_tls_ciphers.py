"""Tests for weak cipher group probing (fix 4.1c).

No external network: fakes for the connect coroutine, plus loopback servers on
port 0 (closed in finally). Certificate and key files live in the pytest
workdir only.
"""
import asyncio
import datetime as dt
import logging
import ssl

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import core.tls_scanner as tls_scanner
from core.tls_scanner import (
    CIPHER_GROUPS,
    cipher_findings,
    local_group_ciphers,
    probe_cipher_group,
    reset_capability_cache,
    scan_ciphers,
    scan_limitations,
)
from core.web_scanner import WebScanner
from tests.helpers import open_db, run

NOW = dt.datetime.now(dt.timezone.utc)


class FakeSSLObject:
    def __init__(self, name):
        self._name = name

    def cipher(self):
        return (self._name, "TLSv1.2", 128)


class FakeWriter:
    def __init__(self, cipher=None):
        self.closed = False
        self._cipher = cipher

    def get_extra_info(self, key):
        if key == "ssl_object" and self._cipher:
            return FakeSSLObject(self._cipher)
        return None

    def close(self):
        self.closed = True

    async def wait_closed(self):
        pass


def ssl_error(reason):
    error = ssl.SSLError(1, f"[SSL: {reason}] boom")
    try:
        error.reason = reason
    except AttributeError:
        pass
    return error


@pytest.fixture(autouse=True)
def _clear_caches():
    reset_capability_cache()
    yield
    reset_capability_cache()


def pretend_local(monkeypatch, groups):
    """Pretend this machine can offer the given cipher groups."""
    monkeypatch.setattr(
        tls_scanner, "local_group_ciphers",
        lambda group: groups.get(group, []),
    )
    # The real context for e.g. RC4 cannot be built on modern OpenSSL; the fake
    # connect never looks at it, so a plain client context is enough.
    monkeypatch.setattr(
        tls_scanner, "_group_context",
        lambda group: ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT),
    )


def group_connect(accept, calls=None):
    """Fake connect that accepts groups mapped to the cipher they negotiate."""
    async def connect(host, port, ctx):
        if calls is not None:
            calls.append(ctx)
        for _group, cipher in accept.items():
            if ctx.get_ciphers() and any(c["name"] == cipher for c in ctx.get_ciphers()):
                return None, FakeWriter(cipher)
        raise ssl_error("SSLV3_ALERT_HANDSHAKE_FAILURE")

    return connect


def scripted_connect(plan, calls=None):
    """Connect whose result depends on the cipher string order of the probe."""
    queue = list(plan)

    async def connect(host, port, ctx):
        if calls is not None:
            calls.append(host)
        outcome = queue.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return None, FakeWriter(outcome)

    return connect


# 1 --------------------------------------------------------------------------
def test_local_group_ciphers_failure_is_empty_cached_and_resettable(monkeypatch):
    monkeypatch.setitem(CIPHER_GROUPS, "BOGUS", ("NOSUCHCIPHERXYZ", "weak_cipher_bogus"))
    assert local_group_ciphers("BOGUS") == []

    calls = []
    real = ssl.SSLContext

    class CountingContext(real):
        def set_ciphers(self, value):
            calls.append(value)
            return super().set_ciphers(value)

    monkeypatch.setattr(tls_scanner.ssl, "SSLContext", CountingContext)
    reset_capability_cache()
    first = local_group_ciphers("NULL")
    second = local_group_ciphers("NULL")
    assert first == second
    assert len(calls) == 1  # cached

    reset_capability_cache()
    local_group_ciphers("NULL")
    assert len(calls) == 2  # reset forces a rebuild


# 2 --------------------------------------------------------------------------
def test_group_not_offerable_locally_never_contacts_the_target(monkeypatch):
    pretend_local(monkeypatch, {})
    calls = []
    result = run(probe_cipher_group(
        "10.0.0.1", 443, "RC4", 1.0, connect=scripted_connect([], calls)
    ))
    assert result["state"] == "not_testable"
    assert "cannot offer RC4" in result["detail"]
    assert calls == []


# 3 --------------------------------------------------------------------------
def test_accepted_requires_the_negotiated_cipher_to_be_in_the_group(monkeypatch):
    pretend_local(monkeypatch, {"RC4": ["ECDHE-RSA-RC4-SHA", "RC4-SHA"]})
    accepted = run(probe_cipher_group(
        "10.0.0.1", 443, "RC4", 1.0, connect=scripted_connect(["ECDHE-RSA-RC4-SHA"])
    ))
    assert accepted["state"] == "accepted"
    assert accepted["cipher"] == "ECDHE-RSA-RC4-SHA"

    outside = run(probe_cipher_group(
        "10.0.0.1", 443, "RC4", 1.0,
        connect=scripted_connect(["ECDHE-RSA-AES128-GCM-SHA256"]),
    ))
    assert outside["state"] == "not_testable"
    assert "outside the requested group" in outside["detail"]


# 4 --------------------------------------------------------------------------
def test_probe_states_for_alerts_local_errors_timeouts_and_close(monkeypatch):
    pretend_local(monkeypatch, {"3DES": ["DES-CBC3-SHA"]})

    rejected = run(probe_cipher_group(
        "h", 1, "3DES", 1.0,
        connect=scripted_connect([ssl_error("SSLV3_ALERT_HANDSHAKE_FAILURE")]),
    ))
    assert rejected["state"] == "rejected"

    local = run(probe_cipher_group(
        "h", 1, "3DES", 1.0, connect=scripted_connect([ValueError("no")]),
    ))
    assert local["state"] == "not_testable"

    timeout = run(probe_cipher_group(
        "h", 1, "3DES", 1.0, connect=scripted_connect([asyncio.TimeoutError()]),
    ))
    assert timeout["state"] == "not_testable"

    writer = FakeWriter("DES-CBC3-SHA")

    async def connect(host, port, ctx):
        return None, writer

    ok = run(probe_cipher_group("h", 1, "3DES", 1.0, connect=connect))
    assert ok["state"] == "accepted"
    assert writer.closed is True


# 5 --------------------------------------------------------------------------
@pytest.mark.parametrize("protocol_result", [
    {"baseline_ok": False, "results": {"TLSv1.2": "not_testable"}},
    {"baseline_ok": True, "results": {"TLSv1.2": "rejected"}},
    {"baseline_ok": True, "results": {"TLSv1.2": "not_testable"}},
])
def test_preconditions_skip_the_target_and_produce_no_findings(protocol_result):
    calls = []
    result = run(scan_ciphers(
        "10.0.0.1", 443, protocol_result, 1.0, connect=scripted_connect([], calls)
    ))
    assert calls == []
    assert set(result["results"].values()) == {"not_testable"}
    assert cipher_findings(result) == []  # false-all-clear guard


# 6 --------------------------------------------------------------------------
def test_only_accepted_groups_become_findings(monkeypatch):
    local = {
        "NULL": ["NULL-SHA"], "EXPORT": [], "RC4": ["RC4-SHA"],
        "DES": ["DES-CBC-SHA"], "3DES": ["DES-CBC3-SHA"], "ANON": ["ADH-AES128-SHA"],
    }
    pretend_local(monkeypatch, local)
    plan = {
        "NULL": ssl_error("SSLV3_ALERT_HANDSHAKE_FAILURE"),
        "RC4": "RC4-SHA",
        "DES": ssl_error("SSLV3_ALERT_HANDSHAKE_FAILURE"),
        "3DES": "DES-CBC3-SHA",
        "ANON": ValueError("local trouble"),
    }

    async def connect(host, port, ctx):
        group = connect.order.pop(0)
        outcome = plan[group]
        if isinstance(outcome, BaseException):
            raise outcome
        return None, FakeWriter(outcome)

    connect.order = ["NULL", "RC4", "DES", "3DES", "ANON"]  # EXPORT never contacts
    protocol_result = {"baseline_ok": True, "results": {"TLSv1.2": "accepted"}}
    result = run(scan_ciphers("10.0.0.1", 443, protocol_result, 1.0, connect=connect))

    assert result["results"]["EXPORT"] == "not_testable"
    assert result["results"]["NULL"] == "rejected"
    assert result["results"]["ANON"] == "not_testable"
    findings = cipher_findings(result)
    assert [f["type"] for f in findings] == ["weak_cipher_rc4", "weak_cipher_3des"]
    assert findings[0]["extra"]["cipher"] == "RC4-SHA"


# 7 --------------------------------------------------------------------------
def test_limiter_acquires_once_per_group_actually_probed(monkeypatch):
    pretend_local(monkeypatch, {"NULL": ["NULL-SHA"], "ANON": ["ADH-AES128-SHA"]})

    class Counter:
        def __init__(self):
            self.count = 0

        async def acquire(self):
            self.count += 1

    limiter = Counter()
    connect = scripted_connect([ssl_error("SSLV3_ALERT_HANDSHAKE_FAILURE")] * 2)
    protocol_result = {"baseline_ok": True, "results": {"TLSv1.2": "accepted"}}
    run(scan_ciphers("h", 1, protocol_result, 1.0, connect=connect, limiter=limiter))
    assert limiter.count == 2  # only NULL and ANON were offerable here


# 8 --------------------------------------------------------------------------
def _cert_files(directory):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(NOW - dt.timedelta(days=1))
        .not_valid_after(NOW + dt.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    cert_path = directory / "c.pem"
    key_path = directory / "c.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    return str(cert_path), str(key_path)


async def _serve(directory, ciphers):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    context.set_ciphers(ciphers)
    context.load_cert_chain(*_cert_files(directory))

    async def handler(reader, writer):
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

    return await asyncio.start_server(handler, "127.0.0.1", 0, ssl=context)


def test_real_strong_server_has_no_cipher_findings(workdir):
    async def scenario():
        server = await _serve(workdir, "ECDHE-ECDSA-AES128-GCM-SHA256")
        try:
            port = server.sockets[0].getsockname()[1]
            protocols = await tls_scanner.scan_protocols("127.0.0.1", port, 2)
            ciphers = await scan_ciphers("127.0.0.1", port, protocols, 2)
            return protocols, ciphers
        finally:
            server.close()
            await server.wait_closed()

    protocols, ciphers = run(scenario())
    assert protocols["results"]["TLSv1.2"] == "accepted"
    assert set(ciphers["results"].values()) <= {"rejected", "not_testable"}
    assert cipher_findings(ciphers) == []


def test_real_null_cipher_server_is_reported(workdir):
    async def scenario():
        try:
            server = await _serve(workdir, "aNULL:eNULL:@SECLEVEL=0")
        except ssl.SSLError:  # pragma: no cover - machine specific
            return None
        try:
            port = server.sockets[0].getsockname()[1]
            protocols = await tls_scanner.scan_protocols("127.0.0.1", port, 2)
            return await scan_ciphers("127.0.0.1", port, protocols, 2)
        finally:
            server.close()
            await server.wait_closed()

    result = run(scenario())
    if result is None or result["results"]["NULL"] != "accepted":
        pytest.skip("this OpenSSL build cannot serve or negotiate NULL ciphers")
    types = {f["type"] for f in cipher_findings(result)}
    assert "weak_cipher_null" in types


# 9 --------------------------------------------------------------------------
class CipherStubScanner(WebScanner):
    def __init__(self, db, protocol_result, cipher_result):
        super().__init__(db)
        self._protocol_result = protocol_result
        self._cipher_result = cipher_result

    async def scan_protocols(self, host, port, addresses=None):
        return self._protocol_result

    async def scan_ciphers(self, host, port, protocol_result,
                           addresses=None):
        return self._cipher_result


def _check_ssl(workdir, protocol_result, cipher_result, hosts=("10.0.0.5",)):
    """Run check_ssl against an unreachable address with faked TLS scans."""
    async def scenario():
        db = await open_db(workdir / "c.db")
        try:
            scanner = CipherStubScanner(db, protocol_result, cipher_result)
            all_findings = []
            for host in hosts:
                # Port 1 on loopback refuses, so only the faked scans produce findings.
                all_findings += await scanner.check_ssl("127.0.0.1", 1)
                all_findings += await scanner.check_ssl(host, 1)
            return scanner, all_findings
        finally:
            await db.close()

    return run(scenario())


def test_web_scanner_adds_cipher_finding_with_evidence_and_dedup(workdir):
    protocols = {"baseline_ok": True, "results": {"TLSv1.2": "accepted"}, "details": {}}
    ciphers = {
        "results": {"RC4": "accepted"}, "ciphers": {"RC4": "RC4-SHA"}, "details": {},
    }

    async def scenario():
        db = await open_db(workdir / "w.db")
        try:
            scanner = CipherStubScanner(db, protocols, ciphers)
            first = await scanner.check_ssl("127.0.0.1", 1)
            second = await scanner.check_ssl("127.0.0.1", 1)
            return first, second
        finally:
            await db.close()

    first, second = run(scenario())
    rc4 = [f for f in first if f["detail"].startswith("RC4")]
    assert len(rc4) == 1
    assert "RC4-SHA" in rc4[0]["description"] and "TLS 1.2" in rc4[0]["description"]
    assert rc4[0]["host"] == "127.0.0.1:1"
    assert [f for f in second if f["detail"].startswith("RC4")] == []  # dedup


def test_limitations_collected_and_logged_once(workdir, caplog):
    protocols = {
        "baseline_ok": True,
        "results": {"TLSv1.0": "not_testable", "TLSv1.1": "not_testable",
                    "TLSv1.2": "accepted", "TLSv1.3": "rejected"},
        "details": {"TLSv1.0": "local OpenSSL cannot speak TLSv1.0",
                    "TLSv1.1": "local OpenSSL cannot speak TLSv1.1"},
    }
    ciphers = {
        "results": {"EXPORT": "not_testable", "RC4": "not_testable"},
        "ciphers": {},
        "details": {"EXPORT": "this machine's OpenSSL cannot offer EXPORT ciphers",
                    "RC4": "this machine's OpenSSL cannot offer RC4 ciphers"},
    }

    async def scenario():
        db = await open_db(workdir / "l.db")
        try:
            scanner = CipherStubScanner(db, protocols, ciphers)
            for _ in range(3):
                await scanner.check_ssl("127.0.0.1", 1)
            return scanner
        finally:
            await db.close()

    with caplog.at_level(logging.WARNING, logger="secappliance"):
        scanner = run(scenario())

    assert "Cipher group EXPORT is not testable on this machine." in scanner.limitations
    assert "Cipher group RC4 is not testable on this machine." in scanner.limitations
    assert tls_scanner.STATIC_LIMITATION in scanner.limitations
    assert any("TLS 1.0/1.1 checks are unavailable" in n for n in scanner.limitations)
    warned = [r.getMessage() for r in caplog.records if "Cipher group EXPORT" in r.getMessage()]
    assert len(warned) == 1  # logged once across three scans


def test_scan_limitations_pure_function_cases():
    flaky = scan_limitations("h", 443, {"baseline_ok": False}, None)
    assert flaky == ["TLS handshake failed on h:443; protocol and cipher checks were skipped."]

    unconfirmed = scan_limitations(
        "h", 443,
        {"baseline_ok": True, "results": {"TLSv1.2": "rejected"}, "details": {}},
        {"results": {g: "not_testable" for g in CIPHER_GROUPS},
         "details": {g: "TLS 1.2 was not confirmed on this port" for g in CIPHER_GROUPS}},
    )
    assert unconfirmed == ["TLS 1.2 not confirmed on h:443; cipher checks were skipped."]

    assert scan_limitations("h", 443, {"baseline_ok": True, "details": {}},
                            {"results": {}, "details": {}}) == []
