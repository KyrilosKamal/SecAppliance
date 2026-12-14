"""Tests for the certificate analysis module (fix 4.1a).

Certificates are generated at test time relative to now; nothing is hardcoded.
The only network use is loopback TLS servers on port 0, closed in finally.
"""
import asyncio
import datetime as dt
import ipaddress
import ssl

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from core.tls_scanner import analyze_certificate, certificate_findings
from core.web_scanner import WebScanner
from tests.helpers import run

NOW = dt.datetime.now(dt.timezone.utc)


def _key(bits=2048):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def _cert(key, *, cn="a.example.com", sans=("a.example.com", "*.example.org"),
          days_before=30, days_after=60, sign_key=None, sign_hash=None, issuer=None):
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    issuer_name = issuer if issuer is not None else subject
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - dt.timedelta(days=days_before))
        .not_valid_after(NOW + dt.timedelta(days=days_after))
    )
    if sans is not None:
        values = []
        for name in sans:
            try:
                values.append(x509.IPAddress(ipaddress.ip_address(name)))
            except ValueError:
                values.append(x509.DNSName(name))
        builder = builder.add_extension(
            x509.SubjectAlternativeName(values), critical=False
        )
    return builder.sign(sign_key or key, sign_hash or hashes.SHA256())


def _der(cert):
    return cert.public_bytes(serialization.Encoding.DER)


def _facts(**overrides):
    """A complete facts dict, for rules that cannot be built with the backend."""
    base = {
        "subject": "CN=a.example.com",
        "issuer": "CN=a.example.com",
        "not_before": "2026-01-01",
        "not_after": "2026-12-20",
        "days_left": 11,
        "self_signed": False,
        "key_type": "RSA",
        "key_size": 2048,
        "signature_algorithm": "sha256",
        "san_dns": ["a.example.com"],
        "san_ip": [],
        "hostname_checked": True,
        "hostname_match": True,
    }
    base.update(overrides)
    return base


# 1 --------------------------------------------------------------------------
def test_facts_for_a_valid_certificate():
    cert = _cert(_key(2048))

    facts = analyze_certificate(_der(cert), "a.example.com", now=NOW)

    assert facts["key_type"] == "RSA"
    assert facts["key_size"] == 2048
    assert facts["signature_algorithm"] == "sha256"
    assert facts["san_dns"] == ["a.example.com", "*.example.org"]
    assert facts["self_signed"] is True
    assert facts["days_left"] == 59  # not_after is NOW + 60 days, floored
    assert facts["hostname_checked"] is True
    assert facts["hostname_match"] is True


# 2 --------------------------------------------------------------------------
@pytest.mark.parametrize(
    "target,expected",
    [
        ("a.example.com", True),
        ("A.EXAMPLE.COM", True),
        ("b.example.org", True),
        ("x.y.example.org", False),
        ("example.org", False),
        ("evil.com", False),
    ],
)
def test_hostname_table(target, expected):
    facts = analyze_certificate(_der(_cert(_key())), target, now=NOW)

    assert facts["hostname_checked"] is True
    assert facts["hostname_match"] is expected


def test_ip_target_is_not_hostname_checked():
    facts = analyze_certificate(_der(_cert(_key())), "10.0.0.5", now=NOW)

    assert facts["hostname_checked"] is False
    assert facts["hostname_match"] is None


# 3 --------------------------------------------------------------------------
def test_cn_is_used_only_without_a_san_extension():
    legacy = analyze_certificate(
        _der(_cert(_key(), cn="legacy.example.com", sans=None)),
        "legacy.example.com", now=NOW,
    )
    assert legacy["hostname_match"] is True
    assert analyze_certificate(
        _der(_cert(_key(), cn="legacy.example.com", sans=None)), "other.com", now=NOW
    )["hostname_match"] is False

    # A SAN extension overrides the CN entirely.
    with_san = analyze_certificate(
        _der(_cert(_key(), cn="legacy.example.com", sans=("a.example.com",))),
        "legacy.example.com", now=NOW,
    )
    assert with_san["hostname_match"] is False


# 4 --------------------------------------------------------------------------
def test_weak_key_rules():
    rsa1024 = analyze_certificate(_der(_cert(_key(1024))), "a.example.com", now=NOW)
    assert "weak_key" in {f["type"] for f in certificate_findings(rsa1024)}

    rsa2048 = analyze_certificate(_der(_cert(_key(2048))), "a.example.com", now=NOW)
    assert "weak_key" not in {f["type"] for f in certificate_findings(rsa2048)}

    ec_key = ec.generate_private_key(ec.SECP256R1())
    ec_cert = _cert(ec_key)
    ec_facts = analyze_certificate(_der(ec_cert), "a.example.com", now=NOW)
    assert ec_facts["key_type"] == "EC"
    assert "weak_key" not in {f["type"] for f in certificate_findings(ec_facts)}

    # secp192r1 is refused by current backends: test the rule through a stub.
    stub = _facts(key_type="EC", key_size=192)
    assert "weak_key" in {f["type"] for f in certificate_findings(stub)}


def test_dsa_is_always_weak():
    assert "weak_key" in {f["type"] for f in certificate_findings(
        _facts(key_type="DSA", key_size=1024))}


# 5 --------------------------------------------------------------------------
@pytest.mark.parametrize("algorithm", ["sha1", "md5"])
def test_weak_signature_algorithm_rule(algorithm):
    # Current backends refuse to sign with SHA-1/MD5, so the rule is exercised
    # through a stub facts dict; analyze_certificate reports whatever the
    # certificate carries via signature_hash_algorithm.
    findings = certificate_findings(_facts(signature_algorithm=algorithm))

    assert "weak_signature_algorithm" in {f["type"] for f in findings}
    assert "weak_signature_algorithm" not in {
        f["type"] for f in certificate_findings(_facts(signature_algorithm="sha256"))
    }


# 6 --------------------------------------------------------------------------
def test_expiring_soon_boundaries():
    soon = certificate_findings(_facts(days_left=20))
    assert "expiring_soon" in {f["type"] for f in soon}
    assert "expired_certificate" not in {f["type"] for f in soon}

    later = certificate_findings(_facts(days_left=31))
    assert "expiring_soon" not in {f["type"] for f in later}

    expired = certificate_findings(_facts(days_left=-1))
    assert "expired_certificate" in {f["type"] for f in expired}
    assert "expiring_soon" not in {f["type"] for f in expired}


def test_days_left_floors_whole_days_once():
    # Expired 10 days and 6 hours ago: a naive delta.days would say -11.
    cert = _cert(_key(), days_after=-10.25)

    facts = analyze_certificate(_der(cert), "a.example.com", now=NOW)

    assert facts["days_left"] == -10
    expired = [f for f in certificate_findings(facts)
               if f["type"] == "expired_certificate"][0]
    assert expired["extra"]["days_ago"] == 10


# 7 --------------------------------------------------------------------------
def test_all_four_types_once_each():
    facts = _facts(days_left=-5, self_signed=True, key_type="RSA", key_size=1024,
                   signature_algorithm="sha1")

    types = [f["type"] for f in certificate_findings(facts)]

    assert sorted(types) == sorted([
        "expired_certificate", "self_signed_certificate", "weak_key",
        "weak_signature_algorithm",
    ])


# integration helpers --------------------------------------------------------
def _write_pair(directory, name, cert, key):
    cert_path = directory / f"{name}.pem"
    key_path = directory / f"{name}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    return cert_path, key_path


async def _serve_tls(cert_path, key_path, bind="127.0.0.1"):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert_path), str(key_path))

    async def handler(reader, writer):
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

    server = await asyncio.start_server(handler, bind, 0, ssl=context)
    return server, server.sockets[0].getsockname()[1]


def _check_ssl(cert_path, key_path, host, bind="127.0.0.1"):
    async def scenario():
        server, port = await _serve_tls(cert_path, key_path, bind)
        try:
            return await WebScanner(None).check_ssl(host, port)
        finally:
            server.close()
            await server.wait_closed()

    return run(scenario())


# 8 --------------------------------------------------------------------------
def test_ip_target_never_reports_hostname_mismatch(workdir):
    key = _key()
    cert = _cert(key, cn="localhost", sans=("localhost",), days_after=30)
    cert_path, key_path = _write_pair(workdir, "local", cert, key)

    findings = _check_ssl(cert_path, key_path, "127.0.0.1")

    details = {f["detail"] for f in findings}
    assert "SSL Hostname Mismatch" not in details
    assert "Self-Signed SSL Certificate" in details
    self_signed = next(f for f in findings if f["detail"] == "Self-Signed SSL Certificate")
    assert "days left" in self_signed["description"]


# 9 --------------------------------------------------------------------------
def test_hostname_target_reports_mismatch(workdir):
    key = _key()
    cert = _cert(key, cn="other.example.com", sans=("other.example.com",), days_after=30)
    cert_path, key_path = _write_pair(workdir, "other", cert, key)

    findings = _check_ssl(cert_path, key_path, "localhost")

    assert "SSL Hostname Mismatch" in {f["detail"] for f in findings}


def test_hostname_mismatch_with_patched_connect(workdir):
    """A name routed to the loopback server by the validated resolver.

    SEC-04: TLS probes connect only to validated addresses, so the
    name is resolved through the scanner's resolver seam (pinned to
    127.0.0.1, SNI preserved) instead of patching the transport.
    """
    key = _key()
    cert = _cert(key, cn="different.example.test",
                 sans=("different.example.test",), days_after=30)
    cert_path, key_path = _write_pair(workdir, "patched", cert, key)

    async def resolver(hostname):
        return ["127.0.0.1"]

    async def scenario():
        server, port = await _serve_tls(cert_path, key_path)
        try:
            by_name = await WebScanner(
                None, resolver=resolver,
                authorized_targets=["other.example.test"]).check_ssl(
                    "other.example.test", port)
            by_ip = await WebScanner(None).check_ssl("127.0.0.1", port)
            return by_name, by_ip
        finally:
            server.close()
            await server.wait_closed()

    by_name, by_ip = run(scenario())

    assert "SSL Hostname Mismatch" in {f["detail"] for f in by_name}
    assert "SSL Hostname Mismatch" not in {f["detail"] for f in by_ip}


# 10 -------------------------------------------------------------------------
def test_findings_carry_evidence_text(workdir):
    # A real TLS server cannot present an RSA-1024 key (OpenSSL refuses), so the
    # phrasing is exercised directly on the finding builder, plus one live run
    # for the date evidence.
    scanner = WebScanner(None)
    findings = []
    scanner._add_ssl_finding(findings, "a.example.com", 443, "weak_key",
                             {"key_type": "RSA", "key_size": 1024})
    scanner._add_ssl_finding(findings, "a.example.com", 443, "weak_signature_algorithm",
                             {"signature_algorithm": "sha1"})
    scanner._add_ssl_finding(findings, "a.example.com", 443, "hostname_mismatch",
                             {"san_dns": ["a.example.com", "b.example.org"]})
    descriptions = " | ".join(f["description"] for f in findings)
    assert "RSA 1024-bit key" in descriptions
    assert "signature algorithm sha1" in descriptions
    assert "certificate covers: a.example.com, b.example.org" in descriptions

    from cryptography.hazmat.primitives.asymmetric import rsa as _rsa
    key = _rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert = _cert(key, cn="localhost", sans=("localhost",), days_after=20)
    cert_path, key_path = _write_pair(workdir, "dated", cert, key)
    live = _check_ssl(cert_path, key_path, "127.0.0.1")
    live_text = " | ".join(f["description"] for f in live)
    assert "expires on" in live_text
    assert "days left" in live_text