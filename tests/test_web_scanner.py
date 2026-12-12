"""Tests for WebScanner: header rules, TLS-port detection, SSL findings and
finding persistence.

No external network access: HTTP is faked, and the certificate-inspection tests
use a throwaway TLS listener bound to 127.0.0.1 only.
"""
import asyncio
import datetime as dt
import ssl

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from core.web_scanner import WebScanner
from tests.helpers import FakeSession, fetch_vulnerabilities, open_db, run


class StubScanner(WebScanner):
    """WebScanner with the network-touching pieces replaced."""

    def __init__(self, db, headers=None, tls_ports=(), ssl_findings=None, signatures_path="config/signatures.json"):
        super().__init__(db, signatures_path=signatures_path)
        self.session = FakeSession(headers=headers or {})
        self._tls_ports = set(tls_ports)
        self._ssl_findings = ssl_findings or []

    async def _is_tls_port(self, host, port):
        return port in self._tls_ports or port in self.KNOWN_TLS_PORTS

    async def check_ssl(self, host, port):
        return list(self._ssl_findings)


# --------------------------------------------------------------------------
# header rule engine
# --------------------------------------------------------------------------
def test_absent_header_produces_a_finding(workdir):
    async def scenario():
        db = await open_db(workdir / "h.db")
        try:
            scanner = StubScanner(db, headers={"Server": "nginx"})
            findings, server = await scanner.check_headers("10.0.0.1", 80, False)
            return findings, server, db
        finally:
            await db.close()

    findings, server, _ = run(scenario())
    names = {f["header"] for f in findings}
    assert "X-Frame-Options" in names
    assert "Content-Security-Policy" in names
    assert server == "nginx"


def test_present_header_is_a_finding_when_disclosed(workdir):
    """The Server header is `type: present`: it is a finding when it EXISTS."""
    async def scenario():
        db = await open_db(workdir / "p.db")
        try:
            scanner = StubScanner(db, headers={"Server": "Apache/2.4.49", "X-Frame-Options": "DENY"})
            findings, _ = await scanner.check_headers("10.0.0.1", 80, False)
            return findings
        finally:
            await db.close()

    findings = run(scenario())
    server_findings = [f for f in findings if f["header"] == "Server"]
    assert len(server_findings) == 1
    assert server_findings[0]["type"] == "present_header"


def test_hsts_only_checked_over_https(workdir):
    async def scenario():
        db = await open_db(workdir / "hsts.db")
        try:
            scanner = StubScanner(db, headers={})
            http_findings, _ = await scanner.check_headers("10.0.0.1", 80, False)
            scanner.processed_vulns.clear()
            https_findings, _ = await scanner.check_headers("10.0.0.1", 443, True)
            return http_findings, https_findings
        finally:
            await db.close()

    http_findings, https_findings = run(scenario())
    assert "Strict-Transport-Security" not in {f["header"] for f in http_findings}
    assert "Strict-Transport-Security" in {f["header"] for f in https_findings}


def test_headers_are_deduplicated_per_host_port(workdir):
    async def scenario():
        db = await open_db(workdir / "d.db")
        try:
            scanner = StubScanner(db, headers={})
            first, _ = await scanner.check_headers("10.0.0.1", 80, False)
            second, _ = await scanner.check_headers("10.0.0.1", 80, False)
            return first, second
        finally:
            await db.close()

    first, second = run(scenario())
    assert first and second == []


def test_secure_headers_yield_no_findings(workdir):
    async def scenario():
        db = await open_db(workdir / "s.db")
        try:
            scanner = StubScanner(db, headers={
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": "default-src 'self'",
                "Referrer-Policy": "strict-origin-when-cross-origin",
            })
            findings, _ = await scanner.check_headers("10.0.0.1", 80, False)
            return findings
        finally:
            await db.close()

    assert run(scenario()) == []


# --------------------------------------------------------------------------
# TLS port detection (the fix for non-standard HTTPS ports)
# --------------------------------------------------------------------------
def test_known_tls_ports_not_probed(workdir):
    async def scenario():
        db = await open_db(workdir / "t.db")
        try:
            scanner = WebScanner(db)
            return await scanner._is_tls_port("10.0.0.1", 443), await scanner._is_tls_port("10.0.0.1", 8443)
        finally:
            await db.close()

    assert run(scenario()) == (True, True)


def test_non_standard_https_port_is_detected(workdir):
    """A service that speaks TLS on e.g. 9443 must be scanned as HTTPS."""
    async def scenario():
        db = await open_db(workdir / "n.db")
        try:
            scanner = StubScanner(db, tls_ports={9443})
            return await scanner._is_tls_port("10.0.0.1", 9443)
        finally:
            await db.close()

    assert run(scenario()) is True


def test_plain_http_port_is_not_tls(workdir):
    async def scenario():
        db = await open_db(workdir / "q.db")
        try:
            scanner = StubScanner(db, tls_ports=set())
            return await scanner._is_tls_port("10.0.0.1", 8080)
        finally:
            await db.close()

    assert run(scenario()) is False


def test_probe_result_is_cached(workdir):
    async def scenario():
        db = await open_db(workdir / "c.db")
        try:
            scanner = WebScanner(db)
            calls = []

            async def fake_probe(host, port):
                calls.append((host, port))
                return False

            scanner._is_tls_port = fake_probe
            await scanner._is_tls_port("10.0.0.1", 9000)
            return calls
        finally:
            await db.close()

    assert run(scenario()) == [("10.0.0.1", 9000)]


# --------------------------------------------------------------------------
# end-to-end persistence of findings
# --------------------------------------------------------------------------
def test_scan_host_persists_header_findings(workdir):
    async def scenario():
        db = await open_db(workdir / "e.db")
        try:
            scan_id = await db.create_scan("10.0.0.1")
            await db.add_host_with_ports(scan_id, "10.0.0.1", True, "h", [])
            scanner = StubScanner(db, headers={"Server": "nginx"}, tls_ports={443})
            await scanner.scan_host("10.0.0.1", [80, 443], scan_id)
            return await fetch_vulnerabilities(db, scan_id)
        finally:
            await db.close()

    vulns = run(scenario())
    assert vulns
    assert any("Port 80" in v["title"] for v in vulns)
    assert any("Port 443" in v["title"] for v in vulns)


def test_scan_host_skips_unknown_host(workdir):
    async def scenario():
        db = await open_db(workdir / "u.db")
        try:
            scan_id = await db.create_scan("10.0.0.9")
            scanner = StubScanner(db)
            await scanner.scan_host("10.0.0.9", [80], scan_id)  # host not in DB
            return await fetch_vulnerabilities(db, scan_id)
        finally:
            await db.close()

    assert run(scenario()) == []


def test_ssl_findings_are_recorded(workdir):
    async def scenario():
        db = await open_db(workdir / "sl.db")
        try:
            scan_id = await db.create_scan("10.0.0.1")
            await db.add_host_with_ports(scan_id, "10.0.0.1", True, "h", [])
            ssl_finding = {
                "type": "ssl_error", "detail": "SSL Certificate Expired", "severity": "High",
                "description": "expired", "remediation": "renew", "host": "10.0.0.1:443",
                "port": 443, "protocol": "https",
            }
            scanner = StubScanner(db, headers={"Server": "x"}, ssl_findings=[ssl_finding])
            await scanner.scan_host("10.0.0.1", [443], scan_id)
            return await fetch_vulnerabilities(db, scan_id)
        finally:
            await db.close()

    vulns = run(scenario())
    assert any("SSL Certificate Expired" in v["title"] for v in vulns)


# --------------------------------------------------------------------------
# certificate-error classification
# --------------------------------------------------------------------------
@pytest.mark.parametrize(
    "message,expected",
    [
        ("certificate has expired", "expired_certificate"),
        ("self-signed certificate", "self_signed_certificate"),
        ("hostname mismatch", "hostname_mismatch"),
        ("unable to get local issuer certificate", "untrusted_issuer"),
        ("something else entirely", None),
    ],
)
def test_classify_cert_error(message, expected):
    err = ssl.SSLCertVerificationError(1, message)
    assert WebScanner._classify_cert_error(err) == expected


def test_ssl_context_disables_verification_when_asked(workdir):
    scanner = WebScanner.__new__(WebScanner)
    insecure = scanner._get_ssl_context(verify=False)
    assert insecure.verify_mode == ssl.CERT_NONE
    assert insecure.check_hostname is False

    secure = scanner._get_ssl_context(verify=True)
    assert secure.verify_mode == ssl.CERT_REQUIRED


# --------------------------------------------------------------------------
# certificate inspection against a loopback TLS server (fix 1)
#
# getpeercert() returns {} when the context has verify_mode=CERT_NONE, so the
# unverified probe can only learn the dates and the issuer/subject from the DER
# form. These tests exercise that path for real over 127.0.0.1.
# --------------------------------------------------------------------------
def _write_pair(directory, name, cert, key):
    """Write a PEM certificate/key pair into the test directory."""
    cert_path = directory / f"{name}.pem"
    key_path = directory / f"{name}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def _self_signed_pair(directory, name, *, days_before=30, days_after=30):
    """A certificate where issuer == subject."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=days_before))
        .not_valid_after(now + dt.timedelta(days=days_after))
        .sign(key, hashes.SHA256())
    )
    return _write_pair(directory, name, cert, key)


def _ca_signed_pair(directory, name, *, days_after=60):
    """A certificate whose issuer differs from its subject.

    The signing key stands in for a CA; the CA certificate itself is not needed
    because the server presents the leaf and only the leaf's names are compared.
    """
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Root CA")])
    now = dt.datetime.now(dt.timezone.utc)
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    leaf = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=days_after))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    return _write_pair(directory, name, leaf, leaf_key)


async def _serve_tls(cert_path, key_path):
    """Start a one-shot TLS listener on loopback and return (server, port)."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert_path), str(key_path))

    async def handler(reader, writer):
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

    server = await asyncio.start_server(handler, "127.0.0.1", 0, ssl=context)
    return server, server.sockets[0].getsockname()[1]


def _check_ssl(cert_path, key_path):
    """Run check_ssl against a loopback server using that certificate."""

    async def scenario():
        server, port = await _serve_tls(cert_path, key_path)
        try:
            return await WebScanner(None).check_ssl("127.0.0.1", port)
        finally:
            server.close()
            await server.wait_closed()

    return run(scenario())


def test_expired_certificate_reports_whole_days_ago(workdir):
    # Exactly 10 days and 6 hours in the past: floored delta.days would say 11.
    cert, key = _self_signed_pair(workdir, "expired", days_before=40, days_after=-10.25)

    findings = _check_ssl(cert, key)

    expired = [f for f in findings if f.get("detail") == "SSL Certificate Expired"]
    assert expired, f"expected an expired-certificate finding, got {findings}"
    finding = expired[0]
    assert finding.get("not_after"), "expiry date must come from the DER certificate"
    assert finding.get("days_left") == -10
    assert "10 days ago" in finding["description"]

    # The same certificate is also self-signed: both findings must agree on the
    # day count, and an expired certificate must never say "N days left".
    self_signed = [f for f in findings if f.get("detail") == "Self-Signed SSL Certificate"]
    assert self_signed, f"expected the self-signed finding too, got {findings}"
    assert self_signed[0].get("days_left") == -10
    assert "10 days ago" in self_signed[0]["description"]
    assert "days left" not in self_signed[0]["description"]


def test_valid_certificate_reports_whole_days_left(workdir):
    # 20 days and 6 hours in the future: both the text and the field must say 20.
    cert, key = _self_signed_pair(workdir, "valid", days_before=1, days_after=20.25)

    findings = _check_ssl(cert, key)

    self_signed = [f for f in findings if f.get("detail") == "Self-Signed SSL Certificate"]
    assert self_signed, f"expected a self-signed finding, got {findings}"
    finding = self_signed[0]
    assert finding.get("days_left") == 20
    assert "20 days left" in finding["description"]
    assert "days ago" not in finding["description"]


def test_self_signed_certificate_reports_expiry_details(workdir):
    cert, key = _self_signed_pair(workdir, "selfsigned", days_before=5, days_after=20)

    findings = _check_ssl(cert, key)

    self_signed = [f for f in findings if f.get("detail") == "Self-Signed SSL Certificate"]
    assert self_signed, f"expected a self-signed finding, got {findings}"
    finding = self_signed[0]
    assert finding.get("not_after")
    assert finding.get("days_left") >= 0
    assert "expires on" in finding["description"]


def test_ca_signed_certificate_is_not_expired_or_self_signed(workdir):
    cert, key = _ca_signed_pair(workdir, "casigned", days_after=60)

    findings = _check_ssl(cert, key)

    details = {f.get("detail") for f in findings}
    assert "SSL Certificate Expired" not in details
    assert "Self-Signed SSL Certificate" not in details