"""Tests for WebScanner: header rules, TLS-port detection, SSL findings and
finding persistence. No real sockets are opened."""
import ssl

import pytest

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