"""Regression tests for audit Phase B (detection correctness).

Deterministic and offline: generated certificates, fake HTTP sessions,
loopback servers on port 0, synthetic online-CVE rows.
"""
import asyncio
import datetime as dt
import ipaddress
import json
import ssl

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from core.report_generator import (
    HTMLReportGenerator, build_sarif_report, gate_count_at_or_above,
)
from core.tls_scanner import (
    analyze_certificate, certificate_findings, classify_handshake_error,
)
from core.vuln_lookup import get_vulns_for_service
from core.web_scanner import WebScanner
from tests.helpers import FakeSession, open_db, run

NOW = dt.datetime(2026, 12, 12, 12, 0, tzinfo=dt.timezone.utc)
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _cert(*, not_before, not_after, sans=("a.example.com",)):
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "a.example.com")])
    builder = (
        x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
        .public_key(KEY.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(not_before).not_valid_after(not_after)
    )
    if sans is not None:
        values = []
        for name in sans:
            try:
                values.append(x509.IPAddress(ipaddress.ip_address(name)))
            except ValueError:
                values.append(x509.DNSName(name))
        builder = builder.add_extension(
            x509.SubjectAlternativeName(values), critical=False)
    return builder.sign(KEY, hashes.SHA256())


def _der(cert):
    return cert.public_bytes(serialization.Encoding.DER)


def _types(facts):
    return [f["type"] for f in certificate_findings(facts)]


# TLS-01 ---------------------------------------------------------------------
@pytest.mark.parametrize("offset,expected", [
    (dt.timedelta(seconds=-1), "expired_certificate"),
    (dt.timedelta(hours=-12), "expired_certificate"),
    (dt.timedelta(hours=-23), "expired_certificate"),
    (dt.timedelta(hours=-24), "expired_certificate"),
    (dt.timedelta(seconds=1), "expiring_soon"),
    (dt.timedelta(hours=24), "expiring_soon"),
])
def test_tls01_expiry_boundary_classification(offset, expected):
    cert = _cert(not_before=NOW - dt.timedelta(days=30), not_after=NOW + offset)
    facts = analyze_certificate(_der(cert), "a.example.com", now=NOW)
    assert facts["expired"] is (offset < dt.timedelta(0))
    assert expected in _types(facts)
    other = "expiring_soon" if expected == "expired_certificate" else "expired_certificate"
    assert other not in _types(facts)


def test_tls01_sub_day_expiry_days_ago_display():
    cert = _cert(not_before=NOW - dt.timedelta(days=30),
                 not_after=NOW - dt.timedelta(hours=12))
    facts = analyze_certificate(_der(cert), "a.example.com", now=NOW)
    expired = [f for f in certificate_findings(facts)
               if f["type"] == "expired_certificate"][0]
    assert expired["extra"]["days_ago"] == 1


# TLS-03 ---------------------------------------------------------------------
def test_tls03_not_yet_valid_certificate_finding():
    cert = _cert(not_before=NOW + dt.timedelta(days=2),
                 not_after=NOW + dt.timedelta(days=90))
    facts = analyze_certificate(_der(cert), "a.example.com", now=NOW)
    assert facts["not_yet_valid"] is True
    finding = [f for f in certificate_findings(facts)
               if f["type"] == "not_yet_valid_certificate"][0]
    assert finding["extra"]["not_before"].startswith("2026-12-14")
    assert finding["extra"]["checked_at"].startswith("2026-12-12")
    assert finding["extra"]["starts_in_days"] == 2


def test_tls03_valid_certificate_has_no_not_yet_valid_finding():
    cert = _cert(not_before=NOW - dt.timedelta(days=1),
                 not_after=NOW + dt.timedelta(days=90))
    facts = analyze_certificate(_der(cert), "a.example.com", now=NOW)
    assert facts["not_yet_valid"] is False
    assert "not_yet_valid_certificate" not in _types(facts)


# TLS-02 middle ground --------------------------------------------------------
@pytest.mark.parametrize("target,sans,checked,match", [
    ("10.0.0.5", ("10.0.0.5",), True, True),
    ("10.0.0.5", ("10.0.0.9",), True, False),
    ("2001:db8::10", ("2001:db8::10",), True, True),
    ("2001:db8::10", ("2001:db8::99",), True, False),
    ("10.0.0.5", ("a.example.com",), False, None),   # DNS-only: suppressed
    ("10.0.0.5", None, False, None),                  # no SAN: suppressed
])
def test_tls02_ip_san_middle_ground(target, sans, checked, match):
    cert = _cert(not_before=NOW - dt.timedelta(days=1),
                 not_after=NOW + dt.timedelta(days=90), sans=sans)
    facts = analyze_certificate(_der(cert), target, now=NOW)
    assert facts["hostname_checked"] is checked
    assert facts["hostname_match"] is match
    assert ("hostname_mismatch" in _types(facts)) is (match is False)


# WEB-01 ---------------------------------------------------------------------
@pytest.mark.parametrize("host,expected", [
    ("::1", "[::1]"),
    ("2001:db8::10", "[2001:db8::10]"),
    ("fe80::1%eth0", "[fe80::1%25eth0]"),
    ("[2001:db8::10]", "[2001:db8::10]"),
    ("example.com", "example.com"),
    ("10.0.0.1", "10.0.0.1"),
])
def test_web01_url_host_bracketing(host, expected):
    assert WebScanner._url_host(host) == expected


# WEB-02 / WEB-03 -------------------------------------------------------------
def _header_findings(workdir, headers, https=True):
    async def scenario():
        db = await open_db(workdir / "h.db")
        try:
            scanner = WebScanner(db)
            scanner.session = FakeSession(headers=headers)
            findings, _ = await scanner.check_headers(
                "10.0.0.1", 443 if https else 80, https)
            return findings
        finally:
            await db.close()
    return run(scenario())


def _by_header(findings, name):
    return [f for f in findings if f["header"] == name]


GOOD = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "Referrer-Policy": "strict-origin-when-cross-origin",
}


def test_web02_good_header_values_pass(workdir):
    assert _header_findings(workdir, dict(GOOD)) == []


@pytest.mark.parametrize("name,value", [
    ("Strict-Transport-Security", "max-age=0"),
    ("Strict-Transport-Security", "max-age=abc"),
    ("Strict-Transport-Security", "includeSubDomains"),
    ("X-Frame-Options", "ALLOWALL"),
    ("X-Content-Type-Options", "snif"),
    ("Content-Security-Policy", "default-src * 'unsafe-inline'"),
    ("Content-Security-Policy", "script-src 'unsafe-eval'"),
    ("Referrer-Policy", "banana"),
])
def test_web02_invalid_header_values_are_findings(workdir, name, value):
    headers = dict(GOOD, **{name: value})
    found = _by_header(_header_findings(workdir, headers), name)
    assert len(found) == 1
    assert found[0]["type"] == "invalid_header"
    assert value in found[0]["description"]


def test_web02_missing_referrer_policy_is_low_finding(workdir):
    headers = {k: v for k, v in GOOD.items() if k != "Referrer-Policy"}
    found = _by_header(_header_findings(workdir, headers), "Referrer-Policy")
    assert len(found) == 1 and found[0]["severity"] == "Low"


def test_web03_frame_ancestors_suppresses_missing_xfo(workdir):
    headers = {k: v for k, v in GOOD.items() if k != "X-Frame-Options"}
    assert _by_header(_header_findings(workdir, headers),
                      "X-Frame-Options") == []


def test_web03_wildcard_frame_ancestors_does_not_suppress(workdir):
    headers = {k: v for k, v in GOOD.items() if k != "X-Frame-Options"}
    headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors *"
    assert len(_by_header(_header_findings(workdir, headers),
                           "X-Frame-Options")) == 1


def test_web03_missing_csp_is_medium_not_high(workdir):
    headers = {k: v for k, v in GOOD.items()
               if k != "Content-Security-Policy"}
    found = _by_header(_header_findings(workdir, headers),
                       "Content-Security-Policy")
    assert len(found) == 1 and found[0]["severity"] == "Medium"


# TLS-04 ---------------------------------------------------------------------
def test_tls04_probe_context_allows_legacy_tls(workdir):
    async def scenario():
        db = await open_db(workdir / "t.db")
        try:
            scanner = WebScanner(db)
            captured = {}

            async def fake_open(host, port, ssl=None, server_hostname=None):
                captured["context"] = ssl
                raise ConnectionRefusedError("nope")

            original = asyncio.open_connection
            asyncio.open_connection = fake_open
            try:
                await scanner._is_tls_port("127.0.0.1", 9443)
            finally:
                asyncio.open_connection = original
            return captured["context"]
        finally:
            await db.close()

    context = run(scenario())
    assert context.minimum_version <= ssl.TLSVersion.TLSv1
    assert context.check_hostname is False
    assert context.verify_mode == ssl.CERT_NONE


def test_tls04_plain_http_port_is_not_tls(workdir):
    async def scenario():
        async def handle(reader, writer):
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            writer.close()
        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        db = await open_db(workdir / "t2.db")
        try:
            scanner = WebScanner(db)
            return await scanner._is_tls_port("127.0.0.1", port)
        finally:
            server.close()
            await db.close()
    assert run(scenario()) is False


# INV-01 ---------------------------------------------------------------------
@pytest.mark.parametrize("error", [
    ConnectionResetError("reset"), EOFError("eof"),
    ssl.SSLEOFError("eof"),
])
def test_inv01_reset_and_eof_are_unknown_not_rejected(error):
    assert classify_handshake_error(error) == "unknown"


# INV-02 ---------------------------------------------------------------------
class _CertError(ssl.SSLCertVerificationError):
    def __init__(self, message, verify_code=None):
        super().__init__(message)
        self.verify_code = verify_code


@pytest.mark.parametrize("code,expected", [
    (9, "not_yet_valid_certificate"),
    (10, "expired_certificate"),
    (18, "self_signed_certificate"),
    (19, "self_signed_certificate"),
    (20, "untrusted_issuer"),
    (62, "hostname_mismatch"),
])
def test_inv02_verify_code_classification(code, expected):
    # Message deliberately misleading: the structured code must win.
    error = _CertError("some unrelated wording", verify_code=code)
    assert WebScanner._classify_cert_error(error) == expected


def test_inv02_unknown_code_falls_back_to_text():
    error = _CertError("certificate has expired", verify_code=999)
    assert WebScanner._classify_cert_error(error) == "expired_certificate"
    assert WebScanner._classify_cert_error(
        _CertError("mystery", verify_code=999)) is None


# CVE-03 ---------------------------------------------------------------------
def test_cve03_distro_suffix_lowers_confidence():
    hits = get_vulns_for_service("HTTP", "Apache/2.4.49-1ubuntu4.7 (Ubuntu)")
    assert hits and hits[0]["cve"] == "CVE-2021-41773"
    assert hits[0]["confidence"] == "medium"
    assert "backport" in hits[0]["description"].lower()


def test_cve03_bare_version_stays_high_confidence():
    hits = get_vulns_for_service("HTTP", "Apache/2.4.49")
    assert hits and hits[0]["confidence"] == "high"


# CVE-01 ---------------------------------------------------------------------
def _online_scenario(workdir, online_rows):
    async def scenario():
        db = await open_db(workdir / "c.db")
        try:
            scan_id = await db.create_scan("10.0.0.1", cve_mode="online")
            host_id = await db.add_host_with_ports(
                scan_id, "10.0.0.1", True, "h",
                [{"port_number": 80, "protocol": "tcp",
                  "service_name": "HTTP", "banner": "Apache"}])
            if online_rows:
                await db.add_online_cves(host_id, online_rows)
            generator = HTMLReportGenerator(db, reports_dir=str(workdir / "r"))
            data = await generator._prepare_template_data(scan_id)
            result = await generator.generate_reports(
                scan_id, ["sarif"], tool_version="3.0.0")
            sarif = json.loads(open(result["paths"]["sarif"]).read())
            return data, result, sarif
        finally:
            await db.close()
    return run(scenario())


HIGH_CONF = {"cve_id": "CVE-2099-0001", "summary": "s", "severity": "CRITICAL",
             "cvss_score": 9.8, "match_type": "range", "confidence": "high"}
LOW_CONF = {"cve_id": "CVE-2099-0002", "summary": "s", "severity": "CRITICAL",
            "cvss_score": 9.8, "match_type": "product", "confidence": "low"}


def test_cve01_high_confidence_online_cve_gates_and_sarifs(workdir):
    data, result, sarif = _online_scenario(workdir, [HIGH_CONF])
    # PERF-02: the gate is reported as per-severity counts.
    assert gate_count_at_or_above(result["gate_counts"], "CRITICAL")
    titles = [r["message"]["text"] for r in
              sarif["runs"][0]["results"]]
    assert any("CVE-2099-0001" in t for t in titles)
    # Totals/score exclusion (documented design) is preserved.
    assert data["total_vulnerabilities"] == 0
    assert data["risk_score"] == 0


def test_cve01_low_confidence_online_cve_does_not_gate(workdir):
    _data, result, sarif = _online_scenario(workdir, [LOW_CONF])
    # PERF-02: the gate is reported as per-severity counts.
    assert gate_count_at_or_above(result["gate_counts"], "CRITICAL") == 0
    titles = [r["message"]["text"] for r in sarif["runs"][0]["results"]]
    assert not any("CVE-2099-0002" in t for t in titles)


def test_cve01_sarif_builder_includes_gate_findings():
    sarif = build_sarif_report({
        "findings": [],
        "gate_findings": [{
            "source": "online_cve", "ip": "10.0.0.1", "port": None,
            "title": "CVE-2099-0001", "severity": "CRITICAL",
            "description": "d", "remediation": "",
            "match_type": "range", "confidence": "high",
        }],
    }, "3.0.0")
    results = sarif["runs"][0]["results"]
    assert len(results) == 1
    assert results[0]["properties"]["confidence"] == "high"
