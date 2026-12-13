"""Audit-2 Phase F detection tests (CVE-01/02/03, WEB-01/02/03, TLS-02).

All offline: fake sessions, in-memory DBs and generated certificates.
"""
import datetime as dt

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID
from multidict import CIMultiDict

import core.network_scanner as network_module
import core.web_scanner as web_module
from core.online_cve import (
    MAX_RESULTS, lookup_online_cves, parse_banner, parse_cpe23,
    truncation_limitation, _match_record,
)
from core.tls_scanner import analyze_certificate, certificate_findings
from core.versioning import compare_versions, version_in_range
from core.vuln_lookup import get_vulns_for_service
from core.web_scanner import WebScanner, validate_header_value
from tests.helpers import FakeSession, cve_record, open_db, run

NOW = dt.datetime.now(dt.timezone.utc)


# CVE-01: prerelease preservation -------------------------------------------
@pytest.mark.parametrize("a,b,expected", [
    ("1.0.0-rc1", "1.0.0", -1),
    ("1.0.0-alpha.2", "1.0.0-alpha.10", -1),
    ("1.0.0-alpha2", "1.0.0-alpha.2", 0),
    ("1.0.0-beta", "1.0.0-rc1", -1),
    ("1.0.0-dev", "1.0.0-alpha", -1),
    ("1.0.0-snapshot", "1.0.0", -1),
    ("1.0.0-pre1", "1.0.0-rc1", -1),
    ("1.0~rc1", "1.0", -1),
    ("1.0~beta2", "1.0~rc1", -1),
    ("1.0rc1", "1.0", -1),                 # attached form still works
    ("1.0alpha.2", "1.0alpha.10", -1),
    ("1.0.0-rc1+build5", "1.0.0", -1),     # prerelease before +build kept
    ("1.0.0+build5", "1.0.0", 0),          # +build discarded
    ("2.4.57-1ubuntu", "2.4.57", 0),       # distro suffix discarded
    ("2.4.52-1ubuntu4.7", "2.4.52", 0),
    ("1.0-2debian1", "1.0", 0),
    ("1.0-1.el9", "1.0", 0),
    ("1.0-3.fc40", "1.0", 0),
    ("1.0-ubuntu1", "1.0", 0),
    ("1.0.0-rc1-1ubuntu", "1.0.0-rc1", 0),
    ("7.2p2", "7.2", 1),                   # attached patch still newer
    ("1.1.1k", "1.1.1", 1),
])
def test_cve01_version_ordering(a, b, expected):
    assert compare_versions(a, b) == expected


def test_cve01_ambiguous_suffix_is_not_final_release():
    assert compare_versions("1.0-foo", "1.0") == -1
    assert compare_versions("1.0-foo", "1.0-bar") != 0
    assert not version_in_range(
        "2.4.49-rc1", {"introduced": "2.4.49", "last_affected": "2.4.49"})
    assert version_in_range("2.4.49", {"introduced": "2.4.49",
                                       "last_affected": "2.4.49"})


def test_cve01_offline_prerelease_banner_does_not_match_final():
    assert get_vulns_for_service("HTTP", "Apache/2.4.49-rc1") == []
    hits = get_vulns_for_service("HTTP", "Apache/2.4.49-1ubuntu4.7")
    assert hits and hits[0]["confidence"] == "medium"
    ambiguous = get_vulns_for_service("HTTP", "Apache/2.4.49-foo")
    assert ambiguous and ambiguous[0]["confidence"] == "medium"
    assert "not recognized" in ambiguous[0]["description"]


def test_cve01_parse_banner_preserves_prerelease():
    assert parse_banner("Apache/2.4.49-rc1") == ("apache", "2.4.49-rc1")
    assert parse_banner("Apache/2.4.57-1ubuntu") == ("apache", "2.4.57")
    assert parse_banner("nginx/1.18.0+build1") == ("nginx", "1.18.0")


# CVE-02: CPE 2.3 parsing / validation --------------------------------------
def _cpe_record(cpe, versions=()):
    record = cve_record("CVE-CPE", versions=versions)
    record["containers"]["cna"]["affected"] = [{
        "cpes": [cpe],
        "versions": [{"version": v, "status": "affected"} for v in versions],
    }]
    return record


def test_cve02_parse_cpe23_escapes():
    parts = parse_cpe23(r"cpe:2.3:a:acme\:corp:wid\\get:1.0\-rc1:*:*:*:*:*:*:*")
    assert parts is not None
    assert parts["part"] == "a"
    assert parts["vendor"] == "acme:corp"
    assert parts["product"] == r"wid\get"
    assert parts["version"] == "1.0-rc1"
    assert parse_cpe23("cpe:/a:apache:http_server:2.4.49") is None
    assert parse_cpe23("not-a-cpe") is None


def test_cve02_exact_cpe_high_confidence():
    record = _cpe_record("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*")
    match = _match_record(record, "apache", "2.4.49")
    assert match == {"match_type": "cpe", "confidence": "high"}
    assert _match_record(record, "apache", "2.4.50") is None


def test_cve02_escaped_version_field():
    record = _cpe_record(r"cpe:2.3:a:apache:http_server:2.4.49\-rc1:*:*:*:*:*:*:*")
    assert _match_record(record, "apache", "2.4.49-rc1")["confidence"] == "high"
    assert _match_record(record, "apache", "2.4.49") is None


@pytest.mark.parametrize("cpe", [
    "cpe:2.3:a:nginx:nginx:2.4.49:*:*:*:*:*:*:*",          # other product
    "cpe:2.3:a:other:http_server:2.4.49:*:*:*:*:*:*:*",    # other vendor
    "cpe:2.3:o:apache:http_server:2.4.49:*:*:*:*:*:*:*",   # OS part
    "cpe:2.3:h:apache:http_server:2.4.49:*:*:*:*:*:*:*",   # hardware part
])
def test_cve02_identity_mismatch_never_matches_or_falls_back(cpe):
    assert _match_record(_cpe_record(cpe), "apache", "2.4.49") is None


@pytest.mark.parametrize("cpe", [
    "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",   # wildcard version
    "cpe:2.3:a:*:http_server:2.4.49:*:*:*:*:*:*:*",   # wildcard vendor
    "cpe:2.3:a:apache:*:2.4.49:*:*:*:*:*:*:*",        # wildcard product
    "cpe:2.3:*:apache:http_server:2.4.49:*:*:*:*:*:*:*",
])
def test_cve02_wildcard_is_low_confidence_informational(cpe):
    match = _match_record(_cpe_record(cpe), "apache", "2.4.49")
    assert match == {"match_type": "cpe_wildcard", "confidence": "low"}


@pytest.mark.parametrize("cpe", [
    "cpe:2.3:a:apache:http_server:-:*:*:*:*:*:*:*",   # NA version
    "cpe:2.3:a:-:http_server:2.4.49:*:*:*:*:*:*:*",
    "cpe:2.3:a:apache:-:2.4.49:*:*:*:*:*:*:*",
    "cpe:2.3:-:apache:http_server:2.4.49:*:*:*:*:*:*:*",
])
def test_cve02_na_never_matches(cpe):
    assert _match_record(_cpe_record(cpe), "apache", "2.4.49") is None


def test_cve02_mismatched_cpe_entry_versions_do_not_match():
    record = _cpe_record("cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*",
                         versions=("2.4.49",))
    assert _match_record(record, "apache", "2.4.49") is None


def test_cve02_range_still_wins_over_wildcard_cpe():
    record = _cpe_record("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*",
                         versions=("through 2.4.60",))
    match = _match_record(record, "apache", "2.4.49")
    assert match == {"match_type": "range", "confidence": "high"}


# CVE-03: truncation reporting ----------------------------------------------
def _payload(count):
    return [cve_record(f"CVE-2020-{i:04d}", versions=()) for i in range(count)]


def test_cve03_cap_hit_recorded_in_stats():
    stats = {}
    findings = run(lookup_online_cves(
        FakeSession(payload=_payload(MAX_RESULTS)), "Apache/2.4.49",
        stats=stats))
    assert len(findings) == MAX_RESULTS
    assert stats["records_returned"] == MAX_RESULTS
    assert stats["cap_hit"] == 1
    note = truncation_limitation(stats)
    assert note and "not complete" in note and str(MAX_RESULTS) in note


def test_cve03_findings_truncation_recorded():
    stats = {}
    findings = run(lookup_online_cves(
        FakeSession(payload=_payload(3)), "Apache/2.4.49",
        max_results=2, stats=stats))
    assert len(findings) == 2
    assert stats["records_returned"] == 3
    assert stats["cap_hit"] == 1


def test_cve03_no_cap_no_note():
    stats = {}
    run(lookup_online_cves(FakeSession(payload=_payload(2)),
                           "Apache/2.4.49", stats=stats))
    assert stats["records_returned"] == 2
    assert not stats.get("cap_hit")
    assert truncation_limitation(stats) is None


def test_cve03_web_scanner_records_truncation_limitation(workdir, monkeypatch):
    async def fake_lookup(session, db, banner, stats=None, **kwargs):
        stats["records_returned"] = MAX_RESULTS
        stats["cap_hit"] = 1
        stats["cap_limit"] = MAX_RESULTS
        return []

    monkeypatch.setattr(web_module, "lookup_with_cache", fake_lookup)

    async def scenario():
        db = await open_db(workdir / "w.db")
        try:
            scan_id = await db.create_scan("10.0.0.1")
            await db.add_host_with_ports(scan_id, "10.0.0.1", True, "h", [])
            scanner = WebScanner(db, offline=False)
            scanner.session = FakeSession(headers={"Server": "Apache/2.4.49"})
            await scanner.scan_host("10.0.0.1", [80], scan_id)
            return scanner.limitations
        finally:
            await db.close()

    limitations = run(scenario())
    assert any("not complete" in note for note in limitations)


def test_cve03_network_scanner_records_truncation_limitation(monkeypatch):
    async def fake_lookup(session, db, banner, stats=None, **kwargs):
        stats["records_returned"] = MAX_RESULTS
        stats["cap_hit"] = 1
        stats["cap_limit"] = MAX_RESULTS
        return []

    monkeypatch.setattr(network_module, "lookup_with_cache", fake_lookup)
    scanner = network_module.NetworkScanner(None, offline=False)

    async def scenario():
        import types
        scanner.session = types.SimpleNamespace(closed=False)
        await scanner._enrich_online_cves(
            1, [(80, "tcp", "Apache/2.4.49", {})])
        return scanner.limitations

    assert any("not complete" in note for note in run(scenario()))


# WEB-01: http -> https redirect --------------------------------------------
def _scanner_with_final(workdir, headers, final_url, **kwargs):
    async def scenario():
        db = await open_db(workdir / "r.db")
        try:
            scanner = WebScanner(db, **kwargs)
            scanner.session = FakeSession(headers=headers)

            async def fake_fetch(url, ssl_context, original_port):
                return headers, final_url

            scanner._fetch_headers = fake_fetch
            findings, _ = await scanner.check_headers("10.0.0.1", 80, False)
            return findings, scanner
        finally:
            await db.close()
    return run(scenario())


def test_web01_hsts_evaluated_on_final_https_response(workdir):
    findings, _ = _scanner_with_final(
        workdir, {"Server": "nginx"}, "https://10.0.0.1:443/landing")
    hsts = [f for f in findings if f["header"] == "Strict-Transport-Security"]
    assert len(hsts) == 1
    assert hsts[0]["protocol"] == "https"
    assert hsts[0]["port"] == 443
    assert hsts[0]["original_url"] == "http://10.0.0.1:80"
    assert hsts[0]["url"] == "https://10.0.0.1:443/landing"
    assert "http://10.0.0.1:80" in hsts[0]["description"]
    assert "https://10.0.0.1:443/landing" in hsts[0]["description"]


def test_web01_hsts_present_on_final_https_passes(workdir):
    headers = {
        "Strict-Transport-Security": "max-age=31536000",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'self'",
        "Referrer-Policy": "no-referrer",
    }
    findings, _ = _scanner_with_final(
        workdir, headers, "https://10.0.0.1:443/landing")
    assert findings == []


def _scan_host_redirect(workdir, authorized_ports):
    async def scenario():
        db = await open_db(workdir / "s.db")
        try:
            scan_id = await db.create_scan("10.0.0.1")
            await db.add_host_with_ports(scan_id, "10.0.0.1", True, "h", [])
            scanner = WebScanner(db, authorized_targets=["10.0.0.1"])
            scanner.session = FakeSession(headers={})
            scanner._authorized_ports = set(authorized_ports)
            calls = []

            async def fake_fetch(url, ssl_context, original_port):
                return {}, "https://10.0.0.1:443/landing"

            async def fake_check_ssl(host, port):
                calls.append((host, port))
                return []

            async def not_tls(host, port):
                return False

            scanner._fetch_headers = fake_fetch
            scanner.check_ssl = fake_check_ssl
            scanner._is_tls_port = not_tls
            await scanner.scan_host("10.0.0.1", [80], scan_id)
            return calls, scanner.limitations
        finally:
            await db.close()
    return run(scenario())


def test_web01_final_tls_assessed_when_port_authorized(workdir):
    calls, _ = _scan_host_redirect(workdir, {80, 443})
    assert calls == [("10.0.0.1", 443)]


def test_web01_final_tls_not_tested_limitation_when_unauthorized(workdir):
    calls, limitations = _scan_host_redirect(workdir, {80})
    assert calls == []
    assert any("was not tested" in note and "443" in note
               for note in limitations)


# WEB-02: effective CSP ------------------------------------------------------
@pytest.mark.parametrize("value,weak", [
    ("default-src * 'unsafe-inline'; script-src 'self'; style-src 'self'",
     False),
    ("default-src 'self'; script-src 'unsafe-inline'", True),
    ("default-src 'self'; script-src-elem 'unsafe-inline'", True),
    ("script-src 'unsafe-inline'; script-src-elem 'self'", True),  # attr
    ("script-src 'self'; script-src-attr 'unsafe-inline'", True),
    ("default-src 'self'; style-src 'unsafe-inline'", True),
    ("default-src 'self'; style-src-elem 'self'; style-src-attr 'unsafe-inline'",
     True),
    ("script-src 'nonce-abc123' 'unsafe-inline'", False),
    ("script-src 'sha256-abc123' 'unsafe-inline'", False),
    ("script-src 'self' 'unsafe-eval'", True),
    ("default-src 'unsafe-eval'; script-src 'self'; style-src 'self'",
     False),
    ("script-src 'self'; script-src 'unsafe-inline'", False),  # first wins
    ("script-src 'unsafe-inline'; script-src 'self'", True),   # first wins
    ("default-src *; script-src 'self'", True),                # style via *
])
def test_web02_effective_csp(value, weak):
    reason = validate_header_value("Content-Security-Policy", value)
    assert (reason is not None) is weak, (value, reason)


def test_web02_multiple_csp_headers_intersect():
    # Inline allowed by one policy but blocked by the other: not effective.
    assert validate_header_value("Content-Security-Policy", [
        "script-src 'unsafe-inline'; style-src 'self'",
        "script-src 'self'; style-src 'self'",
    ]) is None
    # Allowed by every policy: effective.
    assert validate_header_value("Content-Security-Policy", [
        "script-src 'unsafe-inline'",
        "default-src 'unsafe-inline'; style-src 'self'",
    ]) is not None
    # A policy with no script restriction does not rescue the other.
    assert validate_header_value("Content-Security-Policy", [
        "script-src 'unsafe-inline'; style-src 'self'",
        "img-src 'self'",
    ]) is not None


def test_web02_multiple_csp_headers_via_check_headers(workdir):
    headers = CIMultiDict([
        ("Strict-Transport-Security", "max-age=31536000"),
        ("X-Frame-Options", "DENY"),
        ("X-Content-Type-Options", "nosniff"),
        ("Content-Security-Policy",
         "script-src 'unsafe-inline'; style-src 'self'"),
        ("Content-Security-Policy", "script-src 'self'; style-src 'self'"),
        ("Referrer-Policy", "no-referrer"),
    ])

    async def scenario():
        db = await open_db(workdir / "c.db")
        try:
            scanner = WebScanner(db)
            scanner.session = FakeSession(headers=headers)
            findings, _ = await scanner.check_headers("10.0.0.1", 443, True)
            return findings
        finally:
            await db.close()

    assert run(scenario()) == []


# WEB-03: Referrer-Policy ----------------------------------------------------
@pytest.mark.parametrize("value,weak", [
    ("unsafe-url", True),
    ("no-referrer, unsafe-url", True),    # last recognized wins
    ("unsafe-url, no-referrer", False),
    ("unsafe-url, banana", True),
    ("strict-origin-when-cross-origin", False),
])
def test_web03_referrer_policy_last_recognized_wins(value, weak):
    reason = validate_header_value("Referrer-Policy", value)
    assert (reason is not None) is weak, (value, reason)
    if weak:
        assert "valid but weak" in reason


def test_web03_unsafe_url_is_low_weak_header_finding(workdir):
    headers = {
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'self'",
        "Referrer-Policy": "no-referrer, unsafe-url",
    }

    async def scenario():
        db = await open_db(workdir / "rp.db")
        try:
            scanner = WebScanner(db)
            scanner.session = FakeSession(headers=headers)
            findings, _ = await scanner.check_headers("10.0.0.1", 80, False)
            return findings
        finally:
            await db.close()

    findings = run(scenario())
    assert len(findings) == 1
    assert findings[0]["type"] == "weak_header"
    assert findings[0]["severity"] == "Low"
    assert "unsafe-url" in findings[0]["description"]


# TLS-02: self-signed only with signature verification -----------------------
def _cert(key, sign_key, cn="a.example.com", issuer_cn=None):
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    issuer = x509.Name([x509.NameAttribute(
        NameOID.COMMON_NAME, issuer_cn or cn)])
    return (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - dt.timedelta(days=1))
        .not_valid_after(NOW + dt.timedelta(days=60))
        .add_extension(x509.SubjectAlternativeName(
            [x509.DNSName(cn)]), critical=False)
        .sign(sign_key, hashes.SHA256())
    )


def _der(cert):
    return cert.public_bytes(serialization.Encoding.DER)


def test_tls02_true_self_signed_rsa_ec_ed25519():
    for key in (rsa.generate_private_key(65537, 2048),
                ec.generate_private_key(ec.SECP256R1())):
        facts = analyze_certificate(_der(_cert(key, key)), "a.example.com",
                                    now=NOW)
        assert facts["self_issued"] is True
        assert facts["signature_verified"] is True
        assert facts["self_signed"] is True
    key = ed25519.Ed25519PrivateKey.generate()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "a.example.com")])
    cert = (
        x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - dt.timedelta(days=1))
        .not_valid_after(NOW + dt.timedelta(days=60))
        .sign(key, None)
    )
    facts = analyze_certificate(_der(cert), "a.example.com", now=NOW)
    assert facts["self_signed"] is True


def test_tls02_self_issued_but_signed_by_other_key_is_not_self_signed():
    subject_key = rsa.generate_private_key(65537, 2048)
    other_key = rsa.generate_private_key(65537, 2048)
    # Issuer name equals subject name, but the signature is not made by
    # the certificate's own key: self-issued, NOT self-signed.
    cert = _cert(subject_key, other_key)
    facts = analyze_certificate(_der(cert), "a.example.com", now=NOW)
    assert facts["self_issued"] is True
    assert facts["signature_verified"] is False
    assert facts["self_signed"] is False
    assert "self_signed_certificate" not in {
        f["type"] for f in certificate_findings(facts)}


def test_tls02_ca_issued_is_not_self_signed():
    key = rsa.generate_private_key(65537, 2048)
    ca_key = rsa.generate_private_key(65537, 2048)
    cert = _cert(key, ca_key, issuer_cn="Example CA")
    facts = analyze_certificate(_der(cert), "a.example.com", now=NOW)
    assert facts["self_issued"] is False
    assert facts["self_signed"] is False
