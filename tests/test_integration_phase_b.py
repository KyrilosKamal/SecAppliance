"""End-to-end integration verification for audit Phase B.

Components together through the real CLI: scope -> banner scan -> web
headers (invalid HSTS value, CSP frame-ancestors) -> TLS (certificate
expired 12 hours ago) -> offline CVE (distro-suffix banner) + mocked
online CVE layer (high-confidence gates, low-confidence does not) ->
HTML/JSON/SARIF -> --fail-on exit -> limitations.

Deterministic and offline: threaded loopback servers, online layer
monkeypatched, SECAPPLIANCE_DATA_DIR in the test workdir.
"""
import datetime as dt
import json
import ssl

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from typer.testing import CliRunner

import core.network_scanner as network_module
import core.web_scanner as web_module
from main import app
from tests.test_integration_phase_a import _ThreadedServer, _read_request

runner = CliRunner()


def _recently_expired_tls_context(workdir):
    """Certificate that expired 12 hours ago (TLS-01 boundary)."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=40))
        .not_valid_after(now - dt.timedelta(hours=12))
        .sign(key, hashes.SHA256())
    )
    cert_path = workdir / "recent.pem"
    key_path = workdir / "recent.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    return context


def test_integration_phase_b_pipeline(monkeypatch, workdir):
    async def fake_online(session, db, banner, stats=None, **kwargs):
        return [
            {"cve_id": "CVE-2099-0001", "summary": "synthetic critical",
             "severity": "CRITICAL", "cvss_score": 9.8,
             "match_type": "range", "confidence": "high"},
            {"cve_id": "CVE-2099-0002", "summary": "synthetic product-only",
             "severity": "CRITICAL", "cvss_score": 9.8,
             "match_type": "product", "confidence": "low"},
        ]

    async def no_online(session, db, banner, stats=None, **kwargs):
        return []

    monkeypatch.setattr(web_module, "lookup_with_cache", fake_online)
    monkeypatch.setattr(network_module, "lookup_with_cache", no_online)
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(workdir / "data"))

    def banner_handler(conn, hits):
        hits.append(b"banner")
        conn.sendall(b"Apache/2.4.49-1ubuntu4.7\r\n")
        _read_request(conn)

    def tls_handler(conn, hits):
        hits.append(_read_request(conn))
        conn.sendall(
            b"HTTP/1.1 200 OK\r\n"
            b"Server: Apache/2.4.49\r\n"
            b"Strict-Transport-Security: max-age=0\r\n"
            b"X-Content-Type-Options: nosniff\r\n"
            b"Content-Security-Policy: default-src 'self'; "
            b"frame-ancestors 'none'\r\n"
            b"Referrer-Policy: strict-origin-when-cross-origin\r\n"
            b"Content-Length: 0\r\n\r\n")

    with _ThreadedServer(banner_handler) as banner, \
            _ThreadedServer(tls_handler,
                            tls_context=_recently_expired_tls_context(
                                workdir)) as tls:
        out_dir = workdir / "reports"
        result = runner.invoke(app, [
            "-t", "127.0.0.1", "--online",
            "-p", str(banner.port),
            "-w", str(tls.port),
            "--format", "all", "--fail-on", "critical",
            "-o", str(out_dir),
        ])

        # Exit 2: the high-confidence online Critical CVE gates (CVE-01).
        # Nothing else here is Critical (expired cert is High, offline
        # Apache CVE is Critical but medium-confidence distro match is
        # still in canonical findings... see assertion below).
        assert result.exit_code == 2, result.output

        html_files = list(out_dir.glob("*.html"))
        json_files = list(out_dir.glob("*.json"))
        sarif_files = list(out_dir.glob("*.sarif"))
        assert len(html_files) == len(json_files) == len(sarif_files) == 1

        report = json.loads(json_files[0].read_text(encoding="utf-8"))
        blob = json.dumps(report)
        html = html_files[0].read_text(encoding="utf-8")
        sarif = json.loads(sarif_files[0].read_text(encoding="utf-8"))
        sarif_text = json.dumps(sarif)

        # TLS-01: expired 12h ago is an expired finding, not expiring soon.
        assert "SSL Certificate Expired" in blob
        assert "Expiring Soon" not in blob
        # WEB-02: HSTS max-age=0 is an invalid-header finding with value.
        assert "max-age=0 disables HSTS" in blob
        # WEB-03: frame-ancestors present -> no missing-XFO finding.
        assert "X-Frame-Options header is missing" not in blob
        # CVE-03: distro-suffix offline match is medium confidence.
        offline = report.get("offline_cve_findings") or []
        apache = [f for f in offline if f.get("cve") == "CVE-2021-41773"]
        assert apache and apache[0]["confidence"] == "medium"
        # CVE-01: high-confidence online CVE in SARIF + gate list;
        # low-confidence product-only in neither.
        assert "CVE-2099-0001" in sarif_text
        assert "CVE-2099-0002" not in sarif_text
        gate_titles = [f.get("title") for f in report.get("gate_findings") or []]
        assert "CVE-2099-0001" in gate_titles
        assert "CVE-2099-0002" not in gate_titles
        # Both online CVEs remain visible as intelligence in JSON/HTML.
        assert "CVE-2099-0002" in blob
        assert "CVE-2099-0001" in html
        # Limitations recorded, online mode honest.
        assert report.get("scan_limitations") is not None
