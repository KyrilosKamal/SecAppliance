"""End-to-end integration verification for audit-2 Phase F.

Real CLI over loopback: an HTTP service redirects to an HTTPS service
(WEB-01 HSTS on the final response, protocol attribution, original +
final URL), the final page carries an effective-safe CSP whose
default-src is weak but overridden (WEB-02), a Referrer-Policy whose
last recognized token is unsafe-url (WEB-03), a verified self-signed
certificate (TLS-02) and an Apache prerelease banner that must not
match the final-release offline CVE (CVE-01). HTML/JSON/SARIF agree
and --fail-on gates the exit code. Deterministic and offline.
"""
import datetime as dt
import json
import ssl

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from typer.testing import CliRunner

from main import app
from tests.test_integration_phase_a import _ThreadedServer, _read_request

runner = CliRunner()


def _tls_context(workdir):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=60))
        .add_extension(x509.SubjectAlternativeName(
            [x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1"))]),
            critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path = workdir / "phase-f.pem"
    key_path = workdir / "phase-f.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    return context


def test_integration_phase_f_pipeline(monkeypatch, workdir):
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(workdir / "data"))

    def tls_handler(conn, hits):
        request = _read_request(conn)
        hits.append(request)
        if request.startswith(b"GET "):
            conn.sendall(
                b"HTTP/1.1 200 OK\r\n"
                b"Server: Apache/2.4.49-rc1\r\n"
                b"X-Frame-Options: DENY\r\n"
                b"X-Content-Type-Options: nosniff\r\n"
                b"Content-Security-Policy: default-src * 'unsafe-inline'; "
                b"script-src 'self'; style-src 'self'\r\n"
                b"Referrer-Policy: no-referrer, unsafe-url\r\n"
                b"Content-Length: 0\r\nConnection: close\r\n\r\n")

    def banner_handler(conn, hits):
        hits.append(b"banner")
        conn.sendall(b"Apache/2.4.49-rc1\r\n")
        _read_request(conn)

    with _ThreadedServer(tls_handler,
                         tls_context=_tls_context(workdir)) as tls_server, \
            _ThreadedServer(banner_handler) as banner_server:
        def http_handler(conn, hits):
            request = _read_request(conn)
            hits.append(request)
            if request.startswith(b"GET "):
                conn.sendall(
                    b"HTTP/1.1 302 Found\r\n"
                    b"Location: https://127.0.0.1:"
                    + str(tls_server.port).encode()
                    + b"/landing\r\nContent-Length: 0\r\n"
                    b"Connection: close\r\n\r\n")
            else:
                conn.sendall(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n"
                    b"Connection: close\r\n\r\n")

        with _ThreadedServer(http_handler) as http_server:
            out_dir = workdir / "reports"
            result = runner.invoke(app, [
                "-t", "127.0.0.1",
                "-p", f"{http_server.port},{tls_server.port},"
                      f"{banner_server.port}",
                "-w", f"{http_server.port},{tls_server.port}",
                "--operator", "smoke", "--i-have-authorization",
                "--format", "all", "--fail-on", "medium",
                "-o", str(out_dir),
            ])

    # HSTS (Medium) + self-signed (Medium) trip --fail-on medium.
    assert result.exit_code == 2, result.output
    assert "at or above MEDIUM" in result.output

    html_files = list(out_dir.glob("*.html"))
    json_files = list(out_dir.glob("*.json"))
    sarif_files = list(out_dir.glob("*.sarif"))
    assert len(html_files) == len(json_files) == len(sarif_files) == 1
    html = html_files[0].read_text(encoding="utf-8")
    report = json.loads(json_files[0].read_text(encoding="utf-8"))
    sarif = json.loads(sarif_files[0].read_text(encoding="utf-8"))
    sarif_text = json.dumps(sarif)
    report_text = json.dumps(report)

    # WEB-01: HSTS evaluated on the final HTTPS response, attributed to
    # the final endpoint, with original + final URL preserved.
    hsts = [f for f in report["findings"]
            if "Strict-Transport-Security" in str(f.get("title"))]
    assert len(hsts) == 1, report["findings"]
    assert hsts[0]["protocol"] == "https"
    assert hsts[0]["port"] == tls_server.port
    assert f"http://127.0.0.1:{http_server.port}" in hsts[0]["description"]
    assert (f"https://127.0.0.1:{tls_server.port}/landing"
            in hsts[0]["description"])

    # WEB-02: effective CSP is safe (script/style override default).
    assert "Content-Security-Policy" not in report_text
    assert "Content-Security-Policy" not in html
    assert "Content-Security-Policy" not in sarif_text

    # WEB-03 + TLS-02 findings reach every format.
    for text in (html, report_text, sarif_text):
        assert "Referrer-Policy" in text
        assert "unsafe-url" in text
        assert "Self-Signed" in text

    # CVE-01: the prerelease banner is not the vulnerable final release.
    assert "CVE-2021-41773" not in report_text
    assert "CVE-2021-41773" not in html
    assert "CVE-2021-41773" not in sarif_text

    # Redirect limitation is stated in every format's limitations.
    limitations = " ".join(report.get("scan_limitations") or [])
    assert "/landing" in limitations
    assert "/landing" in html
    sarif_limitations = " ".join(
        sarif["runs"][0]["properties"].get("scanLimitations") or [])
    assert "/landing" in sarif_limitations
