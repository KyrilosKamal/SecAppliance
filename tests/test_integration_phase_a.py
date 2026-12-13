"""End-to-end integration verification for audit Phase A.

Exercises the components together through the real CLI: argument/scope
validation (hostname resolution + exclusion) -> network scan (banner) ->
web scan (headers, redirect policy, TLS) -> offline CVE matching -> report
generation (HTML+JSON+SARIF) -> --fail-on exit code -> limitations recorded.

Deterministic and offline: threaded loopback servers on ephemeral ports,
hostname resolution monkeypatched, SECAPPLIANCE_DATA_DIR in the test workdir.
"""
import datetime as dt
import json
import socket
import ssl
import threading

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from typer.testing import CliRunner

import main as main_module
from main import app

runner = CliRunner()


class _ThreadedServer:
    """Accept loop on 127.0.0.1:0; handler(conn) runs per connection."""

    def __init__(self, handler, tls_context=None):
        self.handler = handler
        self.tls_context = tls_context
        self.hits = []
        self._sock = socket.socket()
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(50)
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        self._thread.join(timeout=2)
        self._sock.close()

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,),
                             daemon=True).start()

    def _handle(self, conn):
        try:
            conn.settimeout(5)
            if self.tls_context is not None:
                conn = self.tls_context.wrap_socket(conn, server_side=True)
            self.handler(conn, self.hits)
        except (OSError, ssl.SSLError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


def _read_request(conn):
    data = b""
    while b"\r\n\r\n" not in data and len(data) < 8192:
        chunk = conn.recv(4096)
        if not chunk:
            break
        data += chunk
    return data


def _expired_tls_context(workdir):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=40))
        .not_valid_after(now - dt.timedelta(days=5))
        .sign(key, hashes.SHA256())
    )
    cert_path = workdir / "expired.pem"
    key_path = workdir / "expired.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    return context


def _invoke_cli(monkeypatch, workdir, args):
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(workdir / "data"))
    return runner.invoke(app, args)


def test_integration_full_pipeline_phase_a(monkeypatch, workdir):
    def evil_handler(conn, hits):
        hits.append(_read_request(conn))
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")

    with _ThreadedServer(evil_handler) as evil:
        def web_handler(conn, hits):
            hits.append(_read_request(conn))
            conn.sendall(
                b"HTTP/1.1 302 Found\r\n"
                b"Server: Apache/2.4.49\r\n"
                b"Location: http://127.0.0.1:" + str(evil.port).encode()
                + b"/landing\r\nContent-Length: 0\r\n\r\n")

        def banner_handler(conn, hits):
            hits.append(b"banner")
            conn.sendall(b"SSH-2.0-OpenSSH_7.2p2\r\n")
            _read_request(conn)

        def tls_handler(conn, hits):
            hits.append(_read_request(conn))
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.49\r\n"
                b"Content-Length: 0\r\n\r\n")

        with _ThreadedServer(web_handler) as web, \
                _ThreadedServer(banner_handler) as banner, \
                _ThreadedServer(tls_handler,
                                tls_context=_expired_tls_context(workdir)) as tls:
            # Hostname resolves to an allowed + an excluded address (SEC-02).
            async def _resolve(hostname, timeout=None):
                return ["127.0.0.1", "127.0.0.2"]

            monkeypatch.setattr(
                main_module, "resolve_hostname_addresses_async",
                _resolve)
            out_dir = workdir / "reports"
            result = _invoke_cli(monkeypatch, workdir, [
                "-t", "app.example.com", "--i-have-authorization",
                "--exclude", "127.0.0.2",
                "-p", str(banner.port),
                "-w", f"{web.port},{tls.port}",
                "--format", "all", "--fail-on", "high",
                "-o", str(out_dir),
            ])

            # --fail-on high: expired certificate is High
            # -> exit 2, after reports were written.
            assert result.exit_code == 2, result.output
            # Redirect destination (other port) was never contacted (SEC-01).
            assert evil.hits == []

            html_files = list(out_dir.glob("*.html"))
            json_files = list(out_dir.glob("*.json"))
            sarif_files = list(out_dir.glob("*.sarif"))
            assert len(html_files) == len(json_files) == len(sarif_files) == 1

            report = json.loads(json_files[0].read_text(encoding="utf-8"))
            blob = json.dumps(report)
            # Offline CVE matching from the SSH banner.
            assert "CVE-2016-6210" in blob
            # TLS expired-certificate finding present.
            assert "expired" in blob.lower()
            # Limitations: redirect rejection, pinned resolution with the
            # excluded address named, offline mode honesty.
            limitations = " ".join(report.get("scan_limitations") or [])
            assert "Redirect" in limitations and "not followed" in limitations
            assert "app.example.com" in limitations
            assert "127.0.0.2" in limitations
            assert "offline" in limitations.lower()

            sarif = json.loads(sarif_files[0].read_text(encoding="utf-8"))
            assert sarif["runs"][0]["results"], "SARIF must carry findings"
            assert "CVE-2016-6210" in html_files[0].read_text(encoding="utf-8")


def test_integration_single_target_web_only_redirect_and_exclusion(
        monkeypatch, workdir):
    """NET-02 + SEC-01 together: port scan covers only closed 22, the web
    port is uncovered and must still be assessed; its redirect to another
    loopback port must not be followed."""
    def evil_handler(conn, hits):
        hits.append(_read_request(conn))
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")

    with _ThreadedServer(evil_handler) as evil:
        def web_handler(conn, hits):
            hits.append(_read_request(conn))
            conn.sendall(
                b"HTTP/1.1 302 Found\r\n"
                b"Server: Apache/2.4.49\r\n"
                b"Location: http://127.0.0.1:" + str(evil.port).encode()
                + b"/landing\r\nContent-Length: 0\r\n\r\n")

        with _ThreadedServer(web_handler) as web:
            out_dir = workdir / "reports2"
            result = _invoke_cli(monkeypatch, workdir, [
                "-t", "127.0.0.1",
                "--exclude", "127.0.0.2",
                "-p", "22",
                "-w", str(web.port),
                "--format", "all", "--fail-on", "medium",
                "-o", str(out_dir),
            ])

            # Missing CSP is Medium (WEB-03) -> exit 2 proves the web
            # assessment ran
            # even though the port scan found nothing open (NET-02).
            assert result.exit_code == 2, result.output
            assert web.hits, "uncovered web port must be requested"
            assert evil.hits == [], "redirect must not escape scope"

            json_files = list(out_dir.glob("*.json"))
            assert len(json_files) == 1
            report = json.loads(json_files[0].read_text(encoding="utf-8"))
            limitations = " ".join(report.get("scan_limitations") or [])
            assert "Redirect" in limitations
            assert list(out_dir.glob("*.html")) and list(out_dir.glob("*.sarif"))
