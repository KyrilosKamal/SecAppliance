"""End-to-end integration verification for audit-3 Phase I.

Real CLI over loopback: an HTTPS service redirects https -> https to a
second HTTPS service on another port whose certificate is expired
(WEB-04: TLS assessment follows the final endpoint; here the final
endpoint also gets its own web iteration, so its expired-certificate
finding must appear exactly once, attributed to the final port).
Every TLS connection is pinned to the validated loopback address
(SEC-04). HTML/JSON/SARIF reports are written and ``--fail-on`` gates
the exit code at 2. Deterministic and offline.
"""
import json
import ssl

from typer.testing import CliRunner

from main import app
from tests.test_audit_phase_i import _write_cert
from tests.test_integration_phase_a import _ThreadedServer, _read_request

runner = CliRunner()


def _tls_context(workdir, name, *, days_after=30):
    cert_path, key_path = _write_cert(
        workdir, name, sans=("127.0.0.1",), days_after=days_after)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert_path), str(key_path))
    return context


def test_integration_phase_i_pipeline(monkeypatch, workdir):
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(workdir / "data"))

    def final_handler(conn, hits):
        request = _read_request(conn)
        hits.append(request)
        if request.startswith(b"GET "):
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nServer: nginx\r\n"
                b"Content-Length: 0\r\nConnection: close\r\n\r\n")

    with _ThreadedServer(
            final_handler,
            tls_context=_tls_context(
                workdir, "final", days_after=-1)) as final_server:

        def redirect_handler(conn, hits):
            request = _read_request(conn)
            hits.append(request)
            if request.startswith(b"GET "):
                conn.sendall(
                    b"HTTP/1.1 302 Found\r\n"
                    b"Location: https://127.0.0.1:"
                    + str(final_server.port).encode()
                    + b"/landing\r\nContent-Length: 0\r\n"
                    b"Connection: close\r\n\r\n")

        with _ThreadedServer(
                redirect_handler,
                tls_context=_tls_context(workdir, "origin")) as origin:
            out_dir = workdir / "reports"
            result = runner.invoke(app, [
                "-t", "127.0.0.1",
                "-p", f"{origin.port},{final_server.port}",
                "-w", f"{origin.port},{final_server.port}",
                "--operator", "smoke", "--i-have-authorization",
                "--format", "all", "--fail-on", "low",
                "-o", str(out_dir),
            ])

    # Missing headers + expired certificate trip --fail-on low.
    assert result.exit_code == 2, result.output

    html_files = list(out_dir.glob("*.html"))
    json_files = list(out_dir.glob("*.json"))
    sarif_files = list(out_dir.glob("*.sarif"))
    assert len(html_files) == len(json_files) == len(sarif_files) == 1
    html = html_files[0].read_text(encoding="utf-8")
    report = json.loads(json_files[0].read_text(encoding="utf-8"))
    sarif = json.loads(sarif_files[0].read_text(encoding="utf-8"))
    assert report["scan"]["status"] in ("completed", "partial")

    # WEB-04: the final endpoint's expired certificate is reported
    # exactly once (redirect assessment and own iteration dedupe),
    # attributed to the final port, in every format.
    expired = [finding for finding in report["findings"]
               if "Expired" in str(finding.get("title"))]
    assert len(expired) == 1, report["findings"]
    assert expired[0]["port"] == final_server.port
    assert expired[0]["protocol"] == "https"
    for text in (html, json.dumps(report), json.dumps(sarif)):
        assert "Expired" in text
    assert sarif["runs"][0]["results"]
