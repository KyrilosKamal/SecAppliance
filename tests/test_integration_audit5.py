"""End-to-end integration verification for audit-5 FIND-02.

Real CLI over loopback HTTPS (expired certificate): the stored
finding and HTML/JSON/SARIF must carry the actual connected peer IP.
Offline and deterministic.
"""
import json
import sqlite3
import ssl

from typer.testing import CliRunner

from main import app
from tests.test_audit_phase_i import _write_cert
from tests.test_integration_phase_a import _ThreadedServer, _read_request

runner = CliRunner()


def test_integration_audit5_find02_pipeline(monkeypatch, workdir):
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(workdir / "data"))
    cert_path, key_path = _write_cert(
        workdir, "srv", sans=("127.0.0.1",), days_after=-1)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert_path), str(key_path))

    def handler(conn, hits):
        request = _read_request(conn)
        hits.append(request)
        if request.startswith(b"GET "):
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nServer: nginx\r\n"
                b"Content-Length: 0\r\nConnection: close\r\n\r\n")

    with _ThreadedServer(handler, tls_context=context) as server:
        out_dir = workdir / "reports"
        result = runner.invoke(app, [
            "-t", "127.0.0.1",
            "-p", str(server.port),
            "-w", str(server.port),
            "--operator", "smoke", "--i-have-authorization",
            "--format", "all", "--fail-on", "low",
            "-o", str(out_dir),
        ])

    assert result.exit_code == 2, result.output
    html = next(out_dir.glob("*.html")).read_text(encoding="utf-8")
    report = json.loads(next(out_dir.glob("*.json")).read_text(
        encoding="utf-8"))
    sarif = json.loads(next(out_dir.glob("*.sarif")).read_text(
        encoding="utf-8"))

    expired = [f for f in report["findings"] if "Expired" in f["title"]]
    assert len(expired) == 1, report["findings"]
    assert expired[0]["ip"] == expired[0]["target_ip"] == "127.0.0.1"
    assert expired[0]["target_host"] == "127.0.0.1"
    results = [r for r in sarif["runs"][0]["results"]
               if "Expired" in r["message"]["text"]]
    assert len(results) == 1
    assert results[0]["properties"]["targetIp"] == "127.0.0.1"
    assert f"127.0.0.1:{server.port}" in html

    conn = sqlite3.connect(workdir / "data" / "secappliance.db")
    try:
        rows = conn.execute(
            "SELECT target_ip, target_host FROM vulnerabilities"
            " WHERE title LIKE '%Expired%'").fetchall()
    finally:
        conn.close()
    assert rows == [("127.0.0.1", "127.0.0.1")]
