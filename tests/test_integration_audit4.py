"""End-to-end integration verification for audit-4 FIND-01.

Real CLI over loopback: HTTPS origin redirects to a second HTTPS
service (expired certificate). The stored finding and HTML/JSON/
SARIF must carry the final endpoint identity (target IP/host/URLs),
not only the original host row's. Offline and deterministic.
"""
import json
import sqlite3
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


def test_integration_audit4_find01_pipeline(monkeypatch, workdir):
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

    assert result.exit_code == 2, result.output
    html = next(out_dir.glob("*.html")).read_text(encoding="utf-8")
    report = json.loads(next(out_dir.glob("*.json")).read_text(
        encoding="utf-8"))
    sarif = json.loads(next(out_dir.glob("*.sarif")).read_text(
        encoding="utf-8"))

    expired = [f for f in report["findings"] if "Expired" in f["title"]]
    assert len(expired) == 1, report["findings"]
    assert expired[0]["ip"] == "127.0.0.1"
    assert expired[0]["port"] == final_server.port
    assert expired[0]["target_host"] == "127.0.0.1"
    # Own-iteration dedup: the finding is stored once, from the final
    # endpoint's own iteration, so its URLs name that endpoint (the
    # redirect-context form is covered in test_audit4_find01).
    assert expired[0]["final_url"].startswith(
        f"https://127.0.0.1:{final_server.port}")
    assert expired[0]["original_url"].startswith("https://127.0.0.1:")

    results = sarif["runs"][0]["results"]
    expired_s = [r for r in results if "Expired" in r["message"]["text"]]
    assert len(expired_s) == 1
    assert expired_s[0]["properties"]["ip"] == "127.0.0.1"
    assert expired_s[0]["properties"]["finalUrl"] == expired[0]["final_url"]
    assert f"127.0.0.1:{final_server.port}" in html

    # Stored rows carry the endpoint identity, schema at v8.
    conn = sqlite3.connect(workdir / "data" / "secappliance.db")
    try:
        version = conn.execute(
            "SELECT version FROM schema_version").fetchone()[0]
        rows = conn.execute(
            "SELECT target_ip, target_host, final_url FROM vulnerabilities"
            " WHERE title LIKE '%Expired%'").fetchall()
    finally:
        conn.close()
    assert version == 8
    assert rows == [("127.0.0.1", "127.0.0.1", expired[0]["final_url"])]
