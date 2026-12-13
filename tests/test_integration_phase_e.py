"""End-to-end integration verification for audit-2 Phase E.

Real CLI over loopback: a legacy database is migrated only after a
verified backup (DB-01), a same-host redirect is followed through the
pinned resolver (SEC-01), credentialed collection fails closed because
the SSH auth port was not scanned (SEC-02, single-host), and
HTML/JSON/SARIF agree while --fail-on gates the exit code.
Deterministic and offline.
"""
import json
import sqlite3

from typer.testing import CliRunner

from main import app
from tests.test_integration_phase_a import _ThreadedServer, _read_request
from tests.test_multi_and_backup import _make_legacy_db

runner = CliRunner()
SECRET = "integration-secret-xyz"


def test_integration_phase_e_pipeline(monkeypatch, workdir):
    data_dir = workdir / "data"
    data_dir.mkdir(parents=True)
    # Legacy (pre-versioning) database: the CLI run must back it up,
    # verify the backup, and only then migrate it (DB-01).
    _make_legacy_db(data_dir / "secappliance.db")
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(data_dir))
    monkeypatch.setenv("SECAPPLIANCE_PASSWORD", SECRET)

    def handler(conn, hits):
        request = _read_request(conn)
        hits.append(request)
        if request.startswith(b"GET /landing"):
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\n"
                b"Content-Length: 0\r\nConnection: close\r\n\r\n")
        elif request.startswith(b"GET /"):
            conn.sendall(
                b"HTTP/1.1 302 Found\r\nServer: Redirector/1.0\r\n"
                b"Location: /landing\r\nContent-Length: 0\r\n"
                b"Connection: close\r\n\r\n")
        else:
            # TLS probe / banner grab on the same port.
            conn.sendall(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n"
                b"Connection: close\r\n\r\n")

    with _ThreadedServer(handler) as server:
        out_dir = workdir / "reports"
        result = runner.invoke(app, [
            "-t", "127.0.0.1",
            "-p", str(server.port), "-w", str(server.port),
            "-u", "admin", "-a", "ssh",
            "--operator", "smoke", "--i-have-authorization",
            "--format", "all", "--fail-on", "medium",
            "-o", str(out_dir),
        ])
        hits = list(server.hits)

    # --fail-on medium: missing CSP etc. are Medium, so the gate trips
    # (exit 2) after the reports are written.
    assert result.exit_code == 2, result.output
    assert "at or above MEDIUM" in result.output

    # SEC-01: the same-host redirect was followed to /landing.
    assert any(hit.startswith(b"GET /landing") for hit in hits), hits

    html_files = list(out_dir.glob("*.html"))
    json_files = list(out_dir.glob("*.json"))
    sarif_files = list(out_dir.glob("*.sarif"))
    assert len(html_files) == len(json_files) == len(sarif_files) == 1
    html = html_files[0].read_text(encoding="utf-8")
    report = json.loads(json_files[0].read_text(encoding="utf-8"))
    sarif = json.loads(sarif_files[0].read_text(encoding="utf-8"))

    # SEC-02: single-host, auth port 22 not in -p, so collection was
    # skipped fail-closed and the reason is in JSON + HTML + limitations.
    assert report["collection_status"] == "not_scanned"
    assert "was not scanned" in html
    limitations = " ".join(report.get("scan_limitations") or [])
    assert "auth port 22 was not scanned" in limitations
    assert "no credentials were sent" in limitations

    # Findings from the redirect landing page reach every format.
    assert report["summary"]["total_findings"] >= 1
    assert sarif["runs"][0]["results"]
    assert "Content-Security-Policy" in json.dumps(report)
    assert SECRET not in html
    assert SECRET not in json.dumps(report)
    assert SECRET not in json.dumps(sarif)

    # DB-01: a verified pre-migration backup exists and the live
    # database reached the current schema version.
    backups = list(data_dir.glob("secappliance.db.bak-v*"))
    assert len(backups) == 1, [p.name for p in data_dir.iterdir()]
    assert backups[0].read_bytes()[:16] == b"SQLite format 3\x00"
    backup = sqlite3.connect(backups[0])
    try:
        assert backup.execute("PRAGMA quick_check").fetchone()[0] == "ok"
        assert backup.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 2
    finally:
        backup.close()
    live = sqlite3.connect(data_dir / "secappliance.db")
    try:
        version = live.execute(
            "SELECT version FROM schema_version").fetchone()[0]
    finally:
        live.close()
    from core.database import SCHEMA_VERSION
    assert version == SCHEMA_VERSION
