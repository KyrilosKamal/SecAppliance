"""End-to-end integration verification for audit-2 Phase G.

Real CLI over loopback with a hostname target (``localhost``): the
scope record carries the full port list, the force flag and the
scanner-pinned resolved addresses (SCOPE-01, no CLI pre-resolution
triggered), reports are complete files in every format with the
Risk Index (heuristic) presentation and per-source enrichment
status, the workload estimate is labelled approximate, and
--fail-on gates the exit code. Deterministic and offline.
"""
import json
import os
import stat

from typer.testing import CliRunner

from main import app
from tests.test_integration_phase_a import _ThreadedServer, _read_request

runner = CliRunner()


def test_integration_phase_g_pipeline(monkeypatch, workdir):
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(workdir / "data"))

    def http_handler(conn, hits):
        request = _read_request(conn)
        hits.append(request)
        if request.startswith(b"GET "):
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\n"
                b"Content-Length: 0\r\nConnection: close\r\n\r\n")

    with _ThreadedServer(http_handler) as server:
        out_dir = workdir / "reports"
        result = runner.invoke(app, [
            "-t", "localhost",
            "-p", f"{server.port},9",
            "-w", str(server.port),
            "--force", "--dns-timeout", "2",
            "--operator", "smoke",
            "--format", "all", "--fail-on", "low",
            "-o", str(out_dir),
        ])

    # Missing security headers trip --fail-on low.
    assert result.exit_code == 2, result.output
    assert "approximate, not an upper bound" in result.output

    html_files = list(out_dir.glob("*.html"))
    json_files = list(out_dir.glob("*.json"))
    sarif_files = list(out_dir.glob("*.sarif"))
    assert len(html_files) == len(json_files) == len(sarif_files) == 1
    # Atomic writes leave no temporary files behind.
    assert sorted(p.name for p in out_dir.iterdir()) == sorted(
        p.name for p in html_files + json_files + sarif_files)
    if os.name != "nt":
        for path in html_files + json_files + sarif_files:
            assert stat.S_IMODE(path.stat().st_mode) == 0o600, path

    html = html_files[0].read_text(encoding="utf-8")
    report = json.loads(json_files[0].read_text(encoding="utf-8"))
    sarif = json.loads(sarif_files[0].read_text(encoding="utf-8"))

    # SCOPE-01: full ports, force, pinned resolved addresses recorded
    # from the scanner (no exclude/max-hosts/creds pre-resolution).
    scope = report["scan"]["scope"]
    assert scope["ports"] == [server.port, 9]
    assert scope["ports_count"] == 2
    assert scope["force"] is True
    assert scope["dns_timeout"] == 2.0
    assert scope["resolved_addresses"], scope
    assert any(addr in ("127.0.0.1", "::1")
               for addr in scope["resolved_addresses"])
    assert str(server.port) in html  # scope table shows the port list

    # RISK-01 + ENRICH-01 presentation in every format.
    assert report["summary"]["risk_index"] == report["summary"]["risk_score"]
    assert "Risk Index (heuristic)" in html
    assert "CRITICAL 15" in html
    assert report["summary"]["enrichment_status"] == {
        "circl": "disabled", "kev": "disabled", "epss": "disabled"}
    assert sarif["runs"][0]["properties"]["enrichmentStatus"] == {
        "circl": "disabled", "kev": "disabled", "epss": "disabled"}
    assert report["scan"]["status"] in ("completed", "partial")
