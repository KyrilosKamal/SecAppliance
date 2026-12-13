"""End-to-end integration verification for audit-3 Phase K.

Real CLI over loopback: a plain HTTP service with missing security
headers produces findings; HTML/JSON/SARIF are generated through the
streaming report path (PERF-02 — paginated retrieval, streaming
JSON/SARIF, chunked HTML, gate counts instead of a findings list)
and ``--fail-on`` gates the exit code at 2. Reports are complete,
owner-only, leave no temp files, and agree across formats.
Deterministic and offline.
"""
import json
import os
import stat

from typer.testing import CliRunner

from main import app
from tests.test_integration_phase_a import _ThreadedServer, _read_request

runner = CliRunner()


def test_integration_phase_k_pipeline(monkeypatch, workdir):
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
            "-t", "127.0.0.1",
            "-p", f"{server.port},9",
            "-w", str(server.port),
            "--operator", "smoke", "--i-have-authorization",
            "--format", "all", "--fail-on", "low",
            "-o", str(out_dir),
        ])

    # Missing security headers trip --fail-on low via gate counts.
    assert result.exit_code == 2, result.output
    assert "finding(s) at or above LOW" in result.output

    html_files = list(out_dir.glob("*.html"))
    json_files = list(out_dir.glob("*.json"))
    sarif_files = list(out_dir.glob("*.sarif"))
    assert len(html_files) == len(json_files) == len(sarif_files) == 1
    # Atomic streaming writes leave no temporary files behind.
    assert sorted(p.name for p in out_dir.iterdir()) == sorted(
        p.name for p in html_files + json_files + sarif_files)
    if os.name != "nt":
        for path in html_files + json_files + sarif_files:
            assert stat.S_IMODE(path.stat().st_mode) == 0o600, path

    html = html_files[0].read_text(encoding="utf-8")
    report = json.loads(json_files[0].read_text(encoding="utf-8"))
    sarif = json.loads(sarif_files[0].read_text(encoding="utf-8"))
    assert report["scan"]["status"] in ("completed", "partial")
    assert report["summary"]["total_findings"] == len(report["findings"]) > 0
    assert len(report["gate_findings"]) == len(
        sarif["runs"][0]["results"])
    assert report["summary"]["risk_index"] == report["summary"]["risk_score"]
    assert report["summary"]["enrichment_status"] == {
        "circl": "disabled", "kev": "disabled", "epss": "disabled"}
    assert "Risk Index (heuristic)" in html
    for finding in report["findings"]:
        assert finding["title"].split(" on Port")[0] in html
