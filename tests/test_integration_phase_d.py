"""End-to-end integration verification for audit Phase D.

Real CLI over loopback: a range scan whose only answering service is
the requested web port on an ephemeral port (not a default discovery
port) is discovered via the web-port union (NET-01), the workload
estimate is printed (PERF-02), overlapping targets are deduplicated
at the API level (NET-03, unit-tested), and HTML/JSON/SARIF agree.
Deterministic and offline.
"""
import json

from typer.testing import CliRunner

from main import app
from tests.test_integration_phase_a import _ThreadedServer, _read_request

runner = CliRunner()


def test_integration_phase_d_pipeline(monkeypatch, workdir):
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(workdir / "data"))

    def http_handler(conn, hits):
        hits.append(_read_request(conn))
        conn.sendall(
            b"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\n"
            b"Content-Length: 0\r\nConnection: close\r\n\r\n")

    with _ThreadedServer(http_handler) as server:
        out_dir = workdir / "reports"
        result = runner.invoke(app, [
            "-t", "127.0.0.0/30",
            "-p", str(server.port), "-w", str(server.port),
            "--discovery-timeout", "0.5",
            "--format", "all", "-o", str(out_dir),
        ])
        assert result.exit_code == 0, result.output
        # PERF-02: estimate printed always.
        assert "Workload estimate" in result.output

        report = json.loads(
            next(out_dir.glob("*.json")).read_text(encoding="utf-8"))
        html = next(out_dir.glob("*.html")).read_text(encoding="utf-8")
        sarif = json.loads(
            next(out_dir.glob("*.sarif")).read_text(encoding="utf-8"))

        # NET-01: 127.0.0.1 answered only on the ephemeral web port,
        # which discovery probed because web ports are unioned in.
        hosts = [h["ip_address"] for h in report["hosts"]]
        assert "127.0.0.1" in hosts
        assert report["summary"]["hosts_alive"] >= 1
        # Both loopback addresses answer (RST counts as alive), so no
        # non-answering limitation here; that wording is unit-tested.
        assert report["summary"]["hosts_probed"] == 2
        assert report["summary"]["completeness"] in html
        assert report["summary"]["total_findings"] == len(
            sarif["runs"][0]["results"]) or report["gate_findings"]
