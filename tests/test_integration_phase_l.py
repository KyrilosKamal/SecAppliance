"""End-to-end integration verification for audit-3 Phase L.

Phase L regenerates the committed sample report/screenshot from a
current loopback scan. This test exercises the same generation path
the sample came from — real CLI over loopback fixture services
(plain HTTP with missing security headers + an SSH banner matching
an offline CVE signature), all report formats, ``--fail-on`` gate —
and guards the committed sample artifacts against going stale again
(Risk Index wording, loopback target, sample operator, real PNG).
Deterministic and offline.
"""
import json
from pathlib import Path

from typer.testing import CliRunner

from main import app
from tests.test_integration_phase_a import _ThreadedServer, _read_request

runner = CliRunner()
ROOT = Path(__file__).resolve().parent.parent


def test_integration_phase_l_sample_generation_pipeline(monkeypatch, workdir):
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(workdir / "data"))

    def http_handler(conn, hits):
        request = _read_request(conn)
        hits.append(request)
        if request.startswith(b"GET "):
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\n"
                b"Content-Length: 0\r\nConnection: close\r\n\r\n")

    def ssh_handler(conn, hits):
        conn.sendall(b"SSH-2.0-OpenSSH_7.2p2\r\n")

    with _ThreadedServer(http_handler) as http, \
            _ThreadedServer(ssh_handler) as ssh:
        out_dir = workdir / "reports"
        result = runner.invoke(app, [
            "-t", "127.0.0.1",
            "-p", f"{http.port},{ssh.port}",
            "-w", str(http.port),
            "--operator", "sample", "--i-have-authorization",
            "--offline", "--format", "all", "--fail-on", "low",
            "-o", str(out_dir),
        ])

    # Header/CVE findings trip --fail-on low.
    assert result.exit_code == 2, result.output
    assert "finding(s) at or above LOW" in result.output

    html_files = list(out_dir.glob("*.html"))
    json_files = list(out_dir.glob("*.json"))
    sarif_files = list(out_dir.glob("*.sarif"))
    assert len(html_files) == len(json_files) == len(sarif_files) == 1

    html = html_files[0].read_text(encoding="utf-8")
    report = json.loads(json_files[0].read_text(encoding="utf-8"))
    sarif = json.loads(sarif_files[0].read_text(encoding="utf-8"))

    # Current report layout/wording, as the regenerated sample shows.
    assert "Risk Index (heuristic)" in html
    assert "Risk Score:" not in html
    assert "Scan limitations" in html
    assert "Offline mode." in html
    # The SSH banner matched the offline signature database.
    assert "CVE-2016-6210" in html
    titles = [f["title"] for f in report["findings"]]
    assert any("CVE-2016-6210" in title for title in titles)
    # Formats agree on totals and the gate set.
    assert report["summary"]["total_findings"] == len(report["findings"]) > 0
    assert report["summary"]["risk_index"] == report["summary"]["risk_score"]
    assert len(report["gate_findings"]) == len(
        sarif["runs"][0]["results"])


def test_committed_sample_report_is_current():
    """docs/sample-report.html + screenshot match the current report."""
    sample = (ROOT / "docs" / "sample-report.html").read_text(
        encoding="utf-8")
    assert "Risk Index (heuristic)" in sample
    assert "Risk Score:" not in sample
    # Honest loopback fixture, labelled with the sample operator; no
    # local paths or hostnames leaked into the committed sample.
    assert "127.0.0.1" in sample
    assert "sample" in sample
    assert str(ROOT) not in sample
    assert "/home/" not in sample

    screenshot = ROOT / "docs" / "report-screenshot.png"
    data = screenshot.read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    assert len(data) > 10_000
