"""End-to-end integration verification for audit-2 Phase H.

Real CLI over loopback with the platform data directory mocked to a
Windows-style layout: data in the legacy doubled directory
(``SecAppliance/SecAppliance``) is migrated by copying into the single
directory, the scan database and log land there, HTML/JSON/SARIF
reports are written, and ``--fail-on`` gates the exit code at 2.
Deterministic and offline.
"""
import json

import platformdirs
from typer.testing import CliRunner

import main as main_module
from main import app
from tests.test_integration_phase_a import _ThreadedServer, _read_request

runner = CliRunner()


def test_integration_phase_h_pipeline(monkeypatch, workdir):
    new_dir = workdir / "Local" / "SecAppliance"
    legacy_dir = new_dir / "SecAppliance"
    legacy_dir.mkdir(parents=True)
    (legacy_dir / "legacy-marker.txt").write_text(
        "from the doubled dir", encoding="utf-8")

    def fake_user_data_dir(name, appauthor=None, **kwargs):
        return str(new_dir if appauthor is False else legacy_dir)

    monkeypatch.delenv("SECAPPLIANCE_DATA_DIR", raising=False)
    monkeypatch.setattr(platformdirs, "user_data_dir", fake_user_data_dir)
    monkeypatch.setattr(main_module, "_legacy_migration_cache", None)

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
            "--operator", "smoke",
            "--format", "all", "--fail-on", "low",
            "-o", str(out_dir),
        ])

    # Missing security headers trip --fail-on low (exit-code contract).
    assert result.exit_code == 2, result.output

    # DOC-01 migration: legacy contents copied up, old dir untouched,
    # and this scan's database/log written to the single directory.
    assert (new_dir / "legacy-marker.txt").read_text(
        encoding="utf-8") == "from the doubled dir"
    assert (legacy_dir / "legacy-marker.txt").exists()
    assert (new_dir / "secappliance.db").is_file()
    assert (new_dir / "secappliance.log").is_file()
    assert not (legacy_dir / "secappliance.db").exists()

    html_files = list(out_dir.glob("*.html"))
    json_files = list(out_dir.glob("*.json"))
    sarif_files = list(out_dir.glob("*.sarif"))
    assert len(html_files) == len(json_files) == len(sarif_files) == 1
    report = json.loads(json_files[0].read_text(encoding="utf-8"))
    sarif = json.loads(sarif_files[0].read_text(encoding="utf-8"))
    assert report["scan"]["status"] in ("completed", "partial")
    assert sarif["runs"][0]["results"] is not None
    assert "SecAppliance" in html_files[0].read_text(encoding="utf-8")
