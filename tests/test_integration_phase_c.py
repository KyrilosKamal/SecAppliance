"""End-to-end integration verification for audit Phase C.

Real CLI pipeline with injected failures: one host scan raises, the web
assessment raises, signatures are malformed (temp config), credentialed
collection returns structured success-zero (mock), an SMB exposure
finding drives the subtotal and --fail-on. Asserts partial status,
coverage counters/completeness, limitations and the static web-coverage
note across HTML/JSON/SARIF. Deterministic and offline.
"""
import json

from typer.testing import CliRunner

import core.network_scanner as network_module
import core.remote_collector as rc
import core.web_scanner as web_module
from main import app

runner = CliRunner()


def test_integration_phase_c_pipeline(monkeypatch, workdir):
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(workdir / "data"))
    monkeypatch.setenv("SECAPPLIANCE_PASSWORD", "integration-secret")

    # Malformed signatures: invalid severity must become a limitation.
    bad_sig = workdir / "signatures.json"
    bad_sig.write_text(json.dumps({
        "headers": [{"name": "X-Test", "type": "absent",
                     "severity": "Severe", "description": "d",
                     "remediation": "r"}],
        "ports": [], "ssl_errors": [],
    }), encoding="utf-8")

    real_web_init = web_module.WebScanner.__init__

    def web_init(self, db, **kwargs):
        kwargs.setdefault("signatures_path", str(bad_sig))
        real_web_init(self, db, **kwargs)

    monkeypatch.setattr(web_module.WebScanner, "__init__", web_init)

    async def discover(self, ip, *a, **k):
        return True

    async def scan_host(self, ip, scan_id, ports=None, alive=None,
                        hostname=None):
        if ip == "127.0.0.2":
            raise RuntimeError("injected host failure")
        return await self.db.add_host_with_ports(
            scan_id, ip, True, "localhost", [
                {"port_number": 22, "protocol": "tcp",
                 "service_name": "SSH", "banner": "SSH-2.0-OpenSSH_9.6"},
                {"port_number": 445, "protocol": "tcp",
                 "service_name": "SMB", "banner": "SMB"},
                {"port_number": 8080, "protocol": "tcp",
                 "service_name": "HTTP-Proxy", "banner": "HTTP"},
            ])

    monkeypatch.setattr(network_module.NetworkScanner, "discover_host",
                        discover)
    monkeypatch.setattr(network_module.NetworkScanner, "scan_host", scan_host)

    def collect(self, *a, **k):
        return rc.CollectionResult("success_empty", [],
                                   detail="zero connections observed")

    monkeypatch.setattr(rc.RemoteCollector, "collect_connections", collect)

    async def raising_headers(self, host, port, is_https):
        raise RuntimeError("injected web failure")

    monkeypatch.setattr(web_module.WebScanner, "check_headers",
                        raising_headers)

    async def not_tls(self, host, port):
        return False

    monkeypatch.setattr(web_module.WebScanner, "_is_tls_port", not_tls)

    out_dir = workdir / "reports"
    result = runner.invoke(app, [
        "-t", "127.0.0.0/30", "-p", "22,445,8080", "-w", "8080",
        "-u", "operator", "-a", "ssh", "--creds-all-hosts",
        "--format", "all", "--fail-on", "high",
        "-o", str(out_dir),
    ])
    # SMB exposure is High and gates; reports are still written.
    assert result.exit_code == 2, result.output
    assert "integration-secret" not in result.output

    html = next(out_dir.glob("*.html")).read_text(encoding="utf-8")
    report = json.loads(next(out_dir.glob("*.json")).read_text("utf-8"))
    sarif = json.loads(next(out_dir.glob("*.sarif")).read_text("utf-8"))
    blob = json.dumps(report)

    # REL-01: partial, counters, affected targets/reasons, other host kept.
    assert report["scan"]["status"] == "partial"
    coverage = report["summary"]["coverage"]
    assert coverage["hosts"] == {"attempted": 2, "succeeded": 1,
                                 "failed": 1, "skipped": 0}
    assert coverage["web"]["attempted"] == 1
    assert coverage["web"]["failed"] == 1
    limitations = " ".join(report["scan_limitations"])
    assert "127.0.0.2" in limitations
    assert "injected host failure" in limitations
    assert "injected web failure" in limitations
    assert "127.0.0.1" in blob                     # surviving host present

    # INV-05: malformed signatures are a limitation, not silent clean.
    assert "signature" in limitations.lower()
    assert "Severe" in limitations

    # REL-02: structured success-zero is not a failure.
    assert report["collection_status"] == "success_empty"

    # RISK-01/02: exposure source + subtotal, completeness beside score.
    exposure = [f for f in report["findings"] if f["source"] == "exposure"]
    assert len(exposure) == 1 and exposure[0]["port"] == 445
    assert report["summary"]["exposure_findings_count"] == 1
    completeness = report["summary"]["completeness"]
    assert "partial" in completeness.lower()
    assert completeness in html
    assert "exposure" in html.lower()

    # WEB-04: static coverage note in every format's limitations.
    for needle in ("SQL injection", "XSS", "SSRF", "business logic"):
        assert needle in limitations
        assert needle in html
    sarif_blob = json.dumps(sarif)
    assert "SMB Exposure" in sarif_blob
    assert "SQL injection" in sarif_blob
    assert "integration-secret" not in blob + html + sarif_blob
