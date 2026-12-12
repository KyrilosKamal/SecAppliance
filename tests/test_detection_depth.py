"""Phase 3 detection-depth tests: version engine, offline signature DB,
CPE/range online matching, KEV/EPSS enrichment. All offline (fixtures)."""

import pytest

from core.versioning import compare_versions, parse_version, version_in_range
from core.vuln_lookup import (
    get_vulns_for_service,
    load_signature_db,
    signature_db_info,
)
from core.online_cve import lookup_online_cves, parse_banner, _match_record
from core.enrichment import enrich_findings
from tests.helpers import FakeSession, cve_record, run


# ---------------------------------------------------------------- versioning
@pytest.mark.parametrize("a,b,expected", [
    ("7.2p2", "7.3", -1),
    ("7.2p2", "7.2", 1),          # portable patch level is newer than base
    ("7.2p2", "7.2p10", -1),
    ("2.4.49", "2.4.49", 0),
    ("2.4.49", "2.4.9", 1),       # numeric, not text
    ("1.1.1k", "1.1.1j", 1),
    ("1.1.1", "1.1.1a", -1),
    ("2.4.52-1ubuntu4.7", "2.4.52", 0),   # distro suffix stripped
    ("8.9p1", "8.9", 1),
    ("1.0rc1", "1.0", -1),
    ("1.0beta2", "1.0rc1", -1),
    ("10.0", "9.9", 1),
    ("5.5", "5.5.52", -1),
])
def test_compare_versions(a, b, expected):
    assert compare_versions(a, b) == expected


def test_parse_version_rejects_garbage():
    assert parse_version("not-a-version") is None
    assert parse_version("") is None
    assert compare_versions("x", "1.0") is None


@pytest.mark.parametrize("version,rng,expected", [
    ("7.2p2", {"fixed": "7.3"}, True),
    ("9.6p1", {"fixed": "7.3"}, False),
    ("2.4.49", {"introduced": "2.4.49", "last_affected": "2.4.49"}, True),
    ("2.4.50", {"introduced": "2.4.49", "last_affected": "2.4.49"}, False),
    ("2.4.48", {"introduced": "2.4.49", "last_affected": "2.4.49"}, False),
    ("1.18.0", {"last_affected": "1.6.2"}, False),
    ("1.6.2", {"last_affected": "1.6.2"}, True),
    ("1.6.3", {"last_affected": "1.6.2"}, False),
    ("3.0", {"introduced": "2.0", "fixed": "3.0"}, False),
    ("2.0", {"introduced": "2.0", "fixed": "3.0"}, True),
])
def test_version_in_range(version, rng, expected):
    assert version_in_range(version, rng) is expected


# ---------------------------------------------------------------- offline DB
def test_offline_db_is_versioned_data_file():
    info = signature_db_info()
    assert info["db_version"]
    assert info["db_date"]
    assert info["count"] == 7
    assert info["error"] is None


def test_offline_range_match_and_fixed_version_no_false_positive():
    hits = get_vulns_for_service("SSH", "SSH-2.0-OpenSSH_7.2p2 Ubuntu")
    assert [h["cve"] for h in hits] == ["CVE-2016-6210"]
    assert hits[0]["match_type"] == "range"
    assert hits[0]["matched_version"] == "7.2p2"
    # Fixed / newer versions must not match.
    assert get_vulns_for_service("SSH", "SSH-2.0-OpenSSH_9.6p1") == []
    assert get_vulns_for_service("SSH", "SSH-2.0-OpenSSH_7.3") == []


def test_offline_exact_version_only():
    assert get_vulns_for_service("HTTP", "Apache/2.4.49 (Unix)")
    assert get_vulns_for_service("HTTP", "Apache/2.4.50 (Unix)") == []
    assert get_vulns_for_service("HTTP", "Apache/2.4.52 (Ubuntu)") == []


def test_offline_db_corrupt_fallback(tmp_path):
    bad = tmp_path / "cve_signatures.json"
    bad.write_text("{not json")
    db = load_signature_db(bad)
    assert db["signatures"] == []
    assert db["error"]  # limitation surfaced, no crash
    missing = load_signature_db(tmp_path / "nope.json")
    assert missing["signatures"] == [] and missing["error"]


# ---------------------------------------------------------------- online CPE/ranges
def _record_with_cpe(cve="CVE-2021-41773", cpe_version="2.4.49"):
    record = cve_record(cve, versions=(), score=9.8, severity="CRITICAL")
    record["containers"]["cna"]["affected"] = [{
        "vendor": "apache", "product": "http_server",
        "cpes": [f"cpe:2.3:a:apache:http_server:{cpe_version}:*:*:*:*:*:*:*"],
        "versions": [{"version": "2.4.49", "status": "affected"}],
    }]
    return record


def test_online_cpe_range_match_labels_confidence():
    match = _match_record(_record_with_cpe(), "apache", "2.4.49")
    assert match and match["match_type"] in ("cpe", "range")
    assert match["confidence"] == "high"
    assert _match_record(_record_with_cpe(), "apache", "2.4.52") is None


def test_online_range_text_through():
    record = cve_record("CVE-N", versions=("through 1.6.2",))
    assert _match_record(record, "nginx", "1.18.0") is None     # known no-match
    assert _match_record(record, "nginx", "1.6.2") is not None
    assert _match_record(record, "nginx", "1.5.0") is not None


def test_online_less_than_range():
    record = cve_record("CVE-L", versions=("< 2.4.52",))
    assert _match_record(record, "apache", "2.4.49")
    assert _match_record(record, "apache", "2.4.52") is None


def test_online_no_version_data_is_heuristic_low_confidence():
    record = cve_record("CVE-H", versions=())
    match = _match_record(record, "apache", "2.4.52")
    assert match and match["match_type"] == "product"
    assert match["confidence"] == "low"


def test_online_exact_version_no_prefix_false_positive():
    record = cve_record("CVE-P", versions=("1.18.10",))
    assert _match_record(record, "nginx", "1.18.1") is None
    assert _match_record(record, "nginx", "1.18.10") is not None


@pytest.mark.parametrize("banner,expected", [
    ("Microsoft-IIS/10.0", ("microsoft-iis", "10.0")),
    ("220 mail.example ESMTP Postfix (Ubuntu)", None),  # no version -> None ok
    ("220 (vsFTPd 3.0.5)", ("vsftpd", "3.0.5")),
    ("Exim 4.96", ("exim", "4.96")),
])
def test_parse_banner_more_products(banner, expected):
    assert parse_banner(banner) == expected


def test_lookup_findings_carry_match_fields():
    payload = [_record_with_cpe()]
    findings = run(lookup_online_cves(FakeSession(payload=payload), "Apache/2.4.49"))
    assert findings[0]["match_type"] in ("cpe", "range")
    assert findings[0]["confidence"] == "high"
    assert findings[0]["kev"] is None       # unknown until enrichment
    assert findings[0]["epss_score"] is None


# ---------------------------------------------------------------- KEV / EPSS
class RoutingSession:
    """Fake session routing by URL substring to canned payloads."""
    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def get(self, url, params=None, **kwargs):
        self.calls.append(url)
        for needle, payload in self.routes.items():
            if needle in url:
                from tests.helpers import FakeResponse
                return FakeResponse(payload)
        from tests.helpers import FakeResponse
        return FakeResponse(None, status=503)


KEV_PAYLOAD = {"vulnerabilities": [{"cveID": "CVE-2021-41773",
                                    "dateAdded": "2021-11-03"}]}
EPSS_PAYLOAD = {"data": [{"cve": "CVE-2021-41773", "epss": "0.975",
                          "percentile": "0.999"}]}


def test_enrichment_kev_and_epss(tmp_path):
    session = RoutingSession({"known_exploited": KEV_PAYLOAD,
                              "epss": EPSS_PAYLOAD})
    findings = [{"cve_id": "CVE-2021-41773"}, {"cve_id": "CVE-2016-6210"}]
    out = run(enrich_findings(session, findings, cache_dir=tmp_path))
    assert out[0]["kev"] is True and out[0]["kev_date_added"] == "2021-11-03"
    assert out[0]["epss_score"] == pytest.approx(0.975)
    assert out[1]["kev"] is False          # catalog fetched, not listed
    assert out[1]["epss_score"] is None    # not in EPSS response -> unknown


def test_enrichment_failure_degrades_to_unknown(tmp_path):
    session = RoutingSession({})            # everything 503
    out = run(enrich_findings(session, [{"cve_id": "CVE-2021-41773"}],
                              cache_dir=tmp_path))
    assert out[0]["kev"] is None and out[0]["epss_score"] is None


def test_enrichment_cache_avoids_refetch(tmp_path):
    session = RoutingSession({"known_exploited": KEV_PAYLOAD,
                              "epss": EPSS_PAYLOAD})
    run(enrich_findings(session, [{"cve_id": "CVE-2021-41773"}], cache_dir=tmp_path))
    calls_after_first = len(session.calls)
    assert calls_after_first > 0
    out = run(enrich_findings(session, [{"cve_id": "CVE-2021-41773"}],
                              cache_dir=tmp_path))
    assert len(session.calls) == calls_after_first   # served from cache
    assert out[0]["kev"] is True


# ---------------------------------------------------------------- storage + reports
def test_online_cve_enrichment_round_trip(tmp_path):
    from tests.helpers import open_db

    async def scenario():
        db = await open_db(tmp_path / "t.db")
        scan_id = await db.create_scan("127.0.0.1")
        host_id = await db.add_host_with_ports(scan_id, "127.0.0.1", True, "h", [])
        await db.add_online_cves(host_id, [{
            "cve_id": "CVE-2021-41773", "summary": "s", "severity": "CRITICAL",
            "cvss_score": 9.8, "match_type": "cpe", "confidence": "high",
            "kev": True, "kev_date_added": "2021-11-03",
            "epss_score": 0.975, "epss_percentile": 0.999,
        }, {
            "cve_id": "CVE-2016-6210", "summary": "s", "severity": "MEDIUM",
            "cvss_score": 5.3, "match_type": "product", "confidence": "low",
            "kev": None, "kev_date_added": None,
            "epss_score": None, "epss_percentile": None,
        }])
        rows = await db.get_online_cves(scan_id)
        await db.close()
        return rows

    rows = run(scenario())
    by_id = {r["cve_id"]: r for r in rows}
    assert by_id["CVE-2021-41773"]["kev"] is True
    assert by_id["CVE-2021-41773"]["epss_score"] == pytest.approx(0.975)
    assert by_id["CVE-2021-41773"]["match_type"] == "cpe"
    assert by_id["CVE-2016-6210"]["kev"] is None
    assert rows[0]["cve_id"] == "CVE-2021-41773"  # KEV first


def test_json_and_sarif_surface_detection_fields():
    from core.report_generator import build_json_report, build_sarif_report

    template_data = {
        "findings": [{
            "source": "cve", "ip": "127.0.0.1", "port": 22,
            "title": "CVE-2016-6210", "severity": "MEDIUM",
            "description": "d", "remediation": "r",
            "match_type": "range", "confidence": "high",
            "matched_version": "7.2p2",
        }],
        "recommendations": [], "cve_findings": [], "online_cves": [],
        "scan_notes": [], "hosts": [], "ports": [],
        "offline_signature_db": {"db_version": "2026.12.12",
                                 "db_date": "2026-12-12", "count": 7,
                                 "error": None},
    }
    report = build_json_report(template_data, "2.6.0")
    assert report["offline_signature_db"]["db_version"] == "2026.12.12"
    assert report["findings"][0]["match_type"] == "range"
    sarif = build_sarif_report(template_data, "2.6.0")
    props = sarif["runs"][0]["results"][0]["properties"]
    assert props["matchType"] == "range"
    assert props["confidence"] == "high"
