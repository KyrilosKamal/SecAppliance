"""Tests for core.online_cve: banner parsing, version matching, CVSS extraction,
the CIRCL lookup path, and the 7-day cache wrapper. All offline (fake session)."""
import json
import pytest

from core.online_cve import (
    MAX_RESULTS,
    banner_key,
    lookup_online_cves,
    lookup_with_cache,
    parse_banner,
    _extract_cvss,
    _version_matches,
)
from tests.helpers import FakeCacheDB, FakeSession, cve_record, run


# --------------------------------------------------------------------------
# parse_banner
# --------------------------------------------------------------------------
@pytest.mark.parametrize(
    "banner,expected",
    [
        ("SSH-2.0-OpenSSH_8.9p1", ("openssh", "8.9")),
        ("SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.8", ("openssh", "7.2")),
        ("Apache/2.4.52 (Ubuntu)", ("apache", "2.4.52")),
        ("nginx/1.18.0", ("nginx", "1.18.0")),
        ("Server: Apache/2.4.49", ("apache", "2.4.49")),
    ],
)
def test_parse_banner_matches(banner, expected):
    assert parse_banner(banner) == expected


def test_parse_banner_normalizes_ssh_aliases():
    assert parse_banner("Server: OpenSSH/9.6") == ("openssh", "9.6")
    assert parse_banner("Server: ssh/8.0") == ("openssh", "8.0")


@pytest.mark.parametrize("banner", ["", None, "some generic banner", "SSH-2.0-"])
def test_parse_banner_returns_none(banner):
    assert parse_banner(banner) is None


def test_banner_key():
    assert banner_key("openssh", "8.9") == "openssh/8.9"


# --------------------------------------------------------------------------
# version matching
# --------------------------------------------------------------------------
def test_version_matches_exact_component():
    assert _version_matches(cve_record(versions=("2.4.49", "2.4.50")), "2.4.49")


def test_version_matches_on_first_two_components():
    # 2.4.52 in the banner must match a record listing 2.4.52 exactly
    assert _version_matches(cve_record(versions=("2.4.52",)), "2.4.52")


def test_version_does_not_match_unrelated_range():
    assert not _version_matches(cve_record(versions=("through 1.6.2",)), "1.18.0")


def test_version_matches_within_range_text():
    assert _version_matches(cve_record(versions=("through 2.4.60",)), "2.4.52")


def test_records_without_versions_are_kept():
    """A record with no machine-readable versions describes the product itself."""
    record = cve_record(versions=())
    assert record["containers"]["cna"]["affected"][0]["versions"] == []
    assert _version_matches(record, "9.9.9")


def test_matching_no_longer_uses_first_two_components():
    """Phase 3: exact versions compare exactly; 1.18.1 is not 1.18.10."""
    assert not _version_matches(cve_record(versions=("1.18.10",)), "1.18.1")
    assert _version_matches(cve_record(versions=("1.18.10",)), "1.18.10")


# --------------------------------------------------------------------------
# CVSS extraction
# --------------------------------------------------------------------------
def test_extract_cvss_prefers_cna_v3_1():
    severity, score = _extract_cvss(
        {"cna": {"metrics": [{"cvssV3_1": {"baseSeverity": "critical", "baseScore": 9.8}}]}}
    )
    assert (severity, score) == ("CRITICAL", 9.8)


def test_extract_cvss_falls_back_to_adp():
    """Apache advisories put the real vector in an ADP container."""
    containers = {
        "cna": {"metrics": []},
        "adp": [{"metrics": [{"cvssV3_1": {"baseSeverity": "high", "baseScore": 7.5}}]}],
    }
    assert _extract_cvss(containers) == ("HIGH", 7.5)


def test_extract_cvss_defaults_to_unknown():
    assert _extract_cvss({}) == ("UNKNOWN", 0.0)


# --------------------------------------------------------------------------
# lookup_online_cves
# --------------------------------------------------------------------------
def test_lookup_returns_flat_findings_sorted_by_score():
    payload = [
        cve_record("CVE-A", ("2.4.52",), 5.0, "MEDIUM"),
        cve_record("CVE-B", ("2.4.52",), 9.8, "CRITICAL"),
    ]
    session = FakeSession(payload=payload)
    findings = run(lookup_online_cves(session, "Apache/2.4.52"))
    assert [f["cve_id"] for f in findings] == ["CVE-B", "CVE-A"]
    assert findings[0]["cvss_score"] == 9.8
    assert findings[0]["severity"] == "CRITICAL"


def test_lookup_filters_non_matching_versions():
    payload = [cve_record("CVE-OLD", ("1.6.2",), 9.8, "CRITICAL")]
    findings = run(lookup_online_cves(FakeSession(payload=payload), "nginx/1.18.0"))
    assert findings == []


def test_lookup_deduplicates_by_cve_id():
    record = cve_record("CVE-DUP", ("2.4.52",))
    findings = run(lookup_online_cves(FakeSession(payload=[record, record]), "Apache/2.4.52"))
    assert len(findings) == 1


def test_lookup_caps_results():
    payload = [cve_record(f"CVE-{i}", ("2.4.52",), float(i)) for i in range(MAX_RESULTS + 10)]
    findings = run(lookup_online_cves(FakeSession(payload=payload), "Apache/2.4.52"))
    assert len(findings) == MAX_RESULTS


def test_lookup_handles_request_failure():
    findings = run(lookup_online_cves(FakeSession(payload=None, status=500), "Apache/2.4.52"))
    assert findings == []


def test_lookup_handles_unparseable_banner():
    assert run(lookup_online_cves(FakeSession(payload=[]), "nonsense")) == []


def test_lookup_accepts_wrapped_dict_payload():
    """The search route wraps records per source; both shapes must degrade safely."""
    payload = {"results": {"nvd": [cve_record("CVE-W", ("2.4.52",))]}}
    findings = run(lookup_online_cves(FakeSession(payload=payload), "Apache/2.4.52"))
    assert [f["cve_id"] for f in findings] == ["CVE-W"]


def test_lookup_accepts_pair_form():
    """Records may arrive as [vuln_id, record] pairs."""
    payload = [["CVE-P", cve_record("CVE-P", ("2.4.52",))]]
    findings = run(lookup_online_cves(FakeSession(payload=payload), "Apache/2.4.52"))
    assert [f["cve_id"] for f in findings] == ["CVE-P"]


def test_lookup_uses_vendor_hint_for_apache():
    session = FakeSession(payload=[])
    run(lookup_online_cves(session, "Apache/2.4.52"))
    _, params = session.calls[0]
    assert params["vendor"] == "apache"
    assert params["product"] == "http_server"


# --------------------------------------------------------------------------
# lookup_with_cache
# --------------------------------------------------------------------------
def test_cache_hit_short_circuits_the_network():
    cached = [{"cve_id": "CVE-CACHED", "summary": "s", "severity": "HIGH", "cvss_score": 7.5}]
    db = FakeCacheDB(cached=json.dumps(cached))
    session = FakeSession(payload=[])
    findings = run(lookup_with_cache(session, db, "Apache/2.4.52"))
    assert findings == cached
    assert session.calls == []
    assert db.stored == []


def test_cache_miss_stores_non_empty_results():
    db = FakeCacheDB(cached=None)
    session = FakeSession(payload=[cve_record("CVE-NEW", ("2.4.52",))])
    findings = run(lookup_with_cache(session, db, "Apache/2.4.52"))
    assert findings and db.stored
    assert db.stored[0][0] == "apache/2.4.52"


def test_empty_results_are_not_cached():
    """[] also means 'API down'; caching it for 7 days would hide the outage."""
    db = FakeCacheDB(cached=None)
    session = FakeSession(payload=[])
    assert run(lookup_with_cache(session, db, "Apache/2.4.52")) == []
    assert db.stored == []


def test_corrupt_cache_entry_is_discarded():
    db = FakeCacheDB(cached="{not json")
    session = FakeSession(payload=[cve_record("CVE-FRESH", ("2.4.52",))])
    findings = run(lookup_with_cache(session, db, "Apache/2.4.52"))
    assert [f["cve_id"] for f in findings] == ["CVE-FRESH"]
    assert db.stored