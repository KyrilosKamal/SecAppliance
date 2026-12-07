"""Tests for offline CVE signature matching."""
from core.vuln_lookup import _normalize, get_vulns_for_service


def test_normalize_replaces_separators():
    assert _normalize("Open-SSH_7.2p2/x") == "Open SSH 7.2p2 x"


def test_matches_openssh_user_enumeration():
    findings = get_vulns_for_service("SSH", "SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.8")
    assert [f["cve"] for f in findings] == ["CVE-2016-6210"]


def test_matches_apache_path_traversal():
    findings = get_vulns_for_service("HTTP", "Apache/2.4.49 (Unix)")
    assert [f["cve"] for f in findings] == ["CVE-2021-41773"]
    assert findings[0]["severity"] == "CRITICAL"


def test_separators_do_not_prevent_a_match():
    assert get_vulns_for_service("", "vsftpd_2.3.4") != []


def test_service_name_alone_can_match():
    assert get_vulns_for_service("Samba_4.6.4", "stdio") != []


def test_unknown_service_and_banner_match_nothing():
    assert get_vulns_for_service("unknown", "some generic banner") == []


def test_empty_banner_short_circuits():
    assert get_vulns_for_service("SSH", None) == []
    assert get_vulns_for_service("SSH", "") == []


def test_findings_carry_remediation():
    findings = get_vulns_for_service("SSH", "OpenSSH_7.2p2")
    assert findings and findings[0]["remediation"]
    assert findings[0]["description"]