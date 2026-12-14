"""Tests for scope controls: excludes, max-hosts and the authorization flag.

Pure helpers come from utils.scope; CLI tests drive the real command with the
console redirected, and never touch the filesystem (validation runs first).
"""
import time

import pytest

import core.network_scanner as ns
from tests.helpers import open_db, run
from tests.test_cli import _error_lines, _invoke, _make_platform_dir_unwritable
from utils.scope import (
    count_hosts,
    is_excluded,
    is_internal_target,
    parse_excludes,
)


# --------------------------------------------------------------------------
# pure helpers
# --------------------------------------------------------------------------
@pytest.mark.parametrize("value", ["10.0.0.5", "10.0.0.0/30", "10.0.0.5/24"])
def test_parse_excludes_accepts_hosts_and_networks(value):
    networks = parse_excludes([value])
    assert len(networks) == 1


def test_parse_excludes_rejects_garbage():
    with pytest.raises(ValueError) as excinfo:
        parse_excludes(["abc"])

    assert "abc" in str(excinfo.value)


def test_is_excluded_matches_hosts_inside_networks():
    networks = parse_excludes(["10.0.0.0/30"])

    assert is_excluded("10.0.0.1", networks) is True
    assert is_excluded("10.0.0.9", networks) is False
    assert is_excluded("not-an-ip", networks) is False


def test_count_hosts_counts_usable_hosts():
    assert count_hosts("10.0.0.0/24", [], 1000) == 254


def test_count_hosts_skips_excluded_addresses():
    # /24 has 254 usable hosts; exclude two of them by address.
    networks = parse_excludes(["10.0.0.1/32", "10.0.0.2/32"])
    assert count_hosts("10.0.0.0/24", networks, 1000) == 252


def test_count_hosts_stops_early_for_huge_ranges():
    started = time.monotonic()
    counted = count_hosts("10.0.0.0/8", [], 10)
    elapsed = time.monotonic() - started

    assert counted == 11, "counting must stop at limit+1"
    assert elapsed < 0.2, f"took {elapsed:.2f}s"


def test_count_hosts_single_host_excluded_is_zero():
    networks = parse_excludes(["10.0.0.5"])
    assert count_hosts("10.0.0.5", networks, 1000) == 0


@pytest.mark.parametrize(
    "target,expected",
    [
        ("192.168.1.0/24", True),
        ("10.0.0.1", True),
        ("100.64.0.1", False),
        ("::1", True),
        ("fe80::/64", True),
        ("localhost", True),
        ("172.31.255.255", True),
        ("8.8.8.8", False),
        ("0.0.0.0/0", False),
        ("10.0.0.0/7", False),
        ("example.com", False),
        ("172.32.0.1", False),
    ],
)
def test_is_internal_target(target, expected):
    assert is_internal_target(target) is expected


# --------------------------------------------------------------------------
# scanner applies excludes
# --------------------------------------------------------------------------
class RecordingScanner(ns.NetworkScanner):
    def __init__(self, db, **kwargs):
        super().__init__(db, offline=True, **kwargs)
        self.hosts = []

    async def scan_host(self, ip, scan_id, ports=None, alive=None):
        self.hosts.append(ip)
        return None

    async def collect_and_store_active_connections(self, scan_id, target,
                                                   credentials=None, host_id=None):
        return

    async def record_hosts_probed(self, scan_id, count):
        return


def test_excluded_addresses_never_reach_scan_host(workdir):
    async def scenario():
        db = await open_db(workdir / "scope.db")
        try:
            scan_id = await db.create_scan("10.0.0.0/29", cve_mode="offline")
            scanner = RecordingScanner(
                db, exclude=parse_excludes(["10.0.0.2/32"]), discovery=False
            )
            await scanner.scan_targets(["10.0.0.0/29"], scan_id, ports=[80])
            return sorted(scanner.hosts)
        finally:
            await db.close()

    assert run(scenario()) == ["10.0.0.1", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6"]


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def _no_prompt(monkeypatch):
    monkeypatch.setattr("typer.prompt", lambda *a, **k: (_ for _ in ()).throw(
        AssertionError("prompt must not run")))


def test_external_target_requires_authorization(monkeypatch, workdir):
    _make_platform_dir_unwritable(monkeypatch, workdir)

    result, captured = _invoke(["-t", "8.8.8.8"], monkeypatch)

    assert result.exit_code == 1
    errors = _error_lines(captured)
    assert len(errors) == 1, errors
    assert "--i-have-authorization" in errors[0]


def test_external_target_scans_with_authorization(monkeypatch, workdir):
    import main as main_module

    _make_platform_dir_unwritable(monkeypatch, workdir)
    reached = {}

    class _FakeScanner:
        def __init__(self, *args, **kwargs):
            reached["constructed"] = True
            raise RuntimeError("stop here")

    monkeypatch.setattr(main_module, "NetworkScanner", _FakeScanner)

    _invoke(["-t", "8.8.8.8", "--i-have-authorization"], monkeypatch)

    assert reached.get("constructed") is True


def test_internal_target_needs_no_flag(monkeypatch, workdir):
    import main as main_module

    _make_platform_dir_unwritable(monkeypatch, workdir)
    reached = {}

    class _FakeScanner:
        def __init__(self, *args, **kwargs):
            reached["constructed"] = True
            raise RuntimeError("stop here")

    monkeypatch.setattr(main_module, "NetworkScanner", _FakeScanner)

    _invoke(["-t", "192.168.1.5"], monkeypatch)

    assert reached.get("constructed") is True


def test_invalid_exclude_is_rejected(monkeypatch, workdir):
    _make_platform_dir_unwritable(monkeypatch, workdir)

    result, captured = _invoke(["-t", "10.0.0.1", "--exclude", "abc"], monkeypatch)

    assert result.exit_code == 1
    assert len(_error_lines(captured)) == 1


def test_excluded_single_target_is_rejected(monkeypatch, workdir):
    _make_platform_dir_unwritable(monkeypatch, workdir)

    result, captured = _invoke(
        ["-t", "10.0.0.5", "--exclude", "10.0.0.5"], monkeypatch
    )

    assert result.exit_code == 1
    errors = _error_lines(captured)
    assert len(errors) == 1, errors
    assert "excluded" in errors[0].lower()


def test_max_hosts_blocks_a_large_range(monkeypatch, workdir):
    import main as main_module

    _make_platform_dir_unwritable(monkeypatch, workdir)
    started = {}

    class _FakeScanner:
        def __init__(self, *args, **kwargs):
            started["yes"] = True
            raise RuntimeError("stop here")

    monkeypatch.setattr(main_module, "NetworkScanner", _FakeScanner)

    result, captured = _invoke(
        ["-t", "10.0.0.0/24", "--max-hosts", "10"], monkeypatch
    )

    assert result.exit_code == 1
    errors = _error_lines(captured)
    assert len(errors) == 1, errors
    assert "10" in errors[0]
    assert "more than" in errors[0]
    assert "yes" not in started, "the scan must not start"


def test_max_hosts_allows_the_exact_remainder(monkeypatch, workdir):
    import main as main_module

    _make_platform_dir_unwritable(monkeypatch, workdir)
    reached = {}

    class _FakeScanner:
        def __init__(self, *args, **kwargs):
            reached["constructed"] = True
            raise RuntimeError("stop here")

    monkeypatch.setattr(main_module, "NetworkScanner", _FakeScanner)

    _invoke(
        ["-t", "10.0.0.0/24", "--exclude", "10.0.0.0/30",
         "--max-hosts", "252"],
        monkeypatch,
    )

    assert reached.get("constructed") is True


def test_negative_max_hosts_is_rejected(monkeypatch, workdir):
    _make_platform_dir_unwritable(monkeypatch, workdir)

    result, captured = _invoke(["-t", "10.0.0.1", "--max-hosts", "-1"], monkeypatch)

    assert result.exit_code == 1
    assert len(_error_lines(captured)) == 1


@pytest.mark.parametrize(
    "args",
    [
        ["-t", "8.8.8.8"],
        ["-t", "10.0.0.1", "--exclude", "abc"],
        ["-t", "10.0.0.5", "--exclude", "10.0.0.5"],
        ["-t", "10.0.0.0/24", "--max-hosts", "10"],
    ],
)
def test_cli_failures_touch_no_filesystem(monkeypatch, workdir, args):
    import main as main_module

    def boom():
        raise AssertionError("no filesystem access before validation")

    monkeypatch.setattr(main_module, "get_app_data_dir", boom)

    result, captured = _invoke(args, monkeypatch)

    assert result.exit_code == 1
    assert len(_error_lines(captured)) == 1