"""Phase 6 / v3.0.0: online CVE lookup is opt-in (--online).

Default and --offline scans must make zero external CVE calls: both
scanners receive offline=True, the scan records cve_mode=offline, and the
report limitations say online sources were not queried. --online flips
all of that; --online with --offline is rejected before any filesystem
or scan work.
"""
import inspect
import json
import sqlite3

import pytest

import main as main_module
from main import resolve_online_enabled, scan
from tests.test_cli import _invoke


def test_resolve_online_enabled_matrix():
    assert resolve_online_enabled(online=False, offline=False) is False
    assert resolve_online_enabled(online=True, offline=False) is True
    assert resolve_online_enabled(online=False, offline=True) is False
    with pytest.raises(ValueError, match="--online.*--offline"):
        resolve_online_enabled(online=True, offline=True)


def test_online_flag_registered_default_off():
    option = inspect.signature(scan).parameters["online"].default
    assert option.param_decls == ("--online",)
    assert option.default is False


def _run_cli(monkeypatch, workdir, extra_args):
    """Run the CLI with fake scanners; return (result, captured, kwargs, reports)."""
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(workdir / "data"))
    seen = {}

    class _FakeNetworkScanner:
        def __init__(self, *args, **kwargs):
            seen["network"] = kwargs

        async def scan_targets(self, *args, **kwargs):
            return None

    class _FakeWebScanner:
        limitations = []

        def __init__(self, *args, **kwargs):
            seen["web"] = kwargs

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def scan_targets(self, *args, **kwargs):
            return None

    monkeypatch.setattr(main_module, "NetworkScanner", _FakeNetworkScanner)
    monkeypatch.setattr(main_module, "WebScanner", _FakeWebScanner)
    reports = workdir / "reports"
    result, captured = _invoke(
        ["-t", "127.0.0.1", "-p", "80", "--format", "json",
         "-o", str(reports), *extra_args],
        monkeypatch,
    )
    return result, captured, seen, reports


def _scan_row(workdir):
    db = sqlite3.connect(workdir / "data" / "secappliance.db")
    db.row_factory = sqlite3.Row
    row = db.execute("SELECT cve_mode, scope_json, notes_json FROM scans").fetchone()
    db.close()
    return row


def _json_report(reports):
    files = list(reports.glob("*.json"))
    assert len(files) == 1, files
    return json.loads(files[0].read_text(encoding="utf-8"))


@pytest.mark.parametrize("extra", [[], ["--offline"]])
def test_default_and_offline_make_no_online_calls(monkeypatch, workdir, extra):
    result, _captured, seen, reports = _run_cli(monkeypatch, workdir, extra)
    assert result.exit_code == 0, result.output
    # Both scanners offline => CIRCL/KEV/EPSS layers unreachable.
    assert seen["network"]["offline"] is True
    assert seen["web"]["offline"] is True
    row = _scan_row(workdir)
    assert row["cve_mode"] == "offline"
    assert json.loads(row["scope_json"])["offline"] is True
    notes = json.loads(row["notes_json"] or "[]")
    assert any("--online" in note for note in notes), notes
    report = _json_report(reports)
    assert report["scan"]["cve_mode"] == "offline"


def test_online_flag_enables_online_mode(monkeypatch, workdir):
    result, _captured, seen, reports = _run_cli(monkeypatch, workdir, ["--online"])
    assert result.exit_code == 0, result.output
    assert seen["network"]["offline"] is False
    assert seen["web"]["offline"] is False
    row = _scan_row(workdir)
    assert row["cve_mode"] == "online"
    assert json.loads(row["scope_json"])["offline"] is False
    notes = json.loads(row["notes_json"] or "[]")
    assert not any("not queried" in note for note in notes), notes
    assert _json_report(reports)["scan"]["cve_mode"] == "online"


def test_online_and_offline_conflict_rejected_before_scan(monkeypatch, workdir):
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(workdir / "never-created"))

    def boom(*args, **kwargs):
        raise AssertionError("the scan must not start")

    monkeypatch.setattr(main_module, "NetworkScanner", boom)
    result, captured = _invoke(
        ["-t", "127.0.0.1", "-p", "80", "--online", "--offline"], monkeypatch
    )
    assert result.exit_code == 1
    assert "--online" in captured and "--offline" in captured
    assert not (workdir / "never-created").exists()
