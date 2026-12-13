"""Audit-2 Phase H — packaging, Windows data dir, exit-code contract.

DOC-01: the Windows data directory is no longer doubled
(``%LOCALAPPDATA%\\SecAppliance``, via ``appauthor=False``) and data in
the old doubled directory is migrated by copying — never deleted.
API-01: the documented exit codes (0 / 1 / 2 / 130) are each pinned by
a test, including the 2 = --fail-on gate vs CLI usage error collision.
CI: Python 3.12 joins the matrix and a packaging job builds and
installs the wheel outside the repo. No live network anywhere.
"""
import logging
from pathlib import Path

import platformdirs
import pytest

import main as main_module
from main import DataDirError, get_app_data_dir
from tests.test_cli import _invoke

ROOT = Path(__file__).resolve().parent.parent


# ----------------------------------------------------------------------
# DOC-01: single (not doubled) Windows data directory + safe migration
# ----------------------------------------------------------------------
def _fake_platformdirs(monkeypatch, new_dir, old_dir=None):
    """Mimic platformdirs on Windows: appauthor=False drops the doubling."""
    calls = []

    def fake_user_data_dir(name, appauthor=None, **kwargs):
        calls.append((name, appauthor))
        if appauthor is False:
            return str(new_dir)
        return str(old_dir if old_dir is not None else new_dir)

    monkeypatch.setattr(platformdirs, "user_data_dir", fake_user_data_dir)
    monkeypatch.delenv("SECAPPLIANCE_DATA_DIR", raising=False)
    # The legacy check is cached per process; reset it for this test.
    monkeypatch.setattr(
        main_module, "_legacy_migration_cache", None, raising=False)
    return calls


def test_fresh_install_uses_single_dir_with_appauthor_false(
        monkeypatch, workdir):
    new_dir = workdir / "Local" / "SecAppliance"
    old_dir = new_dir / "SecAppliance"
    calls = _fake_platformdirs(monkeypatch, new_dir, old_dir)

    resolved = get_app_data_dir()

    assert resolved == new_dir
    assert resolved.is_dir()
    assert not old_dir.exists(), "the doubled directory must not be created"
    assert ("SecAppliance", False) in calls


def test_old_doubled_dir_only_is_copied_to_new_and_kept(
        monkeypatch, workdir, caplog):
    new_dir = workdir / "Local" / "SecAppliance"
    old_dir = new_dir / "SecAppliance"
    (old_dir / "backups").mkdir(parents=True)
    (old_dir / "secappliance.db").write_bytes(b"db-bytes")
    (old_dir / "secappliance.log").write_text("log", encoding="utf-8")
    (old_dir / "backups" / "secappliance.db.bak-v6").write_bytes(b"bak")
    _fake_platformdirs(monkeypatch, new_dir, old_dir)

    with caplog.at_level(logging.INFO, logger="secappliance"):
        resolved = get_app_data_dir()

    assert resolved == new_dir
    assert (new_dir / "secappliance.db").read_bytes() == b"db-bytes"
    assert (new_dir / "secappliance.log").read_text(encoding="utf-8") == "log"
    assert (new_dir / "backups" / "secappliance.db.bak-v6").read_bytes() == b"bak"
    # The old directory is copied from, never deleted or emptied.
    assert (old_dir / "secappliance.db").read_bytes() == b"db-bytes"
    messages = " ".join(r.getMessage() for r in caplog.records)
    assert "Migrated" in messages and str(old_dir) in messages, messages


def test_both_dirs_have_data_prefers_new_and_warns(monkeypatch, workdir, caplog):
    new_dir = workdir / "Local" / "SecAppliance"
    old_dir = new_dir / "SecAppliance"
    old_dir.mkdir(parents=True)
    (old_dir / "secappliance.db").write_bytes(b"old-db")
    (new_dir / "secappliance.db").write_bytes(b"new-db")
    _fake_platformdirs(monkeypatch, new_dir, old_dir)

    with caplog.at_level(logging.WARNING, logger="secappliance"):
        resolved = get_app_data_dir()

    assert resolved == new_dir
    # New data wins and is not overwritten; old data is left in place.
    assert (new_dir / "secappliance.db").read_bytes() == b"new-db"
    assert (old_dir / "secappliance.db").read_bytes() == b"old-db"
    warnings = " ".join(
        r.getMessage() for r in caplog.records
        if r.levelno == logging.WARNING)
    assert str(old_dir) in warnings and "left in place" in warnings, warnings


def test_env_override_skips_platform_dir_and_migration(monkeypatch, workdir):
    new_dir = workdir / "Local" / "SecAppliance"
    old_dir = new_dir / "SecAppliance"
    old_dir.mkdir(parents=True)
    (old_dir / "secappliance.db").write_bytes(b"old-db")
    calls = _fake_platformdirs(monkeypatch, new_dir, old_dir)
    target = workdir / "explicit"
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(target))

    resolved = get_app_data_dir()

    assert resolved == target.resolve()
    assert calls == [], "an explicit override must not consult platformdirs"
    assert not (new_dir / "secappliance.db").exists(), "no migration on override"
    assert (old_dir / "secappliance.db").read_bytes() == b"old-db"


def test_env_override_still_fails_closed(monkeypatch, workdir):
    blocker = workdir / "not-a-dir"
    blocker.write_text("x", encoding="utf-8")
    _fake_platformdirs(monkeypatch, workdir / "Local" / "SecAppliance")
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(blocker))

    with pytest.raises(DataDirError):
        get_app_data_dir()


def test_migration_failure_falls_back_to_old_dir(monkeypatch, workdir, caplog):
    """A failed copy must not strand the user away from their database."""
    new_dir = workdir / "Local" / "SecAppliance"
    old_dir = new_dir / "SecAppliance"
    old_dir.mkdir(parents=True)
    (old_dir / "secappliance.db").write_bytes(b"old-db")
    _fake_platformdirs(monkeypatch, new_dir, old_dir)

    def boom(*args, **kwargs):
        raise OSError("copy denied")

    monkeypatch.setattr(main_module.shutil, "copy2", boom)

    with caplog.at_level(logging.WARNING, logger="secappliance"):
        resolved = get_app_data_dir()

    assert resolved == old_dir
    # Repeat calls in the same process agree (log path vs DB path).
    assert get_app_data_dir() == old_dir
    assert (old_dir / "secappliance.db").read_bytes() == b"old-db"
    warnings = " ".join(
        r.getMessage() for r in caplog.records
        if r.levelno == logging.WARNING)
    assert "migration" in warnings.lower(), warnings


# ----------------------------------------------------------------------
# API-01: exit-code contract (0 success, 1 runtime, 2 gate/usage, 130)
# ----------------------------------------------------------------------
class _OkNetworkScanner:
    def __init__(self, *args, **kwargs):
        self.limitations = set()
        self.coverage = None
        self.resolved_hostnames = {}

    async def scan_targets(self, *args, **kwargs):
        return None


class _OkWebScanner:
    def __init__(self, *args, **kwargs):
        self.limitations = set()
        self.coverage = None

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def scan_targets(self, *args, **kwargs):
        return None


def _fake_scan(monkeypatch, workdir):
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(workdir / "data"))
    monkeypatch.setattr(main_module, "NetworkScanner", _OkNetworkScanner)
    monkeypatch.setattr(main_module, "WebScanner", _OkWebScanner)
    return ["-t", "127.0.0.1", "-p", "80", "-w", "80",
            "-o", str(workdir / "reports")]


def test_exit_0_on_success(monkeypatch, workdir):
    result, captured = _invoke(_fake_scan(monkeypatch, workdir), monkeypatch)
    assert result.exit_code == 0, captured


def test_exit_1_on_runtime_error_without_traceback(
        monkeypatch, workdir, caplog):
    args = _fake_scan(monkeypatch, workdir)

    class _BoomDB:
        def __init__(self, *args, **kwargs):
            pass

        async def connect(self):
            raise RuntimeError("database exploded")

        async def initialize_tables(self):
            pass

        async def close(self):
            pass

    monkeypatch.setattr(main_module, "DatabaseManager", _BoomDB)
    with caplog.at_level(logging.DEBUG, logger="secappliance"):
        result, captured = _invoke(args, monkeypatch)

    assert result.exit_code == 1, captured
    assert "Error" in captured and "database exploded" in captured
    assert "Traceback" not in captured
    assert "Traceback" not in result.output
    assert not [r for r in caplog.records if r.exc_info], caplog.records


def test_exit_1_runtime_error_shows_traceback_only_with_verbose(
        monkeypatch, workdir, caplog):
    args = _fake_scan(monkeypatch, workdir) + ["-v"]

    class _BoomScanner(_OkNetworkScanner):
        async def scan_targets(self, *args, **kwargs):
            raise RuntimeError("scanner exploded")

    monkeypatch.setattr(main_module, "NetworkScanner", _BoomScanner)
    with caplog.at_level(logging.DEBUG, logger="secappliance"):
        result, captured = _invoke(args, monkeypatch)

    assert result.exit_code == 1, captured
    assert "scanner exploded" in captured
    # --verbose is the debug flag: the traceback is logged with exc_info.
    assert [r for r in caplog.records if r.exc_info], caplog.records


def test_exit_2_on_fail_on_gate(monkeypatch, workdir):
    args = _fake_scan(monkeypatch, workdir) + ["--fail-on", "high"]

    class _GateReportGenerator:
        def __init__(self, *args, **kwargs):
            pass

        async def generate_reports(self, scan_id, formats, tool_version=None):
            finding = {"severity": "HIGH", "title": "gate finding"}
            return {"paths": {}, "findings": [finding],
                    "gate_findings": [finding]}

    monkeypatch.setattr(
        main_module, "HTMLReportGenerator", _GateReportGenerator)
    result, captured = _invoke(args, monkeypatch)

    assert result.exit_code == 2, captured
    assert "--fail-on" in captured


@pytest.mark.parametrize(
    "args", [["--bogus-flag"], [], ["-t", "127.0.0.1", "--rate", "fast"]])
def test_exit_2_on_cli_usage_error(monkeypatch, args):
    """Parser-level usage errors exit 2 (documented collision with the
    --fail-on gate); SecAppliance's own validation errors exit 1."""
    result, _captured = _invoke(args, monkeypatch)
    assert result.exit_code == 2, result.output


def test_exit_130_on_cancellation(monkeypatch, workdir):
    args = _fake_scan(monkeypatch, workdir)

    class _CancellingScanner(_OkNetworkScanner):
        async def scan_targets(self, *args, **kwargs):
            raise KeyboardInterrupt

    monkeypatch.setattr(main_module, "NetworkScanner", _CancellingScanner)
    result, captured = _invoke(args, monkeypatch)

    assert result.exit_code == 130, captured
    assert "cancelled" in captured.lower()


# ----------------------------------------------------------------------
# CI contract: 3.12 in the matrix, packaging job installs the wheel
# ----------------------------------------------------------------------
def test_ci_matrix_and_packaging_job():
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
        encoding="utf-8")
    for os_name, version in [
            ("ubuntu-latest", "3.11"), ("ubuntu-latest", "3.12"),
            ("ubuntu-latest", "3.13"), ("windows-latest", "3.13"),
            ("macos-latest", "3.13")]:
        assert f"os: {os_name}" in ci
        assert f"python-version: '{version}'" in ci
    assert "packaging:" in ci
    assert "python -m build" in ci
    assert "dist/*.whl" in ci
    assert "--version" in ci and "--help" in ci
    # The wheel is installed and run from outside the repository.
    assert "mktemp" in ci


def test_readme_documents_exit_codes_and_python_matrix():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "## Exit Codes" in readme
    for code in ("| 0 |", "| 1 |", "| 2 |", "| 130 |"):
        assert code in readme
    assert "3.11, 3.12, and 3.13" in readme
    assert "SecAppliance\\SecAppliance" not in readme.replace(
        "migrated", "") or "migrat" in readme.lower()
