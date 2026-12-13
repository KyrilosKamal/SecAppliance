"""Tests for SECAPPLIANCE_DATA_DIR (task 4.0).

The env var is set with monkeypatch; get_db_path/get_log_path are never patched.
"""
import sqlite3
from pathlib import Path

import pytest
import platformdirs

import main as main_module
from main import DataDirError, get_app_data_dir, get_db_path, get_log_path
from tests.helpers import open_db, run
from tests.test_cli import _invoke


def _clear_env(monkeypatch):
    monkeypatch.delenv("SECAPPLIANCE_DATA_DIR", raising=False)


# 1. explicit dir wins
def test_env_dir_is_used_for_db_and_log(monkeypatch, workdir):
    target = workdir / "data"
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(target))

    resolved = get_app_data_dir()

    assert resolved == target.resolve()
    assert resolved.is_dir()
    assert get_db_path() == resolved / "secappliance.db"
    assert get_log_path() == resolved / "secappliance.log"


# 2. unset / empty / whitespace keep today's behaviour
@pytest.mark.parametrize("value", [None, "", "   "])
def test_unset_or_blank_env_keeps_platformdirs(monkeypatch, workdir, value):
    platform_dir = workdir / "platform"
    monkeypatch.setattr(platformdirs, "user_data_dir", lambda name, **kwargs: str(platform_dir))
    if value is None:
        _clear_env(monkeypatch)
    else:
        monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", value)

    resolved = get_app_data_dir()

    assert resolved == platform_dir.resolve()
    assert get_db_path().parent == resolved


# 3. ~ expansion
def test_tilde_is_expanded(monkeypatch, workdir):
    home = workdir / "home"
    home.mkdir()
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", "~/x")

    resolved = get_app_data_dir()

    assert resolved == (home / "x").resolve()


# 4. relative path resolves against cwd
def test_relative_path_resolves_under_cwd(monkeypatch, workdir):
    monkeypatch.chdir(workdir)
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", "rel/dir")

    resolved = get_app_data_dir()

    assert resolved.is_absolute()
    assert resolved == (workdir / "rel" / "dir").resolve()


# 5. a regular file is an error, not a fallback
def test_file_as_data_dir_raises_and_cli_reports_it(monkeypatch, workdir):
    blocker = workdir / "not-a-dir"
    blocker.write_text("x", encoding="utf-8")
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(blocker))

    with pytest.raises(DataDirError):
        get_app_data_dir()

    def boom(*args, **kwargs):
        raise AssertionError("the scan must not start")

    monkeypatch.setattr(main_module, "NetworkScanner", boom)
    result, captured = _invoke(["-t", "127.0.0.1", "-p", "80", "--offline"], monkeypatch)

    assert result.exit_code == 1
    errors = [line for line in captured.splitlines() if line.strip().startswith("Error")]
    assert len(errors) == 1, errors
    assert "SECAPPLIANCE_DATA_DIR is not usable" in errors[0]


# 6. an unusable directory is an error, and nothing is created elsewhere
def test_unusable_directory_raises_without_fallback(monkeypatch, workdir):
    target = (workdir / "denied").resolve()
    real_mkdir = Path.mkdir

    def fake_mkdir(self, *args, **kwargs):
        if str(self) == str(target):
            raise PermissionError(13, "denied")
        return real_mkdir(self, *args, **kwargs)

    monkeypatch.setattr(Path, "mkdir", fake_mkdir)
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(target))
    before_cwd = sorted(p.name for p in Path.cwd().iterdir())
    before_work = sorted(p.name for p in workdir.iterdir())

    def boom(*args, **kwargs):
        raise AssertionError("the scan must not start")

    monkeypatch.setattr(main_module, "NetworkScanner", boom)
    result, captured = _invoke(["-t", "127.0.0.1", "-p", "80", "--offline"], monkeypatch)

    errors = [line for line in captured.splitlines() if line.strip().startswith("Error")]
    assert result.exit_code == 1
    assert len(errors) == 1, errors
    assert "SECAPPLIANCE_DATA_DIR is not usable" in errors[0]
    assert sorted(p.name for p in Path.cwd().iterdir()) == before_cwd
    assert sorted(p.name for p in workdir.iterdir()) == before_work


# 7. a real scan writes DB and log into the env dir, not the platform dir
def test_full_cli_scan_writes_into_the_env_dir(monkeypatch, workdir):
    env_dir = workdir / "scandata"
    platform_dir = workdir / "platform"
    platform_dir.mkdir()
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(env_dir))
    monkeypatch.setattr(platformdirs, "user_data_dir", lambda name, **kwargs: str(platform_dir))

    class _FakeNetworkScanner:
        def __init__(self, *args, **kwargs):
            pass

        async def scan_targets(self, *args, **kwargs):
            return None

    class _FakeWebScanner:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def scan_targets(self, *args, **kwargs):
            return None

    monkeypatch.setattr(main_module, "NetworkScanner", _FakeNetworkScanner)
    monkeypatch.setattr(main_module, "WebScanner", _FakeWebScanner)

    result, _captured = _invoke(
        ["-t", "127.0.0.1", "-p", "80", "--offline", "-o", str(workdir / "reports")],
        monkeypatch,
    )

    assert result.exit_code == 0
    assert (env_dir / "secappliance.db").exists()
    assert (env_dir / "secappliance.log").exists()
    assert list(platform_dir.iterdir()) == []


# 8. validation still runs before the data dir is touched
def test_invalid_argument_does_not_create_the_env_dir(monkeypatch, workdir):
    target = workdir / "never-created"
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(target))

    result, captured = _invoke(["-t", "127.0.0.1", "-p", "99999"], monkeypatch)

    errors = [line for line in captured.splitlines() if line.strip().startswith("Error")]
    assert result.exit_code == 1
    assert len(errors) == 1
    assert "Invalid port" in errors[0]
    assert not target.exists(), "validation must run before the data dir is created"


# 9. migration backup lands in the env dir
def test_migration_backup_is_written_into_the_env_dir(monkeypatch, workdir):
    env_dir = workdir / "migdata"
    env_dir.mkdir()
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(env_dir))
    db_path = env_dir / "secappliance.db"
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE scans (id INTEGER PRIMARY KEY AUTOINCREMENT, target_range TEXT NOT NULL,"
        " status TEXT NOT NULL, start_time TEXT NOT NULL, end_time TEXT, cve_mode TEXT,"
        " online_status TEXT, hosts_probed INTEGER)"
    )
    conn.execute("INSERT INTO scans (target_range, status, start_time) VALUES ('10.0.0.0/24','completed','t')")
    conn.commit()
    conn.close()

    async def scenario():
        db = await open_db(db_path)
        await db.close()

    run(scenario())

    backups = sorted(p.name for p in env_dir.glob("*.bak-v*"))
    assert backups, sorted(p.name for p in env_dir.iterdir())


# 10. the writability probe leaves nothing behind
def test_probe_leaves_no_junk_file(monkeypatch, workdir):
    target = workdir / "probe"
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(target))

    resolved = get_app_data_dir()

    assert resolved.is_dir()
    assert list(resolved.iterdir()) == []