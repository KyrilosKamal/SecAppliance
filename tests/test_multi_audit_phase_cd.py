"""Multi-model audit Phase C+D regression tests (rows 5,7,8,14,17,19,20,
23,24,25,28,30,31,40,41,43,47,48). Offline fakes/loopback only."""
import io
import logging
import os
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

import main as main_module
from core import remote_collector as rc
from core.database import DatabaseManager
from core.online_cve import lookup_online_cves, lookup_with_cache
from core.report_generator import build_sarif_report, normalize_severity
from tests.helpers import FakeCacheDB, FakeSession, run
from utils.logger import attach_file_handler

POSIX = pytest.mark.skipif(os.name == "nt", reason="POSIX ownership/modes")


# --- Row 8: bounded SSH/WinRM -------------------------------------------
class _Stream(io.BytesIO):
    def __init__(self, data=b"", channel=None):
        super().__init__(data)
        self.channel = channel


class _Channel:
    def __init__(self, status=0, exc=None):
        self._status, self._exc = status, exc
    def recv_exit_status(self):
        if self._exc:
            raise self._exc
        return self._status
    def close(self):
        pass


class _SSH:
    def __init__(self, out=b"", err=b"", channel=None):
        self._out, self._err, self._ch = out, err, channel or _Channel()
    def exec_command(self, command, timeout=None):
        return None, _Stream(self._out, self._ch), _Stream(self._err, self._ch)


def test_row8_ssh_read_capped_and_truncation_flagged():
    big = b"x" * (rc.MAX_COLLECT_BYTES + 100)
    status, out, err, truncated = rc.RemoteCollector._run_ssh_command(
        _SSH(out=big), "ss -tunp")
    assert status == 0 and truncated is True
    assert len(out.encode()) <= rc.MAX_COLLECT_BYTES


def test_row8_ssh_exit_status_error_is_failure_not_success():
    ssh = _SSH(out=b"data", channel=_Channel(exc=RuntimeError("gone")))
    status, *_ = rc.RemoteCollector._run_ssh_command(ssh, "ss -tunp")
    assert status != 0


def test_row8_ssh_streams_drained_concurrently():
    # stderr fills while stdout blocks: sequential drain would deadlock.
    started = threading.Event()

    class BlockingOut(io.BytesIO):
        channel = _Channel()
        def read(self, n=-1):
            started.wait(5)
            if getattr(self, "_done", False):
                return b""
            self._done = True
            return b"out"

    class Err(io.BytesIO):
        channel = _Channel()
        def read(self, n=-1):
            started.set()
            if getattr(self, "_done", False):
                return b""
            self._done = True
            return b"err"

    class SSH:
        def exec_command(self, command, timeout=None):
            return None, BlockingOut(), Err()

    t0 = time.monotonic()
    status, out, err, _ = rc.RemoteCollector._run_ssh_command(SSH(), "x")
    assert (status, out, err) == (0, "out", "err")
    assert time.monotonic() - t0 < 4


def test_row8_winrm_oversized_stdout_is_parse_error(monkeypatch):
    import core.remote_collector as mod

    class Result:
        status_code = 0
        std_out = b"x" * (rc.MAX_COLLECT_BYTES + 1)
        std_err = b""

    class Session:
        def __init__(self, *a, **k):
            pass
        def run_ps(self, script):
            return Result()

    monkeypatch.setattr(mod.winrm, "Session", Session)
    result = rc.RemoteCollector()._collect_winrm("10.0.0.5", "admin", "pw")
    assert result.status == "parse_error"
    assert "truncat" in result.detail.lower() or "exceed" in result.detail.lower()


# --- Row 24: WinRM invalid-cert warning ----------------------------------
def test_row24_winrm_accept_invalid_certs_warns(monkeypatch, caplog):
    import core.remote_collector as mod

    class Result:
        status_code = 0
        std_out = b"null"
        std_err = b""

    class Session:
        def __init__(self, *a, **k):
            pass
        def run_ps(self, script):
            return Result()

    monkeypatch.setattr(mod.winrm, "Session", Session)
    with caplog.at_level(logging.WARNING):
        rc.RemoteCollector(accept_invalid_certs=True)._collect_winrm(
            "10.0.0.5", "admin", "pw")
    assert any("certificate" in r.message.lower()
               and "not validated" in r.message.lower()
               for r in caplog.records)


# --- Rows 7/28/30: data dir ownership, symlink, temp, perms --------------
@POSIX
def test_row7_env_data_dir_symlink_rejected(monkeypatch, workdir):
    real = workdir / "real"
    real.mkdir()
    link = workdir / "link"
    link.symlink_to(real, target_is_directory=True)
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(link))
    with pytest.raises(main_module.DataDirError):
        main_module.get_app_data_dir()


@POSIX
def test_row7_candidate_owned_by_other_uid_skipped(monkeypatch, workdir):
    import platformdirs
    platform_dir = workdir / "platform"
    home = workdir / "home"
    home.mkdir()
    monkeypatch.delenv("SECAPPLIANCE_DATA_DIR", raising=False)
    monkeypatch.setattr(platformdirs, "user_data_dir",
                        lambda name, **k: str(platform_dir))
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    main_module._legacy_migration_cache = None
    real_stat = Path.stat

    def fake_stat(self, *a, **k):
        st = real_stat(self, *a, **k)
        if self == platform_dir:
            return os.stat_result((st.st_mode, st.st_ino, st.st_dev,
                                   st.st_nlink, os.getuid() + 4242,
                                   st.st_gid, st.st_size, st.st_atime,
                                   st.st_mtime, st.st_ctime))
        return st

    monkeypatch.setattr(Path, "stat", fake_stat)
    resolved = main_module.get_app_data_dir()
    assert resolved == home / ".secappliance"


def test_row7_temp_fallback_is_unique_mkdtemp(monkeypatch, workdir):
    import platformdirs
    monkeypatch.delenv("SECAPPLIANCE_DATA_DIR", raising=False)
    blocker = workdir / "blocker"
    blocker.write_text("x")
    monkeypatch.setattr(platformdirs, "user_data_dir",
                        lambda name, **k: str(blocker / "p"))
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: blocker))
    monkeypatch.setattr(main_module.tempfile, "gettempdir",
                        lambda: str(workdir))
    main_module._legacy_migration_cache = None
    resolved = main_module.get_app_data_dir()
    assert resolved.parent == workdir
    assert resolved.name != "SecAppliance"
    assert resolved.name.startswith("SecAppliance-")


def test_row28_platformdirs_non_import_error_logged(monkeypatch, workdir, caplog):
    import platformdirs
    monkeypatch.delenv("SECAPPLIANCE_DATA_DIR", raising=False)

    def boom(name, **k):
        raise RuntimeError("migration exploded")

    monkeypatch.setattr(platformdirs, "user_data_dir", boom)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: workdir))
    main_module._legacy_migration_cache = None
    with caplog.at_level(logging.WARNING):
        resolved = main_module.get_app_data_dir()
    assert resolved == workdir / ".secappliance"
    assert any("platformdirs" in r.message.lower() for r in caplog.records)


@POSIX
def test_row30_log_and_db_created_private(workdir):
    log = workdir / "sub" / "x.log"
    lg = logging.getLogger("cd-test-log")
    lg.handlers.clear()
    assert attach_file_handler(lg, log)
    for h in lg.handlers:
        h.close()
    lg.handlers.clear()
    assert stat.S_IMODE(log.stat().st_mode) == 0o600
    assert stat.S_IMODE(log.parent.stat().st_mode) & 0o777 == 0o700

    async def scenario():
        db = DatabaseManager(str(workdir / "dbdir" / "x.db"))
        await db.connect()
        await db.close()
        return db
    run(scenario())
    assert stat.S_IMODE((workdir / "dbdir" / "x.db").stat().st_mode) == 0o600
    assert stat.S_IMODE((workdir / "dbdir").stat().st_mode) & 0o777 == 0o700


@POSIX
def test_row30_legacy_migration_does_not_follow_symlinks(workdir):
    legacy = workdir / "new" / "SecAppliance"
    legacy.mkdir(parents=True)
    secret = workdir / "secret.txt"
    secret.write_text("secret")
    (legacy / "link.txt").symlink_to(secret)
    (legacy / "real.txt").write_text("real")
    chosen = main_module._migrate_legacy_data_dir(workdir / "new", legacy)
    assert (chosen / "real.txt").read_text(encoding="utf-8") == "real"
    assert not (chosen / "link.txt").exists()


# --- Rows 25/31: passphrase + key perms warnings (CLI) --------------------
def test_row25_31_warnings_present_in_cli_source():
    src = " ".join(Path(main_module.__file__).read_text(
        encoding="utf-8").split()).replace('"', "")
    assert "key passphrase taken from" in src
    assert "ssh-key file permissions" in src


# --- Row 17/19/20 one-liners ----------------------------------------------
def test_row17_no_outer_wait_for_around_pinned_connect():
    src = (Path(__file__).parent.parent / "core" / "web_scanner.py").read_text(encoding="utf-8")
    assert "wait_for(\n                pinned_connect" not in src
    assert "wait_for(\n            pinned_connect" not in src


def test_row19_enrichment_session_has_explicit_timeout():
    src = (Path(__file__).parent.parent / "core" / "network_scanner.py").read_text(encoding="utf-8")
    assert "ClientSession(" in src and "ClientTimeout(total=30" in src


def test_row20_unknown_severity_is_low_not_info():
    assert normalize_severity("weird") == "LOW"
    assert normalize_severity(None) == "INFO"
    assert normalize_severity("") == "INFO"
    assert normalize_severity("info") == "INFO"


# --- Row 5: online allowlist + distinct cap -------------------------------
def test_row5_unknown_product_never_queried():
    session = FakeSession(payload=[])
    stats = {}
    assert run(lookup_online_cves(session, "HTTP/1.1 200 OK", stats=stats)) == []
    assert session.calls == []
    assert stats.get("calls", 0) == 0


def test_row5_distinct_lookup_cap_counts_empty_results():
    from core.online_cve import MAX_DISTINCT_LOOKUPS
    stats = {}
    db = FakeCacheDB()
    session = FakeSession(payload=[])
    products = ["apache", "nginx", "openssh", "vsftpd", "exim", "postfix",
                "samba", "mysql"]
    for i in range(MAX_DISTINCT_LOOKUPS + 5):
        banner = f"{products[i % len(products)]}/1.{i}"
        run(lookup_with_cache(session, db, banner, stats=stats))
    assert len(session.calls) == MAX_DISTINCT_LOOKUPS
    assert stats.get("lookup_cap_hit") == 1


# --- Row 40: SARIF fingerprints + IPv6 URI --------------------------------
def test_row40_sarif_fingerprint_and_ipv6_uri():
    data = {"scan_id": 1, "target_range": "::1", "findings": [{
        "title": "Open port", "severity": "LOW", "source": "network",
        "ip": "2001:db8::1", "port": 443, "description": "d"}]}
    result = build_sarif_report(data, "3.4.0")["runs"][0]["results"][0]
    uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "[2001:db8::1]:443"
    fp = result["partialFingerprints"]["secappliance/v1"]
    assert len(fp) == 64
    again = build_sarif_report(data, "3.4.0")["runs"][0]["results"][0]
    assert again["partialFingerprints"]["secappliance/v1"] == fp


# --- Row 14: WAL ------------------------------------------------------------
def test_row14_database_uses_wal_and_private_sidecars(workdir):
    async def scenario():
        db = DatabaseManager(str(workdir / "wal.db"))
        await db.connect()
        await db.initialize_tables()
        cur = await db.connection.execute("PRAGMA journal_mode")
        mode = (await cur.fetchone())[0]
        await db.close()
        return mode
    assert run(scenario()).lower() == "wal"
    if os.name != "nt":
        for suffix in ("-wal", "-shm"):
            side = Path(str(workdir / "wal.db") + suffix)
            if side.exists():
                assert stat.S_IMODE(side.stat().st_mode) == 0o600


# --- Rows 23/41/43/47/48: CI pinning, badge, SECURITY ---------------------
def test_row23_ci_actions_sha_pinned():
    ci = (Path(__file__).parent.parent / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert "actions/checkout@11d5960a326750d5838078e36cf38b85af677262" in ci
    assert "actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065" in ci
    assert "actions/checkout@v4" not in ci
    assert "actions/setup-python@v5" not in ci


def test_row41_readme_ci_badge_not_static_count():
    readme = (Path(__file__).parent.parent / "README.md").read_text(encoding="utf-8")
    assert "actions/workflows/ci.yml/badge.svg" in readme
    assert "badge/tests-" not in readme


def test_rows43_47_48_security_doc_sentences():
    sec = " ".join((Path(__file__).parent.parent / "SECURITY.md")
                   .read_text(encoding="utf-8").lower().split()).replace("`", "")
    assert "wire presentation" in sec
    assert "not encrypted at rest" in sec
    assert "verbose logs as sensitive" in sec


def test_row41_ipv6_loopback_skip_helper():
    from tests.helpers import ipv6_loopback_available
    assert isinstance(ipv6_loopback_available(), bool)


# --- Integration: CLI all formats + --fail-on ------------------------------
def test_cd_cli_integration_all_formats_fail_on(workdir, monkeypatch):
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(workdir / "data"))
    out = workdir / "out"
    proc = subprocess.run(
        [sys.executable, "-m", "main", "-t", "127.0.0.1", "-p", "9",
         "--format", "all", "--offline", "-o", str(out),
         "--fail-on", "critical"],
        cwd=Path(__file__).parent.parent, capture_output=True, text=True,
        timeout=120)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert list(out.glob("*.html")) and list(out.glob("*.json")) \
        and list(out.glob("*.sarif"))
