"""Tests for operator + scope recording (fix 3.3c)."""
import json
import logging
import sqlite3

import pytest

import core.database as database_module
from core.database import DatabaseManager, SCHEMA_VERSION
from core.report_generator import HTMLReportGenerator
from tests.helpers import open_db, run
from tests.test_cli import _invoke
from utils.scope import build_scope

SCOPE_KEYS = {
    "target", "exclude", "max_hosts", "rate", "discovery", "discovery_timeout",
    "offline", "credentialed", "auth_type", "creds_all_hosts", "authorized",
    "web_ports", "ports_count", "allow_insecure_winrm_http",
    "accept_invalid_certs", "accept_unknown_hosts",
    # SEC-02: pinned addresses a hostname target resolved to.
    "resolved_addresses",
    # NET-01: effective discovery probe set.
    "discovery_ports",
    # SCOPE-01 (Phase G): full port list, force flag, DNS timeout.
    "ports", "force", "dns_timeout",
}

SCANS_V2 = """
CREATE TABLE scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_range TEXT NOT NULL,
    status TEXT NOT NULL,
    start_time TEXT NOT NULL,
    end_time TEXT,
    cve_mode TEXT,
    online_status TEXT,
    hosts_probed INTEGER
)
"""

ACTIVE_V2 = """
CREATE TABLE active_connections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    local_address TEXT NOT NULL,
    remote_address TEXT NOT NULL,
    remote_classification TEXT NOT NULL,
    pid INTEGER,
    process_name TEXT,
    status TEXT,
    collection_status TEXT DEFAULT 'success',
    timestamp TEXT NOT NULL,
    host_id INTEGER
)
"""


def _legacy_db(path, version):
    """A database at `version` (2 or None for a pre-versioning v2.4.0 file)."""
    conn = sqlite3.connect(path)
    conn.execute(SCANS_V2)
    conn.execute(ACTIVE_V2)
    conn.execute(
        "INSERT INTO scans (target_range, status, start_time) VALUES (?, ?, ?)",
        ("10.0.0.0/24", "completed", "2026-01-01T00:00:00+00:00"),
    )
    if version is not None:
        conn.execute("CREATE TABLE schema_version (version INTEGER NOT NULL)")
        conn.execute("INSERT INTO schema_version (version) VALUES (?)", (version,))
    conn.commit()
    conn.close()


async def _initialize(path):
    db = DatabaseManager(str(path))
    await db.connect()
    await db.initialize_tables()
    return db


# --------------------------------------------------------------------------
# migration 3
# --------------------------------------------------------------------------
def test_version_2_database_migrates_to_3_with_backup(workdir):
    path = workdir / "v2.db"
    _legacy_db(path, 2)

    async def scenario():
        db = await _initialize(path)
        try:
            cursor = await db.connection.execute("PRAGMA table_info(scans)")
            columns = {row[1] for row in await cursor.fetchall()}
            cursor = await db.connection.execute("SELECT version FROM schema_version")
            version = (await cursor.fetchone())[0]
            scan = await db.get_scan(1)
            return columns, version, scan
        finally:
            await db.close()

    columns, version, scan = run(scenario())

    assert version == SCHEMA_VERSION
    assert {"operator", "scope_json"} <= columns
    assert scan["operator"] is None and scan["scope"] is None
    backup = workdir / "v2.db.bak-v2"
    assert backup.exists()
    conn = sqlite3.connect(backup)
    try:
        back_cols = {row[1] for row in conn.execute("PRAGMA table_info(scans)")}
    finally:
        conn.close()
    assert "operator" not in back_cols, "the backup must predate migration 3"


def test_v240_file_migrates_to_3(workdir):
    path = workdir / "old.db"
    _legacy_db(path, None)

    async def scenario():
        db = await _initialize(path)
        try:
            cursor = await db.connection.execute("SELECT version FROM schema_version")
            return (await cursor.fetchone())[0], await db.get_scan(1)
        finally:
            await db.close()

    version, scan = run(scenario())
    assert version == SCHEMA_VERSION
    assert scan["operator"] is None
    assert list(workdir.glob("old.db.bak-v*")), "an existing database must be backed up"


def test_fresh_database_has_columns_and_no_backup(workdir):
    async def scenario():
        db = await _initialize(workdir / "fresh.db")
        try:
            cursor = await db.connection.execute("PRAGMA table_info(scans)")
            return {row[1] for row in await cursor.fetchall()}
        finally:
            await db.close()

    columns = run(scenario())
    assert {"operator", "scope_json"} <= columns
    assert list(workdir.glob("*.bak-v*")) == []


def test_failing_migration_3_rolls_back(workdir, monkeypatch):
    path = workdir / "fail3.db"
    _legacy_db(path, 2)

    async def failing(connection):
        await connection.execute("ALTER TABLE scans ADD COLUMN operator TEXT")
        await connection.execute("ALTER TABLE scans ADD COLUMN scope_json TEXT")
        raise RuntimeError("deliberate failure")

    monkeypatch.setattr(database_module, "MIGRATIONS", (
        (1, "baseline", database_module._migration_1_baseline),
        (2, "active_connections_host_id", database_module._migration_2_connection_host_id),
        (3, "operator_scope", failing),
    ))

    async def scenario():
        db = DatabaseManager(str(path))
        await db.connect()
        try:
            with pytest.raises(RuntimeError) as excinfo:
                await db.initialize_tables()
            cursor = await db.connection.execute("PRAGMA table_info(scans)")
            columns = {row[1] for row in await cursor.fetchall()}
            cursor = await db.connection.execute("SELECT version FROM schema_version")
            return str(excinfo.value), columns, (await cursor.fetchone())[0]
        finally:
            await db.close()

    message, columns, version = run(scenario())
    assert "operator_scope" in message
    assert "operator" not in columns and "scope_json" not in columns
    assert version == 2


# --------------------------------------------------------------------------
# create_scan / get_scan
# --------------------------------------------------------------------------
def _scope(**overrides):
    values = dict(
        target="10.0.0.0/24", exclude=["10.0.0.9"], max_hosts=0, rate=0.0,
        discovery=True, discovery_timeout=2.0, offline=False, credentialed=False,
        auth_type=None, creds_all_hosts=False, authorized=False, web_ports=[80, 443],
        ports_count=2, allow_insecure_winrm_http=False, accept_invalid_certs=False,
        accept_unknown_hosts=False,
    )
    values.update(overrides)
    return build_scope(**values)


def test_scope_round_trip(workdir):
    async def scenario():
        db = await open_db(workdir / "round.db")
        try:
            scan_id = await db.create_scan("10.0.0.0/24", operator="alice",
                                           scope=_scope())
            scan = await db.get_scan(scan_id)
            cursor = await db.connection.execute(
                "SELECT operator, scope_json FROM scans WHERE id = ?", (scan_id,)
            )
            row = await cursor.fetchone()
            return scan, row
        finally:
            await db.close()

    scan, row = run(scenario())
    assert scan["operator"] == "alice"
    assert scan["scope"] == _scope()
    assert json.loads(row[1]) == _scope()


def test_corrupt_scope_json_is_ignored_with_a_warning(workdir, caplog):
    async def scenario():
        db = await open_db(workdir / "corrupt.db")
        try:
            scan_id = await db.create_scan("10.0.0.1", operator="x", scope=_scope())
            await db.connection.execute(
                "UPDATE scans SET scope_json = ? WHERE id = ?", ("{not json", scan_id)
            )
            await db.connection.commit()
            with caplog.at_level(logging.WARNING, logger="secappliance"):
                return await db.get_scan(scan_id)
        finally:
            await db.close()

    scan = run(scenario())
    assert scan["scope"] is None
    assert any("scope_json" in r.getMessage() for r in caplog.records)


# --------------------------------------------------------------------------
# build_scope
# --------------------------------------------------------------------------
def test_build_scope_key_set_is_exact():
    assert set(_scope()) == SCOPE_KEYS
    credentialed = _scope(credentialed=True, auth_type="ssh")
    assert set(credentialed) == SCOPE_KEYS
    assert credentialed["auth_type"] == "ssh"
    assert _scope()["auth_type"] is None


# --------------------------------------------------------------------------
# secrets must never be stored
# --------------------------------------------------------------------------
def test_credentials_and_environment_never_reach_the_artifacts(monkeypatch, workdir):
    """Run the real credentialed scan path with fakes and grep every artifact."""
    import main as main_module

    username = "alice-secret-user"
    password = "hunter2-secret-pw"
    env_secret = "env-secret-pw"

    data_dir = workdir / "data"
    data_dir.mkdir()
    # A legacy database so the migration also produces a .bak containing bytes.
    db_path = data_dir / "secappliance.db"
    _legacy_db(db_path, 2)

    monkeypatch.setattr(main_module, "get_app_data_dir", lambda: data_dir)
    monkeypatch.setenv("SECAPPLIANCE_PASSWORD", env_secret)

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

    reports = workdir / "reports"
    result, _captured = _invoke(
        ["-t", "10.0.0.1", "-u", username, "-a", "ssh", "--offline",
         "-o", str(reports)],
        monkeypatch,
    )
    assert result.exit_code == 0, result.output

    html = next(reports.glob("Report_*.html")).read_text(encoding="utf-8")
    log_text = (data_dir / "secappliance.log").read_text(encoding="utf-8", errors="ignore")
    db_bytes = db_path.read_bytes()
    backups = list(data_dir.glob("secappliance.db.bak-v*"))
    assert backups, "expected a pre-migration backup to inspect"

    async def read_scope():
        import aiosqlite
        async with aiosqlite.connect(str(db_path)) as conn:
            cursor = await conn.execute("SELECT operator, scope_json FROM scans")
            return await cursor.fetchone()

    operator_value, scope_json = run(read_scope())

    checks = {
        "scope_json": scope_json or "",
        "operator column": operator_value or "",
        "report HTML": html,
        "log file": log_text,
    }
    for where, text in checks.items():
        for secret in (username, password, env_secret):
            assert secret not in text, f"{secret!r} leaked into {where}"
    for secret in (username, password, env_secret):
        assert secret.encode() not in db_bytes, f"{secret!r} leaked into the database"
        for backup in backups:
            assert secret.encode() not in backup.read_bytes(), (
                f"{secret!r} leaked into {backup.name}"
            )


# --------------------------------------------------------------------------
# operator handling and reporting
# --------------------------------------------------------------------------
def test_operator_is_escaped_in_the_report(workdir):
    async def scenario():
        db = await open_db(workdir / "op.db")
        try:
            scan_id = await db.create_scan("10.0.0.1", operator="Alice <b>X</b>",
                                           scope=_scope())
            generator = HTMLReportGenerator(db, reports_dir=str(workdir / "r"))
            from pathlib import Path
            return Path(await generator.generate_report(scan_id)).read_text(encoding="utf-8")
        finally:
            await db.close()

    html = run(scenario())
    assert "&lt;b&gt;X&lt;/b&gt;" in html
    assert "<b>X</b>" not in html


def test_resolve_operator_falls_back_when_getuser_raises(monkeypatch):
    import main as main_module

    monkeypatch.setattr(main_module.getpass, "getuser",
                        lambda: (_ for _ in ()).throw(OSError("no user")))
    assert main_module._resolve_operator(None) == "unknown"


def test_resolve_operator_truncates_and_strips_control_characters():
    import main as main_module

    assert len(main_module._resolve_operator("a" * 200)) == 64
    assert main_module._resolve_operator("  bob\x00\x1f  ") == "bob"


def test_report_shows_scope_and_legacy_not_recorded(workdir):
    async def scenario():
        db = await open_db(workdir / "rep.db")
        try:
            current = await db.create_scan(
                "10.0.0.0/24", operator="alice",
                scope=_scope(max_hosts=0, rate=0.0, authorized=True,
                             accept_invalid_certs=True),
            )
            legacy = await db.create_scan("10.0.0.1")
            generator = HTMLReportGenerator(db, reports_dir=str(workdir / "r"))
            from pathlib import Path
            modern_html = Path(await generator.generate_report(current)).read_text(encoding="utf-8")
            legacy_html = Path(await generator.generate_report(legacy)).read_text(encoding="utf-8")
            return modern_html, legacy_html
        finally:
            await db.close()

    modern, legacy = run(scenario())

    assert "Operator" in modern
    assert "unlimited" in modern
    assert "Authorization attested" in modern
    assert "Yes" in modern
    assert "accept_invalid_certs" in modern
    assert "not recorded" in legacy

def test_cli_passes_operator_and_scope_to_create_scan(monkeypatch, workdir):
    import main as main_module
    from tests.test_cli import _writable_data_dir

    _writable_data_dir(monkeypatch, workdir)
    captured = {}

    class _FakeDB:
        def __init__(self, *args, **kwargs):
            pass

        async def connect(self):
            pass

        async def initialize_tables(self):
            pass

        async def create_scan(self, target, cve_mode="online", operator=None, scope=None):
            captured.update(target=target, cve_mode=cve_mode, operator=operator, scope=scope)
            raise RuntimeError("stop here")

        async def close(self):
            pass

    monkeypatch.setattr(main_module, "DatabaseManager", _FakeDB)

    _invoke([
        "-t", "10.0.0.1", "--exclude", "10.0.0.9", "--rate", "5",
        "--max-hosts", "50", "--i-have-authorization", "--operator", "alice",
    ], monkeypatch)

    assert captured["operator"] == "alice"
    scope = captured["scope"]
    assert set(scope) == SCOPE_KEYS
    assert scope["exclude"] == ["10.0.0.9"]
    assert scope["rate"] == 5.0
    assert scope["max_hosts"] == 50
    assert scope["authorized"] is True
    # Nothing secret may ride along in the scope.
    for forbidden in ("username", "password", "SECAPPLIANCE_PASSWORD"):
        assert forbidden not in str(scope)
