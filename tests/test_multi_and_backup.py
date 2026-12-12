"""Tests for multi-host detection by counting, and DB backup before migration."""
import sqlite3

import pytest

import core.database as database_module
from core.database import DatabaseManager
from core.network_scanner import is_multi_host
from tests.helpers import run
from tests.test_cli import _error_lines, _invoke, _make_platform_dir_unwritable

V240_SCANS = """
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

V240_ACTIVE_CONNECTIONS = """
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
    timestamp TEXT NOT NULL
)
"""


@pytest.mark.parametrize(
    "target,expected",
    [
        ("10.0.0.1", False),
        ("10.0.0.1/32", False),
        ("10.0.0.0/31", True),
        ("10.0.0.0/30", True),
        ("10.0.0.0/24", True),
        ("fe80::/126", True),
        ("::1", False),
        ("example.com", False),
    ],
)
def test_is_multi_host(target, expected):
    assert is_multi_host(target) is expected


def test_cli_guard_catches_a_31_range(monkeypatch, workdir):
    def boom(*args, **kwargs):
        raise AssertionError("the password prompt must not run")

    monkeypatch.setattr("typer.prompt", boom)
    _make_platform_dir_unwritable(monkeypatch, workdir)

    result, captured = _invoke(["-t", "10.0.0.0/31", "-u", "admin"], monkeypatch)

    assert result.exit_code == 1
    errors = _error_lines(captured)
    assert len(errors) == 1, errors
    assert "--creds-all-hosts" in errors[0]


def _make_legacy_db(db_path):
    conn = sqlite3.connect(db_path)
    conn.execute(V240_SCANS)
    conn.execute(V240_ACTIVE_CONNECTIONS)
    conn.execute(
        "INSERT INTO scans (target_range, status, start_time) VALUES (?, ?, ?)",
        ("10.0.0.0/24", "completed", "2026-01-01T00:00:00+00:00"),
    )
    conn.execute(
        "INSERT INTO scans (target_range, status, start_time) VALUES (?, ?, ?)",
        ("10.0.0.2", "completed", "2026-01-02T00:00:00+00:00"),
    )
    conn.commit()
    conn.close()


def test_legacy_database_is_backed_up_before_migration(workdir):
    db_path = workdir / "legacy.db"
    _make_legacy_db(db_path)

    async def scenario():
        db = DatabaseManager(str(db_path))
        await db.connect()
        await db.initialize_tables()
        await db.close()
        # A second run must not produce another backup.
        db = DatabaseManager(str(db_path))
        await db.connect()
        await db.initialize_tables()
        await db.close()

    run(scenario())

    backups = list(workdir.glob("legacy.db.bak-v*"))
    assert len(backups) == 1, [p.name for p in backups]

    backup = sqlite3.connect(backups[0])
    try:
        cursor = backup.execute("PRAGMA table_info(active_connections)")
        columns = {row[1] for row in cursor.fetchall()}
        rows = backup.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
    finally:
        backup.close()

    assert "host_id" not in columns, "the backup must predate the migration"
    assert rows == 2, "the backup must contain the original rows"


def test_fresh_database_is_not_backed_up(workdir):
    async def scenario():
        db = DatabaseManager(str(workdir / "fresh.db"))
        await db.connect()
        await db.initialize_tables()
        await db.close()

    run(scenario())

    assert list(workdir.glob("*.bak-v*")) == []


def test_failed_migration_rolls_back_ddl(workdir, monkeypatch):
    """A column added inside a failed migration must not survive it."""
    db_path = workdir / "rollback.db"
    _make_legacy_db(db_path)

    async def failing_migration(connection):
        await connection.execute("ALTER TABLE scans ADD COLUMN boom INTEGER")
        await connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_boom ON scans(boom)"
        )
        raise RuntimeError("deliberate failure")

    monkeypatch.setattr(database_module, "MIGRATIONS", (
        (1, "baseline", database_module._migration_1_baseline),
        (2, "rollback_probe", failing_migration),
    ))

    async def scenario():
        db = DatabaseManager(str(db_path))
        await db.connect()
        try:
            with pytest.raises(RuntimeError) as excinfo:
                await db.initialize_tables()
            cursor = await db.connection.execute("PRAGMA table_info(scans)")
            columns = {row[1] for row in await cursor.fetchall()}
            cursor = await db.connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'idx_boom'"
            )
            index_row = await cursor.fetchone()
            cursor = await db.connection.execute("SELECT version FROM schema_version")
            version = (await cursor.fetchone())[0]
            return str(excinfo.value), columns, index_row, version
        finally:
            await db.close()

    message, columns, index_row, version = run(scenario())

    assert "rollback_probe" in message
    assert "boom" not in columns, "the failed migration's DDL must be rolled back"
    assert index_row is None, "the failed migration's index must be rolled back"
    assert version == 1, "the version must stay where it was"