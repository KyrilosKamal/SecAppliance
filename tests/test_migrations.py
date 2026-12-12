"""Tests for the schema migration runner and per-host connection rows (fix 3.1)."""
import sqlite3

import pytest

import core.database as database_module
from core.database import DatabaseManager, SCHEMA_VERSION
from core.report_generator import HTMLReportGenerator
from tests.helpers import open_db, run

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

V232_SCANS = """
CREATE TABLE scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_range TEXT NOT NULL,
    status TEXT NOT NULL,
    start_time TEXT NOT NULL,
    end_time TEXT,
    cve_mode TEXT,
    online_status TEXT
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


def _make_legacy_db(db_path, scans_ddl, *, with_hosts_probed):
    conn = sqlite3.connect(db_path)
    conn.execute(scans_ddl)
    conn.execute(V240_ACTIVE_CONNECTIONS)
    conn.execute(
        "INSERT INTO scans (target_range, status, start_time) VALUES (?, ?, ?)",
        ("10.0.0.0/24", "completed", "2026-01-01T00:00:00+00:00"),
    )
    conn.execute(
        "INSERT INTO active_connections (scan_id, local_address, remote_address,"
        " remote_classification, timestamp) VALUES (1, '10.0.0.1:1', '10.0.0.2:2', 'LAN', 't')"
    )
    conn.commit()
    conn.close()


async def _initialize(db_path):
    db = DatabaseManager(str(db_path))
    await db.connect()
    await db.initialize_tables()
    return db


def test_fresh_database_reaches_latest_version(workdir):
    async def scenario():
        db = await _initialize(workdir / "fresh.db")
        try:
            cursor = await db.connection.execute("SELECT version FROM schema_version")
            version = (await cursor.fetchone())[0]
            cursor = await db.connection.execute(
                "SELECT name FROM sqlite_master WHERE type IN ('table','index')"
            )
            names = {row[0] for row in await cursor.fetchall()}
            cursor = await db.connection.execute("PRAGMA table_info(active_connections)")
            columns = {row[1] for row in await cursor.fetchall()}
            return version, names, columns
        finally:
            await db.close()

    version, names, columns = run(scenario())

    assert version == SCHEMA_VERSION
    assert {"scans", "hosts", "ports", "vulnerabilities", "active_connections",
            "derived_ports", "cve_cache", "online_cves", "schema_version"} <= names
    assert "idx_active_connections_host_id" in names
    assert "host_id" in columns


def test_v240_database_migrates_and_keeps_rows(workdir):
    db_path = workdir / "v240.db"
    _make_legacy_db(db_path, V240_SCANS, with_hosts_probed=True)

    async def scenario():
        db = await _initialize(db_path)
        try:
            scan = await db.get_scan(1)
            cursor = await db.connection.execute(
                "SELECT version FROM schema_version"
            )
            version = (await cursor.fetchone())[0]
            cursor = await db.connection.execute("PRAGMA table_info(active_connections)")
            columns = {row[1] for row in await cursor.fetchall()}
            cursor = await db.connection.execute("SELECT host_id FROM active_connections")
            host_ids = [row[0] for row in await cursor.fetchall()]
            await db.initialize_tables()  # second run must be a no-op
            cursor = await db.connection.execute("SELECT COUNT(*) FROM schema_version")
            versions_rows = (await cursor.fetchone())[0]
            return scan, version, columns, host_ids, versions_rows
        finally:
            await db.close()

    scan, version, columns, host_ids, versions_rows = run(scenario())

    assert scan["target_range"] == "10.0.0.0/24"
    assert version == SCHEMA_VERSION
    assert versions_rows == 1
    assert "host_id" in columns
    assert host_ids == [None], "existing rows keep a NULL host_id"


def test_v232_database_migrates_cleanly(workdir):
    db_path = workdir / "v232.db"
    _make_legacy_db(db_path, V232_SCANS, with_hosts_probed=False)

    async def scenario():
        db = await _initialize(db_path)
        try:
            cursor = await db.connection.execute("PRAGMA table_info(scans)")
            scans_columns = {row[1] for row in await cursor.fetchall()}
            cursor = await db.connection.execute("SELECT version FROM schema_version")
            version = (await cursor.fetchone())[0]
            return scans_columns, version
        finally:
            await db.close()

    scans_columns, version = run(scenario())

    assert "hosts_probed" in scans_columns
    assert version == SCHEMA_VERSION


def test_failing_migration_rolls_back_and_names_itself(workdir, monkeypatch):
    db_path = workdir / "boom.db"
    _make_legacy_db(db_path, V240_SCANS, with_hosts_probed=True)

    async def failing_migration(connection):
        await connection.execute("ALTER TABLE scans ADD COLUMN boom INTEGER")
        raise RuntimeError("deliberate failure")

    fake_migrations = (
        (1, "baseline", database_module._migration_1_baseline),
        (2, "boom_migration", failing_migration),
    )
    monkeypatch.setattr(database_module, "MIGRATIONS", fake_migrations)

    async def scenario():
        db = DatabaseManager(str(db_path))
        await db.connect()
        try:
            with pytest.raises(RuntimeError) as excinfo:
                await db.initialize_tables()
            cursor = await db.connection.execute("PRAGMA table_info(scans)")
            columns = {row[1] for row in await cursor.fetchall()}
            cursor = await db.connection.execute("SELECT version FROM schema_version")
            version = (await cursor.fetchone())[0]
            return str(excinfo.value), columns, version
        finally:
            await db.close()

    message, columns, version = run(scenario())

    assert "boom_migration" in message
    assert "boom" not in columns, "a failed migration must be rolled back"
    assert version == 1, "the version must not advance on failure"


# --------------------------------------------------------------------------
# per-host connection rows
# --------------------------------------------------------------------------
def test_connections_carry_host_id_and_report_lists_the_host(workdir):
    async def scenario():
        db = await open_db(workdir / "conn.db")
        try:
            scan_id = await db.create_scan("10.0.0.0/24", cve_mode="offline")
            host_a = await db.add_host_with_ports(scan_id, "10.0.0.1", True, "a", [])
            host_b = await db.add_host_with_ports(scan_id, "10.0.0.2", True, "b", [])
            await db.add_active_connections(scan_id, [{
                "local_address": "10.0.0.1:5000", "remote_address": "8.8.8.8:443",
                "remote_classification": "WAN", "pid": 1, "process_name": "p",
                "status": "ESTABLISHED",
            }], host_id=host_a)
            await db.add_active_connections(scan_id, [{
                "local_address": "10.0.0.2:5001", "remote_address": "1.1.1.1:443",
                "remote_classification": "WAN", "pid": 2, "process_name": "q",
                "status": "ESTABLISHED",
            }], host_id=host_b)
            # An old-style row with no host attribution.
            await db.add_active_connections(scan_id, [{
                "local_address": "N/A", "remote_address": "N/A",
                "remote_classification": "N/A", "pid": 0, "process_name": "N/A",
                "status": "N/A",
            }])

            cursor = await db.connection.execute(
                "SELECT host_id FROM active_connections ORDER BY id"
            )
            host_ids = [row[0] for row in await cursor.fetchall()]

            generator = HTMLReportGenerator(db, reports_dir=str(workdir / "reports"))
            from pathlib import Path
            html = Path(await generator.generate_report(scan_id)).read_text(encoding="utf-8")
            return host_ids, html
        finally:
            await db.close()

    host_ids, html = run(scenario())

    assert host_ids[0] is not None
    assert host_ids[1] is not None
    assert host_ids[0] != host_ids[1]
    assert host_ids[2] is None
    assert "Host" in html
    assert "10.0.0.1" in html and "10.0.0.2" in html
    assert "N/A" in html