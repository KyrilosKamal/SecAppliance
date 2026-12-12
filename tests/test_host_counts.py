"""Tests for honest host counts in the report (fix 2.6)."""
import sqlite3

from core.database import DatabaseManager
from core.report_generator import HTMLReportGenerator
from tests.helpers import open_db, run

# The scans table exactly as v2.3.2 created it (no hosts_probed).
V232_SCANS_SCHEMA = """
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


def test_old_database_gets_the_column_and_keeps_rows(workdir):
    db_path = workdir / "old.db"
    conn = sqlite3.connect(db_path)
    conn.execute(V232_SCANS_SCHEMA)
    conn.execute(
        "INSERT INTO scans (target_range, status, start_time) VALUES (?, ?, ?)",
        ("10.0.0.0/24", "completed", "2026-01-01T00:00:00+00:00"),
    )
    conn.commit()
    conn.close()

    async def scenario():
        db = DatabaseManager(str(db_path))
        await db.connect()
        await db.initialize_tables()
        try:
            cursor = await db.connection.execute("PRAGMA table_info(scans)")
            columns = {row[1] for row in await cursor.fetchall()}
            scan = await db.get_scan(1)
            return columns, scan
        finally:
            await db.close()

    columns, scan = run(scenario())

    assert "hosts_probed" in columns
    assert scan["hosts_probed"] is None, "existing rows must stay NULL"
    assert scan["target_range"] == "10.0.0.0/24"


async def _report(workdir, name, hosts, hosts_probed=None):
    """Render a report for `hosts` = list of (ip, is_alive)."""
    from pathlib import Path as _Path

    db = await open_db(workdir / name)
    try:
        scan_id = await db.create_scan("10.0.0.0/24", cve_mode="offline")
        for ip, alive in hosts:
            await db.add_host_with_ports(scan_id, ip, alive, ip, [])
        if hosts_probed is not None:
            await db.record_hosts_probed(scan_id, hosts_probed)
        gen = HTMLReportGenerator(db, reports_dir=str(workdir / f"{name}-reports"))
        return _Path(await gen.generate_report(scan_id)).read_text(encoding="utf-8")
    finally:
        await db.close()


def test_report_shows_probed_and_alive_counts(workdir):
    hosts = [(f"10.0.0.{i}", True) for i in range(1, 6)]

    html = run(_report(workdir, "p.db", hosts, hosts_probed=254))

    assert "Hosts Alive" in html
    assert "Hosts Probed" in html
    assert '<div class="kpi-value">254</div>' in html
    assert '<div class="kpi-value">5</div>' in html


def test_null_hosts_probed_falls_back_to_stored_hosts(workdir):
    hosts = [(f"10.0.0.{i}", True) for i in range(1, 4)]

    html = run(_report(workdir, "n.db", hosts, hosts_probed=None))

    assert '<div class="kpi-value">3</div>' in html


def test_alive_counts_only_is_alive_hosts(workdir):
    hosts = [
        ("10.0.0.1", True),
        ("10.0.0.2", True),
        ("10.0.0.3", False),
        ("10.0.0.4", False),
    ]

    async def scenario():
        db = await open_db(workdir / "alive.db")
        try:
            scan_id = await db.create_scan("10.0.0.0/24", cve_mode="offline")
            for ip, alive in hosts:
                await db.add_host_with_ports(scan_id, ip, alive, ip, [])
            await db.record_hosts_probed(scan_id, 4)
            gen = HTMLReportGenerator(db, reports_dir=str(workdir / "alive-reports"))
            return await gen._prepare_template_data(scan_id)
        finally:
            await db.close()

    data = run(scenario())

    assert data["total_hosts_alive"] == 2
    assert data["total_hosts_probed"] == 4
    assert data["total_hosts"] == 4