"""Tests for DatabaseManager: schema, batched writes, ordering, cascade deletes,
the CVE cache TTL, and concurrency under the single write lock."""
import asyncio
import json
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from core.database import DatabaseManager, _parse_timestamp
from tests.helpers import fetch_vulnerabilities, open_db, run


@pytest.fixture()
def db_path(workdir):
    return workdir / "test.db"


def test_tables_and_indexes_created(db_path):
    async def scenario():
        db = await open_db(db_path)
        try:
            cursor = await db.connection.execute(
                "SELECT name FROM sqlite_master WHERE type IN ('table','index')"
            )
            names = {row[0] for row in await cursor.fetchall()}
        finally:
            await db.close()
        return names

    names = run(scenario())
    for table in (
        "scans", "hosts", "ports", "vulnerabilities",
        "active_connections", "derived_ports", "cve_cache", "online_cves",
    ):
        assert table in names
    for index in (
        "idx_hosts_scan_ip", "idx_ports_host_id", "idx_vulnerabilities_host_id",
        "idx_active_connections_scan_id", "idx_derived_ports_scan_id",
        "idx_online_cves_host_id",
    ):
        assert index in names


def test_initialize_is_idempotent(db_path):
    async def scenario():
        db = await open_db(db_path)
        await db.initialize_tables()  # second call must not raise
        await db.close()

    run(scenario())


def test_create_and_read_scan(db_path):
    async def scenario():
        db = await open_db(db_path)
        try:
            scan_id = await db.create_scan("10.0.0.0/30")
            scan = await db.get_scan(scan_id)
        finally:
            await db.close()
        return scan

    scan = run(scenario())
    assert scan["target_range"] == "10.0.0.0/30"
    assert scan["status"] == "running"
    assert scan["end_time"] is None


def test_update_scan_status_sets_end_time(db_path):
    async def scenario():
        db = await open_db(db_path)
        try:
            scan_id = await db.create_scan("10.0.0.0/30")
            await db.update_scan_status(scan_id, "completed")
            return await db.get_scan(scan_id)
        finally:
            await db.close()

    scan = run(scenario())
    assert scan["status"] == "completed"
    assert scan["end_time"] is not None


def test_add_host_with_ports_is_one_transaction(db_path):
    async def scenario():
        db = await open_db(db_path)
        try:
            scan_id = await db.create_scan("10.0.0.1")
            ports = [
                {"port_number": 22, "protocol": "tcp", "service_name": "SSH", "banner": "OpenSSH_8.9"},
                {"port_number": 80, "protocol": "tcp", "service_name": "HTTP", "banner": "nginx/1.18.0"},
            ]
            host_id = await db.add_host_with_ports(scan_id, "10.0.0.1", True, "host1", ports)
            stored = await db.get_ports(scan_id)
        finally:
            await db.close()
        return host_id, stored

    host_id, stored = run(scenario())
    assert host_id > 0
    assert len(stored) == 2
    assert {p["port"] for p in stored} == {22, 80}


def test_add_host_with_empty_ports(db_path):
    async def scenario():
        db = await open_db(db_path)
        try:
            scan_id = await db.create_scan("10.0.0.2")
            return await db.add_host_with_ports(scan_id, "10.0.0.2", False, None, [])
        finally:
            await db.close()

    assert run(scenario()) > 0


def test_get_ports_is_ordered_by_port_number(db_path):
    async def scenario():
        db = await open_db(db_path)
        try:
            scan_id = await db.create_scan("10.0.0.3")
            ports = [{"port_number": p, "protocol": "tcp"} for p in (8080, 22, 443)]
            await db.add_host_with_ports(scan_id, "10.0.0.3", True, "h", ports)
            return [p["port"] for p in await db.get_ports(scan_id)]
        finally:
            await db.close()

    assert run(scenario()) == [22, 443, 8080]


def test_vulnerabilities_ordered_by_severity(db_path):
    async def scenario():
        db = await open_db(db_path)
        try:
            scan_id = await db.create_scan("10.0.0.4")
            host_id = await db.add_host_with_ports(scan_id, "10.0.0.4", True, "h", [])
            await db.add_vulnerabilities_batch(host_id, [
                {"title": "low", "severity": "Low"},
                {"title": "critical", "severity": "Critical"},
                {"title": "high", "severity": "HIGH"},
                {"title": "medium", "severity": "medium"},
            ])
            return [v["severity"] for v in await fetch_vulnerabilities(db, scan_id)]
        finally:
            await db.close()

    assert [s.upper() for s in run(scenario())] == ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


def test_add_vulnerabilities_batch_empty_list(db_path):
    async def scenario():
        db = await open_db(db_path)
        try:
            scan_id = await db.create_scan("10.0.0.5")
            host_id = await db.add_host_with_ports(scan_id, "10.0.0.5", True, "h", [])
            return await db.add_vulnerabilities_batch(host_id, [])
        finally:
            await db.close()

    assert run(scenario()) == 0


def test_cascade_delete_removes_children(db_path):
    async def scenario():
        db = await open_db(db_path)
        try:
            scan_id = await db.create_scan("10.0.0.6")
            host_id = await db.add_host_with_ports(
                scan_id, "10.0.0.6", True, "h",
                [{"port_number": 22, "protocol": "tcp"}],
            )
            await db.add_vulnerabilities_batch(host_id, [{"title": "t", "severity": "High"}])
            await db.connection.execute("DELETE FROM hosts WHERE id = ?", (host_id,))
            await db.connection.commit()
            cur = await db.connection.execute("SELECT COUNT(*) FROM ports")
            ports = (await cur.fetchone())[0]
            cur = await db.connection.execute("SELECT COUNT(*) FROM vulnerabilities")
            vulns = (await cur.fetchone())[0]
        finally:
            await db.close()
        return ports, vulns

    assert run(scenario()) == (0, 0)


def test_get_hosts_aggregates_open_ports(db_path):
    async def scenario():
        db = await open_db(db_path)
        try:
            scan_id = await db.create_scan("10.0.0.7")
            await db.add_host_with_ports(
                scan_id, "10.0.0.7", True, "h",
                [{"port_number": 22, "protocol": "tcp"}, {"port_number": 80, "protocol": "tcp"}],
            )
            return await db.get_hosts(scan_id)
        finally:
            await db.close()

    hosts = run(scenario())
    assert len(hosts) == 1
    assert hosts[0]["open_ports_count"] == 2
    assert hosts[0]["is_alive"] is True


def test_derived_ports_round_trip(db_path):
    async def scenario():
        db = await open_db(db_path)
        try:
            scan_id = await db.create_scan("10.0.0.8")
            await db.add_derived_ports(scan_id, [
                {"ip_address": "10.0.0.8", "port": 8080, "service_name": "HTTP-Proxy"},
            ])
            return await db.get_derived_ports(scan_id)
        finally:
            await db.close()

    rows = run(scenario())
    assert len(rows) == 1
    assert rows[0]["port"] == 8080
    assert rows[0]["service_name"] == "HTTP-Proxy"


def test_derived_ports_empty_is_noop(db_path):
    async def scenario():
        db = await open_db(db_path)
        try:
            scan_id = await db.create_scan("10.0.0.9")
            await db.add_derived_ports(scan_id, [])
            return await db.get_derived_ports(scan_id)
        finally:
            await db.close()

    assert run(scenario()) == []


def test_skipped_status_stored_even_without_connections(db_path):
    """A skip must still be recorded so the report can explain the empty table."""
    async def scenario():
        db = await open_db(db_path)
        try:
            scan_id = await db.create_scan("10.0.0.10")
            await db.add_active_connections(scan_id, [], status="skipped")
            cur = await db.connection.execute(
                "SELECT collection_status FROM active_connections WHERE scan_id = ?", (scan_id,)
            )
            return [r[0] for r in await cur.fetchall()]
        finally:
            await db.close()

    assert run(scenario()) == ["skipped"]


def test_online_cve_round_trip(db_path):
    async def scenario():
        db = await open_db(db_path)
        try:
            scan_id = await db.create_scan("10.0.0.11")
            host_id = await db.add_host_with_ports(scan_id, "10.0.0.11", True, "h", [])
            await db.add_online_cves(host_id, [
                {"cve_id": "CVE-2024-0002", "summary": "s", "severity": "MEDIUM", "cvss_score": 5.0},
                {"cve_id": "CVE-2024-0001", "summary": "s", "severity": "CRITICAL", "cvss_score": 9.8},
            ])
            return await db.get_online_cves(scan_id)
        finally:
            await db.close()

    cves = run(scenario())
    assert [c["cve_id"] for c in cves] == ["CVE-2024-0001", "CVE-2024-0002"]
    assert cves[0]["ip_address"] == "10.0.0.11"


def test_cve_cache_hit_and_miss(db_path):
    async def scenario():
        db = await open_db(db_path)
        try:
            assert await db.get_cached_cves("apache/2.4.52") is None
            await db.cache_cves("apache/2.4.52", json.dumps([{"cve_id": "X"}]))
            return await db.get_cached_cves("apache/2.4.52")
        finally:
            await db.close()

    assert json.loads(run(scenario())) == [{"cve_id": "X"}]


def test_stale_cache_entry_is_a_miss(db_path):
    """Entries older than 7 days must be refetched."""
    async def scenario():
        db = await open_db(db_path)
        try:
            old = (datetime.now(timezone.utc) - timedelta(days=8)).isoformat()
            await db.connection.execute(
                "INSERT INTO cve_cache (banner_key, results_json, timestamp) VALUES (?, ?, ?)",
                ("apache/2.4.52", "[]", old),
            )
            await db.connection.commit()
            return await db.get_cached_cves("apache/2.4.52")
        finally:
            await db.close()

    assert run(scenario()) is None


def test_unparseable_cache_timestamp_is_a_miss(db_path):
    async def scenario():
        db = await open_db(db_path)
        try:
            await db.connection.execute(
                "INSERT INTO cve_cache (banner_key, results_json, timestamp) VALUES (?, ?, ?)",
                ("apache/2.4.52", "[]", "not-a-timestamp"),
            )
            await db.connection.commit()
            return await db.get_cached_cves("apache/2.4.52")
        finally:
            await db.close()

    assert run(scenario()) is None


def test_concurrent_writes_do_not_lose_rows(db_path):
    """Regression test for the cross-task rollback bug: one lock, no lost rows."""
    async def scenario():
        db = await open_db(db_path)
        try:
            scan_id = await db.create_scan("10.0.0.12")

            async def write_host(i):
                await db.add_host_with_ports(
                    scan_id, f"10.0.1.{i}", True, f"h{i}",
                    [{"port_number": 1000 + i, "protocol": "tcp"}],
                )

            await asyncio.gather(*(write_host(i) for i in range(1, 26)))
            hosts = await db.get_hosts(scan_id)
            ports = await db.get_ports(scan_id)
        finally:
            await db.close()
        return hosts, ports

    hosts, ports = run(scenario())
    assert len(hosts) == 25
    assert len(ports) == 25


# --------------------------------------------------------------------------
# _parse_timestamp
# --------------------------------------------------------------------------
def test_parse_timestamp_assumes_utc_when_naive():
    parsed = _parse_timestamp("2024-01-01T10:00:00")
    assert parsed.tzinfo == timezone.utc


def test_parse_timestamp_preserves_zone():
    parsed = _parse_timestamp("2024-01-01T10:00:00+02:00")
    assert parsed.utcoffset() == timedelta(hours=2)


@pytest.mark.parametrize("bad", [None, "", "nonsense"])
def test_parse_timestamp_returns_none(bad):
    assert _parse_timestamp(bad) is None


# --------------------------------------------------------------------------
# Phase 2 database methods (task 3.0)
# --------------------------------------------------------------------------
def test_record_hosts_probed_inserts_and_overwrites(db_path):
    async def scenario():
        db = await open_db(db_path)
        try:
            scan_id = await db.create_scan("10.0.0.0/24")
            initial = (await db.get_scan(scan_id))["hosts_probed"]
            await db.record_hosts_probed(scan_id, 254)
            first = (await db.get_scan(scan_id))["hosts_probed"]
            await db.record_hosts_probed(scan_id, 7)
            second = (await db.get_scan(scan_id))["hosts_probed"]
            return initial, first, second
        finally:
            await db.close()

    assert run(scenario()) == (None, 254, 7)


def test_get_scan_returns_hosts_probed_key(db_path):
    async def scenario():
        db = await open_db(db_path)
        try:
            scan_id = await db.create_scan("10.0.0.0/24")
            return await db.get_scan(scan_id)
        finally:
            await db.close()

    scan = run(scenario())

    assert "hosts_probed" in scan
    assert scan["hosts_probed"] is None


def test_get_open_port_numbers_groups_by_host_and_scan(db_path):
    async def scenario():
        db = await open_db(db_path)
        try:
            scan_a = await db.create_scan("10.0.0.0/30")
            host_a1 = await db.add_host_with_ports(scan_a, "10.0.0.1", True, "a1", [
                {"port_number": 80, "protocol": "tcp"},
                {"port_number": 443, "protocol": "tcp"},
                {"port_number": 80, "protocol": "udp"},
            ])
            host_a2 = await db.add_host_with_ports(scan_a, "10.0.0.2", True, "a2", [])
            scan_b = await db.create_scan("10.0.1.0/30")
            host_b1 = await db.add_host_with_ports(scan_b, "10.0.1.1", True, "b1", [
                {"port_number": 22, "protocol": "tcp"},
            ])
            return (
                await db.get_open_port_numbers(scan_a),
                await db.get_open_port_numbers(scan_b),
                host_a1, host_a2, host_b1,
            )
        finally:
            await db.close()

    mapping_a, mapping_b, host_a1, host_a2, host_b1 = run(scenario())

    assert mapping_a == {host_a1: {80, 443}}
    # A host with no ports contributes nothing (absent, or at most an empty set).
    assert mapping_a.get(host_a2, set()) == set()
    # Another scan's ports must not leak in.
    assert mapping_b == {host_b1: {22}}


def test_methods_raise_when_not_connected(db_path):
    """Every public method guards against use before connect()."""
    db = DatabaseManager(str(db_path))
    coroutines = [
        db.create_scan("10.0.0.0/24"),
        db.update_scan_status(1, "completed"),
        db.get_scan(1),
        db.record_hosts_probed(1, 1),
        db.get_open_port_numbers(1),
        db.get_hosts(1),
        db.get_ports(1),
        db.get_online_cves(1),
        db.cache_cves("k", "[]"),
        db.get_cached_cves("k"),
        db.add_active_connections(1, []),
        db.add_vulnerabilities_batch(1, []),
        db.add_derived_ports(1, []),
        db.get_derived_ports(1),
        db.add_online_cves(1, []),
        db.add_host_with_ports(1, "10.0.0.1", True, "h", []),
    ]

    for coroutine in coroutines:
        with pytest.raises(RuntimeError):
            run(coroutine)


def test_connect_failure_is_reported(workdir):
    """Opening a directory as a database file fails loudly, not silently."""
    async def scenario():
        db = DatabaseManager(str(workdir))  # a directory, not a sqlite file
        await db.connect()
        await db.close()

    with pytest.raises(sqlite3.OperationalError):
        run(scenario())