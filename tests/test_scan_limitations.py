"""Tests for stored scan limitations and the report block (fix 4.1d)."""
import logging
import sqlite3
from pathlib import Path

import pytest
import platformdirs

import core.database as database_module
import main as main_module
from core.database import MAX_NOTE_CHARS, MAX_NOTES, SCHEMA_VERSION, DatabaseManager
from core.report_generator import HTMLReportGenerator
from tests.helpers import open_db, run
from tests.test_cli import _invoke

SCANS_V3 = """
CREATE TABLE scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_range TEXT NOT NULL,
    status TEXT NOT NULL,
    start_time TEXT NOT NULL,
    end_time TEXT,
    cve_mode TEXT,
    online_status TEXT,
    hosts_probed INTEGER,
    operator TEXT,
    scope_json TEXT
)
"""

ACTIVE_V3 = """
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

HEADING = "Scan limitations"
INTRO = ("These checks could not run or were not performed. Missing findings "
         "for them are not evidence that the hosts are secure.")
EMPTY_TEXTS = (
    "No hosts responded. Nothing was assessed.",
    "No open ports were found in the scanned port range. This is not evidence "
    "that the hosts are free of vulnerabilities.",
    "No findings were produced by the checks SecAppliance ran. Coverage is "
    "limited to the scanned ports and the built-in checks.",
)


def _v3_db(path):
    conn = sqlite3.connect(path)
    conn.execute(SCANS_V3)
    conn.execute(ACTIVE_V3)
    conn.execute(
        "INSERT INTO scans (target_range, status, start_time, operator) "
        "VALUES ('10.0.0.0/24', 'completed', '2026-12-01T10:00:00', 'alice')"
    )
    conn.execute("CREATE TABLE schema_version (version INTEGER NOT NULL)")
    conn.execute("INSERT INTO schema_version (version) VALUES (3)")
    conn.commit()
    conn.close()


async def _connect(path):
    db = DatabaseManager(str(path))
    await db.connect()
    await db.initialize_tables()
    return db


def _columns(path, table="scans"):
    conn = sqlite3.connect(path)
    try:
        return {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
    finally:
        conn.close()


# 1. migration ---------------------------------------------------------------
def test_v3_database_migrates_to_current_with_backup(workdir):
    path = workdir / "v3.db"
    _v3_db(path)

    async def scenario():
        db = await _connect(path)
        try:
            cursor = await db.connection.execute("SELECT version FROM schema_version")
            version = (await cursor.fetchone())[0]
            return version, await db.get_scan(1)
        finally:
            await db.close()

    version, scan = run(scenario())
    assert version == SCHEMA_VERSION == 8  # migration 8: finding target identity
    assert scan["operator"] == "alice"            # row intact
    assert scan["notes"] == []                    # NULL -> empty list
    assert "notes_json" in _columns(path)
    backup = workdir / "v3.db.bak-v3"
    assert backup.exists()
    assert "notes_json" not in _columns(backup)   # backup predates migration 4
    conn = sqlite3.connect(backup)
    try:
        assert conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 1
    finally:
        conn.close()


def test_fresh_database_has_notes_column_and_no_backup(workdir):
    path = workdir / "fresh.db"
    run(_close_after(_connect(path)))
    assert "notes_json" in _columns(path)
    assert list(workdir.glob("fresh.db.bak-v*")) == []


async def _close_after(coro):
    db = await coro
    await db.close()


def test_failing_migration_4_rolls_back(workdir, monkeypatch):
    path = workdir / "fail.db"
    _v3_db(path)

    async def failing(connection):
        await connection.execute("ALTER TABLE scans ADD COLUMN notes_json TEXT")
        raise RuntimeError("deliberate failure")

    monkeypatch.setattr(database_module, "MIGRATIONS", database_module.MIGRATIONS[:3] + (
        (4, "scan_notes", failing),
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
    assert "scan_notes" in message
    assert "notes_json" not in columns
    assert version == 3


# 2. record_scan_notes -------------------------------------------------------
def test_record_scan_notes_round_trip_and_limits(workdir):
    async def scenario():
        db = await open_db(workdir / "n.db")
        try:
            scan_id = await db.create_scan("10.0.0.1", cve_mode="offline")

            await db.record_scan_notes(scan_id, ["  b note ", "a note", "a note", "", "   "])
            tidy = (await db.get_scan(scan_id))["notes"]

            await db.record_scan_notes(scan_id, [])
            emptied = (await db.get_scan(scan_id))["notes"]
            cursor = await db.connection.execute(
                "SELECT notes_json FROM scans WHERE id = ?", (scan_id,))
            raw_empty = (await cursor.fetchone())[0]

            await db.record_scan_notes(scan_id, [f"note {i:02d}" for i in range(25)])
            many = (await db.get_scan(scan_id))["notes"]

            await db.record_scan_notes(scan_id, ["x" * 500])
            clipped = (await db.get_scan(scan_id))["notes"]
            return tidy, emptied, raw_empty, many, clipped
        finally:
            await db.close()

    tidy, emptied, raw_empty, many, clipped = run(scenario())
    assert tidy == ["a note", "b note"]
    assert emptied == [] and raw_empty is None
    assert len(many) == MAX_NOTES + 1
    assert many[-1] == f"and {25 - MAX_NOTES} more limitations"
    assert len(clipped[0]) == MAX_NOTE_CHARS and clipped[0].endswith("...")


# 3. corrupt notes -----------------------------------------------------------
def test_corrupt_notes_json_yields_empty_list_and_one_warning(workdir, caplog):
    async def scenario():
        db = await open_db(workdir / "c.db")
        try:
            scan_id = await db.create_scan("10.0.0.1", cve_mode="offline")
            await db.connection.execute(
                "UPDATE scans SET notes_json = ? WHERE id = ?", ("{not json", scan_id))
            await db.connection.commit()
            return (await db.get_scan(scan_id))["notes"]
        finally:
            await db.close()

    with caplog.at_level(logging.WARNING, logger="secappliance"):
        notes = run(scenario())
    assert notes == []
    warnings = [r for r in caplog.records if "notes_json" in r.getMessage()]
    assert len(warnings) == 1


# 4-6. report block ----------------------------------------------------------
async def _render(workdir, name, notes, hosts=(), vuln=None, status="completed"):
    db = await open_db(workdir / f"{name}.db")
    try:
        scan_id = await db.create_scan("10.0.0.0/24", cve_mode="offline")
        ids = {}
        for ip, alive, ports in hosts:
            ids[ip] = await db.add_host_with_ports(
                scan_id, ip, alive, ip,
                [{"port_number": p, "protocol": "tcp"} for p in ports],
            )
        if vuln is not None:
            await db.add_vulnerabilities_batch(ids[vuln[0]], [vuln[1]])
        if notes is not None:
            await db.record_scan_notes(scan_id, notes)
        await db.update_scan_status(scan_id, status)
        generator = HTMLReportGenerator(db, reports_dir=str(workdir / f"{name}-r"))
        html = Path(await generator.generate_report(scan_id)).read_text(encoding="utf-8")
        return html, await generator._prepare_template_data(scan_id)
    finally:
        await db.close()


VULN = {
    "title": "Missing Header", "severity": "Medium", "description": "d",
    "remediation": "r", "port": 80, "protocol": "http",
}


def test_block_present_with_heading_intro_and_every_entry(workdir):
    notes = ["TLS handshake failed on 10.0.0.1:443; protocol and cipher checks were skipped.",
             "Cipher group RC4 is not testable on this machine."]
    html, _ = run(_render(workdir, "with", notes, hosts=[("10.0.0.1", True, [80])]))
    assert HEADING in html and INTRO in html
    for note in notes:
        assert note in html


def test_block_present_with_static_web_coverage_note(workdir):
    # WEB-04: the static web-coverage note is always stated, so the
    # limitations block is present even with no other notes.
    html, _ = run(_render(workdir, "without", None, hosts=[("10.0.0.1", True, [80])]))
    assert HEADING in html and INTRO in html
    assert "SQL injection" in html


def test_notes_never_change_totals_breakdown_or_score(workdir):
    hosts = [("10.0.0.1", True, [80])]
    _, plain = run(_render(workdir, "p", None, hosts=hosts, vuln=("10.0.0.1", VULN)))
    _, noted = run(_render(workdir, "q", ["some limitation"], hosts=hosts,
                           vuln=("10.0.0.1", VULN)))
    for key in ("total_vulnerabilities", "vulnerability_breakdown", "risk_score",
                "risk_grade", "report_state"):
        assert plain[key] == noted[key]


# 5. escaping ----------------------------------------------------------------
def test_html_in_a_note_is_escaped(workdir):
    html, _ = run(_render(workdir, "esc", ["<script>alert(1)</script>"],
                          hosts=[("10.0.0.1", True, [80])]))
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


# 6. empty states unchanged with notes ---------------------------------------
@pytest.mark.parametrize("name,hosts,vuln,expected", [
    ("nh", [], None, EMPTY_TEXTS[0]),
    ("np", [("10.0.0.1", True, [])], None, EMPTY_TEXTS[1]),
    ("nf", [("10.0.0.1", True, [8080])], None, EMPTY_TEXTS[2]),
    ("hf", [("10.0.0.1", True, [80])], ("10.0.0.1", VULN), None),
])
def test_report_states_render_the_same_with_notes(workdir, name, hosts, vuln, expected):
    html, data = run(_render(workdir, name, ["a limitation"], hosts=hosts, vuln=vuln))
    for text in EMPTY_TEXTS:
        if text == expected:
            assert text in html
        else:
            assert text not in html
    assert HEADING in html


# 7. CLI path ----------------------------------------------------------------
def _fake_scanners(monkeypatch, notes, fail=False):
    class _Net:
        def __init__(self, *a, **k):
            pass

        async def scan_targets(self, *a, **k):
            return None

    class _Web:
        instances = []

        def __init__(self, *a, **k):
            self.limitations = set(notes)
            _Web.instances.append(self)

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def scan_targets(self, *a, **k):
            if fail:
                raise RuntimeError("web scan exploded")

    monkeypatch.setattr(main_module, "NetworkScanner", _Net)
    monkeypatch.setattr(main_module, "WebScanner", _Web)
    return _Web


def _scan_notes(db_path):
    conn = sqlite3.connect(db_path)
    try:
        return conn.execute("SELECT notes_json FROM scans ORDER BY id DESC").fetchone()[0]
    finally:
        conn.close()


def _cli(monkeypatch, workdir, extra=()):
    env_dir = workdir / "data"
    platform_dir = workdir / "platform"
    platform_dir.mkdir(exist_ok=True)
    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(env_dir))
    monkeypatch.setattr(platformdirs, "user_data_dir", lambda name, **kwargs: str(platform_dir))
    result, _ = _invoke(
        ["-t", "127.0.0.1", "-p", "80", "--offline", "-o", str(workdir / "reports"), *extra],
        monkeypatch,
    )
    return result, env_dir / "secappliance.db"


def test_cli_records_notes_in_db_and_report(monkeypatch, workdir):
    _fake_scanners(monkeypatch, {"Cipher group RC4 is not testable on this machine."})
    result, db_path = _cli(monkeypatch, workdir)
    assert result.exit_code == 0
    assert "Cipher group RC4" in _scan_notes(db_path)
    reports = list((workdir / "reports").glob("*.html"))
    assert reports and "Cipher group RC4 is not testable" in reports[0].read_text(encoding="utf-8")


def test_cli_records_notes_even_when_the_web_scan_fails(monkeypatch, workdir):
    _fake_scanners(monkeypatch, {"TLS 1.2 not confirmed on h:443; cipher checks were skipped."},
                   fail=True)
    result, db_path = _cli(monkeypatch, workdir)
    assert result.exit_code != 0
    assert "TLS 1.2 not confirmed" in _scan_notes(db_path)


def test_cli_default_records_online_not_queried(monkeypatch, workdir):
    """v3.0.0: a default (offline) scan always records that online
    CVE/KEV/EPSS sources were not queried, even with no other limitation."""
    _fake_scanners(monkeypatch, set())
    result, db_path = _cli(monkeypatch, workdir)
    assert result.exit_code == 0
    notes = _scan_notes(db_path)
    assert notes is not None and "--online" in notes


# 8. legacy report -----------------------------------------------------------
def test_legacy_v250_database_report_has_static_block(workdir):
    path = workdir / "legacy.db"
    _v3_db(path)

    async def scenario():
        db = await _connect(path)
        try:
            generator = HTMLReportGenerator(db, reports_dir=str(workdir / "r"))
            return Path(await generator.generate_report(1)).read_text(encoding="utf-8")
        finally:
            await db.close()

    html = run(scenario())
    # WEB-04 static note applies to legacy scans too.
    assert HEADING in html and "SQL injection" in html
    # The old scan has no hosts: the report still renders, with its honest state.
    assert "No hosts responded. Nothing was assessed." in html


# 9. static limitation -------------------------------------------------------
def test_static_limitation_recorded_once_for_three_tls_ports(workdir):
    from core.web_scanner import WebScanner

    class Stub(WebScanner):
        async def scan_protocols(self, host, port, addresses=None):
            return {"baseline_ok": True, "results": {"TLSv1.2": "accepted"}, "details": {}}

        async def scan_ciphers(self, host, port, protocol_result,
                           addresses=None):
            return {"results": {}, "ciphers": {}, "details": {}}

    async def scenario(probe):
        db = await open_db(workdir / ("s1.db" if probe else "s0.db"))
        try:
            scanner = Stub(db)
            if probe:
                for port in (1, 2, 3):
                    await scanner.check_ssl("127.0.0.1", port)
            return scanner.limitations
        finally:
            await db.close()

    probed = run(scenario(True))
    assert [n for n in probed if n.startswith("SSLv3")] == [
        "SSLv3 and TLS 1.3 cipher suites are not tested."]
    assert run(scenario(False)) == set()
