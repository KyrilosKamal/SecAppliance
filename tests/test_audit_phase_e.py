"""Audit-2 Phase E regression tests: SEC-01/02/03 + DB-01.

No live network: redirect tests use a loopback aiohttp server with an
injected resolver, SSH is a mocked paramiko client, and credential
collection is a fake collector. DNS answers are scripted per call so a
changed answer between validation and connection is observable.
"""
import logging
import os
import sqlite3

import pytest
from aiohttp import web

import core.database as database_module
import core.network_scanner as ns
import core.remote_collector as rc
import core.web_scanner as ws
from core.database import DatabaseManager
from core.report_generator import HTMLReportGenerator
from tests.helpers import open_db, run
from tests.test_cli import _error_lines, _invoke, _make_platform_dir_unwritable
from tests.test_multi_and_backup import _make_legacy_db
from utils.scope import parse_excludes

CONN = {
    "local_address": "10.0.0.1:22",
    "remote_address": "10.0.0.9:50000",
    "remote_classification": "LAN",
    "pid": 1,
    "process_name": "sshd",
    "status": "ESTABLISHED",
}
SSH_CREDS = {"username": "u", "password": "p", "auth_type": "ssh"}


# ---------------------------------------------------------------------------
# SEC-01: redirect destinations are resolved, exclusion-checked and pinned
# ---------------------------------------------------------------------------
async def _serve(app):
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    return runner, site._server.sockets[0].getsockname()[1]


def _redirect_app(location, hits):
    async def handler(request):
        hits.append((request.path, request.headers.get("Host")))
        if request.path == "/landing":
            return web.Response(
                text="ok", headers={"Server": "LandingServer/1.0"})
        raise web.HTTPFound(
            location(request) if callable(location) else location)

    app = web.Application()
    app.router.add_get("/{tail:.*}", handler)
    return app


class _ScriptedResolver:
    """hostname -> list of answers; each call pops the next answer."""

    def __init__(self, answers):
        self.answers = {host: list(seq) for host, seq in answers.items()}
        self.calls = []

    async def __call__(self, hostname):
        self.calls.append(hostname)
        seq = self.answers[hostname]
        # The last answer repeats, so an unexpected extra resolution is
        # visible in ``calls`` rather than crashing the scenario.
        return list(seq.pop(0) if len(seq) > 1 else seq[0])


async def _check(location, resolver, **scanner_kwargs):
    hits = []
    runner, port = await _serve(_redirect_app(location, hits))
    scanner = ws.WebScanner(None, offline=True, resolver=resolver,
                            **scanner_kwargs)
    try:
        async with scanner:
            findings, server = await scanner.check_headers(
                "app.example.test", port, False)
    finally:
        await runner.cleanup()
    return scanner, findings, server, hits, port


@pytest.mark.parametrize("excluded", [
    "192.168.99.9",      # private
    "127.0.0.2",         # loopback (not the serving address)
    "169.254.9.9",       # link-local
    "::1",               # IPv6 loopback
])
def test_sec01_authorized_hostname_resolving_excluded_is_rejected(excluded):
    resolver = _ScriptedResolver({
        "app.example.test": [["127.0.0.1"]],
        "other.example.test": [[excluded]],
    })

    async def scenario():
        return await _check(
            lambda req: f"http://other.example.test:{req.url.port}/landing",
            resolver,
            exclude=parse_excludes([excluded]),
            authorized_targets=["app.example.test", "other.example.test"],
        )

    scanner, _findings, server, hits, _port = run(scenario())
    assert [path for path, _host in hits] == ["/"], \
        "the excluded redirect destination must never be contacted"
    assert server != "LandingServer/1.0"
    assert any("excluded" in note for note in scanner.limitations)
    assert "other.example.test" in resolver.calls


def test_sec01_mixed_allowed_and_excluded_answer_is_rejected():
    resolver = _ScriptedResolver({
        "app.example.test": [["127.0.0.1"]],
        "other.example.test": [["127.0.0.1", "10.9.9.9"]],
    })

    async def scenario():
        return await _check(
            lambda req: f"http://other.example.test:{req.url.port}/landing",
            resolver,
            exclude=parse_excludes(["10.9.9.0/24"]),
            authorized_targets=["app.example.test", "other.example.test"],
        )

    scanner, _f, server, hits, _port = run(scenario())
    assert [path for path, _host in hits] == ["/"]
    assert server != "LandingServer/1.0"
    assert any("excluded" in note for note in scanner.limitations)


def test_sec01_same_host_answer_changing_to_excluded_is_rejected():
    # First answer (initial fetch) is the loopback server; the answer at
    # redirect time has moved into an excluded network.
    resolver = _ScriptedResolver({
        "app.example.test": [["127.0.0.1"], ["10.9.9.9"]],
    })

    async def scenario():
        return await _check(
            "/landing", resolver,
            exclude=parse_excludes(["10.9.9.0/24"]),
            authorized_targets=["app.example.test"],
        )

    scanner, _f, server, hits, _port = run(scenario())
    assert [path for path, _host in hits] == ["/"]
    assert server != "LandingServer/1.0"
    assert any("excluded" in note for note in scanner.limitations)
    assert resolver.calls.count("app.example.test") == 2, \
        "same-host redirects must be re-resolved, not bypassed"


def test_sec01_connection_uses_pinned_validated_ip_and_host_header():
    # Validation sees 127.0.0.1; any later DNS answer would be a
    # different address with no server. The fetch must connect to the
    # validated address without resolving again, keeping the original
    # hostname for the Host header (and, via aiohttp, TLS SNI).
    resolver = _ScriptedResolver({
        "app.example.test": [["127.0.0.1"]],
        "other.example.test": [["127.0.0.1"], ["127.0.0.2"]],
    })

    async def scenario():
        return await _check(
            lambda req: f"http://other.example.test:{req.url.port}/landing",
            resolver,
            authorized_targets=["app.example.test", "other.example.test"],
        )

    _scanner, _f, server, hits, port = run(scenario())
    assert server == "LandingServer/1.0"
    assert hits[-1] == ("/landing", f"other.example.test:{port}")
    assert resolver.calls.count("other.example.test") == 1, \
        "connection must use the pinned validated address, not re-resolve"


def test_sec01_initial_hostname_resolving_excluded_never_connects():
    resolver = _ScriptedResolver({"app.example.test": [["10.9.9.9"]]})

    async def scenario():
        return await _check(
            "/landing", resolver,
            exclude=parse_excludes(["10.9.9.0/24"]),
            authorized_targets=["app.example.test"],
        )

    scanner, findings, server, hits, _port = run(scenario())
    assert hits == []
    assert findings == [] and server is None
    assert any("excluded" in note for note in scanner.limitations)


def test_sec01_pinned_resolver_fails_closed_for_unknown_hosts():
    async def scenario():
        pinned = ws.PinnedResolver({"app.example.test": ["127.0.0.1", "::1"]})
        entries = await pinned.resolve("app.example.test", 8080)
        with pytest.raises(OSError):
            await pinned.resolve("unvalidated.example.test", 80)
        await pinned.close()
        return entries

    entries = run(scenario())
    assert [entry["host"] for entry in entries] == ["127.0.0.1", "::1"]
    assert all(entry["hostname"] == "app.example.test" for entry in entries)
    assert all(entry["port"] == 8080 for entry in entries)


# ---------------------------------------------------------------------------
# SEC-02: credential collection is fail-closed on the auth port
# ---------------------------------------------------------------------------
class _FakeCollector:
    instances = []
    calls = []

    def __init__(self, *args, **kwargs):
        _FakeCollector.instances.append(self)

    def collect_connections(self, *args, **kwargs):
        _FakeCollector.calls.append((args, kwargs))
        return [CONN]


@pytest.fixture()
def fake_collector(monkeypatch):
    _FakeCollector.instances = []
    _FakeCollector.calls = []
    monkeypatch.setattr(rc, "RemoteCollector", _FakeCollector)
    return _FakeCollector


async def _seed(db, hosts):
    scan_id = await db.create_scan("10.0.0.0/30", cve_mode="offline")
    ids = {}
    for ip, ports in hosts:
        ids[ip] = await db.add_host_with_ports(
            scan_id, ip, True, ip,
            [{"port_number": port, "protocol": "tcp"} for port in ports])
    return scan_id, ids


def _collect_statuses(workdir, name, hosts, scanned_ports, creds=SSH_CREDS):
    async def scenario():
        db = await open_db(workdir / name)
        try:
            scan_id, ids = await _seed(db, hosts)
            scanner = ns.NetworkScanner(db, offline=True)
            scanner.scanned_ports = set(scanned_ports)
            for ip in ids:
                await scanner.collect_and_store_active_connections(
                    scan_id, ip, creds, host_id=ids[ip])
            cursor = await db.connection.execute(
                "SELECT host_id, collection_status FROM active_connections "
                "WHERE scan_id = ? ORDER BY host_id", (scan_id,))
            return dict(await cursor.fetchall()), ids
        finally:
            await db.close()

    return run(scenario())


@pytest.mark.parametrize("host_count", [1, 2])
def test_sec02_scanned_open_auth_port_proceeds(fake_collector, workdir,
                                              host_count):
    hosts = [(f"10.0.0.{i}", [22]) for i in range(1, host_count + 1)]
    statuses, ids = _collect_statuses(
        workdir, f"open{host_count}.db", hosts, scanned_ports={22})
    assert len(fake_collector.instances) == host_count
    assert all(statuses[ids[ip]] == "success" for ip, _p in hosts)


@pytest.mark.parametrize("host_count", [1, 2])
def test_sec02_scanned_closed_auth_port_skips_no_service(
        fake_collector, workdir, host_count):
    hosts = [(f"10.0.0.{i}", []) for i in range(1, host_count + 1)]
    statuses, ids = _collect_statuses(
        workdir, f"closed{host_count}.db", hosts, scanned_ports={22})
    assert fake_collector.instances == []
    assert all(statuses[ids[ip]] == "no_service" for ip, _p in hosts)


@pytest.mark.parametrize("host_count", [1, 2])
def test_sec02_unscanned_auth_port_skips_not_scanned(
        fake_collector, workdir, host_count):
    hosts = [(f"10.0.0.{i}", []) for i in range(1, host_count + 1)]
    statuses, ids = _collect_statuses(
        workdir, f"unscanned{host_count}.db", hosts, scanned_ports={80})
    assert fake_collector.instances == [], \
        "credentials must not be sent when the auth port was not scanned"
    assert all(statuses[ids[ip]] == "not_scanned" for ip, _p in hosts)


def test_sec02_single_host_scan_targets_is_fail_closed(
        fake_collector, workdir, monkeypatch):
    async def scenario():
        db = await open_db(workdir / "single.db")
        try:
            scan_id = await db.create_scan("127.0.0.1", cve_mode="offline")
            scanner = ns.NetworkScanner(db, offline=True, discovery=False)

            async def no_port(ip, port):
                return None

            async def hostname(ip):
                return ip

            monkeypatch.setattr(scanner, "scan_port", no_port)
            monkeypatch.setattr(scanner, "resolve_hostname", hostname)
            await scanner.scan_targets(
                ["127.0.0.1"], scan_id, ports=[80], credentials=SSH_CREDS)
            cursor = await db.connection.execute(
                "SELECT collection_status FROM active_connections")
            return [row[0] for row in await cursor.fetchall()]
        finally:
            await db.close()

    assert run(scenario()) == ["not_scanned"]
    assert fake_collector.instances == []


def test_sec02_report_renders_not_scanned(workdir):
    async def scenario():
        db = await open_db(workdir / "report.db")
        try:
            scan_id, ids = await _seed(db, [("10.0.0.1", [])])
            await db.add_active_connections(
                scan_id, [], "not_scanned", host_id=ids["10.0.0.1"])
            generator = HTMLReportGenerator(
                db, reports_dir=str(workdir / "reports"))
            data = await generator._prepare_template_data(scan_id)
            from pathlib import Path
            html = Path(await generator.generate_report(scan_id)).read_text(
                encoding="utf-8")
            return data, html
        finally:
            await db.close()

    data, html = run(scenario())
    assert data["connection_status"] == "not_scanned"
    assert "was not scanned" in html
    assert "no credentials were sent" in html


def _hostname_scanner(workdir, name, creds_all_hosts, scanned_hosts):
    async def resolver(hostname):
        return ["10.0.0.1", "10.0.0.2"]

    async def scenario():
        db = await open_db(workdir / name)
        try:
            scan_id = await db.create_scan("app.example.test",
                                           cve_mode="offline")
            scanner = ns.NetworkScanner(
                db, offline=True, discovery=False, resolver=resolver,
                creds_all_hosts=creds_all_hosts)

            async def fake_scan_host(ip, scan_id_, ports=None, **kwargs):
                scanned_hosts.append(ip)
                return await db.add_host_with_ports(
                    scan_id_, ip, True, ip,
                    [{"port_number": 22, "protocol": "tcp"}])

            scanner.scan_host = fake_scan_host
            await scanner.scan_targets(
                ["app.example.test"], scan_id, ports=[22],
                credentials=SSH_CREDS)
        finally:
            await db.close()

    return scenario


def test_sec02_hostname_multi_ip_requires_creds_all_hosts(
        fake_collector, workdir):
    scanned = []
    with pytest.raises(ValueError, match="creds-all-hosts"):
        run(_hostname_scanner(workdir, "multi.db", False, scanned)())
    assert scanned == [], "enforcement happens before any host is scanned"
    assert fake_collector.instances == []


def test_sec02_hostname_multi_ip_with_flag_is_allowed(
        fake_collector, workdir):
    scanned = []
    run(_hostname_scanner(workdir, "multi-ok.db", True, scanned)())
    assert scanned == ["10.0.0.1", "10.0.0.2"]
    assert len(fake_collector.instances) == 2


def test_sec02_cli_hostname_multi_ip_requires_flag(monkeypatch, workdir):
    import main as main_module

    _make_platform_dir_unwritable(monkeypatch, workdir)
    async def _resolve(hostname, timeout=None):
        return ["10.0.0.1", "10.0.0.2"]

    monkeypatch.setattr(
        main_module, "resolve_hostname_addresses_async", _resolve)
    monkeypatch.setattr(
        "typer.prompt",
        lambda *a, **k: (_ for _ in ()).throw(
            AssertionError("prompt must not run")))

    result, captured = _invoke(
        ["-t", "app.example.test", "--i-have-authorization", "-u", "admin"],
        monkeypatch)

    assert result.exit_code == 1
    errors = _error_lines(captured)
    assert len(errors) == 1, errors
    assert "--creds-all-hosts" in errors[0]


def test_sec02_cli_hostname_multi_ip_with_flag_pins_final_set(
        monkeypatch, workdir):
    import main as main_module

    _make_platform_dir_unwritable(monkeypatch, workdir)
    async def _resolve(hostname, timeout=None):
        return ["10.0.0.1", "10.0.0.2"]

    monkeypatch.setattr(
        main_module, "resolve_hostname_addresses_async", _resolve)
    monkeypatch.setenv("SECAPPLIANCE_PASSWORD", "secret")
    captured = {}

    class _FakeScanner:
        def __init__(self, *args, **kwargs):
            captured.update(kwargs)
            raise RuntimeError("stop here")

    monkeypatch.setattr(main_module, "NetworkScanner", _FakeScanner)
    _invoke(
        ["-t", "app.example.test", "--i-have-authorization", "-u", "admin",
         "--creds-all-hosts"],
        monkeypatch)

    assert captured.get("resolved_targets") == {
        "app.example.test": ["10.0.0.1", "10.0.0.2"]}
    assert captured.get("creds_all_hosts") is True


# ---------------------------------------------------------------------------
# SEC-03: SSH key passphrase is separate from the login password
# ---------------------------------------------------------------------------
PASSPHRASE = "key-passphrase-xyz"
PASSWORD = "login-password-xyz"


class _FakeStream:
    def __init__(self, text=""):
        self._text = text

    def read(self):
        return self._text.encode()


class _FakeSSH:
    error = None
    instances = []

    def __init__(self):
        self.closed = 0
        self.connect_kwargs = None
        _FakeSSH.instances.append(self)

    def set_missing_host_key_policy(self, policy):
        self.policy = policy

    def load_system_host_keys(self):
        pass

    def load_host_keys(self, path):
        pass

    def connect(self, target, **kwargs):
        self.connect_kwargs = {"target": target, **kwargs}
        if _FakeSSH.error is not None:
            raise _FakeSSH.error

    def exec_command(self, command, timeout=None):
        return None, _FakeStream(""), None

    def close(self):
        self.closed += 1


@pytest.fixture()
def fake_ssh(monkeypatch):
    _FakeSSH.instances = []
    _FakeSSH.error = None
    monkeypatch.setattr(rc.paramiko, "SSHClient", _FakeSSH)
    return _FakeSSH


def test_sec03_encrypted_key_uses_passphrase_not_password(fake_ssh):
    result = rc.RemoteCollector().collect_connections(
        "10.0.0.5", "admin", PASSWORD, auth_type="ssh",
        key_file="/keys/id_ed25519", passphrase=PASSPHRASE)
    kwargs = fake_ssh.instances[0].connect_kwargs
    assert result.status in ("success", "success_empty")
    assert kwargs["key_filename"] == "/keys/id_ed25519"
    assert kwargs["passphrase"] == PASSPHRASE
    assert "password" not in kwargs, \
        "key mode must not offer password authentication as a fallback"


def test_sec03_key_only_passes_no_password(fake_ssh):
    rc.RemoteCollector().collect_connections(
        "10.0.0.5", "admin", None, auth_type="ssh",
        key_file="/keys/id_ed25519")
    kwargs = fake_ssh.instances[0].connect_kwargs
    assert "password" not in kwargs
    assert kwargs.get("passphrase") is None


def test_sec03_password_mode_passes_no_passphrase(fake_ssh):
    rc.RemoteCollector().collect_connections(
        "10.0.0.5", "admin", PASSWORD, auth_type="ssh")
    kwargs = fake_ssh.instances[0].connect_kwargs
    assert kwargs["password"] == PASSWORD
    assert "passphrase" not in kwargs
    assert not kwargs.get("key_filename")


def test_sec03_wrong_passphrase_is_auth_failure_and_scrubbed(
        fake_ssh, caplog):
    fake_ssh.error = rc.paramiko.AuthenticationException(
        f"bad passphrase {PASSPHRASE} for password {PASSWORD}")
    with caplog.at_level(logging.DEBUG, logger="secappliance"):
        result = rc.RemoteCollector().collect_connections(
            "10.0.0.5", "admin", PASSWORD, auth_type="ssh",
            key_file="/keys/id_ed25519", passphrase=PASSPHRASE)
    assert result.status == "auth_failure"
    assert PASSPHRASE not in caplog.text
    assert PASSWORD not in caplog.text
    assert PASSPHRASE not in result.detail
    assert PASSWORD not in result.detail


def test_sec03_cli_key_mode_stores_passphrase_separately(
        monkeypatch, workdir):
    import main as main_module

    monkeypatch.setenv("SECAPPLIANCE_DATA_DIR", str(workdir / "data"))
    key = workdir / "id_ed25519"
    key.write_text("not-a-real-key")
    monkeypatch.setenv("SECAPPLIANCE_PASSWORD", PASSPHRASE)
    captured = {}

    class _FakeScanner:
        def __init__(self, *args, **kwargs):
            raise RuntimeError("stop here")

        async def scan_targets(self, targets, scan_id, ports, credentials):
            captured["credentials"] = credentials
            raise RuntimeError("stop here")

    # Capture the credentials dict at the scanner boundary: run_scan
    # constructs NetworkScanner, then scan_targets receives credentials.
    class _CapturingScanner(_FakeScanner):
        def __init__(self, *args, **kwargs):
            pass

    monkeypatch.setattr(main_module, "NetworkScanner", _CapturingScanner)
    _invoke(
        ["-t", "127.0.0.1", "-u", "admin", "-a", "ssh",
         "--ssh-key", str(key), "-p", "22", "-w", "22"],
        monkeypatch)
    credentials = captured.get("credentials") or {}
    assert credentials.get("passphrase") == PASSPHRASE
    assert credentials.get("password") is None
    assert credentials.get("key_file") == str(key)


# ---------------------------------------------------------------------------
# DB-01: a failed pre-migration backup aborts the migration
# ---------------------------------------------------------------------------
def _schema_version(db_path):
    conn = sqlite3.connect(db_path)
    try:
        tables = {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        if "schema_version" not in tables:
            return None, tables
        row = conn.execute("SELECT version FROM schema_version").fetchone()
        return (row[0] if row else None), tables
    finally:
        conn.close()


def test_db01_backup_failure_aborts_migration(workdir, monkeypatch):
    db_path = workdir / "legacy.db"
    _make_legacy_db(db_path)

    def boom(self, version):
        raise OSError("disk full")

    monkeypatch.setattr(DatabaseManager, "_backup_database", boom)

    async def scenario():
        db = DatabaseManager(str(db_path))
        await db.connect()
        try:
            with pytest.raises(RuntimeError, match="backup"):
                await db.initialize_tables()
        finally:
            await db.close()

    run(scenario())
    version, tables = _schema_version(db_path)
    assert version is None, "schema version must be untouched"
    assert "hosts" not in tables, "no migration DDL may be applied"
    conn = sqlite3.connect(db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 2
    finally:
        conn.close()


@pytest.mark.skipif(os.name == "nt",
                    reason="chmod does not make directories unwritable on Windows; "
                           "backup-failure abort is covered by the mocked test")
@pytest.mark.skipif(
    hasattr(os, "geteuid") and os.geteuid() == 0,
    reason="root ignores directory write permissions")
def test_db01_readonly_backup_path_aborts_migration(workdir, monkeypatch):
    db_path = workdir / "legacy.db"
    _make_legacy_db(db_path)
    readonly = workdir / "readonly"
    readonly.mkdir()
    readonly.chmod(0o555)
    monkeypatch.setattr(
        DatabaseManager, "_backup_path",
        lambda self, version: readonly / f"{self.db_path.name}.bak-v{version}")

    async def scenario():
        db = DatabaseManager(str(db_path))
        await db.connect()
        try:
            with pytest.raises(RuntimeError, match="backup"):
                await db.initialize_tables()
        finally:
            await db.close()

    try:
        run(scenario())
    finally:
        readonly.chmod(0o755)
    version, _tables = _schema_version(db_path)
    assert version is None
    assert list(readonly.iterdir()) == []


def test_db01_corrupt_existing_backup_aborts_and_is_preserved(workdir):
    db_path = workdir / "legacy.db"
    _make_legacy_db(db_path)
    backup = workdir / "legacy.db.bak-v0"
    backup.write_bytes(b"not a sqlite database")

    async def scenario():
        db = DatabaseManager(str(db_path))
        await db.connect()
        try:
            with pytest.raises(RuntimeError, match="backup"):
                await db.initialize_tables()
        finally:
            await db.close()

    run(scenario())
    assert backup.read_bytes() == b"not a sqlite database"
    version, _tables = _schema_version(db_path)
    assert version is None


def test_db01_retry_never_overwrites_a_valid_backup(workdir):
    db_path = workdir / "legacy.db"
    _make_legacy_db(db_path)
    backup = workdir / "legacy.db.bak-v0"
    conn = sqlite3.connect(backup)
    conn.execute("CREATE TABLE marker (note TEXT)")
    conn.execute("INSERT INTO marker VALUES ('original backup')")
    conn.commit()
    conn.close()
    before = backup.read_bytes()

    async def scenario():
        db = DatabaseManager(str(db_path))
        await db.connect()
        await db.initialize_tables()
        await db.close()

    run(scenario())
    assert backup.read_bytes() == before
    version, _tables = _schema_version(db_path)
    assert version == database_module.SCHEMA_VERSION


def test_db01_fresh_database_init_unaffected(workdir):
    async def scenario():
        db = await open_db(workdir / "fresh.db")
        await db.close()

    run(scenario())
    assert list(workdir.glob("*.bak-v*")) == []
    version, _tables = _schema_version(workdir / "fresh.db")
    assert version == database_module.SCHEMA_VERSION


def test_db01_created_backup_is_verified_sqlite(workdir):
    db_path = workdir / "legacy.db"
    _make_legacy_db(db_path)

    async def scenario():
        db = DatabaseManager(str(db_path))
        await db.connect()
        await db.initialize_tables()
        await db.close()

    run(scenario())
    backups = list(workdir.glob("legacy.db.bak-v*"))
    assert len(backups) == 1
    assert backups[0].stat().st_size > 0
    assert backups[0].read_bytes()[:16] == b"SQLite format 3\x00"
    conn = sqlite3.connect(backups[0])
    try:
        assert conn.execute("PRAGMA quick_check").fetchone()[0] == "ok"
        assert conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 2
    finally:
        conn.close()
    assert os.access(backups[0], os.R_OK)
