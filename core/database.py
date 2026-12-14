import asyncio
import json
import os
import sqlite3
from urllib.parse import quote
import aiosqlite
from pathlib import Path
from typing import Optional, List, Dict, Any
from datetime import datetime, timedelta, timezone

from utils.fs_permissions import ensure_private_file
from utils.logger import logger

def _parse_timestamp(value: str) -> Optional[datetime]:
    """Parse a stored ISO timestamp; assume UTC when the value carries no zone."""
    try:
        parsed = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


#: Latest schema version. Bump together with a new MIGRATIONS entry.
SCHEMA_VERSION = 8


def _parse_scope_json(value):
    """Decode a stored scope, tolerating NULL and corrupt data."""
    if not value:
        return None
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError) as exc:
        logger.warning(f"Ignoring unparseable scope_json: {exc}")
        return None
    return parsed if isinstance(parsed, dict) else None


#: Limits for the scan notes (limitations) stored with a scan.
MAX_NOTES = 20
MAX_NOTE_CHARS = 300


def _parse_notes_json(value) -> list:
    """Decode stored scan notes, tolerating NULL and corrupt data."""
    if not value:
        return []
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError) as exc:
        logger.warning(f"Ignoring unparseable notes_json: {exc}")
        return []
    if not isinstance(parsed, list):
        return []
    return [str(item) for item in parsed]


def _parse_coverage_json(value):
    """Decode stored coverage counters; None for old/corrupt scans."""
    if not value:
        return None
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError) as exc:
        logger.warning(f"Ignoring unparseable coverage_json: {exc}")
        return None
    from core.coverage import clean_coverage
    return clean_coverage(parsed)


#: Enrichment sources and their recorded outcomes (ENRICH-01).
ENRICHMENT_SOURCES = ("circl", "kev", "epss")
ENRICHMENT_STATUSES = ("ok", "unavailable", "disabled")


def _parse_enrichment_json(value):
    """Decode a stored per-source enrichment status; None when absent/bad."""
    if not value:
        return None
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError) as exc:
        logger.warning(f"Ignoring unparseable enrichment_status_json: {exc}")
        return None
    if not isinstance(parsed, dict):
        return None
    cleaned = {
        source: parsed[source]
        for source in ENRICHMENT_SOURCES
        if parsed.get(source) in ENRICHMENT_STATUSES
    }
    return cleaned or None


def _clean_notes(notes) -> list:
    """Strip, clip, de-duplicate, sort and cap a list of limitation strings."""
    cleaned = set()
    for note in notes or []:
        text = str(note).strip()
        if not text:
            continue
        if len(text) > MAX_NOTE_CHARS:
            text = text[:MAX_NOTE_CHARS - 3] + "..."
        cleaned.add(text)
    ordered = sorted(cleaned)
    if len(ordered) > MAX_NOTES:
        extra = len(ordered) - MAX_NOTES
        ordered = ordered[:MAX_NOTES] + [f"and {extra} more limitations"]
    return ordered


#: Rows fetched per page by bulk getters (PERF-02): retrieval is
#: paginated even where the public API still returns a list.
_PAGE_SIZE = 500


async def _fetch_pages(cursor) -> list:
    """Collect a cursor's rows page by page instead of one fetchall."""
    rows = []
    while True:
        page = await cursor.fetchmany(_PAGE_SIZE)
        if not page:
            return rows
        rows.extend(page)


async def _table_exists(connection, name: str) -> bool:
    """Return True when a table of that name exists."""
    cursor = await connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)
    )
    return await cursor.fetchone() is not None


async def _ensure_column(connection, table: str, column: str, decl: str) -> None:
    """Add a column when it is missing (SQLite has no ADD COLUMN IF NOT EXISTS)."""
    cursor = await connection.execute(f"PRAGMA table_info({table})")
    existing = {row[1] for row in await cursor.fetchall()}
    if column not in existing:
        await connection.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")


async def _migration_1_baseline(connection) -> None:
    """Bring an adopted database up to the v2.4.0 baseline scans columns."""
    for column, decl in (
        ("cve_mode", "TEXT"),
        ("online_status", "TEXT"),
        ("hosts_probed", "INTEGER"),
    ):
        await _ensure_column(connection, "scans", column, decl)


async def _migration_2_connection_host_id(connection) -> None:
    """Attribute each connection row to the host it was collected from."""
    await _ensure_column(connection, "active_connections", "host_id", "INTEGER")
    await connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_active_connections_host_id "
        "ON active_connections(host_id)"
    )


async def _migration_3_operator_scope(connection) -> None:
    """Record who ran a scan, and with what scope."""
    await _ensure_column(connection, "scans", "operator", "TEXT")
    await _ensure_column(connection, "scans", "scope_json", "TEXT")


async def _migration_4_scan_notes(connection) -> None:
    """Store the checks a scan could not run, so the report can say so."""
    await _ensure_column(connection, "scans", "notes_json", "TEXT")


async def _migration_6_scan_coverage(connection) -> None:
    """Store per-scan coverage counters (REL-01) with the scan."""
    await _ensure_column(connection, "scans", "coverage_json", "TEXT")


async def _migration_5_online_cve_enrichment(connection) -> None:
    """Store match provenance and KEV/EPSS enrichment on online CVEs."""
    for column, decl in (
        ("match_type", "TEXT"),
        ("confidence", "TEXT"),
        ("kev", "INTEGER"),
        ("kev_date_added", "TEXT"),
        ("epss_score", "REAL"),
        ("epss_percentile", "REAL"),
    ):
        await _ensure_column(connection, "online_cves", column, decl)


async def _migration_7_enrichment_status(connection) -> None:
    """Store per-source online enrichment status (ENRICH-01) with the scan."""
    await _ensure_column(
        connection, "scans", "enrichment_status_json", "TEXT")


async def _migration_8_finding_target_identity(connection) -> None:
    """Store the actual endpoint a finding belongs to (FIND-01).

    A redirect's final endpoint differs from the scanned host row, so
    findings carry their own target host/IP/URLs. Additive and
    nullable: legacy rows keep NULL and reports fall back to the
    host row's identity, exactly as before.
    """
    for column in ("target_host", "target_ip", "target_url",
                   "original_url", "final_url"):
        await _ensure_column(connection, "vulnerabilities", column, "TEXT")


#: Ordered migrations: (version, name, coroutine taking a connection).
MIGRATIONS = (
    (1, "baseline", _migration_1_baseline),
    (2, "active_connections_host_id", _migration_2_connection_host_id),
    (3, "operator_scope", _migration_3_operator_scope),
    (4, "scan_notes", _migration_4_scan_notes),
    (5, "online_cve_enrichment", _migration_5_online_cve_enrichment),
    (6, "scan_coverage", _migration_6_scan_coverage),
    (7, "enrichment_status", _migration_7_enrichment_status),
    (8, "finding_target_identity", _migration_8_finding_target_identity),
)


class DatabaseManager:
    """Async-compatible SQLite manager for SecAppliance."""

    def __init__(self, db_path: str = "data/secappliance.db"):
        """
        Initialize the database manager.

        Args:
            db_path: Path to the SQLite database file.
        """
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.connection: Optional[aiosqlite.Connection] = None
        # Single connection => single transaction. Every write path must hold
        # this lock across execute+commit so one task's rollback cannot discard
        # another task's uncommitted rows.
        self._write_lock: asyncio.Lock = asyncio.Lock()

    async def connect(self) -> None:
        """Establish a connection to the database."""
        try:
            if os.name != "nt" and not self.db_path.exists():
                # Row 30: owner-only from creation, no umask window.
                os.close(os.open(self.db_path,
                                 os.O_CREAT | os.O_WRONLY, 0o600))
            self.connection = await aiosqlite.connect(self.db_path)
            # Row 14: WAL so report readers don't block writers (and
            # vice versa) across concurrent processes. Migration
            # backups use sqlite's backup API, which is WAL-safe.
            await self.connection.execute("PRAGMA journal_mode=WAL")
            # Enable foreign key constraints
            await self.connection.execute("PRAGMA foreign_keys = ON")
            await self.connection.commit()
            # DATA-01: the database holds scan results; keep it
            # owner-only on POSIX (best-effort, warns on failure).
            ensure_private_file(self.db_path)
            for suffix in ("-wal", "-shm"):
                sidecar = Path(str(self.db_path) + suffix)
                if sidecar.exists():
                    ensure_private_file(sidecar)
            logger.info(f"Connected to database at {self.db_path}")
        except Exception as e:
            logger.error(f"Failed to connect to database: {e}")
            raise

    async def close(self) -> None:
        """Close the database connection."""
        if self.connection:
            await self.connection.close()
            logger.info("Database connection closed.")

    async def initialize_tables(self) -> None:
        """Create tables if they do not exist."""
        if not self.connection:
            raise RuntimeError("Database not connected. Call connect() first.")

        async with self._write_lock:
            try:
                # A pre-existing scans table means this database predates schema
                # versioning: it is adopted and migrated rather than treated as
                # fresh. Either way the migrator starts from version 0.
                scans_existed = await _table_exists(self.connection, "scans")

                # DB-01: an existing database with pending migrations is
                # backed up (and the backup verified) BEFORE any DDL runs.
                # A backup failure aborts initialization with the original
                # database and its schema version untouched — migrating
                # without a verified copy is never acceptable.
                if scans_existed:
                    current = await self._stored_schema_version()
                    if any(version > current
                           for version, _name, _fn in MIGRATIONS):
                        try:
                            await asyncio.to_thread(
                                self._backup_database, current)
                        except Exception as e:
                            raise RuntimeError(
                                "Pre-migration backup failed; migration "
                                f"aborted and the database was left "
                                f"unchanged: {e}"
                            ) from e

                # Create scans table
                await self.connection.execute("""
                    CREATE TABLE IF NOT EXISTS scans (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        target_range TEXT NOT NULL,
                        status TEXT NOT NULL,
                        start_time TEXT NOT NULL,
                        end_time TEXT,
                        operator TEXT,
                        scope_json TEXT,
                        notes_json TEXT,
                        coverage_json TEXT,
                        enrichment_status_json TEXT
                    )
                """)

                # Create hosts table
                await self.connection.execute("""
                    CREATE TABLE IF NOT EXISTS hosts (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        scan_id INTEGER NOT NULL,
                        ip_address TEXT NOT NULL,
                        is_alive BOOLEAN NOT NULL,
                        hostname TEXT,
                        FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE CASCADE
                    )
                """)

                # Create ports table with enhanced columns for service information
                await self.connection.execute("""
                    CREATE TABLE IF NOT EXISTS ports (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        host_id INTEGER NOT NULL,
                        port_number INTEGER NOT NULL,
                        protocol TEXT NOT NULL,
                        service_name TEXT,
                        banner TEXT,
                        service_info TEXT,  -- JSON string with additional service info
                        FOREIGN KEY (host_id) REFERENCES hosts (id) ON DELETE CASCADE
                    )
                """)

                # Create vulnerabilities table
                await self.connection.execute("""
                    CREATE TABLE IF NOT EXISTS vulnerabilities (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        host_id INTEGER NOT NULL,
                        title TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        description TEXT,
                        remediation TEXT,
                        port INTEGER,
                        protocol TEXT,
                        target_host TEXT,
                        target_ip TEXT,
                        target_url TEXT,
                        original_url TEXT,
                        final_url TEXT,
                        FOREIGN KEY (host_id) REFERENCES hosts (id) ON DELETE CASCADE
                    )
                """)

                # Create active_connections table for storing current network connections
                await self.connection.execute("""
                    CREATE TABLE IF NOT EXISTS active_connections (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        scan_id INTEGER NOT NULL,
                        local_address TEXT NOT NULL,
                        remote_address TEXT NOT NULL,
                        remote_classification TEXT NOT NULL,  -- LAN, WAN, etc.
                        pid INTEGER,
                        process_name TEXT,
                        status TEXT,
                        collection_status TEXT DEFAULT 'success',
                        timestamp TEXT NOT NULL,
                        host_id INTEGER,  -- which host this socket belongs to (nullable)
                        FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE CASCADE
                    )
                """)

                # Derived port data (from open-port scan results), kept separate from
                # observed active connections so provenance is explicit in the schema.
                await self.connection.execute("""
                    CREATE TABLE IF NOT EXISTS derived_ports (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        scan_id INTEGER NOT NULL,
                        ip_address TEXT NOT NULL,
                        port INTEGER NOT NULL,
                        service_name TEXT,
                        timestamp TEXT NOT NULL,
                        FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE CASCADE
                    )
                """)

                # CVE enrichment cache: one row per unique banner key, refetched
                # lazily once the row is older than 7 days. Shared by scans
                # because a banner identifies a product/version, not a host.
                await self.connection.execute("""
                    CREATE TABLE IF NOT EXISTS cve_cache (
                        banner_key TEXT PRIMARY KEY,
                        results_json TEXT NOT NULL,
                        timestamp TEXT NOT NULL
                    )
                """)

                # Online CVE findings resolved against the CIRCL API. Separate
                # from `vulnerabilities` (offline signatures) so the two layers
                # stay distinguishable in reports.
                await self.connection.execute("""
                    CREATE TABLE IF NOT EXISTS online_cves (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        host_id INTEGER NOT NULL,
                        cve_id TEXT NOT NULL,
                        summary TEXT,
                        severity TEXT,
                        cvss_score REAL,
                        match_type TEXT,
                        confidence TEXT,
                        kev INTEGER,
                        kev_date_added TEXT,
                        epss_score REAL,
                        epss_percentile REAL,
                        timestamp TEXT NOT NULL,
                        FOREIGN KEY (host_id) REFERENCES hosts (id) ON DELETE CASCADE
                    )
                """)
                await self.connection.execute(
                    "CREATE INDEX IF NOT EXISTS idx_online_cves_host_id ON online_cves(host_id)"
                )

                # Indexes for the lookup columns every report/host/port query filters
                # on. hosts gets a composite because web_scanner looks a host up by
                # (scan_id, ip_address); the leading scan_id column still serves the
                # scan_id-only queries, so no separate single-column index is needed.
                await self.connection.execute("""
                    CREATE INDEX IF NOT EXISTS idx_hosts_scan_ip ON hosts(scan_id, ip_address)
                """)
                await self.connection.execute("""
                    CREATE INDEX IF NOT EXISTS idx_ports_host_id ON ports(host_id)
                """)
                await self.connection.execute("""
                    CREATE INDEX IF NOT EXISTS idx_vulnerabilities_host_id ON vulnerabilities(host_id)
                """)
                await self.connection.execute("""
                    CREATE INDEX IF NOT EXISTS idx_active_connections_scan_id ON active_connections(scan_id)
                """)
                await self.connection.execute("""
                    CREATE INDEX IF NOT EXISTS idx_derived_ports_scan_id ON derived_ports(scan_id)
                """)
                # idx_active_connections_host_id is created by migration 2: on an
                # adopted database the host_id column does not exist yet here.

                # Schema versioning. Fresh and adopted databases both start at 0;
                # the migrator then applies everything pending, which is a no-op
                # for columns the CREATE TABLE statements above already made.
                await self.connection.execute("""
                    CREATE TABLE IF NOT EXISTS schema_version (
                        version INTEGER NOT NULL
                    )
                """)
                await self.connection.commit()
                if not scans_existed:
                    logger.info("Fresh database: applying all schema migrations")

                current = await self._current_schema_version()
                current = await self._apply_migrations(current)

                await self.connection.commit()
                for suffix in ("-wal", "-shm"):
                    sidecar = Path(str(self.db_path) + suffix)
                    if sidecar.exists():
                        ensure_private_file(sidecar)
                logger.info(
                    f"Database tables initialized successfully (schema v{current})."
                )
            except Exception as e:
                logger.error(f"Failed to initialize tables: {e}")
                await self.connection.rollback()
                raise

    def _backup_path(self, version: int) -> Path:
        """Path of the pre-migration copy for a given schema version."""
        return self.db_path.with_name(f"{self.db_path.name}.bak-v{version}")

    @staticmethod
    def _verify_backup(path: Path) -> None:
        """Raise unless ``path`` is a non-empty, intact SQLite database.

        DB-01: existence alone proves nothing — a truncated or corrupt
        copy must abort the migration exactly like a failed copy.
        """
        if not path.is_file() or path.stat().st_size == 0:
            raise OSError(f"backup {path} is missing or empty")
        with path.open("rb") as handle:
            header = handle.read(16)
        if header != b"SQLite format 3\x00":
            raise OSError(f"backup {path} is not a SQLite database")
        connection = sqlite3.connect(
            f"file:{quote(str(path))}?mode=ro", uri=True)
        try:
            row = connection.execute("PRAGMA quick_check").fetchone()
        finally:
            connection.close()
        if not row or row[0] != "ok":
            raise OSError(
                f"backup {path} failed its integrity check: "
                f"{row[0] if row else 'no result'}")

    def _backup_database(self, version: int) -> None:
        """Copy the database with sqlite's backup API before migrating it.

        Blocking; call via asyncio.to_thread. An existing backup is never
        overwritten, so a failed upgrade can be repeated safely — but it
        is verified first, and an unverifiable existing backup raises
        (DB-01) instead of being silently trusted or replaced. A new
        backup is written to a temporary sibling, verified, and only
        then moved into place, so a failed copy never leaves a partial
        file that a retry would mistake for a valid backup.
        """
        target = self._backup_path(version)
        if target.exists():
            self._verify_backup(target)
            ensure_private_file(target)
            logger.debug(f"Pre-migration backup already exists: {target}")
            return

        temporary = target.with_name(f"{target.name}.tmp-{os.getpid()}")
        try:
            source = sqlite3.connect(str(self.db_path))
            try:
                destination = sqlite3.connect(str(temporary))
                try:
                    source.backup(destination)
                    # Row 14 interplay: source may be WAL; the backup
                    # must be a standalone file, not WAL + sidecars
                    # that a glob/retry could mistake for backups.
                    destination.execute("PRAGMA journal_mode=DELETE")
                    destination.commit()
                finally:
                    destination.close()
            finally:
                source.close()
            self._verify_backup(temporary)
            ensure_private_file(temporary)
            if target.exists():
                # Another process won the race; keep theirs (verified),
                # never overwrite.
                self._verify_backup(target)
                temporary.unlink()
            else:
                temporary.replace(target)
        except BaseException:
            try:
                temporary.unlink()
            except OSError:
                pass
            raise
        finally:
            for suffix in ("-wal", "-shm"):
                try:
                    Path(str(temporary) + suffix).unlink()
                except OSError:
                    pass
        logger.info(f"Database backed up before migration: {target}")

    async def _stored_schema_version(self) -> int:
        """Stored schema version without creating anything (0 if absent).

        Used before the pre-migration backup, when the database must
        still be byte-for-byte the operator's original (DB-01).
        """
        if not await _table_exists(self.connection, "schema_version"):
            return 0
        cursor = await self.connection.execute(
            "SELECT version FROM schema_version")
        row = await cursor.fetchone()
        return int(row[0]) if row is not None else 0

    async def _current_schema_version(self) -> int:
        """Return the stored schema version, creating the row at 0 if absent."""
        cursor = await self.connection.execute("SELECT version FROM schema_version")
        row = await cursor.fetchone()
        if row is None:
            await self.connection.execute(
                "INSERT INTO schema_version (version) VALUES (0)"
            )
            await self.connection.commit()
            return 0
        return int(row[0])

    async def _apply_migrations(self, current: int) -> int:
        """Apply every pending migration, one transaction at a time.

        A failing migration rolls back its own partial changes, leaves the
        version untouched and raises an error naming the migration.

        Args:
            current: The version already applied.

        Returns:
            The version after the run (unchanged when nothing was pending).
        """
        for version, name, migrate in MIGRATIONS:
            if version <= current:
                continue
            try:
                await self.connection.execute("BEGIN")
                await migrate(self.connection)
                await self.connection.execute(
                    "UPDATE schema_version SET version = ?", (version,)
                )
                await self.connection.commit()
            except Exception as e:
                await self.connection.rollback()
                raise RuntimeError(
                    f"Schema migration '{name}' failed: {e}"
                ) from e
            current = version
            logger.info(f"Applied schema migration {version} ({name})")
        return current

    async def create_scan(self, target_range: str, cve_mode: str = "offline",
                          operator: Optional[str] = None,
                          scope: Optional[Dict[str, Any]] = None) -> int:
        """
        Create a new scan record.

        Args:
            target_range: The target IP range (e.g., '192.168.1.0/24').
            cve_mode: Requested CVE source, 'offline' (default since v3.0.0) or 'online' (explicit --online).

        Returns:
            The ID of the newly created scan.
        """
        if not self.connection:
            raise RuntimeError("Database not connected. Call connect() first.")

        async with self._write_lock:
            try:
                start_time = datetime.now(timezone.utc).isoformat()
                cursor = await self.connection.execute(
                    """
                    INSERT INTO scans (target_range, status, start_time, cve_mode,
                                       operator, scope_json)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (target_range, "running", start_time, cve_mode, operator,
                     json.dumps(scope, sort_keys=True) if scope is not None else None)
                )
                await self.connection.commit()
                scan_id = cursor.lastrowid
                logger.info(
                    f"Created scan record with ID {scan_id} for target range "
                    f"{target_range} (CVE mode: {cve_mode})"
                )
                return scan_id
            except Exception as e:
                logger.error(f"Failed to create scan: {e}")
                await self.connection.rollback()
                raise

    async def record_online_lookup(self, scan_id: int, calls: int, errors: int,
                                   disabled: bool = False) -> str:
        """Record how the online CVE layer behaved during a scan.

        Online lookups are opt-in (--online, v3.0.0); the offline signatures
        are the default and guaranteed fallback. This records which of the two actually produced the
        report's data so the report can say so.

        Args:
            scan_id: The scan being updated.
            calls: Number of outbound CIRCL requests attempted.
            errors: Number of those that failed.
            disabled: True when --offline was used and no call was attempted.

        Returns:
            The resulting status: 'disabled', 'unavailable' or 'ok'.
        """
        if not self.connection:
            raise RuntimeError("Database not connected. Call connect() first.")

        async with self._write_lock:
            try:
                cursor = await self.connection.execute(
                    "SELECT online_status FROM scans WHERE id = ?", (scan_id,)
                )
                row = await cursor.fetchone()
                current = row[0] if row else None

                if disabled:
                    status = "disabled"
                elif calls == 0:
                    # Nothing to look up. Keep a previous failure verdict rather
                    # than letting a later scanner silently upgrade it.
                    status = "unavailable" if current == "unavailable" else (current or "ok")
                elif errors >= calls:
                    status = "unavailable"
                else:
                    status = "ok"

                await self.connection.execute(
                    "UPDATE scans SET online_status = ? WHERE id = ?", (status, scan_id)
                )
                await self.connection.commit()
                logger.info(
                    f"Scan {scan_id} online CVE status: {status} "
                    f"({calls - errors}/{calls} requests succeeded)"
                )
                return status
            except Exception as e:
                logger.error(f"Failed to record online lookup status for scan {scan_id}: {e}")
                await self.connection.rollback()
                raise

    async def record_enrichment_status(
            self, scan_id: int, status: Dict[str, str]) -> Dict[str, str]:
        """Merge per-source enrichment outcomes into the scan record.

        ENRICH-01: circl/kev/epss each end ``ok``, ``unavailable`` or
        ``disabled``. Merging keeps the worst outcome per source, so
        the network and web layers can both report without one
        layer's success hiding the other's failure. Returns the
        merged record.
        """
        if not self.connection:
            raise RuntimeError("Database not connected. Call connect() first.")
        from core.enrichment import merge_source_status
        async with self._write_lock:
            try:
                cursor = await self.connection.execute(
                    "SELECT enrichment_status_json FROM scans WHERE id = ?",
                    (scan_id,))
                row = await cursor.fetchone()
                merged = _parse_enrichment_json(row[0]) if row else None
                merged = merge_source_status(dict(merged or {}), status or {})
                await self.connection.execute(
                    "UPDATE scans SET enrichment_status_json = ? WHERE id = ?",
                    (json.dumps(merged, sort_keys=True) if merged else None,
                     scan_id))
                await self.connection.commit()
                return merged
            except Exception as e:
                logger.error(
                    f"Failed to record enrichment status for scan "
                    f"{scan_id}: {e}")
                await self.connection.rollback()
                raise

    async def update_scan_scope(self, scan_id: int,
                                updates: Dict[str, Any]) -> None:
        """Merge ``updates`` into the stored scope record (SCOPE-01).

        Used after hostname pinning so ``resolved_addresses`` is
        recorded from the scanner's pinned answer even when the CLI
        did not pre-resolve. A missing/corrupt scope starts fresh
        from the updates alone.
        """
        if not self.connection:
            raise RuntimeError("Database not connected. Call connect() first.")
        async with self._write_lock:
            try:
                cursor = await self.connection.execute(
                    "SELECT scope_json FROM scans WHERE id = ?", (scan_id,))
                row = await cursor.fetchone()
                scope = _parse_scope_json(row[0]) if row else None
                merged = dict(scope or {})
                merged.update(updates or {})
                await self.connection.execute(
                    "UPDATE scans SET scope_json = ? WHERE id = ?",
                    (json.dumps(merged, sort_keys=True), scan_id))
                await self.connection.commit()
            except Exception as e:
                logger.error(f"Failed to update scope for scan {scan_id}: {e}")
                await self.connection.rollback()
                raise

    async def record_scan_notes(self, scan_id: int, notes: List[str]) -> None:
        """Store the limitations of a scan (checks that could not run).

        Strings are stripped, clipped to 300 characters, de-duplicated and
        sorted; more than 20 collapse into one "and N more limitations" entry.
        An empty list stores NULL.

        Args:
            scan_id: The scan being updated.
            notes: Human-readable limitation strings.
        """
        if not self.connection:
            raise RuntimeError("Database not connected. Call connect() first.")

        cleaned = _clean_notes(notes)
        payload = json.dumps(cleaned) if cleaned else None
        async with self._write_lock:
            try:
                await self.connection.execute(
                    "UPDATE scans SET notes_json = ? WHERE id = ?", (payload, scan_id)
                )
                await self.connection.commit()
            except Exception as e:
                logger.error(f"Failed to record notes for scan {scan_id}: {e}")
                await self.connection.rollback()
                raise

    async def record_hosts_probed(self, scan_id: int, count: int) -> None:
        """Record how many addresses a scan probed.

        Args:
            scan_id: The scan being updated.
            count: Number of addresses considered (probed, or handled when
                discovery is off).
        """
        if not self.connection:
            raise RuntimeError("Database not connected. Call connect() first.")

        async with self._write_lock:
            try:
                await self.connection.execute(
                    "UPDATE scans SET hosts_probed = ? WHERE id = ?", (count, scan_id)
                )
                await self.connection.commit()
                logger.info(f"Scan {scan_id} probed {count} host(s)")
            except Exception as e:
                logger.error(f"Failed to record hosts probed for scan {scan_id}: {e}")
                await self.connection.rollback()
                raise

    async def record_scan_coverage(self, scan_id: int, coverage) -> None:
        """Store coverage counters (attempted/succeeded/failed/skipped).

        The record is validated/clipped by core.coverage; an invalid
        record stores NULL, which reports read as "completeness
        unknown" rather than as full coverage.
        """
        if not self.connection:
            raise RuntimeError("Database not connected. Call connect() first.")
        from core.coverage import clean_coverage
        cleaned = clean_coverage(coverage)
        payload = json.dumps(cleaned, sort_keys=True) if cleaned else None
        async with self._write_lock:
            try:
                await self.connection.execute(
                    "UPDATE scans SET coverage_json = ? WHERE id = ?",
                    (payload, scan_id)
                )
                await self.connection.commit()
            except Exception as e:
                logger.error(f"Failed to record coverage for scan {scan_id}: {e}")
                await self.connection.rollback()
                raise

    async def update_scan_status(self, scan_id: int, status: str, end_time: Optional[str] = None) -> None:
        """
        Update the status and end time of a scan.

        Args:
            scan_id: The ID of the scan to update.
            status: The new status (e.g., 'completed', 'failed').
            end_time: Optional end time (ISO format). If not provided, current UTC time is used.
        """
        if not self.connection:
            raise RuntimeError("Database not connected. Call connect() first.")

        async with self._write_lock:
            try:
                if end_time is None:
                    end_time = datetime.now(timezone.utc).isoformat()
                await self.connection.execute(
                    """
                    UPDATE scans
                    SET status = ?, end_time = ?
                    WHERE id = ?
                    """,
                    (status, end_time, scan_id)
                )
                await self.connection.commit()
                logger.info(f"Updated scan {scan_id} status to {status} with end time {end_time}")
            except Exception as e:
                logger.error(f"Failed to update scan {scan_id}: {e}")
                await self.connection.rollback()
                raise

    async def get_scan(self, scan_id: int) -> Optional[Dict[str, Any]]:
        """
        Retrieve a scan by its ID.

        Args:
            scan_id: The ID of the scan to retrieve.

        Returns:
            A dictionary representing the scan, or None if not found.
        """
        if not self.connection:
            raise RuntimeError("Database not connected. Call connect() first.")

        try:
            cursor = await self.connection.execute(
                """
                SELECT id, target_range, status, start_time, end_time, cve_mode, online_status,
                       hosts_probed, operator, scope_json, notes_json, coverage_json,
                       enrichment_status_json
                FROM scans
                WHERE id = ?
                """,
                (scan_id,)
            )
            row = await cursor.fetchone()
            if row:
                return {
                    "id": row[0],
                    "target_range": row[1],
                    "status": row[2],
                    "start_time": row[3],
                    "end_time": row[4],
                    "cve_mode": row[5] or "offline",
                    "online_status": row[6],
                    "hosts_probed": row[7],
                    "operator": row[8],
                    "scope": _parse_scope_json(row[9]),
                    "notes": _parse_notes_json(row[10]),
                    "coverage": _parse_coverage_json(row[11]),
                    "enrichment_status": _parse_enrichment_json(row[12]),
                }
            return None
        except Exception as e:
            logger.error(f"Failed to retrieve scan {scan_id}: {e}")
            raise

    async def add_host_with_ports(self, scan_id: int, ip_address: str, is_alive: bool,
                                  hostname: Optional[str],
                                  ports: List[Dict[str, Any]]) -> int:
        """
        Add a host and all of its open ports in a single transaction.

        Used by the network scanner so a host with many open ports costs one
        commit instead of one per port.

        Args:
            scan_id: The ID of the scan.
            ip_address: The IP address of the host.
            is_alive: Whether the host is alive.
            hostname: The hostname of the host.
            ports: Dictionaries with port_number, protocol, service_name,
                banner and service_info keys.

        Returns:
            The ID of the newly added host.
        """
        if not self.connection:
            raise RuntimeError("Database not connected. Call connect() first.")

        async with self._write_lock:
            try:
                cursor = await self.connection.execute(
                    """
                    INSERT INTO hosts (scan_id, ip_address, is_alive, hostname)
                    VALUES (?, ?, ?, ?)
                    """,
                    (scan_id, ip_address, is_alive, hostname)
                )
                host_id = cursor.lastrowid
                if ports:
                    await self.connection.executemany(
                        """
                        INSERT INTO ports (host_id, port_number, protocol, service_name, banner, service_info)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        [
                            (
                                host_id,
                                row.get("port_number"),
                                row.get("protocol"),
                                row.get("service_name"),
                                row.get("banner"),
                                row.get("service_info"),
                            )
                            for row in ports
                        ]
                    )
                await self.connection.commit()
                logger.debug(f"Added host {ip_address} (ID {host_id}) with {len(ports)} ports")
                return host_id
            except Exception as e:
                logger.error(f"Failed to add host {ip_address} with its ports: {e}")
                await self.connection.rollback()
                raise

    async def add_vulnerabilities_batch(self, host_id: int,
                                        vulnerabilities: List[Dict[str, Any]]) -> int:
        """
        Add several vulnerabilities for one host in a single transaction.

        Args:
            host_id: The ID of the host the findings belong to.
            vulnerabilities: Dictionaries with title, severity, description,
                remediation, port and protocol keys, plus optional
                target_host/target_ip/target_url/original_url/final_url
                endpoint identity (FIND-01; absent = host identity).

        Returns:
            The number of rows inserted (0 for an empty list).
        """
        if not self.connection:
            raise RuntimeError("Database not connected. Call connect() first.")

        async with self._write_lock:
            try:
                if not vulnerabilities:
                    return 0
                await self.connection.executemany(
                    """
                    INSERT INTO vulnerabilities (host_id, title, severity, description, remediation, port, protocol, target_host, target_ip, target_url, original_url, final_url)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            host_id,
                            row.get("title"),
                            row.get("severity"),
                            row.get("description"),
                            row.get("remediation"),
                            row.get("port"),
                            row.get("protocol"),
                            row.get("target_host"),
                            row.get("target_ip"),
                            row.get("target_url"),
                            row.get("original_url"),
                            row.get("final_url"),
                        )
                        for row in vulnerabilities
                    ]
                )
                await self.connection.commit()
                logger.debug(f"Added {len(vulnerabilities)} vulnerabilities for host {host_id}")
                return len(vulnerabilities)
            except Exception as e:
                logger.error(f"Failed to add vulnerabilities for host {host_id}: {e}")
                await self.connection.rollback()
                raise

    async def add_active_connections(self, scan_id: int, connections: List[Dict[str, Any]],
                                     status: str = "success", host_id: Optional[int] = None) -> None:
        """
        Add active connections to the database.

        Args:
            scan_id: The ID of the scan.
            connections: List of connection dictionaries.
            status: The collection status (success/failed/skipped).
            host_id: The host these sockets belong to, when known (NULL otherwise,
                which is also what older rows carry).
        """
        if not self.connection:
            raise RuntimeError("Database not connected. Call connect() first.")

        async with self._write_lock:
            try:
                timestamp = datetime.now(timezone.utc).isoformat()
                for conn in connections:
                    await self.connection.execute(
                        """
                        INSERT INTO active_connections
                        (scan_id, local_address, remote_address, remote_classification, pid, process_name, status, timestamp, collection_status, host_id)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            scan_id,
                            conn.get("local_address"),
                            conn.get("remote_address"),
                            conn.get("remote_classification"),
                            conn.get("pid"),
                            conn.get("process_name"),
                            conn.get("status"),
                            timestamp,
                            status,
                            host_id
                        )
                    )

                # If no connections but status is not success (failed/skipped), store a record
                if not connections and status != "success":
                     await self.connection.execute(
                        """
                        INSERT INTO active_connections
                        (scan_id, local_address, remote_address, remote_classification, pid, process_name, status, timestamp, collection_status, host_id)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (scan_id, "N/A", "N/A", "N/A", 0, "N/A", "N/A", timestamp, status, host_id)
                    )

                await self.connection.commit()
                logger.debug(f"Added {len(connections)} active connections for scan {scan_id} with status {status}")
            except Exception as e:
                logger.error(f"Failed to add active connections for scan {scan_id}: {e}")
                await self.connection.rollback()
                raise

    async def add_derived_ports(self, scan_id: int, rows: List[Dict[str, Any]]) -> None:
        """
        Add derived port rows (from open-port scan results) for a scan.

        These are not observed network connections; they are stored separately
        from active_connections so reports can label their provenance.

        Args:
            scan_id: The ID of the scan.
            rows: Dictionaries with ip_address, port and service_name keys.
        """
        if not self.connection:
            raise RuntimeError("Database not connected. Call connect() first.")

        if not rows:
            return

        async with self._write_lock:
            try:
                timestamp = datetime.now(timezone.utc).isoformat()
                await self.connection.executemany(
                    """
                    INSERT INTO derived_ports (scan_id, ip_address, port, service_name, timestamp)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    [
                        (scan_id, row.get("ip_address"), row.get("port"),
                         row.get("service_name"), timestamp)
                        for row in rows
                    ]
                )
                await self.connection.commit()
                logger.debug(f"Added {len(rows)} derived ports for scan {scan_id}")
            except Exception as e:
                logger.error(f"Failed to add derived ports for scan {scan_id}: {e}")
                await self.connection.rollback()
                raise

    async def get_derived_ports(self, scan_id: int) -> List[Dict[str, Any]]:
        """
        Retrieve derived port rows for a specific scan.

        Args:
            scan_id: The ID of the scan.

        Returns:
            A list of dictionaries ordered by ip_address, then port.
        """
        if not self.connection:
            raise RuntimeError("Database not connected. Call connect() first.")

        try:
            cursor = await self.connection.execute(
                """
                SELECT ip_address, port, service_name, timestamp
                FROM derived_ports
                WHERE scan_id = ?
                ORDER BY ip_address, port, id
                """,
                (scan_id,)
            )
            rows = await _fetch_pages(cursor)
            return [
                {
                    "ip_address": row[0],
                    "port": row[1],
                    "service_name": row[2],
                    "timestamp": row[3]
                }
                for row in rows
            ]
        except Exception as e:
            logger.error(f"Failed to retrieve derived ports for scan {scan_id}: {e}")
            raise

    async def get_cached_cves(self, banner_key: str) -> Optional[str]:
        """
        Return the cached CVE JSON for a banner key, or None if missing or stale.

        Args:
            banner_key: Normalised product/version key (see core.online_cve).

        Returns:
            The cached JSON string, or None when absent or older than 7 days.
        """
        if not self.connection:
            raise RuntimeError("Database not connected. Call connect() first.")

        try:
            cursor = await self.connection.execute(
                "SELECT results_json, timestamp FROM cve_cache WHERE banner_key = ?",
                (banner_key,)
            )
            row = await cursor.fetchone()
        except Exception as e:
            logger.error(f"Failed to read CVE cache for '{banner_key}': {e}")
            raise

        if not row:
            return None

        cached_at = _parse_timestamp(row[1])
        if cached_at is None:
            # Unreadable timestamp: treat the entry as stale rather than trusting it.
            logger.debug(f"Unparseable CVE cache timestamp for '{banner_key}': {row[1]!r}")
            return None
        if datetime.now(timezone.utc) - cached_at > timedelta(days=7):
            return None
        return row[0]

    async def cache_cves(self, banner_key: str, results_json: str) -> None:
        """
        Store or replace the CVE JSON for a banner key, stamped with the current time.

        Args:
            banner_key: Normalised product/version key (see core.online_cve).
            results_json: The JSON string to cache.
        """
        if not self.connection:
            raise RuntimeError("Database not connected. Call connect() first.")

        async with self._write_lock:
            try:
                await self.connection.execute(
                    """
                    INSERT OR REPLACE INTO cve_cache (banner_key, results_json, timestamp)
                    VALUES (?, ?, ?)
                    """,
                    (banner_key, results_json, datetime.now(timezone.utc).isoformat())
                )
                await self.connection.commit()
                logger.debug(f"Cached CVE results for '{banner_key}'")
            except Exception as e:
                logger.error(f"Failed to cache CVE results for '{banner_key}': {e}")
                await self.connection.rollback()
                raise

    async def add_online_cves(self, host_id: int, cves: List[Dict[str, Any]]) -> None:
        """
        Store online CVE findings for one host in a single transaction.

        Args:
            host_id: The ID of the host the findings belong to.
            cves: Dictionaries with cve_id, summary, severity and cvss_score keys.
        """
        if not self.connection:
            raise RuntimeError("Database not connected. Call connect() first.")

        if not cves:
            return

        timestamp = datetime.now(timezone.utc).isoformat()
        async with self._write_lock:
            try:
                await self.connection.executemany(
                    """
                    INSERT INTO online_cves
                    (host_id, cve_id, summary, severity, cvss_score,
                     match_type, confidence, kev, kev_date_added,
                     epss_score, epss_percentile, timestamp)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            host_id,
                            row.get("cve_id"),
                            row.get("summary"),
                            row.get("severity"),
                            row.get("cvss_score"),
                            row.get("match_type"),
                            row.get("confidence"),
                            None if row.get("kev") is None else int(bool(row["kev"])),
                            row.get("kev_date_added"),
                            row.get("epss_score"),
                            row.get("epss_percentile"),
                            timestamp,
                        )
                        for row in cves
                    ]
                )
                await self.connection.commit()
                logger.debug(f"Added {len(cves)} online CVE findings for host {host_id}")
            except Exception as e:
                logger.error(f"Failed to add online CVE findings for host {host_id}: {e}")
                await self.connection.rollback()
                raise

    async def get_online_cves(self, scan_id: int) -> List[Dict[str, Any]]:
        """
        Retrieve online CVE findings for a scan, exploited first.

        Known-exploited (KEV) findings sort before others, then severity,
        then EPSS, then CVSS. ``kev`` is True/False/None (unknown).
        """
        if not self.connection:
            raise RuntimeError("Database not connected. Call connect() first.")

        try:
            cursor = await self.connection.execute(
                """
                SELECT h.ip_address, o.cve_id, o.summary, o.severity, o.cvss_score,
                       o.match_type, o.confidence, o.kev, o.kev_date_added,
                       o.epss_score, o.epss_percentile
                FROM online_cves o
                JOIN hosts h ON o.host_id = h.id
                WHERE h.scan_id = ?
                ORDER BY CASE WHEN o.kev = 1 THEN 0 ELSE 1 END,
                         CASE UPPER(o.severity)
                             WHEN 'CRITICAL' THEN 0
                             WHEN 'HIGH' THEN 1
                             WHEN 'MEDIUM' THEN 2
                             WHEN 'LOW' THEN 3
                             ELSE 4
                         END,
                         h.ip_address,
                         o.epss_score DESC,
                         o.cvss_score DESC,
                         o.id
                """,
                (scan_id,)
            )
            rows = await _fetch_pages(cursor)
            return [
                {
                    "ip_address": row[0],
                    "cve_id": row[1],
                    "summary": row[2] or "",
                    "severity": row[3] or "UNKNOWN",
                    "cvss_score": row[4] if row[4] is not None else 0.0,
                    "match_type": row[5],
                    "confidence": row[6],
                    "kev": None if row[7] is None else bool(row[7]),
                    "kev_date_added": row[8],
                    "epss_score": row[9],
                    "epss_percentile": row[10],
                }
                for row in rows
            ]
        except Exception as e:
            logger.error(f"Failed to retrieve online CVEs for scan {scan_id}: {e}")
            raise

    async def get_open_port_numbers(self, scan_id: int) -> Dict[int, set]:
        """Return {host_id: {port, ...}} for the open ports of a scan.

        Used by the web scanner so it only probes ports that are known to be
        open, or that the port scan never covered.

        Args:
            scan_id: The scan whose ports are wanted.

        Returns:
            One entry per host that has at least one port.
        """
        if not self.connection:
            raise RuntimeError("Database not connected. Call connect() first.")

        try:
            cursor = await self.connection.execute(
                """
                SELECT p.host_id, p.port_number
                FROM ports p
                JOIN hosts h ON p.host_id = h.id
                WHERE h.scan_id = ?
                """,
                (scan_id,)
            )
            rows = await _fetch_pages(cursor)
        except Exception as e:
            logger.error(f"Failed to retrieve open port numbers for scan {scan_id}: {e}")
            raise

        mapping: Dict[int, set] = {}
        for host_id, port_number in rows:
            mapping.setdefault(host_id, set()).add(port_number)
        return mapping

    async def get_hosts(self, scan_id: int) -> List[Dict[str, Any]]:
        """
        Retrieve hosts for a specific scan.

        Args:
            scan_id: The ID of the scan.

        Returns:
            A list of dictionaries representing hosts.
        """
        if not self.connection:
            raise RuntimeError("Database not connected. Call connect() first.")

        try:
            cursor = await self.connection.execute(
                """
                SELECT h.id, h.ip_address, h.hostname, h.is_alive,
                       COUNT(p.id) as open_ports_count,
                       GROUP_CONCAT(p.port_number || '/' || p.protocol, ', ') as open_ports_list
                FROM hosts h
                LEFT JOIN ports p ON h.id = p.host_id
                WHERE h.scan_id = ?
                GROUP BY h.id, h.ip_address, h.hostname, h.is_alive
                ORDER BY h.id
                """,
                (scan_id,)
            )
            rows = await _fetch_pages(cursor)
            return [
                {
                    "id": row[0],
                    "ip_address": row[1],
                    "hostname": row[2],
                    "is_alive": bool(row[3]),
                    "open_ports_count": row[4],
                    "open_ports_list": row[5] if row[5] else ""
                }
                for row in rows
            ]
        except Exception as e:
            logger.error(f"Failed to retrieve hosts for scan {scan_id}: {e}")
            raise

    async def get_ports(self, scan_id: int) -> List[Dict[str, Any]]:
        """
        Retrieve ports for a specific scan.

        Args:
            scan_id: The ID of the scan.

        Returns:
            A list of dictionaries representing ports.
        """
        if not self.connection:
            raise RuntimeError("Database not connected. Call connect() first.")

        try:
            cursor = await self.connection.execute(
                """
                SELECT p.id, p.port_number, p.protocol, p.service_name, p.banner, p.service_info,
                       h.ip_address
                FROM ports p
                JOIN hosts h ON p.host_id = h.id
                WHERE h.scan_id = ?
                ORDER BY p.port_number, p.id
                """,
                (scan_id,)
            )
            rows = await _fetch_pages(cursor)
            return [
                {
                    "id": row[0],
                    "port": row[1],
                    "protocol": row[2],
                    "service_name": row[3],
                    "banner": row[4],
                    "service_info": row[5],
                    "ip_address": row[6]
                }
                for row in rows
            ]
        except Exception as e:
            logger.error(f"Failed to retrieve ports for scan {scan_id}: {e}")
            raise
