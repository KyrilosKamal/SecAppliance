"""Shared helpers and fakes for the SecAppliance test suite.

Nothing here touches the network: HTTP sessions, WinRM and SSH clients are all
replaced with in-memory fakes so the suite is deterministic and offline.
"""
import asyncio
import socket

from core.database import DatabaseManager


def run(coro):
    """Run a coroutine to completion on a fresh event loop."""
    return asyncio.run(coro)


async def open_db(path):
    """Create, connect and initialise a DatabaseManager for one test."""
    db = DatabaseManager(str(path))
    await db.connect()
    await db.initialize_tables()
    return db


async def fetch_vulnerabilities(db, scan_id):
    """Read a scan's findings in the order the report generator uses.

    DatabaseManager deliberately has no read helper for this: the HTML report
    queries the table directly. The tests mirror that query so they exercise the
    same ordering the report relies on.
    """
    cursor = await db.connection.execute(
        """
        SELECT v.title, v.severity, v.description, v.remediation,
               v.port, v.protocol, h.ip_address
        FROM vulnerabilities v
        JOIN hosts h ON v.host_id = h.id
        WHERE h.scan_id = ?
        ORDER BY CASE UPPER(v.severity)
                     WHEN 'CRITICAL' THEN 0
                     WHEN 'HIGH' THEN 1
                     WHEN 'MEDIUM' THEN 2
                     WHEN 'LOW' THEN 3
                     ELSE 4
                 END,
                 h.ip_address,
                 v.port
        """,
        (scan_id,),
    )
    rows = await cursor.fetchall()
    return [
        {
            "title": row[0],
            "severity": row[1],
            "description": row[2] or "",
            "remediation": row[3] or "",
            "port": row[4],
            "protocol": row[5],
            "ip_address": row[6],
        }
        for row in rows
    ]


# --------------------------------------------------------------------------
# aiohttp fakes (used by core.online_cve and core.web_scanner)
# --------------------------------------------------------------------------
class FakeResponse:
    """Minimal stand-in for an aiohttp response used as an async context manager."""

    def __init__(self, payload=None, status=200, headers=None):
        self._payload = payload
        self.status = status
        self.headers = headers or {}

    async def json(self, content_type=None):
        return self._payload

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc_info):
        return False


class FakeSession:
    """Records GET calls and replays a canned response."""

    def __init__(self, payload=None, status=200, headers=None):
        self.payload = payload
        self.status = status
        self.headers = headers or {}
        self.calls = []

    def get(self, url, params=None, **kwargs):
        self.calls.append((url, dict(params or {})))
        return FakeResponse(self.payload, self.status, self.headers)


# --------------------------------------------------------------------------
# Database fake for the CVE cache layer
# --------------------------------------------------------------------------
class FakeCacheDB:
    """Implements only the two cache methods core.online_cve depends on."""

    def __init__(self, cached=None):
        self.cached = cached
        self.stored = []

    async def get_cached_cves(self, banner_key):
        return self.cached

    async def cache_cves(self, banner_key, results_json):
        self.stored.append((banner_key, results_json))


# --------------------------------------------------------------------------
# CVE 5.1 record builder for core.online_cve tests
# --------------------------------------------------------------------------
def cve_record(cve_id="CVE-2020-0001", versions=("1.6.2",), score=8.8,
               severity="HIGH", summary="A summary."):
    """Build a minimal CVE 5.1 record shaped like the CIRCL API returns."""
    return {
        "cveMetadata": {"cveId": cve_id},
        "containers": {
            "cna": {
                "affected": [{"versions": [{"version": v} for v in versions]}],
                "metrics": [{"cvssV3_1": {"baseSeverity": severity, "baseScore": score}}],
                "descriptions": [{"value": summary}],
            }
        },
    }

def ipv6_loopback_available() -> bool:
    """Row 41: True when ::1 can be bound (skipif guard for tests)."""
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
            sock.bind(("::1", 0))
        return True
    except OSError:
        return False
