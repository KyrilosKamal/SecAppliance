"""Closed uncovered web ports are skipped, not failures (REL-01).

Found in the v3.1.0 post-release smoke: aiohttp wraps a refused
connection in ClientConnectorError, so the bare ConnectionRefusedError
handler never fired and every scan with a closed 8080/8443 was marked
partial. A refused connection proves no web service is there: that is
a skip (stated in limitations), not a failed check.
"""
import asyncio
from unittest.mock import MagicMock

import aiohttp

from core.web_scanner import WebScanner


class _Key:
    host = "127.0.0.1"
    port = 8080
    ssl = False


def _scanner_raising(exc):
    scanner = WebScanner(MagicMock())
    scanner.session = object()  # check_headers only requires it set

    async def boom(url, ssl_context, port):
        raise exc

    scanner._fetch_headers = boom
    return scanner


def test_aiohttp_refused_connection_is_skipped_not_failed():
    exc = aiohttp.ClientConnectorError(
        _Key(), ConnectionRefusedError(111, "Connection refused"))
    scanner = _scanner_raising(exc)
    findings, server = asyncio.run(
        scanner.check_headers("127.0.0.1", 8080, False))
    assert findings == [] and server is None
    reason = scanner._failed_header_checks[("127.0.0.1", 8080)]
    assert reason.startswith("skipped:")
    assert any("skipped for 127.0.0.1:8080" in note
               for note in scanner.limitations)


def test_other_connector_errors_still_fail():
    exc = aiohttp.ClientConnectorError(
        _Key(), OSError(110, "Connection timed out"))
    scanner = _scanner_raising(exc)
    asyncio.run(scanner.check_headers("127.0.0.1", 8080, False))
    reason = scanner._failed_header_checks[("127.0.0.1", 8080)]
    assert not reason.startswith("skipped:")
    assert any("failed for 127.0.0.1:8080" in note
               for note in scanner.limitations)
