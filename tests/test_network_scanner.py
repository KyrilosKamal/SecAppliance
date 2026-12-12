"""Tests for banner service detection and the port/service map.

detect_service is a pure function; the one scan_port test uses a loopback
asyncio server on port 0 and closes it in finally.
"""
import asyncio

import pytest

from core.network_scanner import (
    DEFAULT_PORTS,
    PORT_SERVICES,
    NetworkScanner,
    detect_service,
)
from tests.helpers import run

# The two maps that existed before the merge, with their original names.
OLD_COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
    110: "POP3", 111: "RPC", 135: "MSRPC", 139: "NetBIOS", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL",
    3306: "MySQL", 3389: "RDP", 5900: "VNC", 8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
}
OLD_WELL_KNOWN_SERVICES = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3",
    111: "RPC", 123: "NTP", 135: "MSRPC", 139: "NetBIOS", 143: "IMAP",
    161: "SNMP", 162: "SNMPTRAP", 179: "BGP", 389: "LDAP", 443: "HTTPS",
    445: "SMB", 465: "SMTPS", 514: "SYSLOG", 587: "SMTP", 636: "LDAPS",
    993: "IMAPS", 995: "POP3S", 1080: "SOCKS", 1194: "OpenVPN",
    1433: "MSSQL", 1521: "Oracle", 1723: "PPTP", 2049: "NFS",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
    8080: "HTTP-Proxy", 8443: "HTTPS-Alt",
}


@pytest.mark.parametrize(
    "banner,expected",
    [
        # SSH is matched only as a protocol banner, never as a substring.
        ("SSH-2.0-OpenSSH_8.9p1", "SSH"),
        ("Welcome to my sshop", None),
        ("Please ssh to host", None),
        # Anchored at the start: an embedded protocol line is not a banner.
        ("Welcome to my SSH-2.0 server", None),
        # HTTP likewise.
        ("HTTP/1.1 400 Bad Request", "HTTP"),
        ("<html>HTTP/1.1 docs</html>", None),
        # SMTP/FTP both start with 220; SMTP must win when both appear.
        ("220 mail.example.com ESMTP Postfix", "SMTP"),
        ("220 ftp.example.com ESMTP", "SMTP"),
        ("220 (vsFTPd 3.0.3)", "FTP"),
        ("220 ProFTPD Server ready", "FTP"),
        ("", None),
        (None, None),
    ],
)
def test_detect_service(banner, expected):
    assert detect_service(banner) == expected


def test_default_ports_is_the_old_common_port_list():
    assert len(DEFAULT_PORTS) == 21
    assert DEFAULT_PORTS == (
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
        993, 995, 1433, 3306, 3389, 5900, 8080, 8443,
    )


def test_port_services_covers_both_old_maps():
    for port, name in OLD_COMMON_PORTS.items():
        assert PORT_SERVICES[port] == name
    for port, name in OLD_WELL_KNOWN_SERVICES.items():
        assert PORT_SERVICES[port] == name


def test_common_ports_alias_still_available():
    scanner = NetworkScanner(None)
    assert scanner.common_ports[22] == "SSH"


async def _serve_banner(payload: bytes):
    """Start a one-shot TCP server on loopback that sends payload then closes."""

    async def handler(reader, writer):
        writer.write(payload)
        await writer.drain()
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1]


def test_scan_port_detects_ssh_from_a_real_banner():
    async def scenario():
        server, port = await _serve_banner(b"SSH-2.0-test\r\n")
        try:
            scanner = NetworkScanner(None, timeout=2.0)
            return await scanner.scan_port("127.0.0.1", port)
        finally:
            server.close()
            await server.wait_closed()

    result = run(scenario())

    assert result is not None
    _port, protocol, banner, service_info = result
    assert protocol == "tcp"
    assert "SSH-2.0-test" in banner
    assert service_info["service_name"] == "SSH"