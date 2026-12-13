import asyncio
import ipaddress
import socket
import threading
from typing import List, Optional, Union

# Linux TCP state enum (include/net/tcp_states.h)
_TCP_STATE_CODES = {
    "1": "ESTABLISHED",
    "2": "SYN_SENT",
    "3": "SYN_RECV",
    "4": "FIN_WAIT1",
    "5": "FIN_WAIT2",
    "6": "TIME_WAIT",
    "7": "CLOSE",
    "8": "CLOSE_WAIT",
    "9": "LAST_ACK",
    "10": "LISTEN",
    "11": "CLOSING",
}

# Abbreviations used by 'ss' and Windows Get-NetTCPConnection
_TCP_STATE_ALIASES = {
    "SYN-SENT": "SYN_SENT",
    "SYN-RECV": "SYN_RECV",
    "SYN-RECEIVED": "SYN_RECV",
    "FIN-WAIT-1": "FIN_WAIT1",
    "FIN-WAIT-2": "FIN_WAIT2",
    "TIME-WAIT": "TIME_WAIT",
    "CLOSE-WAIT": "CLOSE_WAIT",
    "LAST-ACK": "LAST_ACK",
    "CLOSING": "CLOSING",
    "LISTENING": "LISTEN",
    "ESTAB": "ESTABLISHED",
    "LISTEN": "LISTEN",
    "ESTABLISHED": "ESTABLISHED",
    "SYN_SENT": "SYN_SENT",
    "SYN_RECV": "SYN_RECV",
    "FIN_WAIT1": "FIN_WAIT1",
    "FIN_WAIT2": "FIN_WAIT2",
    "TIME_WAIT": "TIME_WAIT",
    "CLOSE": "CLOSE",
    "CLOSE_WAIT": "CLOSE_WAIT",
    "LAST_ACK": "LAST_ACK",
    "BOUND": "BOUND",
    "SYNSENT": "SYN_SENT",
    "SYNRECEIVED": "SYN_RECV",
    "FINWAIT1": "FIN_WAIT1",
    "FINWAIT2": "FIN_WAIT2",
    "TIMEWAIT": "TIME_WAIT",
    "CLOSEWAIT": "CLOSE_WAIT",
    "LASTACK": "LAST_ACK",
}


def map_tcp_state(state: Union[str, int]) -> str:
    """
    Map numeric or string TCP connection states to human-readable strings.

    Accepts Linux numeric state codes, psutil states, 'ss' abbreviations,
    and Windows Get-NetTCPConnection states.
    """
    if state is None:
        return "UNKNOWN"
    key = str(state).strip().upper()
    if key in _TCP_STATE_CODES:
        return _TCP_STATE_CODES[key]
    return _TCP_STATE_ALIASES.get(key, "UNKNOWN")


def classify_ip(ip_str: str) -> str:
    """
    Classify an IP address as 'LAN' or 'WAN' based on private/loopback ranges.
    """
    try:
        ip = ipaddress.ip_address(ip_str)
        if ip.is_private or ip.is_loopback:
            return "LAN"
        return "WAN"
    except ValueError:
        return "UNKNOWN"


def format_target(host, port=None) -> str:
    """Display form of a host[:port] target (INV-04).

    IPv6 literals are bracketed (``[2001:db8::1]:443``, zone ids
    percent-encoded) so the port separator is unambiguous; IPv4 and
    hostnames keep ``host:port``. Raw ip/port fields elsewhere are
    unchanged — this is display only. Without a port, the host is
    returned as-is (unbracketed).
    """
    text = str(host if host is not None else "").strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    if not port:
        return text
    if ":" in text:  # IPv6 literal (zone id %eth0 -> %25eth0)
        return f"[{text.replace('%', '%25')}]:{port}"
    return f"{text}:{port}"


# ----------------------------------------------------------------------
# Forward DNS (NET-01): every resolution is bounded by a timeout and
# every failure class is named distinctly — a timeout, a name that
# does not exist (NXDOMAIN), a name with no address records, and a
# resolver failure are different findings and must not share wording.
# ----------------------------------------------------------------------
def call_in_daemon_thread(fn, *args):
    """Run ``fn(*args)`` in a daemon thread; return an awaitable future.

    Executor threads are non-daemon, so ``asyncio.run()`` would block in
    ``shutdown_default_executor()`` waiting for a hung resolver even
    after the timeout fired. A daemon thread cannot delay exit.
    """
    loop = asyncio.get_running_loop()
    future = loop.create_future()

    def _apply(setter, value):
        if future.done():
            return
        setter(value)

    def _deliver(setter, value):
        try:
            loop.call_soon_threadsafe(_apply, setter, value)
        except RuntimeError:
            pass  # event loop closed; nothing left to deliver to

    def _runner():
        try:
            result = fn(*args)
        except BaseException as exc:  # forwarded to the waiter
            _deliver(future.set_exception, exc)
        else:
            _deliver(future.set_result, result)

    threading.Thread(target=_runner, daemon=True).start()
    return future


def _getaddrinfo_addresses(hostname: str) -> List[str]:
    """Blocking getaddrinfo -> deduplicated A/AAAA addresses, in order."""
    infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    addresses: List[str] = []
    for _family, _type, _proto, _canon, sockaddr in infos:
        address = str(sockaddr[0])
        if address not in addresses:
            addresses.append(address)
    return addresses


async def resolve_forward_addresses(hostname: str, timeout: float,
                                    resolver=None) -> List[str]:
    """Resolve ``hostname`` forward, bounded by ``timeout`` seconds.

    ``resolver`` is an optional async callable hostname -> [addresses]
    (the scanners' test seam); it is bounded by the same timeout. The
    default path runs ``socket.getaddrinfo`` in a daemon thread so a
    hung resolver neither blocks the event loop nor delays exit.

    Raises:
        TimeoutError: The lookup did not answer within ``timeout``.
        OSError: ``socket.gaierror`` from the resolver (see
            :func:`dns_failure_reason` for the distinct classes).
    """
    if resolver is not None:
        result = await asyncio.wait_for(resolver(hostname), timeout=timeout)
        return list(result)
    return await asyncio.wait_for(
        call_in_daemon_thread(_getaddrinfo_addresses, hostname),
        timeout=timeout,
    )


#: getaddrinfo errnos meaning the name definitively does not exist.
_NXDOMAIN_ERRNOS = frozenset(
    value for value in (
        getattr(socket, "EAI_NONAME", None),  # -2 POSIX, 11001 Windows
        11001,
    ) if value is not None
)
#: getaddrinfo errnos meaning the name exists but has no address records.
_NO_RECORDS_ERRNOS = frozenset(
    value for value in (
        getattr(socket, "EAI_NODATA", None),  # -5 on glibc
        -5,
        11004,  # WSANO_DATA on Windows
    ) if value is not None
) - _NXDOMAIN_ERRNOS  # Windows maps EAI_NODATA onto 11001 too


def dns_failure_reason(exc: BaseException,
                       timeout: Optional[float] = None) -> str:
    """Name a forward-DNS failure class in operator wording (NET-01).

    Distinguishes timeout / NXDOMAIN (name does not exist) / no
    address records / resolver failure, so a limitation never claims
    a name is gone when the resolver merely did not answer.
    """
    if isinstance(exc, (asyncio.TimeoutError, TimeoutError)):
        bound = f" after {timeout:g}s" if timeout else ""
        return f"DNS resolution timed out{bound} (resolver did not answer)"
    if isinstance(exc, socket.gaierror):
        if exc.errno in _NXDOMAIN_ERRNOS:
            return "the name does not exist (NXDOMAIN)"
        if exc.errno in _NO_RECORDS_ERRNOS:
            return "the name resolved to no address records"
        return f"resolver failure ({exc})"
    return f"resolver failure ({exc})"
