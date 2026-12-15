import json
import asyncio
import errno
import ipaddress
import itertools
import re
import socket
import time
import psutil
import aiohttp
from typing import List, Optional, Tuple, Dict, Any, Iterator
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn

from utils.logger import logger
from utils.net_utils import (
    call_in_daemon_thread,
    classify_ip,
    dns_failure_reason,
    format_target,
    map_tcp_state,
    resolve_forward_addresses,
)
from utils.scope import (
    filter_excluded_addresses, filter_special_use_addresses, is_excluded,
)
from core.coverage import new_coverage, record_failure
from core.database import DatabaseManager
from core.online_cve import (
    MAX_RESULTS,
    banner_key,
    lookup_with_cache,
    parse_banner,
    truncation_limitation,
)


#: Ports scanned when the caller specifies none, in their historical order.
DEFAULT_PORTS: Tuple[int, ...] = (
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
    993, 995, 1433, 3306, 3389, 5900, 8080, 8443,
)

#: Ports probed to decide whether a host is alive before it is scanned.
DISCOVERY_PORTS: Tuple[int, ...] = (22, 80, 443, 445, 3389)


def resolve_hostname_addresses(hostname: str) -> List[str]:
    """Resolve a hostname to its A/AAAA addresses, deduplicated, in order.

    Blocking; async callers use the event loop's getaddrinfo instead. Raises
    OSError (socket.gaierror) when the name cannot be resolved.
    """
    infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    addresses: List[str] = []
    for _family, _type, _proto, _canon, sockaddr in infos:
        address = str(sockaddr[0])
        if address not in addresses:
            addresses.append(address)
    return addresses


async def resolve_hostname_addresses_async(
        hostname: str, timeout: float = 2.0) -> List[str]:
    """Bounded, non-blocking forward resolution for CLI pre-validation.

    NET-01: the CLI resolves a hostname once before scanning when
    scope controls apply; that lookup is bounded by ``timeout``
    (``--dns-timeout``) via ``asyncio.wait_for`` and runs off the
    event loop, so a hung resolver cannot stall startup. Raises
    TimeoutError or socket.gaierror; see
    ``utils.net_utils.dns_failure_reason`` for the distinct classes.
    """
    return await resolve_forward_addresses(hostname, timeout=timeout)


def is_multi_host(target: str) -> bool:
    """Return True when the target expands to two or more hosts.

    Counting with ``itertools.islice`` avoids the arithmetic that made a /31
    look single-host (``num_addresses`` is 2, but both addresses are usable).

    Args:
        target: A CIDR range, a single address, or a hostname.

    Returns:
        True only when at least two hosts would be scanned.
    """
    try:
        network = ipaddress.ip_network(target, strict=False)
    except ValueError:
        return False  # a hostname, or an address that is not a network
    return len(list(itertools.islice(network.hosts(), 2))) == 2

#: errnos that mean "no route to host": the host is dead, not refusing.
_UNREACHABLE_ERRNOS = frozenset({
    errno.EHOSTUNREACH, errno.ENETUNREACH, errno.ENETDOWN, errno.ETIMEDOUT,
})

#: errnos meaning the *local* machine ran out of resources (row 4):
#: the port was never tested, so reporting it closed is a false clean.
_RESOURCE_ERRNOS = frozenset({
    errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.EADDRNOTAVAIL,
    getattr(errno, "EAGAIN", errno.EWOULDBLOCK),
})

#: errnos that legitimately mean closed/filtered for this attempt.
#: EINVAL stays closed (bad address family for the target, not policy).
_CLOSED_ERRNOS = _UNREACHABLE_ERRNOS | frozenset({
    errno.ECONNREFUSED, errno.ECONNRESET, errno.ECONNABORTED,
    errno.EINVAL,
})

#: R1 (v3.4.2): local firewall/EDR/VPN policy blocked the connect;
#: the port was never tested, so it is partial, never silent closed.
_POLICY_ERRNOS = frozenset({errno.EACCES, errno.EPERM})


def _fd_clamped_concurrency(requested: int) -> int:
    """Clamp connection concurrency to the fd budget (row 4).

    200 concurrent connects against a 256 soft RLIMIT_NOFILE (macOS
    default) leaves almost nothing for DNS, DB and report files, and
    the overflow surfaced as EMFILE "closed" ports. Reserve 64 fds.
    """
    requested = max(1, int(requested))
    try:
        import resource
        soft, _hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    except Exception:
        return requested
    if soft <= 0:
        return requested
    budget = soft - 64 if soft > 64 else max(1, soft // 2)
    return max(1, min(requested, budget))


#: Port -> service name. Merged superset of the two maps that used to exist
#: (common_ports and well_known_services), with the same names.
PORT_SERVICES: Dict[int, str] = {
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

#: Banner shapes that identify a service.
#:
#: Each pattern is anchored with "^" and applied with search(), so the anchor is
#: what restricts the match to the start of the banner. Without it a banner that
#: merely mentions a protocol ("Welcome to my sshop") would be tagged as it.
_SERVICE_PATTERNS: Tuple[Tuple[Any, str], ...] = (
    (re.compile(r"^SSH-\d", re.IGNORECASE), "SSH"),
    (re.compile(r"^HTTP/\d", re.IGNORECASE), "HTTP"),
    # SMTP before FTP: both use 220 greetings and a server may mention FTP in
    # the same line ("220 ftp.example.com ESMTP").
    (re.compile(r"^220[ -].*\bE?SMTP\b", re.IGNORECASE), "SMTP"),
    (re.compile(r"^220[ -].*FTP", re.IGNORECASE), "FTP"),
)


def detect_service(banner: Optional[str]) -> Optional[str]:
    """Identify a service from a protocol banner, or return None.

    Only the start of the banner is considered, so prose that mentions a
    protocol is not mistaken for that service.

    Args:
        banner: Raw banner text.

    Returns:
        "SSH", "HTTP", "SMTP", "FTP", or None when nothing matches.
    """
    if not banner:
        return None
    for pattern, name in _SERVICE_PATTERNS:
        if pattern.search(banner):
            return name
    return None


# Shared with utils.net_utils (NET-01): daemon-thread offload so a
# hung resolver cannot delay interpreter exit.
_call_in_daemon_thread = call_in_daemon_thread


_LOCAL_NAMES = frozenset({"127.0.0.1", "localhost", "::1"})

#: Seconds an interface-address lookup is reused before it is refreshed.
LOCAL_ADDRESS_CACHE_TTL = 60.0

#: (monotonic timestamp, addresses) of the last interface lookup.
_local_cache: Optional[Tuple[float, frozenset]] = None


def _normalize_address(value: str) -> str:
    """Return an address in canonical form, with any IPv6 scope id removed."""
    # fe80::1%eth0 -> fe80::1; ipaddress also accepts zone ids, so strip first.
    candidate = value.split("%", 1)[0]
    try:
        return ipaddress.ip_address(candidate).compressed
    except ValueError:
        return candidate


def local_addresses() -> frozenset:
    """Return every address that identifies this machine, plus loopback names.

    Reads ``psutil.net_if_addrs()`` so the machine's own LAN and link-local
    addresses count as local, which makes an unauthenticated scan of your own
    host take the local psutil path instead of being treated as a remote target.

    Blocking, so :func:`is_local` runs it in a worker thread. Any psutil failure
    falls back to the loopback names, preserving the previous behaviour.

    Returns:
        frozenset of normalised addresses and loopback names.
    """
    names = frozenset(_normalize_address(name) for name in _LOCAL_NAMES)
    try:
        addresses = set(names)
        for interface_addresses in psutil.net_if_addrs().values():
            for entry in interface_addresses:
                if entry.family in (socket.AF_INET, socket.AF_INET6):
                    addresses.add(_normalize_address(entry.address))
    except Exception as e:
        logger.debug(f"Could not enumerate local interface addresses: {e}")
        return names
    return frozenset(addresses)


async def _cached_local_addresses() -> frozenset:
    """Return local_addresses(), refreshing at most every LOCAL_ADDRESS_CACHE_TTL."""
    global _local_cache
    now = time.monotonic()
    if _local_cache is not None and (now - _local_cache[0]) < LOCAL_ADDRESS_CACHE_TTL:
        return _local_cache[1]
    addresses = await asyncio.to_thread(local_addresses)
    _local_cache = (now, addresses)
    return addresses


def is_local_target(target: str, hostname: str) -> bool:
    """Return True if the target is a loopback name or the given hostname."""
    return target in _LOCAL_NAMES or target == hostname


async def is_local(target: str) -> bool:
    """Return True if the target refers to the local host.

    Compares against every interface address of this machine (normalised IPv6
    form, scope ids stripped) and against socket.gethostname(). Blocking calls
    run off the event loop and the interface lookup is cached for a minute.

    Args:
        target: Hostname or IP address.

    Returns:
        True when the target addresses this machine.
    """
    if _normalize_address(target) in await _cached_local_addresses():
        return True
    return is_local_target(target, await asyncio.to_thread(socket.gethostname))


class NetworkScanner:
    def __init__(self, db_manager: DatabaseManager, max_concurrent: int = 200, timeout: float = 3.0, verbose: bool = False,
                 accept_unknown_hosts: bool = False, accept_invalid_certs: bool = False, force: bool = False,
                 allow_insecure_winrm_http: bool = False, offline: bool = True,
                 per_host_workers: int = 100, host_concurrency: int = 16,
                 discovery: bool = True, discovery_ports: Tuple[int, ...] = DISCOVERY_PORTS,
                 discovery_timeout: float = 2.0, dns_timeout: float = 2.0,
                 dns_concurrency: int = 16, creds_all_hosts: bool = False,
                 exclude: Optional[List[Any]] = None,
                 rate_limiter: Optional[Any] = None,
                 resolver: Optional[Any] = None,
                 resolved_targets: Optional[Dict[str, List[str]]] = None,
                 web_ports: Optional[List[int]] = None):
        """
        Initialize the network scanner.

        Args:
            db_manager: DatabaseManager instance.
            max_concurrent: Maximum number of concurrent port scans (global).
            timeout: Connection timeout in seconds.
            verbose: Enable debug logging.
            accept_unknown_hosts: Passed to RemoteCollector (SSH host key verification).
            accept_invalid_certs: Passed to RemoteCollector (WinRM cert validation).
            force: Allow scanning CIDR ranges larger than /16.
            allow_insecure_winrm_http: Passed to RemoteCollector (allow plaintext HTTP WinRM).
            offline: Skip all outbound CIRCL lookups and rely on the offline
                signature mapping only.
            per_host_workers: Maximum ports scanned at once for one host.
            host_concurrency: Maximum hosts scanned at once.
            discovery: Probe hosts and store only the ones that answer.
            discovery_ports: Ports used for that probe.
            discovery_timeout: Seconds to wait for a discovery probe.
            dns_timeout: Seconds to wait for a single DNS lookup, forward
                (hostname pinning, NET-01) or reverse.
            dns_concurrency: Maximum simultaneous reverse DNS lookups.
            creds_all_hosts: Required opt-in before credentials are sent to
                more than one host. Enforced here against the final
                resolved/pinned host set (a hostname resolving to several
                addresses counts), not only by the CLI's target-string
                shape (SEC-02).
            exclude: Networks whose addresses are never probed or stored.
            rate_limiter: Shared limiter for new connection attempts (None
                disables pacing).
            resolver: Async callable hostname -> [addresses], used once per
                hostname target (SEC-02). None uses the loop's getaddrinfo.
            resolved_targets: Hostname -> already-approved pinned addresses
                (the CLI resolves early when exclusions/max-hosts apply, so
                the same answer is used for validation and scanning).
        """
        self.db = db_manager
        self.max_concurrent = _fd_clamped_concurrency(max_concurrent)
        self.timeout = timeout
        self.verbose = verbose
        self.semaphore = asyncio.Semaphore(self.max_concurrent)
        self.per_host_workers = max(1, per_host_workers)
        self.host_concurrency = max(1, host_concurrency)
        self.discovery = discovery
        # NET-01: requested web ports are always discovery probes too,
        # so a host answering only on e.g. 8080 is not skipped as dead.
        self.discovery_ports = tuple(dict.fromkeys(
            list(discovery_ports) + list(web_ports or [])))
        self.discovery_timeout = discovery_timeout
        self.discovery_stats: Dict[str, int] = {"probed": 0, "alive": 0}
        self.dns_timeout = dns_timeout
        self.dns_concurrency = max(1, dns_concurrency)
        self.dns_semaphore = asyncio.Semaphore(self.dns_concurrency)
        self.creds_all_hosts = creds_all_hosts
        self.exclude = list(exclude or [])
        self.rate_limiter = rate_limiter
        self.resolver = resolver
        # Hostname -> pinned approved addresses; IP -> original hostname.
        self.resolved_hostnames: Dict[str, List[str]] = {
            name: list(addresses)
            for name, addresses in (resolved_targets or {}).items()
        }
        self._hostname_by_ip: Dict[str, str] = {
            address: name
            for name, addresses in self.resolved_hostnames.items()
            for address in addresses
        }
        # Scope decisions worth stating in the report (SEC-02).
        self.limitations: set = set()
        # REL-01: attempted/succeeded/failed/skipped host scans plus
        # affected targets/reasons; drives partial status + completeness.
        self.coverage = new_coverage()
        # Ports covered by the port scan. Credential collection is
        # fail-closed against this set for every host, single-host scans
        # included (SEC-02); auth_port_guard is retained for callers that
        # still set it, but no longer disables the guard.
        self.scanned_ports: set = set()
        self.auth_port_guard = True
        self.accept_unknown_hosts = accept_unknown_hosts
        self.accept_invalid_certs = accept_invalid_certs
        self.force = force
        self.allow_insecure_winrm_http = allow_insecure_winrm_http
        self.offline = offline
        # Outbound CIRCL request counters; the report uses them to say whether
        # the online layer produced the data or the offline fallback did.
        self.lookup_stats: Dict[str, Any] = {
            "calls": 0, "errors": 0, "records_returned": 0, "cap_hit": 0,
            # ENRICH-01 per-source outcome for the report.
            "source_status": {}}
        # Created lazily on the first banner with an online CVE lookup and closed
        # by scan_targets; None means no request has been made yet.
        self.session: Optional[aiohttp.ClientSession] = None

        # Port -> service name. Kept as an attribute for backward compatibility;
        # the data now lives in the module-level PORT_SERVICES map.
        self.common_ports = PORT_SERVICES

    async def _get_session(self) -> aiohttp.ClientSession:
        """Return the shared HTTP session, creating it on first use."""
        if self.session is None or self.session.closed:
            self.session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=30, connect=10))
        return self.session

    async def close(self) -> None:
        """Close the HTTP session if this scanner opened one."""
        if self.session is not None and not self.session.closed:
            await self.session.close()
        self.session = None

    async def resolve_hostname(self, ip: str) -> str:
        """Reverse-resolve an IP, bounded and impossible to raise.

        The lookup runs in a thread under a timeout and a concurrency limit.
        Any failure — resolver error, timeout, empty or "Anonymous" answer —
        yields the IP, so a DNS problem can never drop a host from the report.

        Args:
            ip: Address to resolve.

        Returns:
            The hostname, or ``ip`` when it cannot be determined.
        """
        try:
            async with self.dns_semaphore:
                # A daemon thread, not an executor: a resolver that never returns
                # must not keep the process alive after the report is written.
                answer = await asyncio.wait_for(
                    _call_in_daemon_thread(socket.gethostbyaddr, ip),
                    timeout=self.dns_timeout,
                )
        except asyncio.CancelledError:
            raise
        except Exception as e:
            logger.debug(f"Reverse DNS for {ip} failed: {e}")
            return ip

        try:
            hostname = answer[0]
        except (TypeError, IndexError, KeyError):
            return ip
        if not hostname or hostname == "Anonymous":
            return ip
        return str(hostname)

    async def _probe_connection(self, ip: str, port: int, timeout: float) -> bool:
        """Return True when the host answers on this port.

        A refused connection also counts: the RST proves something is there.
        """
        writer = None
        try:
            if self.rate_limiter is not None:
                await self.rate_limiter.acquire()
            _reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port), timeout=timeout
            )
            return True
        except ConnectionRefusedError:
            return True
        except asyncio.TimeoutError:
            return False
        except OSError as e:
            if e.errno in _UNREACHABLE_ERRNOS:
                logger.debug(f"{format_target(ip, port)} unreachable ({e})")
            elif e.errno in _RESOURCE_ERRNOS or e.errno in _POLICY_ERRNOS:
                # Row 4/R1: discovery could not test this port; the
                # host must not read as dead-and-clean.
                kind = ("local resource exhaustion"
                        if e.errno in _RESOURCE_ERRNOS
                        else "local policy block")
                self._record_port_failure(
                    ip, port,
                    f"discovery probe hit {kind} ({e.strerror or e})")
            return False
        except asyncio.CancelledError:
            raise
        except Exception as e:
            logger.debug(f"Discovery probe {format_target(ip, port)} failed: {e}")
            return False
        finally:
            if writer is not None:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass

    async def discover_host(self, ip: str, probe_ports: List[int] = None,
                            timeout: float = None) -> bool:
        """Decide whether a host is alive, without scanning it.

        Probes every discovery port concurrently and returns as soon as one
        answers; the remaining probes are cancelled. Never raises.

        Args:
            ip: Host to probe.
            probe_ports: Ports to try; defaults to the configured discovery ports.
            timeout: Per-probe timeout; defaults to discovery_timeout.

        Returns:
            True when the host answered on any probe port.
        """
        ports = list(self.discovery_ports if probe_ports is None else probe_ports)
        deadline = self.discovery_timeout if timeout is None else timeout
        if not ports:
            return False

        probes = [
            asyncio.create_task(self._probe_connection(ip, port, deadline))
            for port in ports
        ]
        try:
            for probe in asyncio.as_completed(probes):
                if await probe:
                    return True
            return False
        except asyncio.CancelledError:
            raise
        finally:
            for probe in probes:
                if not probe.done():
                    probe.cancel()
            await asyncio.gather(*probes, return_exceptions=True)

    async def _enrich_online_cves(self, host_id: int, open_ports: List[Tuple[int, str, str, Dict[str, Any]]]) -> None:
        """Look the banners up on CIRCL and store the findings for one host.

        Enrichment is best-effort: any failure is logged and the scan continues.
        With --offline no request is made at all; the offline signatures in the
        report remain the fallback source.
        """
        if self.offline:
            logger.debug("Online CVE lookup disabled (--offline); using offline signatures only")
            return
        try:
            session = await self._get_session()
            findings: List[Dict[str, Any]] = []
            seen_keys = set()
            for _port, _protocol, banner, _service_info in open_ports:
                parsed = parse_banner(banner)
                if not parsed:
                    continue
                key = banner_key(*parsed)
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                findings.extend(
                    await lookup_with_cache(
                        session, self.db, banner, stats=self.lookup_stats,
                        rate_limiter=self.rate_limiter)
                )
                # CVE-03: a capped lookup is a stated limitation in
                # every report format, never implied complete.
                note = truncation_limitation(self.lookup_stats)
                if note:
                    self.limitations.add(note)

            # One row per CVE per host, even when several ports share a banner.
            unique: Dict[str, Dict[str, Any]] = {}
            for finding in findings:
                unique.setdefault(finding["cve_id"], finding)
            if len(unique) > MAX_RESULTS:
                self.lookup_stats["cap_hit"] = 1
                self.lookup_stats["cap_limit"] = MAX_RESULTS
                note = truncation_limitation(self.lookup_stats)
                if note:
                    self.limitations.add(note)
            if unique:
                await self.db.add_online_cves(host_id, list(unique.values())[:MAX_RESULTS])
                logger.info(f"Stored {len(unique)} online CVE finding(s) for host {host_id}")
        except asyncio.CancelledError:
            raise
        except Exception as e:
            logger.warning(f"Online CVE enrichment skipped for host {host_id}: {e}")

    def _record_port_failure(self, ip: str, port: int, reason: str) -> None:
        """Row 4: a port that could not be tested is partial coverage,
        never a silent "closed"."""
        record_failure(self.coverage, "port", format_target(ip, port),
                       reason)
        self.limitations.add(
            f"Port {format_target(ip, port)} was not tested: {reason}; "
            "it is not reported as closed. Results for this target "
            "are incomplete.")

    async def scan_port(self, ip: str, port: int) -> Optional[Tuple[int, str, str, Dict[str, Any]]]:
        """
        Scan a single TCP port on a given IP address.

        Returns:
            Tuple of (port_number, protocol, banner, service_info) if open, None otherwise.
        """
        # Throttle before taking a concurrency slot: a task waiting for its
        # rate slot must not occupy one while it sleeps.
        if self.rate_limiter is not None:
            await self.rate_limiter.acquire()

        async with self.semaphore:
            writer = None
            try:
                # Attempt to open a TCP connection. Row 4: local
                # resource exhaustion (EMFILE & friends) retries with
                # backoff — the port was not tested, not closed.
                reader = None
                for attempt in range(3):
                    try:
                        reader, writer = await asyncio.wait_for(
                            asyncio.open_connection(ip, port),
                            timeout=self.timeout)
                        break
                    except OSError as exc:
                        if exc.errno not in _RESOURCE_ERRNOS:
                            raise
                        if attempt == 2:
                            self._record_port_failure(
                                ip, port,
                                f"local resource exhaustion "
                                f"({exc.strerror or exc}) after retries")
                            return None
                        await asyncio.sleep(0.05 * (2 ** attempt))

                # Try to grab a banner (read up to 1024 bytes)
                banner = ""
                service_info = {}
                try:
                    # Set a short timeout for banner grabbing
                    banner_data = await asyncio.wait_for(reader.read(1024), timeout=2.0)
                    banner = banner_data.decode('utf-8', errors='ignore').strip()

                    # Parse basic service info from banner if possible
                    if banner:
                        service_info["banner"] = banner
                        detected = detect_service(banner)
                        if detected:
                            service_info["service"] = detected
                except asyncio.TimeoutError:
                    # No banner or timeout during banner grab is fine
                    pass
                except asyncio.CancelledError:
                    raise
                except Exception as e:
                    logger.debug(f"Banner grab error on {format_target(ip, port)} - {e}")

                # Connection closed in the finally below (FIND-07).

                # Service name priority: banner detection > port map > unknown.
                service_name = PORT_SERVICES.get(port, "unknown")
                if service_info.get("service"):
                    service_name = service_info["service"]

                service_info.update({
                    "port": port,
                    "protocol": "tcp",
                    "service_name": service_name,
                    "banner": banner or service_name
                })

                return port, "tcp", banner or service_name, service_info

            except asyncio.CancelledError:
                raise
            except (ConnectionRefusedError, TimeoutError):
                # Refused / no answer within the timeout: closed or
                # filtered, the ordinary scan result.
                return None
            except OSError as e:
                if e.errno in _CLOSED_ERRNOS:
                    return None
                # Row 4: anything else (resource exhaustion handled
                # above, unexpected errnos) means not tested.
                self._record_port_failure(
                    ip, port, f"{type(e).__name__}: {e}")
                return None
            except Exception as e:
                self._record_port_failure(
                    ip, port, f"{type(e).__name__}: {e}")
                return None
            finally:
                # FIND-07: always close, including when the banner
                # read is cancelled — previously CancelledError
                # re-raised before writer.close() and leaked it.
                if writer is not None:
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except Exception:
                        pass

    async def get_active_connections(self, scan_id: int = None) -> Tuple[List[Dict[str, Any]], str]:
        """
        Get active network connections on the local host.

        psutil.net_connections() and Process().name() are blocking, so the whole
        collection runs in a worker thread. Callers stay on the event loop and
        must await this; the DB write happens after it returns.

        Args:
            scan_id: Unused; kept for interface compatibility.

        Returns:
            Tuple of (connection dictionaries, collection status). The status is
            "success", "permission_denied" (insufficient privileges) or "error".
        """
        return await asyncio.to_thread(self._get_active_connections_sync, scan_id)

    def _get_active_connections_sync(self, scan_id: int = None) -> Tuple[List[Dict[str, Any]], str]:
        """Blocking body of get_active_connections; must run off the event loop."""
        connections = []
        try:
            # Get all network connections
            net_connections = psutil.net_connections(kind='inet')

            for conn in net_connections:
                local_addr = f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "N/A"
                remote_addr = f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "N/A"

                # Classify remote address as LAN or WAN
                remote_classification = "N/A"
                if conn.raddr:
                    remote_classification = classify_ip(conn.raddr.ip)

                # Get process information
                pid = conn.pid
                process_name = "Unknown"
                if pid:
                    try:
                        process = psutil.Process(pid)
                        process_name = process.name()
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        process_name = "Access Denied"

                connections.append({
                    "local_address": local_addr,
                    "remote_address": remote_addr,
                    "remote_classification": remote_classification,
                    "pid": pid,
                    "process_name": process_name,
                    "status": map_tcp_state(conn.status)
                })
        except psutil.AccessDenied:
            # Raised where the OS requires elevation to enumerate other processes'
            # sockets; report it distinctly so the report can say why it is empty.
            logger.error("Insufficient privileges to enumerate local network connections")
            return connections, "permission_denied"
        except Exception as e:
            logger.error(f"Error getting active connections: {e}")
            return connections, "error"

        return connections, "success"

    def _auth_port_for(self, auth_type: str) -> int:
        """Port that must be open before credentials are sent to a host."""
        if str(auth_type).lower() == "ssh":
            return 22
        return 5985 if self.allow_insecure_winrm_http else 5986

    async def collect_and_store_active_connections(self, scan_id: int, target: str,
                                                   credentials: Optional[Dict[str, str]] = None,
                                                   host_id: Optional[int] = None) -> None:
        """
        Collect active network connections and store them in the database.
        """
        try:
            connections = []
            status = "success"

            # SEC-02 fail-closed, for single-host and range scans alike:
            # credentials are only sent when the auth port was scanned
            # AND found open on this host. Scanned-but-closed records
            # no_service; never-scanned records not_scanned. Either way
            # no collector is built and the reason reaches DB/report.
            if credentials:
                auth_port = self._auth_port_for(credentials.get("auth_type", "winrm"))
                if auth_port not in self.scanned_ports:
                    logger.info(
                        f"Skipping credentialed collection for {target}: "
                        f"auth port {auth_port} was not scanned"
                    )
                    self.limitations.add(
                        f"Credentialed collection for {target} was skipped: "
                        f"auth port {auth_port} was not scanned, so no "
                        "credentials were sent. Include it in --ports to "
                        "enable collection."
                    )
                    await self.db.add_active_connections(
                        scan_id, [], "not_scanned", host_id=host_id
                    )
                    return
                open_by_host = await self.db.get_open_port_numbers(scan_id)
                if host_id is None or auth_port not in open_by_host.get(host_id, set()):
                    logger.info(
                        f"Skipping credentialed collection for {target}: "
                        f"auth port {auth_port} is not open"
                    )
                    await self.db.add_active_connections(
                        scan_id, [], "no_service", host_id=host_id
                    )
                    return

            if credentials:
                # Attempt remote collection
                try:
                    if self.rate_limiter is not None:
                        await self.rate_limiter.acquire()
                    from core.remote_collector import RemoteCollector
                    collector = RemoteCollector(
                        accept_unknown_hosts=self.accept_unknown_hosts,
                        accept_invalid_certs=self.accept_invalid_certs,
                        allow_insecure_winrm_http=self.allow_insecure_winrm_http,
                    )
                    # paramiko / pywinrm are blocking; run the collector off the
                    # event loop so the progress bar and parallel hosts are not
                    # frozen for the whole SSH/WinRM round trip.
                    result = await asyncio.to_thread(
                        collector.collect_connections,
                        target,
                        credentials["username"],
                        credentials.get("password"),
                        credentials["auth_type"],
                        key_file=credentials.get("key_file"),
                        passphrase=credentials.get("passphrase"),
                    )
                    # REL-02: branch on the structured status. A plain
                    # list (older fakes) is success / success-zero.
                    connections = list(result or [])
                    status = getattr(result, "status", None) or (
                        "success" if connections else "success_empty")
                    detail = getattr(result, "detail", "") or ""
                    if status not in ("success", "success_empty"):
                        self.limitations.add(
                            f"Credentialed collection for {target} "
                            f"{status}: {detail or 'no detail'}. "
                            "Connection data for this host is incomplete."
                        )
                        record_failure(self.coverage, "collection", target,
                                       f"{status}: {detail}")
                        if await is_local(target):
                            logger.info("[Local Fallback] Remote collection "
                                        "failed. Retrieving active sockets "
                                        "directly via psutil.")
                            connections, status = await self.get_active_connections(scan_id)
                            if status == "success" and not connections:
                                status = "success_empty"
                    elif detail:
                        # e.g. netstat fallback: say how data was got.
                        self.limitations.add(
                            f"Credentialed collection for {target}: {detail}."
                        )
                except asyncio.CancelledError:
                    raise
                except Exception as e:
                    # Fallback on remote failure if local
                    self.limitations.add(
                        f"Credentialed collection for {target} failed: {e}. "
                        "Connection data for this host is incomplete."
                    )
                    record_failure(self.coverage, "collection", target,
                                   f"failed: {e}")
                    if await is_local(target):
                        logger.info(f"[Local Fallback] WinRM error ({e}). Retrieving active sockets directly via psutil.")
                        connections, status = await self.get_active_connections(scan_id)
                        if status == "success" and not connections:
                            status = "success_empty"
                    else:
                        status = "failed"
            else:
                # Unauthenticated: Only collect if target is local
                if await is_local(target):
                    connections, status = await self.get_active_connections(scan_id)
                    if status == "success" and not connections:
                        status = "success_empty"
                else:
                    status = "skipped"

            # No observed connections: store open ports as derived data in their
            # own table so the report never presents them as observed traffic.
            if not connections:
                logger.info("No active network connections captured. Recording derived port data for open ports.")
                try:
                    open_ports = await self.db.get_ports(scan_id)
                    derived_rows = [
                        {
                            "ip_address": port_info["ip_address"],
                            "port": port_info["port"],
                            "service_name": port_info["service_name"]
                        }
                        for port_info in open_ports
                        if port_info["ip_address"] == target
                    ]
                    await self.db.add_derived_ports(scan_id, derived_rows)
                except Exception as db_err:
                    logger.error(f"Failed to store derived port data: {db_err}")

            await self.db.add_active_connections(
                scan_id, connections, status, host_id=host_id
            )
            logger.info(f"Collected {len(connections)} connections for scan {scan_id} (Status: {status})")
        except Exception as e:
            logger.error(f"Failed to collect and store active connections for scan {scan_id}: {e}")
            raise

    async def _scan_ports(self, ip: str, ports: List[int]) -> List[Tuple[int, Any]]:
        """Scan one host's ports with a bounded worker pool.

        Args:
            ip: Host to scan.
            ports: Ports to scan.

        Returns:
            (port, result) pairs in ascending port order. A port that raises is
            logged and skipped so one failure cannot lose the other results.
        """
        if not ports:
            return []

        queue: asyncio.Queue = asyncio.Queue()
        for port in ports:
            queue.put_nowait(port)

        collected: List[Tuple[int, Any]] = []

        async def worker() -> None:
            while True:
                try:
                    port = queue.get_nowait()
                except asyncio.QueueEmpty:
                    return
                try:
                    collected.append((port, await self.scan_port(ip, port)))
                except asyncio.CancelledError:
                    raise
                except Exception as e:
                    # Row 4: never a silent skip.
                    self._record_port_failure(
                        ip, port, f"{type(e).__name__}: {e}")

        workers = [
            asyncio.create_task(worker())
            for _ in range(min(len(ports), self.per_host_workers))
        ]
        try:
            await asyncio.gather(*workers)
        except asyncio.CancelledError:
            for task in workers:
                task.cancel()
            await asyncio.gather(*workers, return_exceptions=True)
            raise
        return sorted(collected, key=lambda item: item[0])

    async def scan_host(self, ip: str, scan_id: int, ports: List[int] = None,
                        alive: Optional[bool] = None,
                        hostname: Optional[str] = None) -> Optional[int]:
        """
        Scan a single host for open ports and common services, and store results in the database.

        Args:
            ip: The IP address to scan.
            scan_id: The ID of the scan this host belongs to.
            ports: List of ports to scan (if None, use DEFAULT_PORTS).
            alive: Liveness already established by discovery. When None the old
                rule (any open port means alive) is used.
        """
        if ports is None:
            ports = list(DEFAULT_PORTS)

        logger.info(f"Scanning host: {ip} on {len(ports)} ports")

        # Scan the ports with a fixed pool of workers. Creating one coroutine per
        # port meant -p 1-65535 built 65535 tasks at once for a single host.
        results = await self._scan_ports(ip, ports)

        # Process results
        open_ports = []
        for _port, result in results:
            if result is None:
                continue
            port_number, protocol, banner, service_info = result
            open_ports.append((port_number, protocol, banner, service_info))
            logger.debug(
                f"Open port found: {ip}:{port_number} ({protocol}) - "
                f"Banner: {banner[:50] if banner else 'None'}"
            )

        # If we found any open ports, consider the host alive. Discovery, when it
        # ran, is authoritative: a host can be alive with every scanned port shut.
        is_alive = alive if alive is not None else len(open_ports) > 0

        # Reverse DNS is best effort, bounded, and can never abort the host: the
        # DB write below always runs. A pinned hostname target keeps its
        # original name instead of a reverse lookup (SEC-02).
        if not hostname:
            hostname = await self.resolve_hostname(ip)

        # Store host information in the database. The host row and all of its
        # ports go in as one transaction under DatabaseManager's write lock, so
        # a host with many open ports costs one commit instead of one per port.
        try:
            ports_list = [
                {
                    "port_number": port,
                    "protocol": protocol,
                    "service_name": service_info.get("service_name", "unknown"),
                    "banner": banner,
                    "service_info": json.dumps(service_info) if service_info else None,
                }
                for port, protocol, banner, service_info in open_ports
            ]
            host_id = await self.db.add_host_with_ports(scan_id, ip, is_alive, hostname, ports_list)
            logger.info(f"Host {ip} stored with {len(open_ports)} open ports.")
        except asyncio.CancelledError:
            raise
        except Exception as e:
            logger.error(f"Failed to store host {ip} in database: {e}")
            return None

        # Additional layer only: the offline signatures in the report are unaffected.
        if scan_id and open_ports:
            await self._enrich_online_cves(host_id, open_ports)

        return host_id

    #: Largest range scanned without --force: an IPv4 /16 worth of addresses,
    #: applied by address count so IPv6 prefixes cannot slip past (SEC-03).
    MAX_RANGE_ADDRESSES = 65536

    def _validate_target_sizes(self, targets: List[str]) -> None:
        """Reject ranges over 65,536 addresses (either family) unless forced."""
        if self.force:
            return
        for target in targets:
            try:
                network = ipaddress.ip_network(target, strict=False)
            except ValueError:
                continue
            if network.num_addresses <= self.MAX_RANGE_ADDRESSES:
                continue
            raise ValueError(
                f"Target '{target}' is a /{network.prefixlen} range with an "
                f"estimated {network.num_addresses} addresses, which exceeds "
                f"the {self.MAX_RANGE_ADDRESSES}-address limit (an IPv4 /16). "
                f"Pass --force to scan larger ranges."
            )

    async def _resolve_once(self, hostname: str) -> List[str]:
        """Resolve a hostname a single time (A + AAAA), deduplicated.

        NET-01: bounded by ``dns_timeout`` via ``asyncio.wait_for``
        (custom resolver included); a hung resolver raises
        TimeoutError instead of stalling the scan.
        """
        return await resolve_forward_addresses(
            hostname, timeout=self.dns_timeout, resolver=self.resolver)

    async def _pin_hostname_targets(self, targets: List[str]) -> List[str]:
        """Replace hostname targets with pinned, exclusion-filtered addresses.

        SEC-02: resolution happens exactly once, before any connection, so
        exclusions apply to the resolved addresses and a later DNS change
        cannot widen the scope mid-scan. Every connection then goes to a
        pinned IP; the original hostname is kept for the host record.
        """
        pinned: List[str] = []
        for target in targets:
            try:
                ipaddress.ip_network(target, strict=False)
                pinned.append(target)
                continue
            except ValueError:
                pass
            hostname = target
            if hostname in self.resolved_hostnames:
                # Row 16: pre-resolved answers get the same exclusion
                # + special-use filtering as fresh ones; the scanner
                # never trusts a caller-supplied set blindly.
                allowed, dropped = filter_excluded_addresses(
                    list(self.resolved_hostnames[hostname]), self.exclude)
                allowed, special = filter_special_use_addresses(
                    allowed, hostname)
                dropped = dropped + special
                if not allowed:
                    raise ValueError(
                        f"Target '{hostname}' resolves only to excluded "
                        f"or special-use address(es): "
                        f"{', '.join(dropped)}.")
                self.resolved_hostnames[hostname] = allowed
            else:
                try:
                    resolved = await self._resolve_once(hostname)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    # NET-01: timeout vs NXDOMAIN vs resolver failure
                    # are named distinctly, never one generic wording.
                    reason = dns_failure_reason(exc, timeout=self.dns_timeout)
                    self.coverage["hosts"]["attempted"] += 1
                    self.coverage["hosts"]["skipped"] += 1
                    record_failure(self.coverage, "host", hostname,
                                   f"could not be resolved: {reason}")
                    self.limitations.add(
                        f"Hostname target '{hostname}' could not be "
                        f"resolved: {reason}; it was not scanned."
                    )
                    logger.warning(
                        f"Could not resolve target {hostname}: {reason}")
                    continue
                allowed, dropped = filter_excluded_addresses(resolved, self.exclude)
                # Row 2: hostname answers landing on loopback /
                # link-local (metadata) / multicast / unspecified
                # are dropped, never silently contacted; private
                # RFC1918 answers stay (internal assessments).
                allowed, special = filter_special_use_addresses(
                    allowed, hostname)
                dropped = dropped + special
                if resolved and not allowed:
                    raise ValueError(
                        f"Target '{hostname}' resolves only to excluded "
                        f"or special-use address(es): "
                        f"{', '.join(resolved)}."
                    )
                if not resolved:
                    self.coverage["hosts"]["attempted"] += 1
                    self.coverage["hosts"]["skipped"] += 1
                    record_failure(self.coverage, "host", hostname,
                                   "resolved to no address records")
                    self.limitations.add(
                        f"Hostname target '{hostname}' resolved to no "
                        f"address records; it was not scanned."
                    )
                    continue
                self.resolved_hostnames[hostname] = allowed
            for address in allowed:
                self._hostname_by_ip[address] = hostname
            note = (
                f"Hostname target '{hostname}' resolved once to "
                f"{', '.join(allowed)}; connections were pinned to those "
                f"addresses."
            )
            if dropped:
                note += (
                    f" Excluded/special-use resolved address(es) were "
                    f"not contacted: "
                    f"{', '.join(dropped)}."
                )
            self.limitations.add(note)
            pinned.extend(allowed)
        return pinned

    @staticmethod
    def _expands_to_multiple_hosts(targets: List[str]) -> bool:
        """True when the targets cover more than one host.

        Delegates to :func:`is_multi_host` so the credential guard and the
        discovery rule cannot disagree about what "a range" means.
        """
        unique = list(dict.fromkeys(targets))
        if len(unique) > 1:
            return True
        return is_multi_host(unique[0]) if unique else False

    def _iter_hosts(self, targets: List[str]) -> Iterator[str]:
        """Yield hosts lazily, each expanded address exactly once (NET-03).

        Overlapping targets (``/24`` + ``/25`` + a single address, or a
        hostname resolving into a scanned range) are deduplicated by
        address, first occurrence wins, exclusions still apply. The
        seen set holds one short string per unique address actually
        yielded: bounded by the 65,536-address range cap unless
        ``--force`` is used, in which case it grows with the unique
        addresses scanned (documented trade-off for exact dedup).
        """
        seen_targets = set()
        seen_addresses = set()
        for target in targets:
            if target in seen_targets:
                continue
            seen_targets.add(target)
            try:
                network = ipaddress.ip_network(target, strict=False)
            except ValueError:
                if target not in seen_addresses and not is_excluded(
                        target, self.exclude):
                    seen_addresses.add(target)
                    yield target
                continue
            for ip in network.hosts():
                address = str(ip)
                if address in seen_addresses:
                    continue
                if is_excluded(address, self.exclude):
                    continue
                seen_addresses.add(address)
                yield address

    async def _scan_host_and_collect(self, ip: str, scan_id: int, ports: List[int],
                                     credentials: Optional[Dict[str, str]] = None,
                                     use_discovery: bool = False) -> str:
        """Discover, scan and map one host, in that order.

        Returns the REL-01 outcome: "succeeded", "skipped" (discovery
        found no answer) or "failed" (host could not be stored).

        Discovery (when enabled for a range) happens first, so a dead address
        writes nothing, collects nothing and never receives credentials. The
        scan and the connection mapping stay sequential because the derived-port
        fallback reads this host's ports back from the database.
        """
        if use_discovery:
            self.discovery_stats["probed"] += 1
            if not await self.discover_host(ip):
                logger.debug(f"{ip} did not answer discovery probes; nothing stored")
                return "skipped"
            self.discovery_stats["alive"] += 1
            host_id = await self.scan_host(ip, scan_id, ports, alive=True)
        elif ip in self._hostname_by_ip:
            host_id = await self.scan_host(
                ip, scan_id, ports, hostname=self._hostname_by_ip[ip])
        else:
            host_id = await self.scan_host(ip, scan_id, ports)

        await self.collect_and_store_active_connections(
            scan_id, ip, credentials, host_id=host_id
        )
        if host_id is None:
            record_failure(self.coverage, "host", ip,
                           "host results could not be stored")
            self.limitations.add(
                f"Host scan for {ip} failed: results could not be stored. "
                "Results for this target are incomplete."
            )
            return "failed"
        return "succeeded"

    def _iter_work_items(self, targets: List[str], scan_id: int, ports: List[int],
                         credentials: Optional[Dict[str, str]] = None,
                         use_discovery: bool = False) -> Iterator[Tuple[Any, Tuple[Any, ...]]]:
        """Yield (callable, args) work items lazily over the target expansion."""
        for ip in self._iter_hosts(targets):
            # Connection mapping runs for every target: an unauthenticated
            # remote host records status "skipped" and falls back to derived
            # ports, which is what populates the report for public targets.
            yield (self._scan_host_and_collect, (ip, scan_id, ports, credentials, use_discovery))

    async def scan_targets(self, targets: List[str], scan_id: int, ports: List[int] = None, credentials: Optional[Dict[str, str]] = None) -> None:
        """
        Scan a list of target IP addresses or CIDR ranges.
        """
        if ports is None:
            ports = list(DEFAULT_PORTS)

        self._validate_target_sizes(targets)
        self.coverage = new_coverage()

        # Hostnames are resolved once and pinned to approved addresses
        # before anything connects (SEC-02).
        pinned_targets = await self._pin_hostname_targets(targets)

        # Discovery is only meaningful for a range: a single address or hostname
        # is scanned exactly as before.
        use_discovery = self.discovery and self._expands_to_multiple_hosts(targets)
        self.discovery_stats = {"probed": 0, "alive": 0}
        # SEC-02: --creds-all-hosts is enforced against the final
        # resolved/pinned host set, before anything is scanned. A
        # hostname that resolved to several addresses is a multi-host
        # credential target even though its target string looked single.
        if credentials and not self.creds_all_hosts:
            final_hosts = list(itertools.islice(
                self._iter_hosts(pinned_targets), 2))
            if len(final_hosts) > 1:
                raise ValueError(
                    "credentials would be sent to more than one host "
                    f"(final resolved target set includes "
                    f"{', '.join(final_hosts)}, ...). Pass "
                    "--creds-all-hosts to confirm."
                )
        # The auth-port guard applies to every host, single-host scans
        # included (SEC-02).
        self.scanned_ports = set(ports)
        self.auth_port_guard = True

        # Work items are generated lazily so large target ranges do not
        # exhaust memory.
        work_items = self._iter_work_items(
            pinned_targets, scan_id, ports, credentials, use_discovery)

        # Run at most host_concurrency hosts at once, keeping the task set
        # bounded as work completes instead of waiting for a whole batch (which
        # made the batch as slow as its slowest host).
        host_semaphore = asyncio.Semaphore(self.host_concurrency)
        running: set = set()

        async def run_one(fn, args):
            async with host_semaphore:
                self.coverage["hosts"]["attempted"] += 1
                try:
                    outcome = await fn(*args)
                except asyncio.CancelledError:
                    raise
                except Exception as e:
                    # One failing host must not stop the others, but the
                    # failure is counted and named (REL-01), never silent.
                    self.coverage["hosts"]["failed"] += 1
                    record_failure(self.coverage, "host", str(args[0]),
                                   f"{type(e).__name__}: {e}")
                    self.limitations.add(
                        f"Host scan failed for {args[0]}: "
                        f"{type(e).__name__}: {e}. Results for this "
                        "target are incomplete."
                    )
                    logger.warning(f"Host scan failed for {args[0]}: {e}")
                else:
                    if outcome in ("succeeded", "skipped", "failed"):
                        self.coverage["hosts"][outcome] += 1
                    else:
                        self.coverage["hosts"]["succeeded"] += 1

        try:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TaskProgressColumn(),
                transient=True,
            ) as progress:
                task_id = progress.add_task(description="Scanning network...", total=None)

                handled = 0
                for fn, args in work_items:
                    handled += 1
                    while len(running) >= self.host_concurrency:
                        _, running = await asyncio.wait(
                            running, return_when=asyncio.FIRST_COMPLETED
                        )
                    running.add(asyncio.create_task(run_one(fn, args)))
                    progress.update(task_id, advance=1)

                if running:
                    await asyncio.wait(running)

            non_answering = (self.discovery_stats["probed"]
                             - self.discovery_stats["alive"])
            if use_discovery and non_answering:
                self.limitations.add(
                    f"Discovery: {non_answering} of "
                    f"{self.discovery_stats['probed']} probed host(s) did "
                    f"not answer discovery ports "
                    f"{list(self.discovery_ports)} and were not scanned. "
                    "Non-answering does not prove a host is dead or "
                    "offline: firewalled/filtered hosts may be missed. "
                    "Use --no-discovery or --discovery-ports to widen "
                    "the probe set."
                )
            # Report an honest probed count: addresses examined, which differs
            # from the number of hosts stored once discovery is on.
            probed = self.discovery_stats["probed"] if use_discovery else handled
            try:
                await self.db.record_hosts_probed(scan_id, probed)
            except Exception as e:
                logger.warning(f"Could not record hosts probed for scan {scan_id}: {e}")
        except asyncio.CancelledError:
            for task in running:
                task.cancel()
            await asyncio.gather(*running, return_exceptions=True)
            raise
        finally:
            await self.close()
            await self._record_lookup_status(scan_id)

        if use_discovery:
            logger.info(
                f"Host discovery: {self.discovery_stats['probed']} probed, "
                f"{self.discovery_stats['alive']} alive"
            )

        logger.info("Network scanning and connection collection completed.")

    async def _record_lookup_status(self, scan_id: Optional[int]) -> None:
        """Persist whether the online layer worked or the offline fallback applied."""
        if not scan_id:
            return
        try:
            await self.db.record_online_lookup(
                scan_id,
                calls=self.lookup_stats.get("calls", 0),
                errors=self.lookup_stats.get("errors", 0),
                disabled=self.offline,
            )
            # ENRICH-01: per-source outcome beside the aggregate.
            if self.offline:
                status = {"circl": "disabled", "kev": "disabled",
                          "epss": "disabled"}
            else:
                status = dict(self.lookup_stats.get("source_status") or {})
            if status:
                await self.db.record_enrichment_status(scan_id, status)
        except Exception as e:
            logger.warning(f"Could not record online lookup status for scan {scan_id}: {e}")
