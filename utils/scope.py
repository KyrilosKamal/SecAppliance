"""Pure scope helpers: excludes, host counting and target classification.

No I/O and no global state, so the CLI can validate a scan's scope before it
touches the filesystem and the scanner can apply the same rules while running.
"""
import ipaddress
from typing import Iterable, List, Tuple

#: Ranges considered "internal": scanning them needs no authorization attestation.
INTERNAL_NETWORKS = tuple(
    ipaddress.ip_network(value)
    for value in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "100.64.0.0/10",
        "fc00::/7",
        "::1/128",
        "fe80::/10",
    )
)


def parse_excludes(values: Iterable[str]) -> List[ipaddress._BaseNetwork]:
    """Parse ``--exclude`` values (an IP or a CIDR) into networks.

    Args:
        values: Raw option values.

    Returns:
        One network per value; a bare IP becomes a /32 or /128.

    Raises:
        ValueError: Naming the offending value.
    """
    networks: List[ipaddress._BaseNetwork] = []
    for value in values or []:
        try:
            networks.append(ipaddress.ip_network(value, strict=False))
        except ValueError as exc:
            raise ValueError(f"invalid --exclude value {value!r}: {exc}") from exc
    return networks


def is_excluded(ip_str: str, networks: Iterable[ipaddress._BaseNetwork]) -> bool:
    """Return True when the address falls inside any excluded network."""
    try:
        address = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(address in network for network in networks)


def filter_excluded_addresses(
        addresses: Iterable[str],
        excludes: Iterable[ipaddress._BaseNetwork]) -> Tuple[List[str], List[str]]:
    """Split resolved addresses into (allowed, excluded), preserving order.

    Used after hostname resolution (SEC-02): an excluded address must never
    be contacted, even when it arrived via DNS rather than the command line.
    """
    networks = list(excludes or [])
    allowed: List[str] = []
    excluded: List[str] = []
    for address in addresses:
        (excluded if is_excluded(address, networks) else allowed).append(address)
    return allowed, excluded


def _host_interval(network) -> Tuple[int, int]:
    """Inclusive [first, last] integer interval ``network.hosts()`` yields.

    Mirrors the stdlib semantics exactly: IPv4 excludes network/broadcast
    except /31 and /32; IPv6 excludes the subnet-router anycast address
    except /127 and /128.
    """
    first = int(network.network_address)
    last = int(network.broadcast_address)
    if network.version == 4:
        if network.prefixlen <= 30:
            return first + 1, last - 1
        return first, last
    if network.prefixlen <= 126:
        return first + 1, last
    return first, last


def count_hosts(target: str, excludes: Iterable[ipaddress._BaseNetwork] = (),
                limit: int = 0) -> int:
    """Count the hosts a target expands to, minus the excluded ones.

    Pure range arithmetic (SEC-04): the host interval minus the overlapping
    exclusion intervals, so counting a fully excluded /8 — or an IPv6 /64 —
    is instant instead of enumerating every address. Counting also stops at
    ``limit + 1``; callers only need to know that the limit is exceeded.

    Args:
        target: CIDR range, single address or hostname.
        excludes: Networks to leave out.
        limit: Stop once this many hosts are counted (0 means count all).

    Returns:
        The number of hosts that would be scanned (capped at ``limit + 1``).
    """
    excludes = list(excludes or [])
    try:
        network = ipaddress.ip_network(target, strict=False)
    except ValueError:
        # A hostname: resolution happens in the scanner (SEC-02); as a pure
        # helper this can only report the single named target.
        return 1

    first, last = _host_interval(network)
    # Overlapping exclusion intervals, clipped to the host interval.
    cuts = []
    for excluded in excludes:
        if excluded.version != network.version:
            continue
        cut_first = max(first, int(excluded.network_address))
        cut_last = min(last, int(excluded.broadcast_address))
        if cut_first <= cut_last:
            cuts.append((cut_first, cut_last))
    cuts.sort()

    ceiling = limit + 1 if limit and limit > 0 else None
    counted = 0
    cursor = first
    for cut_first, cut_last in cuts:
        if cut_first > cursor:
            counted += cut_first - cursor
            if ceiling is not None and counted >= ceiling:
                return ceiling
        cursor = max(cursor, cut_last + 1)
        if cursor > last:
            return counted
    counted += last - cursor + 1
    if ceiling is not None and counted >= ceiling:
        return ceiling
    return counted


def is_internal_target(target: str) -> bool:
    """Return True when the target is entirely inside internal address space.

    A CIDR is internal only when the WHOLE network sits inside an internal
    range, so ``0.0.0.0/0`` and ``10.0.0.0/7`` are external. ``localhost`` is
    internal; every other hostname is treated as external.

    Args:
        target: CIDR range, single address or hostname.

    Returns:
        True when no authorization attestation is required.
    """
    if target.strip().lower() == "localhost":
        return True
    try:
        network = ipaddress.ip_network(target, strict=False)
    except ValueError:
        return False  # any other hostname

    for internal in INTERNAL_NETWORKS:
        if network.version != internal.version:
            continue
        # Same version checked above; narrow for the type checker.
        if isinstance(network, ipaddress.IPv4Network) and isinstance(
                internal, ipaddress.IPv4Network):
            if network.subnet_of(internal):
                return True
        elif isinstance(network, ipaddress.IPv6Network) and isinstance(
                internal, ipaddress.IPv6Network):
            if network.subnet_of(internal):
                return True
    return False

def build_scope(*, target: str, exclude, max_hosts: int, rate: float,
                discovery: bool, discovery_timeout: float, offline: bool,
                credentialed: bool, auth_type, creds_all_hosts: bool,
                authorized: bool, web_ports, ports_count: int,
                allow_insecure_winrm_http: bool, accept_invalid_certs: bool,
                accept_unknown_hosts: bool, resolved_addresses=None,
                discovery_ports=(), ports=(), force: bool = False,
                dns_timeout=None) -> dict:
    """Build the scope record stored with a scan.

    Contains only scan parameters: never credentials, never the username, never
    anything read from the environment beyond these explicit arguments.

    SCOPE-01: the full network port list (``ports``, additive beside
    the historical ``ports_count``), the ``force`` flag and the DNS
    timeout are recorded, so the report shows exactly what was asked
    for — a count alone cannot reproduce a scan.
    """
    port_list = [int(port) for port in ports]
    return {
        "target": target,
        "exclude": list(exclude or []),
        "max_hosts": int(max_hosts),
        "rate": float(rate),
        "discovery": bool(discovery),
        "discovery_timeout": float(discovery_timeout),
        "offline": bool(offline),
        "credentialed": bool(credentialed),
        "auth_type": auth_type if credentialed else None,
        "creds_all_hosts": bool(creds_all_hosts),
        "authorized": bool(authorized),
        "web_ports": [int(port) for port in web_ports],
        # Full network port list (SCOPE-01); ports_count is kept for
        # readers of older records and equals len(ports) when recorded.
        "ports": port_list,
        "ports_count": int(ports_count) if not port_list else len(port_list),
        "force": bool(force),
        "dns_timeout": (float(dns_timeout)
                        if dns_timeout is not None else None),
        "allow_insecure_winrm_http": bool(allow_insecure_winrm_http),
        "accept_invalid_certs": bool(accept_invalid_certs),
        "accept_unknown_hosts": bool(accept_unknown_hosts),
        # Addresses a hostname target resolved to (pinned for the scan);
        # empty for IP/CIDR targets. Recorded so the report shows exactly
        # which addresses were in scope (SEC-02).
        "resolved_addresses": list(resolved_addresses or []),
        # Effective discovery probe set (defaults + --discovery-ports
        # + web ports, NET-01); empty in records from older versions.
        "discovery_ports": [int(port) for port in discovery_ports],
    }
