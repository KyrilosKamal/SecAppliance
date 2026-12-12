"""Pure scope helpers: excludes, host counting and target classification.

No I/O and no global state, so the CLI can validate a scan's scope before it
touches the filesystem and the scanner can apply the same rules while running.
"""
import ipaddress
import itertools
from typing import Iterable, List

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


def count_hosts(target: str, excludes: Iterable[ipaddress._BaseNetwork] = (),
                limit: int = 0) -> int:
    """Count the hosts a target expands to, minus the excluded ones.

    Counting stops at ``limit + 1`` so a /8 with ``--max-hosts 10`` returns
    immediately instead of walking the whole range; callers only need to know
    that the limit is exceeded.

    Args:
        target: CIDR range, single address or hostname.
        excludes: Networks to leave out.
        limit: Stop once this many hosts are counted (0 means count all).

    Returns:
        The number of hosts that would be scanned.
    """
    excludes = list(excludes or [])
    try:
        network = ipaddress.ip_network(target, strict=False)
    except ValueError:
        # A hostname is a single target; it cannot be an excluded IP range.
        return 1

    ceiling = limit + 1 if limit and limit > 0 else None
    hosts = iter(network.hosts())
    if not excludes and ceiling is not None:
        # Nothing to filter: cap the generator itself so a huge range is cheap.
        hosts = itertools.islice(hosts, ceiling)

    counted = 0
    for host in hosts:
        if is_excluded(str(host), excludes):
            continue
        counted += 1
        if ceiling is not None and counted >= ceiling:
            break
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
                accept_unknown_hosts: bool) -> dict:
    """Build the scope record stored with a scan.

    Contains only scan parameters: never credentials, never the username, never
    anything read from the environment beyond these explicit arguments.
    """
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
        "ports_count": int(ports_count),
        "allow_insecure_winrm_http": bool(allow_insecure_winrm_http),
        "accept_invalid_certs": bool(accept_invalid_certs),
        "accept_unknown_hosts": bool(accept_unknown_hosts),
    }
