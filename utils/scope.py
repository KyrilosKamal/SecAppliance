"""Pure scope helpers: excludes, host counting and target classification.

No I/O and no global state, so the CLI can validate a scan's scope before it
touches the filesystem and the scanner can apply the same rules while running.
"""
import ipaddress
from typing import Iterable, List, Tuple

#: Ranges considered "internal": scanning them needs no authorization attestation.
#: CGNAT 100.64.0.0/10 is deliberately absent (row 29, v3.4.1): it is
#: ISP shared address space, so it requires attestation like public space.
INTERNAL_NETWORKS = tuple(
    ipaddress.ip_network(value)
    for value in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "fc00::/7",
        "::1/128",
        "fe80::/10",
    )
)


#: IPv6 transition prefixes embedding an IPv4 address, as
#: (base network, bit offset of the embedded IPv4 field). Mapped,
#: IPv4-compatible and NAT64 well-known embed in the low 32 bits;
#: NAT64 local-use (RFC 6052 /48) embeds at bits 48-80; 6to4 at 16-48.
#: Teredo is deliberately absent: its embedded fields name the Teredo
#: server/client mapping, not plainly the destination host.
_TRANSITION_PREFIXES = (
    (ipaddress.ip_network("::ffff:0:0/96"), 96),
    (ipaddress.ip_network("64:ff9b::/96"), 96),
    (ipaddress.ip_network("64:ff9b:1::/48"), 48),
    (ipaddress.ip_network("2002::/16"), 16),
    (ipaddress.ip_network("::/96"), 96),
)


def _embedded_ipv4(address):
    """Embedded IPv4 of a transition-form IPv6 address, else None.

    ``::`` and ``::1`` are the unspecified/loopback addresses, not
    IPv4-compatible forms of 0.0.0.0/0.0.0.1, and never unwrap.
    """
    if not isinstance(address, ipaddress.IPv6Address):
        return None
    if int(address) <= 1:
        return None
    for base, offset in _TRANSITION_PREFIXES:
        if address in base:
            return ipaddress.IPv4Address(
                (int(address) >> (128 - offset - 32)) & 0xFFFFFFFF)
    return None


def normalize_address(address):
    """Unwrap IPv4 embedded in IPv6 transition forms (FIND-05, row 1).

    ``::ffff:10.20.30.40`` (mapped), ``2002:0a14:1e28::`` (6to4),
    ``64:ff9b::10.20.30.40`` / ``64:ff9b:1:a14:1e28::`` (NAT64) and
    ``::10.20.30.40`` (IPv4-compatible) reach the same IPv4 host, so
    scope checks must compare the embedded IPv4 address — comparing
    the IPv6 form directly let each bypass an IPv4 exclusion.
    RFC 6052 network-specific NAT64 prefixes are not unwrapped (they
    are site-local configuration, documented limitation).
    """
    embedded = _embedded_ipv4(address)
    return embedded if embedded is not None else address


def normalize_network(network):
    """IPv4 form of a transition-form IPv6 network.

    The embedded IPv4 field starts at the transition prefix's offset,
    so a prefix of length ``p`` fixes the first ``p - offset``
    embedded bits (capped at a full /32). Networks broader than the
    transition space itself, or straddling its edge, pass through
    unchanged.
    """
    if not isinstance(network, ipaddress.IPv6Network):
        return network
    for base, offset in _TRANSITION_PREFIXES:
        if network.prefixlen < offset:
            continue
        if network.network_address not in base \
                or network.broadcast_address not in base:
            continue
        if base == ipaddress.ip_network("::/96") \
                and int(network.network_address) <= 1:
            # Compat networks covering :: / ::1 do not unwrap: those
            # are unspecified/loopback, not 0.0.0.0/0.0.0.1.
            continue
        embedded = (int(network.network_address)
                    >> (128 - offset - 32)) & 0xFFFFFFFF
        v4_prefix = min(32, network.prefixlen - offset)
        if v4_prefix:
            embedded &= (0xFFFFFFFF << (32 - v4_prefix)) & 0xFFFFFFFF
        else:
            embedded = 0
        return ipaddress.IPv4Network((embedded, v4_prefix))
    return network


#: Special-use ranges a *hostname resolution* must never silently land
#: on (row 2): loopback, link-local (incl. cloud metadata
#: 169.254.169.254), unspecified/this-host, multicast. Private RFC1918
#: stays allowed — internal assessments target it deliberately. An
#: operator who really wants these names the IP literal directly.
_SPECIAL_USE_NETWORKS = tuple(
    ipaddress.ip_network(value)
    for value in (
        "127.0.0.0/8", "::1/128",
        "169.254.0.0/16", "fe80::/10",
        "0.0.0.0/8", "::/128",
        "224.0.0.0/4", "ff00::/8",
    )
)


def special_use_reason(address: str):
    """Why ``address`` is special-use, or None (row 2 guard).

    Both the address as given and its unwrapped IPv4 form are checked,
    so a NAT64/mapped embedding of the metadata address is caught too.
    """
    try:
        parsed = ipaddress.ip_address(str(address).split("%", 1)[0])
    except ValueError:
        return "invalid address"
    for candidate in {parsed, normalize_address(parsed)}:
        for network in _SPECIAL_USE_NETWORKS:
            if candidate.version == network.version \
                    and candidate in network:
                return f"special-use address ({network})"
    return None


def filter_special_use_addresses(addresses, hostname: str):
    """Split hostname answers into (allowed, dropped) (row 2).

    ``localhost`` may resolve to loopback (that is its meaning) but
    not to link-local/metadata/multicast answers. Every other
    hostname loses special-use answers; private answers stay.
    """
    allowed: List[str] = []
    dropped: List[str] = []
    is_localhost = str(hostname).strip().lower().rstrip(".") == "localhost"
    for address in addresses:
        reason = special_use_reason(address)
        if reason and is_localhost:
            try:
                parsed = normalize_address(
                    ipaddress.ip_address(str(address).split("%", 1)[0]))
            except ValueError:
                parsed = None
            if parsed is not None and parsed.is_loopback:
                reason = None
        (dropped if reason else allowed).append(address)
    return allowed, dropped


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
            networks.append(normalize_network(
                ipaddress.ip_network(value, strict=False)))
        except ValueError as exc:
            raise ValueError(f"invalid --exclude value {value!r}: {exc}") from exc
    return networks


def is_excluded(ip_str: str, networks: Iterable[ipaddress._BaseNetwork]) -> bool:
    """Return True when the address falls inside any excluded network."""
    try:
        address = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    # FIND-05: compare both the address as given and its unwrapped
    # IPv4 form, against each network and its unwrapped form, so a
    # transition-form address cannot slip past an IPv4 exclusion
    # (and an IPv4 address cannot slip past a transition exclusion).
    candidates = {address, normalize_address(address)}
    for network in networks:
        for form in {network, normalize_network(network)}:
            if any(candidate.version == form.version
                   and candidate in form for candidate in candidates):
                return True
    return False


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
    excludes = [normalize_network(net) for net in (excludes or [])]
    try:
        raw_network = ipaddress.ip_network(target, strict=False)
    except ValueError:
        # A hostname: resolution happens in the scanner (SEC-02); as a pure
        # helper this can only report the single named target.
        return 1
    # Transition-form targets must NOT normalize for counting: the
    # scanner expands the IPv6 range itself via hosts(), whose
    # interval differs from the embedded IPv4 network's (NEW-02
    # 6to4; NEW-04 mapped: ::ffff:192.0.2.0/120 yields 255 hosts,
    # the IPv4 /24 only 254, and /126 yields 3 vs the /30's 2).
    # Preserve the original mapped/6to4 host interval and translate
    # IPv4 exclusions into the target's own address space below,
    # mirroring is_excluded()'s per-address unwrapping.
    network = normalize_network(raw_network)
    if isinstance(raw_network, ipaddress.IPv6Network) \
            and network != raw_network:
        # Any transition form (mapped/6to4/NAT64/compat): count the
        # IPv6 interval the scanner actually expands.
        network = raw_network

    first, last = _host_interval(network)
    # Overlapping exclusion intervals, clipped to the host interval.
    cuts = []
    for excluded in excludes:
        intervals = []
        if excluded.version == network.version:
            intervals.append((int(excluded.network_address),
                              int(excluded.broadcast_address)))
        elif network.version == 6 and excluded.version == 4:
            # The IPv4 exclusion also covers every transition form
            # embedding it (mapped, 6to4, NAT64 WKP + local-use,
            # IPv4-compatible). Each is one contiguous interval:
            # prefix bits, embedded field, then the free suffix.
            embedded = int(excluded.network_address)
            span = int(excluded.broadcast_address) - embedded
            for base, offset in _TRANSITION_PREFIXES:
                shift = 128 - offset - 32
                base_int = int(base.network_address)
                intervals.append((
                    base_int | (embedded << shift),
                    base_int | ((embedded + span) << shift)
                    | ((1 << shift) - 1)))
        for raw_first, raw_last in intervals:
            cut_first = max(first, raw_first)
            cut_last = min(last, raw_last)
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
        network = normalize_network(
            ipaddress.ip_network(target, strict=False))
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
