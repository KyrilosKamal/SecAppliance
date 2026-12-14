import aiohttp
import asyncio
import errno
import ipaddress
import socket
import ssl
from pathlib import Path
from typing import List, Dict, Any, Optional, Set, Tuple
from urllib.parse import urljoin, urlsplit

from utils.logger import logger
from utils.net_utils import (
    dns_failure_reason,
    format_target,
    resolve_forward_addresses,
)
from utils.scope import (
    filter_special_use_addresses, is_excluded, normalize_address,
    normalize_network,
)
from core.coverage import new_coverage, record_failure
from core.database import DatabaseManager
from core.signatures import load_signatures_file
from core.online_cve import lookup_with_cache, truncation_limitation
from core.tls_scanner import (
    analyze_certificate,
    certificate_findings,
    is_ip_address,
    STATIC_LIMITATION,
    cipher_findings,
    peer_ip_from_transport,
    peer_ip_from_writer,
    pinned_connect,
    protocol_findings,
    scan_ciphers,
    scan_limitations,
    scan_protocols,
)


#: WEB-04: static/configuration coverage only. Stated in every report's
#: limitations (and README/website) so absence of findings is never
#: read as application-security assurance.
WEB_COVERAGE_NOTE = (
    "Web coverage is static/configuration only (security headers, TLS "
    "certificate/protocol/cipher configuration, Server disclosure). "
    "Not tested: SQL injection, XSS, authentication bypass, SSRF, "
    "file upload, business logic, and API/DAST active exploitation."
)

#: NEW-05: explicit certificate-inspection outcomes. Conflating them
#: reported a connected backend with no/unparseable certificate (or
#: an analyser crash) as "could not connect", hiding what failed.
CERT_CONNECTION_FAILED = "connection_failed"
CERT_MISSING = "certificate_missing"
CERT_UNPARSEABLE = "certificate_unparseable"
CERT_ANALYSIS_FAILED = "certificate_analysis_failed"
CERT_INSPECTED = "certificate_inspected"

_CERT_STATE_REASONS = {
    CERT_CONNECTION_FAILED:
        "certificate inspection could not connect to that validated "
        "address; its certificate was not assessed.",
    CERT_MISSING:
        "the connection presented no peer certificate; its "
        "certificate checks were not assessed.",
    CERT_UNPARSEABLE:
        "the peer certificate could not be parsed; its "
        "certificate checks were not assessed.",
    CERT_ANALYSIS_FAILED:
        "certificate analysis failed unexpectedly; its "
        "certificate checks were not assessed.",
}


def _resolve_path(path: str) -> Path:
    """Resolve a config path, honoring relative paths from the project root."""
    if Path(path).is_absolute():
        return Path(path)
    return Path(__file__).parent.parent / path


def _is_connection_refused(error: BaseException) -> bool:
    """True when the target actively refused: no service listening.

    aiohttp surfaces this as ClientConnectorError wrapping the OS
    error, not as a bare ConnectionRefusedError.
    """
    if isinstance(error, ConnectionRefusedError):
        return True
    os_error = getattr(error, "os_error", None)
    return isinstance(os_error, ConnectionRefusedError) or (
        getattr(os_error, "errno", None) == errno.ECONNREFUSED)


#: Referrer-Policy values defined by the W3C spec.
_REFERRER_POLICIES = frozenset({
    "no-referrer", "no-referrer-when-downgrade", "origin",
    "origin-when-cross-origin", "same-origin", "strict-origin",
    "strict-origin-when-cross-origin", "unsafe-url",
})


def _csp_directives(value: str) -> dict:
    """Parse one CSP policy into {directive: [sources]} (lowercased).

    Duplicate directives: the first occurrence wins and later ones are
    ignored, per the CSP spec (WEB-02).
    """
    directives = {}
    for part in str(value).split(";"):
        tokens = part.strip().split()
        if tokens and tokens[0].lower() not in directives:
            directives[tokens[0].lower()] = [t.lower() for t in tokens[1:]]
    return directives


def _csp_policies(value) -> List[dict]:
    """Parse a CSP header value (or list of header values) into policies.

    Multiple ``Content-Security-Policy`` headers are separate policies
    that browsers enforce together (intersection).
    """
    if value is None:
        return []
    values = list(value) if isinstance(value, (list, tuple)) else [value]
    return [_csp_directives(item) for item in values if str(item).strip()]


def csp_frame_ancestors_restricts(value) -> bool:
    """True when CSP frame-ancestors actually restricts framing.

    ``frame-ancestors *`` restricts nothing and must not suppress the
    missing-X-Frame-Options finding. With multiple policies, framing
    must be allowed by every policy, so one restrictive
    frame-ancestors is enough to restrict.
    """
    for directives in _csp_policies(value):
        sources = directives.get("frame-ancestors")
        if sources and "*" not in sources:
            return True
    return False


#: Weak CSP sources checked in each effective directive.
_CSP_WEAK = ("*", "'unsafe-inline'", "'unsafe-eval'")

#: Effective-directive fallback chains (WEB-02): the first directive
#: present in a policy governs that category. ``script-src`` overrides
#: ``default-src`` for scripts; the ``-elem``/``-attr`` directives
#: override ``script-src``/``style-src`` for elements/attributes.
_CSP_CHAINS = (
    # (label, chain, weak sources that matter, nonce/hash rescues inline)
    ("script-src-elem",
     ("script-src-elem", "script-src", "default-src"),
     ("*", "'unsafe-inline'"), True),
    ("script-src-attr",
     ("script-src-attr", "script-src", "default-src"),
     ("'unsafe-inline'",), True),
    ("script-src",
     ("script-src", "default-src"),
     ("'unsafe-eval'",), False),
    ("style-src-elem",
     ("style-src-elem", "style-src", "default-src"),
     ("*", "'unsafe-inline'"), True),
    ("style-src-attr",
     ("style-src-attr", "style-src", "default-src"),
     ("'unsafe-inline'",), True),
)


def _csp_weak_sources(directives: dict, chain, weak, nonce_rescue):
    """(Weak sources allowed, category governed?) for one policy/category.

    No directive in the chain means the category is unrestricted, so
    every weak source is allowed by this policy — but the policy does
    not govern the category, so a lone unrestricted category is not
    itself a finding (it only fails to rescue another policy). A
    nonce/hash source (or ``'strict-dynamic'``) makes browsers ignore
    ``'unsafe-inline'`` for script/style elements, so it is not
    effective there.
    """
    sources = None
    governing = None
    for directive in chain:
        if directive in directives:
            sources = directives[directive]
            governing = directive
            break
    if sources is None:
        return set(weak), False
    allowed = {src for src in sources if src in weak}
    # A nonce/hash rescues 'unsafe-inline' in script-src/style-src
    # (and their -elem forms); an explicit -attr directive stating
    # 'unsafe-inline' is a deliberate handler/style-attribute opening
    # that a nonce does not close.
    if nonce_rescue and governing and not governing.endswith("-attr") \
            and "'unsafe-inline'" in allowed:
        if any(src.startswith(("'nonce-", "'sha256-", "'sha384-",
                                "'sha512-"))
               or src == "'strict-dynamic'" for src in sources):
            allowed.discard("'unsafe-inline'")
            if "'strict-dynamic'" in sources:
                # Host allowlists (including *) are ignored too.
                allowed.discard("*")
    return allowed, True


def _validate_csp(value):
    """Effective-CSP weakness reason, or None (WEB-02).

    Multiple policies intersect: a weak source is only a finding when
    it is effectively allowed by *every* policy, because any one
    policy that blocks it blocks it in the browser. A policy with no
    directive for a category restricts nothing there and therefore
    does not rescue another policy's weakness.
    """
    policies = _csp_policies(value)
    if not policies:
        return "policy is empty"
    for label, chain, weak, nonce_rescue in _CSP_CHAINS:
        effective = None
        governed = False
        for directives in policies:
            allowed, category_governed = _csp_weak_sources(
                directives, chain, weak, nonce_rescue)
            governed = governed or category_governed
            effective = allowed if effective is None else effective & allowed
            if not effective:
                break
        if effective and governed:
            ordered = [src for src in _CSP_WEAK if src in effective]
            return f"effective {label} allows {', '.join(ordered)}"
    return None


def validate_header_value(name: str, value):
    """Check a security header's VALUE, not just its presence (WEB-02).

    ``value`` is the header value, or a list of values when the header
    was sent more than once (CSP policies intersect; Referrer-Policy
    tokens concatenate in order). Returns None when the value is
    effective, else a short reason the policy is invalid/ineffective
    (or, for Referrer-Policy ``unsafe-url``, valid but weak).
    Conservative by design: only clear failures are flagged, never
    inferred application security.
    """
    if name == "Content-Security-Policy":
        return _validate_csp(value)
    values = list(value) if isinstance(value, (list, tuple)) else [value]
    text = ", ".join(str(item).strip() for item in values)
    lowered = text.lower()
    if name == "Strict-Transport-Security":
        for directive in lowered.split(";"):
            directive = directive.strip()
            if directive.startswith("max-age"):
                _, _, raw = directive.partition("=")
                try:
                    max_age = int(raw.strip().strip('"'))
                except ValueError:
                    return "max-age is not a number"
                if max_age <= 0:
                    return "max-age=0 disables HSTS"
                if max_age < 31536000:
                    return "max-age is below one year (31536000)"
                return None
        return "no max-age directive"
    if name == "X-Frame-Options":
        if lowered in ("deny", "sameorigin"):
            return None
        return "value is not DENY or SAMEORIGIN"
    if name == "X-Content-Type-Options":
        return None if lowered == "nosniff" else "value is not nosniff"
    if name == "Referrer-Policy":
        # The header may carry a fallback list; browsers apply the
        # LAST recognized token (WEB-03). ``unsafe-url`` is a valid
        # policy but a weak one: it sends the full URL cross-origin.
        tokens = [t.strip() for t in lowered.split(",") if t.strip()]
        recognized = [t for t in tokens if t in _REFERRER_POLICIES]
        if not recognized:
            return "value is not a recognized Referrer-Policy"
        if recognized[-1] == "unsafe-url":
            return ("unsafe-url is valid but weak: it leaks the full "
                    "URL to other origins in the Referer header")
        return None
    return None



class PinnedResolver(aiohttp.abc.AbstractResolver):
    """aiohttp resolver that only returns pre-validated addresses (SEC-01).

    The mapping is filled per fetch, per hop, with exactly the addresses
    that passed the exclusion/scope checks for that hop. A hostname that
    was never validated raises instead of falling back to system DNS, so
    a DNS answer that changes between validation and connection (or a
    redirect to an unvalidated name) can never widen where the scanner
    connects. The URL keeps the original hostname, so aiohttp still
    sends the original Host header and TLS SNI / certificate hostname.
    """

    def __init__(self, pinned=None):
        self.pinned: Dict[str, List[str]] = {
            str(host).lower().rstrip("."): list(addresses)
            for host, addresses in (pinned or {}).items()
        }

    def pin(self, hostname: str, addresses: List[str]) -> None:
        self.pinned[str(hostname).lower().rstrip(".")] = list(addresses)

    async def resolve(self, host, port=0, family=socket.AF_UNSPEC):
        addresses = self.pinned.get(str(host).lower().rstrip("."))
        if not addresses:
            raise OSError(
                f"refusing to resolve unvalidated hostname {host!r}: "
                "no pinned addresses (SEC-01)")
        entries = []
        for address in addresses:
            parsed = ipaddress.ip_address(address)
            addr_family = (socket.AF_INET6 if parsed.version == 6
                           else socket.AF_INET)
            if family not in (socket.AF_UNSPEC, addr_family):
                continue
            entries.append({
                "hostname": host,
                "host": address,
                "port": port,
                "family": addr_family,
                "proto": 0,
                "flags": socket.AI_NUMERICHOST,
            })
        if not entries:
            raise OSError(
                f"no pinned address for {host!r} in the requested family")
        return entries

    async def close(self) -> None:
        return None


class _PeerCapturingConnector(aiohttp.TCPConnector):
    """TCPConnector recording each connection's actual peer (FIND-02).

    aiohttp releases ``response.connection`` once a small body reaches
    EOF, so the peer is captured here, from the transport of the very
    connection handed to the request, before any response processing.
    ``force_close`` (set by the caller) means no pooled reuse, so the
    last captured peer is the hop that produced the response.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.peers: List[Optional[str]] = []

    async def connect(self, req, traces, timeout):
        connection = await super().connect(req, traces, timeout)
        self.peers.append(
            peer_ip_from_transport(getattr(connection, "transport", None)))
        return connection


class WebScanner:
    #: Conventional HTTPS ports: assumed TLS without spending a probe handshake.
    KNOWN_TLS_PORTS = frozenset({443, 8443})

    #: Maximum redirect hops followed, each scope-checked (SEC-01).
    MAX_REDIRECTS = 5

    def __init__(self, db_manager: DatabaseManager, signatures_path: str = "config/signatures.json", timeout: int = 10, accept_invalid_certs: bool = False, tls_probe_timeout: float = 3.0, offline: bool = True, web_concurrency: int = 20, rate_limiter=None, exclude=None, authorized_targets=None, resolver=None, dns_timeout: float = 2.0, authorized_hostname_addresses=None):
        """
        Initialize the web scanner.

        Args:
            db_manager: Instance of DatabaseManager for storing vulnerabilities.
            signatures_path: Path to the JSON file containing security signatures.
            timeout: Timeout in seconds for HTTP requests.
            accept_invalid_certs: When True, skip TLS certificate validation when
                fetching headers. When False (default), certificates are verified.
            tls_probe_timeout: Timeout in seconds for the TLS handshake probe used
                to detect HTTPS on ports other than 443/8443.
            offline: Skip the outbound CIRCL lookup for Server headers and rely on
                the offline signature mapping only.
            web_concurrency: Maximum hosts web-scanned at the same time.
            rate_limiter: Shared limiter for new connection attempts.
            exclude: Networks a redirect must never lead into (SEC-01).
            authorized_targets: Original target strings (IP, CIDR or
                hostname); a redirect may only leave the original host for a
                destination inside this scope.
            resolver: Async callable hostname -> [addresses] for checking
                redirect destinations; None uses bounded forward DNS.
            dns_timeout: Seconds to wait for one forward DNS lookup
                (redirect/initial-target scope checks, NET-01).
            authorized_hostname_addresses: Mapping hostname -> the
                address set approved for it at target-resolution time
                (FIND-03). A redirect to an authorized hostname is
                followed only when every freshly resolved address is
                still in that set (or in an authorized network);
                hostname equality alone never authorizes a changed
                DNS answer. Without a supplied set, the first
                validated resolution in this scanner is pinned as the
                approved set and later answers must stay inside it.
        """
        self.db = db_manager
        self.timeout = aiohttp.ClientTimeout(total=timeout)
        # Checks that could not run, stored with the scan and shown in
        # the report. Initialised before signature loading so INV-05
        # validation failures land here, not only in the log.
        self.limitations: Set[str] = set()
        self.coverage = new_coverage()
        self.signature_errors: List[str] = []
        self._failed_header_checks: Dict[Tuple[str, int], str] = {}
        self.signatures = self._load_signatures(signatures_path)
        for error in self.signature_errors:
            record_failure(self.coverage, "signature", signatures_path,
                           error)
        self.accept_invalid_certs = accept_invalid_certs
        self.tls_probe_timeout = tls_probe_timeout
        self.offline = offline
        self.web_concurrency = max(1, web_concurrency)
        self.rate_limiter = rate_limiter
        self.exclude = list(exclude or [])
        self.resolver = resolver
        self.dns_timeout = dns_timeout
        # Redirect scope (SEC-01): authorized networks + hostnames.
        self._authorized_networks = []
        self._authorized_hostnames: Set[str] = set()
        for target in authorized_targets or []:
            try:
                self._authorized_networks.append(normalize_network(
                    ipaddress.ip_network(target, strict=False)))
            except ValueError:
                self._authorized_hostnames.add(str(target).lower().rstrip("."))
        # FIND-03: approved address set per hostname (normalized).
        self._approved_hostname_addresses: Dict[str, Set[str]] = {}
        for name, addrs in (authorized_hostname_addresses or {}).items():
            key = str(name).lower().rstrip(".")
            approved = set()
            for addr in addrs or []:
                try:
                    approved.add(str(normalize_address(
                        ipaddress.ip_address(str(addr).strip("[]")))))
                except ValueError:
                    continue
            if approved:
                self._approved_hostname_addresses[key] = approved
                self._authorized_hostnames.add(key)
        # Ports the operator asked to web-scan; set by scan_targets.
        self._authorized_ports: Set[int] = set()
        # Outbound CIRCL request counters shared with the report's provenance note.
        self.lookup_stats: Dict[str, Any] = {
            "calls": 0, "errors": 0, "records_returned": 0, "cap_hit": 0,
            "source_status": {}}
        # (host, port) -> final URL after approved redirects (WEB-01),
        # so scan_host can assess/limit the final TLS endpoint even
        # when the header check produced no findings.
        self._final_urls: Dict[Tuple[str, int], str] = {}
        # Row 10: original URLs whose redirect chain downgraded
        # https -> http at some hop (final may upgrade again).
        self._downgrade_chains: Set[str] = set()
        # (host, port) -> scope-validated addresses for that endpoint
        # (SEC-04), preserved from HTTP/redirect validation (or from
        # the TLS probe's own validation) so every TLS connection is
        # pinned to a validated address instead of re-resolving the
        # hostname through system DNS at connect time.
        self._validated_endpoints: Dict[Tuple[str, int], List[str]] = {}
        # (host, port) -> (original_url, final_url) context for TLS
        # findings on a final redirect endpoint (WEB-04).
        self._tls_context: Dict[Tuple[str, int], Tuple[str, str]] = {}
        self.session: Optional[aiohttp.ClientSession] = None
        # (host, port) -> whether that service speaks TLS, so each port is probed once
        self._tls_cache: Dict[Tuple[str, int], bool] = {}
        # Track processed vulnerabilities to avoid duplicates
        self.processed_vulns: Set[Tuple] = set()
        # One local-capability warning per scanner instance, not per host.
        self._tls_local_warned = False

    def _load_signatures(self, signatures_path: str) -> Dict[str, Any]:
        """Load and validate signatures (INV-05, shared validator).

        Invalid entries are dropped and recorded as scan limitations:
        a broken signature file must never read as a clean scan.
        """
        cleaned, errors = load_signatures_file(
            _resolve_path(signatures_path))
        self.signature_errors = errors
        for error in errors:
            self.limitations.add(
                f"Signature validation failed ({signatures_path}): "
                f"{error}. The affected checks were not run."
            )
        return cleaned

    async def __aenter__(self):
        """Async context manager entry."""
        self.session = aiohttp.ClientSession(timeout=self.timeout)
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Async context manager exit."""
        if self.session:
            await self.session.close()

    def _get_ssl_context(self, verify: bool) -> ssl.SSLContext:
        """Build an SSL context, optionally with verification disabled."""
        context = ssl.create_default_context()
        if not verify:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        return context

    @staticmethod
    def _endpoint_key(host: str, port: int) -> Tuple[str, int]:
        name = str(host).strip().lower().rstrip(".")
        if name.startswith("[") and name.endswith("]"):
            name = name[1:-1]
        return (name, port)

    def _preserve_validated(self, host: str, port: int,
                            addresses: List[str]) -> None:
        """Keep an endpoint's validated address set for TLS probes."""
        self._validated_endpoints[self._endpoint_key(host, port)] = \
            list(addresses)

    async def _addresses_for_tls(self, host: str, port: int,
                                 addresses: Optional[List[str]] = None
                                 ) -> List[str]:
        """The validated address set a TLS probe may connect to (SEC-04).

        Explicit addresses and the set preserved from HTTP/redirect
        validation win; otherwise the endpoint is validated once here
        (the same exclusion-checked resolution the header fetch uses)
        and preserved. Raises ValueError when no validated set is
        available — callers fail closed and never fall back to system
        DNS for a hostname.
        """
        if addresses is not None:
            validated = list(addresses)
            if not validated:
                raise ValueError("no validated addresses were supplied")
            for address in validated:
                try:
                    ipaddress.ip_address(address)
                except ValueError:
                    raise ValueError(
                        "validated address set contains an invalid "
                        "address") from None
            if any(is_excluded(address, self.exclude)
                   for address in validated):
                raise ValueError("destination is excluded")
            self._preserve_validated(host, port, validated)
            return validated
        preserved = self._validated_endpoints.get(
            self._endpoint_key(host, port))
        if preserved:
            return list(preserved)
        name = str(host).strip()
        if name.startswith("[") and name.endswith("]"):
            name = name[1:-1]
        validated = await self._validated_addresses(name)
        self._preserve_validated(host, port, validated)
        return validated

    async def _is_tls_port(self, host: str, port: int,
                           addresses: Optional[List[str]] = None) -> bool:
        """Return True when the service on ``port`` speaks TLS.

        Ports 443/8443 are assumed TLS without a probe. Every other port is probed
        with a short unverified handshake, so HTTPS on a non-standard port is
        detected instead of being assumed to be plain HTTP. Results are cached per
        (host, port) for the lifetime of the scanner.
        """
        if port in self.KNOWN_TLS_PORTS:
            return True

        key = (host, port)
        cached = self._tls_cache.get(key)
        if cached is not None:
            return cached

        # TLS-04: probe with a legacy-tolerant context (min TLSv1,
        # ALL:@SECLEVEL=0, like tls_scanner's pinned probes) so a
        # TLS-1.0-only service on a nonstandard port is identified as
        # TLS instead of being misclassified as plain HTTP.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            context.minimum_version = ssl.TLSVersion.TLSv1
        except (ValueError, ssl.SSLError):
            pass
        try:
            context.set_ciphers("ALL:@SECLEVEL=0")
        except ssl.SSLError:
            pass
        # SEC-04: the probe connects only to a validated address,
        # preserving the hostname for SNI. Without a validated set it
        # does not run (and is not cached as a probe result).
        try:
            validated = await self._addresses_for_tls(host, port, addresses)
        except ValueError as exc:
            self._record_limitations([
                f"TLS probe for {format_target(host, port)} was not "
                f"tested: no validated addresses ({exc}); the endpoint "
                "was not contacted."
            ])
            return False
        tls = False
        writer = None
        if self.rate_limiter is not None:
            await self.rate_limiter.acquire()
        try:
            _, writer = await asyncio.wait_for(
                pinned_connect(host, port, context, validated,
                               timeout=self.tls_probe_timeout),
                timeout=self.tls_probe_timeout,
            )
            tls = True
        except asyncio.TimeoutError:
            # Row 11: a probe *timeout* is not evidence of plain
            # HTTP (refused/protocol errors are). State it as
            # not-tested and do not cache it as "not TLS".
            self._record_limitations([
                f"TLS detection probe for {format_target(host, port)} "
                "timed out and was not tested; TLS assessment for "
                "this endpoint may be incomplete."])
            return False
        except OSError as exc:
            # A failed probe means "not identified as TLS"; the header
            # check that follows is what confirms plain HTTP.
            logger.debug(f"No TLS detected on {format_target(host, port)}: {exc}")
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.debug(f"TLS probe failed for {format_target(host, port)}: {exc}")
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass

        self._tls_cache[key] = tls
        return tls

    @staticmethod
    def _url_host(host: str) -> str:
        """Bracket IPv6 literals for URL construction (WEB-01).

        Same pattern as remote_collector.winrm_endpoint: already-bracketed
        input is kept, zone ids are percent-encoded per RFC 6874.
        """
        text = str(host).strip()
        if text.startswith("[") and text.endswith("]"):
            text = text[1:-1]
        if ":" in text:
            return "[" + text.replace("%", "%25") + "]"
        return text

    async def _resolve_for_scope(self, hostname: str) -> List[str]:
        """Forward-resolve for a scope check, bounded (NET-01)."""
        return await resolve_forward_addresses(
            hostname, timeout=self.dns_timeout, resolver=self.resolver)

    def _in_authorized_scope(self, address: str) -> bool:
        try:
            parsed = normalize_address(ipaddress.ip_address(address))
        except ValueError:
            return False
        return any(
            parsed.version == network.version and parsed in network
            for network in self._authorized_networks
        )

    def _within_approved(self, hostname: str, addresses: List[str],
                         networks_as_baseline: bool = True):
        """True/False vs the approved set, None when no baseline yet.

        FIND-03: every address must be in the hostname's approved set
        or in an authorized network. A baseline exists when an
        approved set was supplied/pinned for the hostname, or when
        authorized networks exist to check against.
        """
        approved = self._approved_hostname_addresses.get(hostname)
        if approved is None and (not networks_as_baseline
                                 or not self._authorized_networks):
            return None
        for address in addresses:
            try:
                normalized = str(normalize_address(
                    ipaddress.ip_address(address)))
            except ValueError:
                return False
            if approved is not None and normalized in approved:
                continue
            if self._in_authorized_scope(address):
                continue
            return False
        return True

    def _pin_approved(self, hostname: str, addresses: List[str]) -> None:
        if hostname not in self._approved_hostname_addresses:
            self._approved_hostname_addresses[hostname] = {
                str(normalize_address(ipaddress.ip_address(a)))
                for a in addresses}

    async def _validated_addresses(self, hostname: str) -> List[str]:
        """Resolve ``hostname`` and exclusion-check EVERY answer (SEC-01).

        Same-host and authorized-hostname destinations get no bypass:
        the name is resolved fresh for this hop and the hop is rejected
        when any answer is excluded or unusable. Raises ValueError with
        the rejection reason; returns the approved addresses to pin.
        """
        try:
            ipaddress.ip_address(hostname)
            addresses = [hostname]
        except ValueError:
            try:
                addresses = await self._resolve_for_scope(hostname)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                # NET-01: timeout / NXDOMAIN / resolver failure named.
                raise ValueError(
                    "destination could not be resolved: "
                    + dns_failure_reason(exc, timeout=self.dns_timeout)
                ) from None
        if not addresses:
            raise ValueError(
                "destination could not be resolved: the name resolved "
                "to no address records")
        for address in addresses:
            try:
                ipaddress.ip_address(address)
            except ValueError:
                raise ValueError(
                    "destination resolved to an invalid address") from None
        if any(is_excluded(address, self.exclude) for address in addresses):
            raise ValueError("destination is excluded")
        # Row 2: a hostname answer landing on special-use space
        # (loopback/link-local metadata/multicast/unspecified) is
        # rejected unless that exact address was already approved
        # for this hostname / inside an authorized network (the
        # operator named that destination), or it is localhost
        # resolving to loopback. IP-literal destinations above are
        # the operator's explicit choice and unchanged. Private
        # RFC1918 answers stay allowed. A hostname the operator
        # explicitly authorized as a target is exempt here (the
        # network scanner's stricter guard already filtered its
        # pinned answers in the CLI flow); a *new* name appearing
        # via redirect gets no such trust, and an authorized name
        # whose answer changed is still caught by the approved-set
        # check in _redirect_allowed.
        try:
            ipaddress.ip_address(hostname)
            is_literal = True
        except ValueError:
            is_literal = False
        if not is_literal and hostname.lower().rstrip(".") \
                not in self._authorized_hostnames:
            _allowed, special = filter_special_use_addresses(
                addresses, hostname)
            unapproved = [
                address for address in special
                if str(normalize_address(ipaddress.ip_address(
                    str(address).split("%", 1)[0])))
                not in self._approved_hostname_addresses.get(
                    hostname.lower().rstrip("."), set())
                and not self._in_authorized_scope(address)]
            if unapproved:
                raise ValueError(
                    "destination resolved to special-use address(es) "
                    f"{', '.join(unapproved)}; refusing to contact "
                    "them via a hostname (name the IP literal "
                    "directly if that destination is intended)")
        return list(addresses)

    async def _redirect_allowed(self, current_url: str, next_url: str,
                                original_port: int) -> Tuple[bool, str, List[str]]:
        """Decide whether one redirect hop stays inside the authorized scope.

        Policy (SEC-01): same host on the same port (or an http->https
        upgrade to 443) is followed. Anything else — different host, or a
        different port — is followed only when the destination address is
        inside the authorized target scope, is not excluded, and the port
        is one the operator asked to web-scan (or the original port).
        Every hop is resolved and exclusion-checked first, same-host and
        authorized-hostname hops included; the returned addresses are
        the only ones the connection may use (pinned by the caller).
        Excluded destinations are never followed.
        """
        current = urlsplit(current_url)
        nxt = urlsplit(next_url)
        if nxt.scheme not in ("http", "https") or not nxt.hostname:
            return False, "unsupported redirect scheme or missing host", []
        next_host = nxt.hostname.lower().rstrip(".")
        current_host = (current.hostname or "").lower().rstrip(".")
        next_port = nxt.port or (443 if nxt.scheme == "https" else 80)
        current_port = current.port or (443 if current.scheme == "https" else 80)

        try:
            addresses = await self._validated_addresses(next_host)
        except ValueError as exc:
            reason = str(exc)
            if reason == "destination is excluded":
                reason = "redirect destination is excluded"
            elif "could not be resolved" in reason:
                reason = "redirect " + reason
            return False, reason, []

        same_host = next_host == current_host and (
            next_port == current_port
            or (current.scheme == "http" and nxt.scheme == "https"
                and next_port == 443))
        authorized_host = next_host in self._authorized_hostnames and (
            next_port == original_port
            or next_port in self._authorized_ports)
        if same_host or authorized_host:
            # FIND-03: hostname equality is not authorization. The
            # freshly resolved addresses must still lie inside the
            # approved set / authorized networks; a changed DNS
            # answer outside them is a rebinding scope escape.
            within = self._within_approved(next_host, addresses)
            if within is False:
                return (False,
                        "redirect destination is outside the "
                        "authorized scope", [])
            if within is None:
                self._pin_approved(next_host, addresses)
            return True, "", addresses
        if addresses and all(self._in_authorized_scope(a) for a in addresses) and (
                next_port == original_port or next_port in self._authorized_ports):
            return True, "", addresses
        return False, "redirect destination is outside the authorized scope", []

    def _note_downgrade(self, original_url: str, next_url: str) -> None:
        """Row 10: record an https -> http redirect hop explicitly.

        The plaintext final response's headers are still assessed and
        attributed to the final URL, but the downgrade itself is a
        finding/limitation — absence of HSTS on plaintext must not
        read as the HTTPS endpoint being clean.
        """
        self._downgrade_chains.add(original_url)
        self._record_limitations([
            f"HTTPS downgrade redirect: {original_url} redirected to "
            f"plaintext {next_url}; the final response was plaintext, "
            "so HTTPS-only controls (e.g. HSTS) were not assessed on "
            "the original HTTPS endpoint."])

    async def _fetch_headers(self, url: str, ssl_context, original_port: int):
        """GET ``url`` following only scope-approved redirects (SEC-01).

        Returns (headers, final_url, peer_ip): the actual connected
        peer of the hop that produced the returned headers (FIND-02). A rejected hop stops at the redirect
        response itself — its headers came from the authorized host — and is
        recorded as a scan limitation. Raises SSLCertVerificationError so
        the caller can retry the whole chain without verification, exactly
        as before.

        Every hop (the initial URL included) is resolved, checked against
        the exclusions, and pinned: the per-fetch session's connector uses
        a PinnedResolver holding only the validated addresses for the hop
        being fetched, with connection reuse and DNS caching disabled, so
        the connection can only go to an address validated for that hop.
        The URL hostname is never rewritten, preserving Host and TLS SNI.
        A non-aiohttp ``self.session`` is an explicit test seam and is used
        as injected; production sessions come from ``__aenter__``.

        Each hop's validated addresses are also preserved per endpoint
        (initial target and final redirect endpoint) so the TLS probes
        that follow connect to exactly those addresses (SEC-04).
        """
        pinned = PinnedResolver()
        own_session = isinstance(self.session, aiohttp.ClientSession)
        session = self.session
        connector = None
        if own_session:
            connector = _PeerCapturingConnector(
                resolver=pinned,
                family=socket.AF_UNSPEC,
                use_dns_cache=False,
                force_close=True,
                enable_cleanup_closed=True,
            )
            session = aiohttp.ClientSession(
                timeout=self.timeout, connector=connector)
        try:
            visited = {url}
            current_url = url
            headers = {}
            peer_ip = None
            for _hop in range(self.MAX_REDIRECTS + 1):
                host = (urlsplit(current_url).hostname or "").lower().rstrip(".")
                if own_session:
                    # Validate + pin this hop before connecting. For a
                    # redirect hop this re-checks the answer the redirect
                    # decision just approved; for the initial URL it is
                    # the exclusion check that keeps a hostname target
                    # from resolving into excluded space at fetch time.
                    if _hop == 0:
                        hop_parts0 = urlsplit(current_url)
                        hop_port0 = hop_parts0.port or (
                            443 if hop_parts0.scheme == "https" else 80)
                        preserved = self._validated_endpoints.get(
                            self._endpoint_key(host, hop_port0))
                        if preserved:
                            # FIND-04: operator hostname identity with
                            # a pinned validated IP (scan_targets):
                            # connect to that IP, never re-resolve the
                            # name; Host/SNI keep the hostname.
                            addresses = list(preserved)
                            pinned.pin(host, addresses)
                        else:
                            try:
                                addresses = await self._validated_addresses(host)
                            except ValueError as exc:
                                raise ConnectionError(
                                    f"web target {host} was not contacted: "
                                    f"{exc}") from None
                            # FIND-03: an initial answer outside the
                            # approved set is never contacted; with no
                            # baseline, this validated answer becomes it.
                            within = self._within_approved(
                                host, addresses,
                                networks_as_baseline=False)
                            if within is False:
                                raise ConnectionError(
                                    f"web target {host} was not contacted: "
                                    "resolved addresses are outside the "
                                    "authorized scope")
                            if within is None:
                                self._pin_approved(host, addresses)
                            pinned.pin(host, addresses)
                            self._preserve_validated(
                                host, hop_port0, addresses)
                if self.rate_limiter is not None:
                    await self.rate_limiter.acquire()
                async with session.get(
                        current_url, ssl=ssl_context,
                        allow_redirects=False) as response:
                    headers = response.headers
                    status = response.status
                    location = headers.get("Location")
                    # FIND-02: actual peer of THIS hop's connection.
                    peer_ip = None
                    if connector is not None and connector.peers:
                        peer_ip = connector.peers[-1]
                    if peer_ip is None:
                        connection = getattr(response, "connection", None)
                        peer_ip = peer_ip_from_transport(
                            getattr(connection, "transport", None))
                if status not in (301, 302, 303, 307, 308) or not location:
                    if current_url != url:
                        self._record_limitations([
                            f"Headers for {url} were obtained after a redirect "
                            f"to {current_url}; findings are attributed to the "
                            f"final URL."
                        ], log=False)
                    return headers, current_url, peer_ip
                next_url = urljoin(current_url, location)
                if next_url in visited:
                    self._record_limitations([
                        f"Redirect loop at {current_url} -> {next_url} was not "
                        f"followed further; headers are from the redirect response."
                    ])
                    return headers, current_url, peer_ip
                allowed, reason, addresses = await self._redirect_allowed(
                    current_url, next_url, original_port)
                if not allowed:
                    self._record_limitations([
                        f"Redirect from {current_url} to {next_url} was not "
                        f"followed ({reason}); headers are from the redirect "
                        f"response of the authorized host."
                    ])
                    return headers, current_url, peer_ip
                next_parts = urlsplit(next_url)
                next_host = (next_parts.hostname or "").lower().rstrip(".")
                if (urlsplit(current_url).scheme or "").lower() == "https" \
                        and (next_parts.scheme or "").lower() == "http":
                    self._note_downgrade(url, next_url)
                pinned.pin(next_host, addresses)
                next_port = next_parts.port or (
                    443 if next_parts.scheme == "https" else 80)
                self._preserve_validated(next_host, next_port, addresses)
                visited.add(next_url)
                current_url = next_url
            self._record_limitations([
                f"Redirect chain from {url} exceeded {self.MAX_REDIRECTS} hops "
                f"and was not followed further."
            ])
            return headers, current_url, peer_ip
        finally:
            if own_session:
                await session.close()

    async def check_headers(self, host: str, port: int, is_https: bool) -> Tuple[List[Dict[str, str]], Optional[str]]:
        """
        Check HTTP headers for missing security controls.

        Args:
            host: Target hostname or IP.
            port: Target port.
            is_https: Whether to use HTTPS.

        Returns:
            A tuple of (header security findings, raw Server header value or None).
        """
        if not self.session:
            raise RuntimeError("WebScanner must be used as an async context manager.")

        scheme = "https" if is_https else "http"
        url = f"{scheme}://{self._url_host(host)}:{port}"
        findings = []
        server_header: Optional[str] = None
        final_url = url
        peer_ip: Optional[str] = None

        ssl_context = None
        if is_https:
            ssl_context = self._get_ssl_context(verify=not self.accept_invalid_certs)

        try:
            try:
                fetched = await self._fetch_headers(url, ssl_context, port)
                headers, final_url = fetched[0], fetched[1]
                peer_ip = fetched[2] if len(fetched) > 2 else None
            except ssl.SSLCertVerificationError as cert_err:
                # Certificate validation failed. Retry without verification so we can
                # still report the security headers; the certificate issue itself is
                # reported separately by check_ssl.
                logger.warning(f"Certificate verification failed for {url} ({cert_err}). Retrying without verification.")
                insecure_context = self._get_ssl_context(verify=False)
                fetched = await self._fetch_headers(
                    url, insecure_context, port)
                headers, final_url = fetched[0], fetched[1]
                peer_ip = fetched[2] if len(fetched) > 2 else None

            # Kept alongside the findings: the banner is CIRCL lookup input even
            # when the Server header itself is not a finding.
            server_header = headers.get("Server")

            # WEB-01: findings are attributed to the FINAL response
            # after approved redirects. An http -> https redirect means
            # HSTS is evaluated on that final HTTPS response (and an
            # https -> http downgrade means it is not), whatever scheme
            # the original URL used.
            final_parts = urlsplit(final_url)
            final_scheme = (final_parts.scheme or scheme).lower()
            final_host = (final_parts.hostname or host).lower().rstrip(".")
            final_port = final_parts.port or (
                443 if final_scheme == "https" else 80)
            self._final_urls[(host, port)] = final_url
            if url in self._downgrade_chains or (
                    scheme == "https" and final_scheme == "http"):
                if url not in self._downgrade_chains:
                    self._note_downgrade(url, final_url)
                dedup_key = (final_host, final_port, peer_ip,
                             "https_downgrade_redirect")
                if dedup_key not in self.processed_vulns:
                    self.processed_vulns.add(dedup_key)
                    findings.append({
                        "type": "https_downgrade_redirect",
                        "detail": "HTTPS Downgrade Redirect",
                        "host": final_host,
                        "target_host": final_host,
                        "target_ip": peer_ip,
                        "port": final_port,
                        "original_port": port,
                        "protocol": final_scheme,
                        "severity": "Medium",
                        "description": (
                            "The HTTPS endpoint redirects to a plaintext "
                            f"HTTP response (original URL: {url}; final "
                            f"URL: {final_url}). Header posture was "
                            "evaluated on the plaintext response; "
                            "HTTPS-only controls such as HSTS were not "
                            "assessed on the original HTTPS endpoint."),
                        "remediation": (
                            "Redirect to HTTPS, not HTTP; serve the "
                            "final response over TLS and send HSTS."),
                        "url": final_url,
                        "final_url": final_url,
                        "original_url": url,
                    })

            def header_values(name):
                getall = getattr(headers, "getall", None)
                if callable(getall):
                    return list(getall(name, []))
                return [headers[name]] if name in headers else []

            # Check each security header from signatures
            for header_info in self.signatures.get("headers", []):
                header_name = header_info["name"]

                # HSTS is only meaningful on HTTPS responses — the
                # final response's scheme decides (WEB-01).
                if header_info.get("https_only", False) \
                        and final_scheme != "https":
                    continue

                # "absent" headers are findings when missing; "present" headers
                # (e.g. Server) are findings when disclosed. A present
                # security header with an ineffective value is its own
                # finding (WEB-02): presence alone never passes.
                expectation = header_info.get("type", "absent")
                is_present = header_name in headers
                invalid_reason = None
                if expectation == "present":
                    is_finding = is_present
                elif not is_present:
                    # WEB-03: CSP frame-ancestors is the modern framing
                    # control; do not also flag missing X-Frame-Options.
                    if header_name == "X-Frame-Options" and \
                            csp_frame_ancestors_restricts(
                                header_values("Content-Security-Policy")):
                        continue
                    is_finding = True
                else:
                    invalid_reason = validate_header_value(
                        header_name, header_values(header_name))
                    is_finding = invalid_reason is not None
                if not is_finding:
                    continue

                if invalid_reason is not None and \
                        "valid but weak" in invalid_reason:
                    # WEB-03: a recognized but weak policy value
                    # (Referrer-Policy: unsafe-url), not an invalid one.
                    finding_type = "weak_header"
                elif invalid_reason is not None:
                    finding_type = "invalid_header"
                elif expectation == "present":
                    finding_type = "present_header"
                else:
                    finding_type = "missing_header"
                # Deduplicate per final endpoint: the same final page
                # reached directly and via redirect is one finding.
                dedup_key = (final_host, final_port, peer_ip,
                             f"{finding_type}_{header_name}")
                if dedup_key not in self.processed_vulns:
                    self.processed_vulns.add(dedup_key)
                    observed = header_values(header_name)
                    if invalid_reason is not None:
                        wording = ("present but weak"
                                   if finding_type == "weak_header"
                                   else "present but ineffective")
                        description = (
                            f"{header_name} header is {wording}: "
                            f"{invalid_reason} (observed value: "
                            f"{observed[0] if len(observed) == 1 else observed!r}). "
                            f"{header_info['description']}"
                        )
                    else:
                        description = header_info["description"]
                    if final_url != url:
                        # Original + final URL preserved in the finding
                        # itself, so every report format carries both.
                        description = (
                            f"{description} (original URL: {url}; "
                            f"final URL: {final_url})"
                        )
                    findings.append({
                        "type": finding_type,
                        "header": header_name,
                        "host": final_host,
                        "target_host": final_host,
                        "target_ip": peer_ip,
                        "port": final_port,
                        "original_port": port,
                        "protocol": final_scheme,
                        "severity": header_info["severity"],
                        "description": description,
                        "remediation": header_info["remediation"],
                        # Attributed to the URL that actually served the
                        # headers, after any approved redirect (SEC-01).
                        "url": final_url,
                        "final_url": final_url,
                        "original_url": url,
                    })
        except asyncio.TimeoutError:
            logger.warning(f"Timeout while checking headers for {url}")
            self._failed_header_checks[(host, port)] = "header check timed out"
            self._record_limitations([
                f"Web assessment failed for {format_target(host, port)}: header check "
                "timed out. Results for this target are incomplete."
            ])
        except Exception as e:
            if _is_connection_refused(e):
                # No web service there: not-testable/skipped, not a
                # failure (a closed uncovered web port must not make
                # every scan partial). aiohttp wraps the refusal in
                # ClientConnectorError, so a bare ConnectionRefusedError
                # handler never fires. Still stated, never silent clean.
                self._failed_header_checks[(host, port)] = (
                    "skipped: connection refused (no web service)")
                self._record_limitations([
                    f"Web assessment skipped for {format_target(host, port)}: connection "
                    "refused, so headers/TLS were not assessed there."
                ])
                return findings, server_header
            logger.debug(f"Error checking headers for {url}: {e}")
            self._failed_header_checks[(host, port)] = (
                f"{type(e).__name__}: {e}")
            self._record_limitations([
                f"Web assessment failed for {format_target(host, port)}: "
                f"{type(e).__name__}: {e}. Results for this target are "
                "incomplete."
            ])

        return findings, server_header

    #: OpenSSL verify codes -> signature error types (INV-02).
    _VERIFY_CODE_TYPES = {
        9: "not_yet_valid_certificate",   # X509_V_ERR_CERT_NOT_YET_VALID
        10: "expired_certificate",        # X509_V_ERR_CERT_HAS_EXPIRED
        18: "self_signed_certificate",    # depth-zero self-signed
        19: "self_signed_certificate",    # self-signed in chain
        20: "untrusted_issuer",           # unable to get issuer locally
        62: "hostname_mismatch",          # X509_V_ERR_HOSTNAME_MISMATCH
    }

    @staticmethod
    def _classify_cert_error(error: ssl.SSLCertVerificationError) -> Optional[str]:
        """Map an SSL certificate verification error to a signature type.

        The structured OpenSSL ``verify_code`` wins (INV-02); message text
        is only a fallback for codes we do not map, since wording varies
        across Python/OpenSSL versions and locales.
        """
        code = getattr(error, "verify_code", None)
        if code in WebScanner._VERIFY_CODE_TYPES:
            return WebScanner._VERIFY_CODE_TYPES[code]
        message = str(error).lower()
        if "not yet valid" in message:
            return "not_yet_valid_certificate"
        if "has expired" in message or "expired" in message:
            return "expired_certificate"
        if "self-signed" in message:
            return "self_signed_certificate"
        if "mismatch" in message:
            return "hostname_mismatch"
        if "unable to get local issuer" in message or "unable to get issuer" in message or "not trusted" in message:
            return "untrusted_issuer"
        return None

    async def check_ssl(self, host: str, port: int,
                        addresses: Optional[List[str]] = None,
                        original_url: Optional[str] = None,
                        final_url: Optional[str] = None
                        ) -> List[Dict[str, str]]:
        """
        Check SSL/TLS certificate validity and configuration using signatures.json.

        Every connection (certificate inspection, verified handshake,
        protocol and cipher probes) is pinned to the endpoint's
        validated address set (SEC-04) with ``host`` preserved as
        SNI / certificate hostname. With no validated set available
        the check is not-testable: a limitation is recorded and no
        connection is attempted, never a system-DNS fallback.
        ``original_url``/``final_url`` carry redirect context for
        findings attributed to a final endpoint (WEB-04).
        """
        findings = []
        try:
            validated = await self._addresses_for_tls(host, port, addresses)
        except ValueError as exc:
            self._record_limitations([
                f"TLS on {format_target(host, port)} was not tested: "
                f"no validated addresses for {host} ({exc}); refusing "
                "to fall back to system DNS."
            ])
            self._record_limitations([STATIC_LIMITATION], log=False)
            return findings
        context_key = self._endpoint_key(host, port)
        own_context = original_url is not None and final_url is not None
        if own_context:
            self._tls_context[context_key] = (original_url, final_url)
        try:
            # FIND-06: assess EVERY validated backend independently.
            # pinned_connect trying addresses until one succeeds
            # assessed only the first answering backend, so a
            # misconfigured second backend behind the same name went
            # unreported. Each backend gets its own pinned assessment
            # (SNI/cert hostname preserved); findings keep per-peer-IP
            # attribution, and a backend that cannot be assessed is a
            # stated not-tested limitation.
            for address in dict.fromkeys(validated):
                await self._check_ssl_pinned(
                    host, port, [address], findings)
            return findings
        finally:
            if own_context:
                self._tls_context.pop(context_key, None)

    async def _check_ssl_pinned(self, host: str, port: int,
                                validated: List[str],
                                findings: List[Dict[str, str]]
                                ) -> List[Dict[str, str]]:
        """check_ssl body, pinned to ``validated`` addresses (SEC-04)."""

        # Inspect the peer certificate first, with verification disabled:
        # getpeercert() returns {} when verify_mode is CERT_NONE, so the DER form is
        # the only way to learn the dates and the issuer/subject. Doing this first
        # also means the date-bearing finding wins the dedup race below.
        context = self._get_ssl_context(verify=False)
        # NEW-05: one explicit state per outcome; only a successfully
        # analysed certificate is CERT_INSPECTED (NEW-03).
        cert_state = CERT_CONNECTION_FAILED
        try:
            if self.rate_limiter is not None:
                await self.rate_limiter.acquire()
            _, writer = await asyncio.wait_for(
                pinned_connect(host, port, context, validated,
                               timeout=self.timeout.total),
                timeout=self.timeout.total
            )
            try:
                # Connected: any failure from here is NOT a
                # connection failure.
                cert_state = CERT_MISSING
                # The stream transport exposes the TLS object as 'ssl_object'.
                ssl_obj = writer.get_extra_info('ssl_object')
                if ssl_obj:
                    der = ssl_obj.getpeercert(binary_form=True)
                    if der:
                        cert_state = self._inspect_certificate(
                            findings, host, port, der,
                            peer_ip=peer_ip_from_writer(writer))
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
        except asyncio.CancelledError:
            raise
        except Exception as e:
            logger.debug(f"SSL certificate inspection failed for {format_target(host, port)}: {e}")
            if cert_state != CERT_CONNECTION_FAILED:
                # Connected, then something unexpected failed while
                # obtaining/analysing the certificate.
                cert_state = CERT_ANALYSIS_FAILED
        if cert_state != CERT_INSPECTED:
            # FIND-06/NEW-03/NEW-05: this validated backend's
            # certificate was not assessed; say exactly why instead
            # of letting another backend's result stand for it.
            # Protocol/cipher probes below run independently and
            # record their own limitations, so this note must not
            # claim they were not assessed.
            reason = _CERT_STATE_REASONS[cert_state]
            for address in validated:
                self._record_limitations([
                    f"TLS on {format_target(host, port)} via backend "
                    f"{address} was not tested: {reason}"
                ])

        # Then attempt a verified connection to surface the certificate errors that
        # only the verification machinery can name (hostname, untrusted issuer).
        verify_context = ssl.create_default_context()
        verified = False
        try:
            if self.rate_limiter is not None:
                await self.rate_limiter.acquire()
            _, writer = await asyncio.wait_for(
                pinned_connect(host, port, verify_context, validated,
                               timeout=self.timeout.total),
                timeout=self.timeout.total
            )
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            verified = True
        except ssl.SSLCertVerificationError as e:
            error_type = self._classify_cert_error(e)
            # A mismatch against an IP literal is expected noise: a healthy
            # certificate for a hostname cannot match an address.
            if error_type == "hostname_mismatch" and is_ip_address(host):
                error_type = None
            if error_type:
                self._add_ssl_finding(
                    findings, host, port, error_type,
                    peer_ip=getattr(e, "peer_ip", None))
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            # Row 12: the verified handshake never completed for a
            # non-certificate reason. When inspection succeeded, say
            # trust was not assessed instead of letting its absence
            # read as trusted. (When inspection already failed, its
            # NEW-05 limitation covers the backend.)
            if cert_state == CERT_INSPECTED:
                for address in validated:
                    self._record_limitations([
                        f"TLS certificate trust (issuer/hostname) on "
                        f"{format_target(host, port)} via backend "
                        f"{address} was not assessed: the verified "
                        f"handshake failed ({type(exc).__name__}: "
                        f"{exc})."])

        if not verified:
            logger.warning(f"TLS certificate validation failed for {format_target(host, port)}")

        # Protocol versions: three-state results, so a flaky port or a local
        # OpenSSL that cannot speak TLS 1.0/1.1 never produces a false all-clear.
        try:
            protocol_result = await self.scan_protocols(
                host, port, addresses=list(validated))
        except Exception as exc:  # never let this sink the whole port
            logger.debug(f"TLS protocol probe failed for {format_target(host, port)}: {exc}")
            protocol_result = None
        if protocol_result:
            for finding in protocol_findings(protocol_result):
                extra = dict(finding["extra"])
                extra.setdefault("peer_ip", validated[0])
                self._add_ssl_finding(
                    findings, host, port, finding["type"], extra)
            self._warn_local_capability(protocol_result)

        # Weak cipher groups: only probed once TLS 1.2 is confirmed, and groups
        # this machine cannot offer are reported as limitations, never as clean.
        cipher_result = None
        if protocol_result:
            try:
                cipher_result = await self.scan_ciphers(
                    host, port, protocol_result,
                    addresses=list(validated))
            except Exception as exc:  # never let this sink the whole port
                logger.debug(f"TLS cipher probe failed for {format_target(host, port)}: {exc}")
        if cipher_result:
            for finding in cipher_findings(cipher_result):
                extra = dict(finding["extra"])
                extra.setdefault("peer_ip", validated[0])
                self._add_ssl_finding(
                    findings, host, port, finding["type"], extra)

        self._record_limitations(
            scan_limitations(host, port, protocol_result, cipher_result)
        )
        self._record_limitations([STATIC_LIMITATION], log=False)

        return findings

    async def scan_ciphers(self, host: str, port: int, protocol_result: dict,
                           addresses: Optional[List[str]] = None) -> dict:
        """Probe the weak cipher groups on this port (thin wrapper for faking).

        Pinned to the endpoint's preserved validated addresses unless
        ``addresses`` is given (SEC-04).
        """
        if addresses is None:
            addresses = self._validated_endpoints.get(
                self._endpoint_key(host, port))
        return await scan_ciphers(
            host, port, protocol_result, self.timeout.total,
            limiter=self.rate_limiter, addresses=addresses
        )

    def _record_limitations(self, notes: List[str], log: bool = True) -> None:
        """Remember checks that could not run; log each distinct one once."""
        for note in notes:
            if note in self.limitations:
                continue
            self.limitations.add(note)
            # TLS 1.0/1.1 capability already has its own warning (_warn_local_capability).
            if log and not note.startswith("TLS 1.0/1.1 checks are unavailable"):
                logger.warning(note)

    async def scan_protocols(self, host: str, port: int,
                             addresses: Optional[List[str]] = None) -> dict:
        """Probe TLS 1.0-1.3 on this port (thin wrapper for easy faking).

        Pinned to the endpoint's preserved validated addresses unless
        ``addresses`` is given (SEC-04).
        """
        if addresses is None:
            addresses = self._validated_endpoints.get(
                self._endpoint_key(host, port))
        return await scan_protocols(
            host, port, self.timeout.total, limiter=self.rate_limiter,
            addresses=addresses
        )

    def _warn_local_capability(self, protocol_result: dict) -> None:
        """Warn once per scanner when the local OpenSSL cannot speak a version."""
        if self._tls_local_warned:
            return
        details = protocol_result.get("details") or {}
        unavailable = sorted(
            protocol for protocol, detail in details.items()
            if isinstance(detail, str) and detail.startswith("local OpenSSL")
        )
        if not unavailable:
            return
        self._tls_local_warned = True
        logger.warning(
            "TLS 1.0/1.1 checks are unavailable on this machine's OpenSSL; "
            "those results are not an all-clear. (%s)", ", ".join(unavailable)
        )

    def _inspect_certificate(self, findings: List, host: str, port: int, der: bytes, peer_ip: Optional[str] = None) -> str:
        """Report everything the certificate itself proves, via tls_scanner.

        Returns an explicit NEW-05 state: CERT_INSPECTED only when
        the certificate was successfully parsed and analysed
        (NEW-03), CERT_UNPARSEABLE for a parse failure, and
        CERT_ANALYSIS_FAILED for any other analyser error — never
        conflated with a connection failure by the caller.
        """
        try:
            facts = analyze_certificate(der, host)
        except ValueError as e:
            logger.debug(f"Could not parse the peer certificate for {format_target(host, port)}: {e}")
            return CERT_UNPARSEABLE
        except Exception as e:
            logger.debug(f"Certificate analysis failed for {format_target(host, port)}: {e}")
            return CERT_ANALYSIS_FAILED

        try:
            cert_findings = certificate_findings(facts)
        except Exception as e:
            logger.debug(f"Certificate analysis failed for {format_target(host, port)}: {e}")
            return CERT_ANALYSIS_FAILED
        for finding in cert_findings:
            self._add_ssl_finding(
                findings, host, port, finding["type"], dict(finding["extra"]),
                peer_ip=peer_ip
            )
        return CERT_INSPECTED

    def _add_ssl_finding(self, findings: List, host: str, port: int, error_type: str, extra: Dict = None, peer_ip: Optional[str] = None):
        """Helper to add SSL finding from signatures.

        ``peer_ip`` is the actual peer of the connection that produced
        this finding (FIND-02); protocol/cipher findings carry it in
        ``extra``. Unknown stays None — never substituted.
        """
        if peer_ip is None and extra:
            peer_ip = extra.get("peer_ip")
        dedup_key = (host, port, peer_ip, error_type)
        if dedup_key in self.processed_vulns:
            return

        sig = next((s for s in self.signatures.get("ssl_errors", []) if s["type"] == error_type), None)
        if not sig:
            return

        self.processed_vulns.add(dedup_key)
        extra = extra or {}
        not_after = extra.get("not_after")
        days_left = extra.get("days_left")
        days_ago = extra.get("days_ago")

        # Both numbers are computed once, in tls_scanner.analyze_certificate; this
        # method only phrases them, and adds the evidence for the newer checks.
        description = sig["description"]
        if days_ago is not None:
            # Fix 1 wording, for every finding derived while expired: an expired
            # certificate says how long ago it expired, not "days left".
            description = (
                f"{description} (certificate expired on {not_after}, "
                f"{days_ago} days ago)."
            )
        elif error_type in ("self_signed_certificate", "expiring_soon") and not_after:
            description = (
                f"{description} (certificate expires on {not_after}, "
                f"{days_left} days left)."
            )
        elif error_type == "not_yet_valid_certificate":
            description = (
                f"{description} (certificate is not valid before "
                f"{extra.get('not_before')}; checked at "
                f"{extra.get('checked_at')})."
            )
        elif error_type == "hostname_mismatch":
            covered = list(extra.get("san_dns") or []) + list(extra.get("san_ip") or [])
            description = (
                f"{description} (certificate covers: "
                f"{', '.join(covered) if covered else 'no names'})."
            )
        elif error_type == "weak_key":
            key_type = extra.get("key_type") or "unknown"
            key_size = extra.get("key_size")
            detail = f"{key_type} {key_size}-bit key" if key_size else f"{key_type} key"
            description = f"{description} ({detail})."
        elif error_type == "weak_signature_algorithm":
            description = (
                f"{description} (signature algorithm "
                f"{extra.get('signature_algorithm')})."
            )
        elif error_type == "tls_1_0_enabled":
            description = f"{description} (server completed a TLS 1.0 handshake)."
        elif error_type == "tls_1_1_enabled":
            description = f"{description} (server completed a TLS 1.1 handshake)."
        elif error_type.startswith("weak_cipher_") and extra.get("cipher"):
            description = (
                f"{description} (server negotiated {extra['cipher']} in a "
                f"TLS 1.2 handshake)."
            )
        elif error_type == "no_modern_tls":
            description = (
                f"{description} (TLS 1.2 and TLS 1.3 handshakes were both rejected)."
            )

        finding = {
            "type": "ssl_error",
            "detail": sig["title"],
            "severity": sig["severity"],
            "description": description,
            "remediation": sig["remediation"],
            "host": format_target(host, port),
            "target_host": host,
            "target_ip": peer_ip,
            "port": port,
            "protocol": "https",
            # Certificate metadata parsed from the DER form (None when unknown).
            "not_after": not_after,
            "days_left": days_left,
            "days_ago": days_ago,
        }
        # WEB-04: a finding on a final redirect endpoint keeps the
        # original URL as context, in the description (so every
        # report format carries it) and as fields, mirroring the
        # header findings. Attribution stays with this endpoint.
        context = self._tls_context.get(self._endpoint_key(host, port))
        if context and context[0] != context[1]:
            finding["description"] = (
                f"{description} (original URL: {context[0]}; "
                f"final URL: {context[1]})")
            finding["url"] = context[1]
            finding["final_url"] = context[1]
            finding["original_url"] = context[0]
        findings.append(finding)

    async def scan_host(self, host: str, ports: List[int], scan_id: int,
                        ip_address: Optional[str] = None) -> None:
        """
        Scan a single host for web vulnerabilities on specified ports.

        Args:
            host: Target hostname or IP. For an operator-supplied
                hostname target this stays the hostname (FIND-04) so
                Host/SNI/certificate verification name the vhost.
            ports: List of ports to scan (typically 80, 443, 8080, 8443).
            scan_id: The ID of the scan this host belongs to.
            ip_address: The validated IP of the stored host row when
                ``host`` is a hostname; connections pin to it and the
                row lookup uses it. Reverse DNS is never substituted
                for the operator-supplied name.
        """
        # First, we need to get the host_id from the database for this scan and IP
        # We assume the host has already been added by the network scanner.
        # Let's retrieve the host_id.
        cursor = await self.db.connection.execute(
            """
            SELECT id FROM hosts
            WHERE scan_id = ? AND ip_address = ?
            """,
            (scan_id, ip_address or host)
        )
        row = await cursor.fetchone()
        if not row:
            logger.warning(f"Host {host} not found in database for scan {scan_id}. Skipping web scan.")
            self.coverage["web"]["attempted"] += 1
            self.coverage["web"]["skipped"] += 1
            self._record_limitations([
                f"Web assessment skipped for {host}: host was not stored "
                "for this scan, so it was not assessed."
            ])
            return
        host_id = row[0]
        seen_cves: Set[str] = set()

        for port in ports:
            self.coverage["web"]["attempted"] += 1
            try:
                # Detect the scheme rather than assuming it from the port
                # number, so HTTPS on a non-standard port is scanned as
                # TLS instead of plaintext.
                if ip_address and ip_address != host:
                    # FIND-04: pin this endpoint to the host row's
                    # validated IP while keeping hostname identity.
                    self._preserve_validated(host, port, [ip_address])
                if ip_address and ip_address != host:
                    is_https = await self._is_tls_port(
                        host, port, addresses=[ip_address])
                else:
                    is_https = await self._is_tls_port(host, port)
                url = f"{'https' if is_https else 'http'}://{self._url_host(host)}:{port}"

                # Check headers. Drop any stale final URL first, so a
                # failed header check cannot resurrect an earlier
                # iteration's redirect target (WEB-04).
                self._final_urls.pop((host, port), None)
                header_findings, server_header = await self.check_headers(host, port, is_https)
                # TLS assessment follows the FINAL URL, whatever the
                # original scheme (WEB-01 http -> https, WEB-04
                # https -> https). Decision: when the original port
                # itself speaks TLS it is assessed too — it is an
                # authorized endpoint in its own right — and a
                # differing final endpoint is assessed additionally,
                # findings attributed to the final host with the
                # original URL as context. Dedup is per endpoint, so
                # the two assessments never duplicate a finding.
                ssl_findings = []
                if is_https:
                    ssl_findings = await self.check_ssl(host, port)
                final_url = self._final_urls.get((host, port), url)
                final_parts = urlsplit(final_url)
                if (final_parts.scheme or "").lower() == "https":
                    final_host = (final_parts.hostname or host)
                    final_host = final_host.lower().rstrip(".")
                    final_port = final_parts.port or 443
                    final_key = self._endpoint_key(final_host, final_port)
                    differs = final_key != self._endpoint_key(host, port)
                    if differs or not is_https:
                        authorized_ports = (
                            set(ports) | self._authorized_ports)
                        # In scope when it is this host, an authorized
                        # hostname, an address in the authorized
                        # networks, or a name whose preserved
                        # validated addresses all lie in them (the
                        # same test the redirect decision applied).
                        validated_final = self._validated_endpoints.get(
                            final_key) or []
                        # FIND-03: an authorized hostname alone is
                        # not in scope — its preserved validated
                        # addresses must still lie inside the
                        # approved set / authorized networks.
                        in_scope = (
                            final_host == self._endpoint_key(host, port)[0]
                            or self._in_authorized_scope(final_host)
                            or (bool(validated_final)
                                and self._within_approved(
                                    final_host, validated_final)
                                is not False
                                and (final_host
                                     in self._authorized_hostnames
                                     or all(self._in_authorized_scope(a)
                                            for a in validated_final))))
                        # The final endpoint gets its own iteration
                        # when it is this host on another candidate
                        # port; assessing it here too would duplicate
                        # the probes (findings dedupe, probes do not).
                        own_iteration = (
                            final_host == self._endpoint_key(host, port)[0]
                            and final_port in ports
                            and final_port != port)
                        if in_scope and final_port in authorized_ports:
                            if not own_iteration:
                                self._tls_context[final_key] = (
                                    url, final_url)
                                try:
                                    ssl_findings = ssl_findings + \
                                        await self.check_ssl(
                                            final_host, final_port)
                                finally:
                                    self._tls_context.pop(final_key, None)
                        else:
                            self._record_limitations([
                                f"TLS on the final redirect endpoint "
                                f"{final_url} was not tested: it is "
                                f"outside the authorized scope/web ports "
                                f"(port {final_port}). Headers (including "
                                "HSTS) were evaluated on the final "
                                "response, but its certificate/protocol/"
                                "cipher configuration was not assessed."
                            ])

                all_findings = header_findings + ssl_findings

                # Findings for this URL go in as one transaction under
                # DatabaseManager's write lock. The title decoration is done
                # here so the batch call stays a plain INSERT.
                vuln_rows = []
                for finding in all_findings:
                    # Prefer the specific human-readable label: header findings set
                    # "header", SSL findings set "detail" (e.g. "SSL Certificate
                    # Expired"); only fall back to the machine type otherwise.
                    title = (
                        finding.get("header")
                        or finding.get("detail")
                        or finding.get("type", "Web Vulnerability")
                    )

                    # Add port/protocol info to the title for better
                    # context. Attribution follows the finding itself
                    # (final endpoint after redirects, WEB-01), not the
                    # original port that was probed.
                    finding_port = finding.get("port") or port
                    protocol = finding.get("protocol") or (
                        "https" if is_https else "http")
                    port_info = (
                        f" on Port {finding_port}/{protocol.upper()}")

                    # Only add port info if not already in the title
                    if f"Port {finding_port}" not in title and \
                            f"port {finding_port}" not in title.lower():
                        title = f"{title}{port_info}"

                    # FIND-01/FIND-02: preserve the actual endpoint
                    # identity. Header findings belong to the final
                    # endpoint, TLS findings to the endpoint assessed;
                    # neither may inherit the original host row's IP.
                    # target_ip is the actual connected peer captured
                    # from the connection that produced the finding —
                    # never validated[0] (a validated DNS answer is
                    # only an approved destination, not proof of
                    # connection) and never another endpoint's IP.
                    # Unknown peer stays None (explicit unknown).
                    target_host = (
                        finding.get("target_host")
                        or finding.get("host") or host)
                    target_host = str(target_host).strip().strip("[]")
                    target_ip = finding.get("target_ip")
                    vuln_rows.append({
                        "title": title,
                        "severity": finding.get("severity", "Info"),
                        "description": finding.get("description", ""),
                        "remediation": finding.get("remediation", ""),
                        "port": finding.get("port"),
                        "protocol": finding.get("protocol"),
                        "target_host": target_host,
                        "target_ip": target_ip,
                        "target_url": finding.get("url") or (
                            f"{protocol}://"
                            f"{self._url_host(target_host)}:{finding_port}"),
                        "original_url": finding.get("original_url") or url,
                        "final_url": finding.get("final_url") or final_url,
                    })

                await self.db.add_vulnerabilities_batch(host_id, vuln_rows)

                if all_findings:
                    logger.info(f"Found {len(all_findings)} web vulnerabilities on {url}")
                else:
                    logger.debug(f"No web vulnerabilities found on {url}")

                # Additional layer: online CVE enrichment from the Server header.
                # Failure here must never fail the scan. With --offline the
                # offline signatures in the report are the only CVE source.
                if server_header and scan_id and not self.offline:
                    try:
                        online = await lookup_with_cache(
                            self.session, self.db, server_header,
                            stats=self.lookup_stats,
                            rate_limiter=self.rate_limiter,
                        )
                    except asyncio.CancelledError:
                        raise
                    except Exception as lookup_err:
                        logger.warning(f"Online CVE lookup skipped for {url}: {lookup_err}")
                        online = []
                    # CVE-03: a capped lookup is a stated limitation in
                    # every report format, never implied complete.
                    note = truncation_limitation(self.lookup_stats)
                    if note:
                        self._record_limitations([note], log=False)
                    new_findings = [c for c in online if c["cve_id"] not in seen_cves]
                    if new_findings:
                        try:
                            await self.db.add_online_cves(host_id, new_findings)
                            seen_cves.update(c["cve_id"] for c in new_findings)
                        except Exception as db_err:
                            logger.error(f"Failed to store online CVEs for {url}: {db_err}")

                header_failure = self._failed_header_checks.pop(
                    (host, port), None)
                if header_failure and header_failure.startswith("skipped:"):
                    self.coverage["web"]["skipped"] += 1
                elif header_failure:
                    self.coverage["web"]["failed"] += 1
                    record_failure(self.coverage, "web",
                                   format_target(host, port), header_failure)
                else:
                    self.coverage["web"]["succeeded"] += 1
            except asyncio.CancelledError:
                raise
            except Exception as e:
                self.coverage["web"]["failed"] += 1
                record_failure(self.coverage, "web", format_target(host, port),
                               f"{type(e).__name__}: {e}")
                self._record_limitations([
                    f"Web assessment failed for {format_target(host, port)}: "
                    f"{type(e).__name__}: {e}. Results for this target "
                    "are incomplete."
                ])
                logger.error(f"Error scanning {format_target(host, port)}: {e}")

    async def scan_targets(self, targets: List[str], ports: List[int] = None,
                           scan_id: int = None, scanned_ports: Optional[set] = None) -> None:
        """
        Scan the hosts stored for a scan for web vulnerabilities.

        Only ports that are known to be open, or that the port scan never
        covered, are tested: probing every requested web port on every stored
        host spent the full TLS/HTTP timeouts on closed ports.

        Args:
            targets: Retained for API compatibility; no longer used for discovery.
            ports: Requested web ports (default: [80, 443, 8080, 8443]).
            scan_id: The ID of the scan to associate results with.
            scanned_ports: The ports the port scan covered. Ports outside this
                set are always tested, so `-p 1-1024 -w 8080` still checks 8080.
                When None every requested port is treated as not covered.

        Raises:
            ValueError: If scan_id is None.
        """
        if scan_id is None:
            raise ValueError("scan_id is required for web scanning")

        if ports is None:
            ports = [80, 443, 8080, 8443]

        if not self.session:
            raise RuntimeError("WebScanner must be used as an async context manager.")

        # WEB-04 static-coverage note travels with every web scan.
        self._record_limitations([WEB_COVERAGE_NOTE], log=False)
        covered = set() if scanned_ports is None else set(scanned_ports)
        self._authorized_ports = set(ports)
        # A validated pin lives for one scan_targets run (SEC-04);
        # a reused scanner re-validates instead of probing a stale set.
        self._validated_endpoints.clear()
        self._tls_context.clear()

        hosts = await self.db.get_hosts(scan_id)
        if not hosts:
            logger.warning(f"No hosts stored for scan {scan_id}; nothing to web-scan.")
            if self.offline:
                await self.db.record_online_lookup(scan_id, calls=0, errors=0, disabled=True)
            return

        open_ports_by_host = await self.db.get_open_port_numbers(scan_id)
        semaphore = asyncio.Semaphore(self.web_concurrency)

        async def scan_one(host_row: Dict[str, Any]) -> None:
            open_ports = open_ports_by_host.get(host_row["id"], set())
            candidates = [
                port for port in ports
                if port in open_ports or port not in covered
            ]
            if not host_row["is_alive"]:
                # NET-02: "not alive" only means the selected port scan found
                # nothing open (single target / --no-discovery). Web ports
                # that scan never covered must still be assessed; ports it
                # did cover and found closed stay skipped.
                candidates = [port for port in candidates if port not in covered]
            if not candidates:
                # Meaningful skip: counted, not silently absent (REL-01).
                self.coverage["web"]["attempted"] += 1
                self.coverage["web"]["skipped"] += 1
                logger.debug(
                    f"Host {host_row['ip_address']} has no open or uncovered web ports; skipping"
                )
                return
            async with semaphore:
                attempted_before = self.coverage["web"]["attempted"]
                try:
                    # Ports inside a host stay sequential, which keeps the dedup
                    # set and the lookup counters simple.
                    # FIND-04: if this IP belongs to an
                    # operator-supplied hostname's approved set, the
                    # web identity is that hostname (Host/SNI/cert
                    # verification), pinned to this row's IP. The
                    # stored reverse-DNS name is never used here.
                    identity = host_row["ip_address"]
                    try:
                        row_ip = str(normalize_address(ipaddress.ip_address(
                            host_row["ip_address"].strip("[]"))))
                    except ValueError:
                        row_ip = host_row["ip_address"]
                    for name, approved in \
                            self._approved_hostname_addresses.items():
                        if row_ip in approved:
                            identity = name
                            break
                    if identity != host_row["ip_address"]:
                        await self.scan_host(
                            identity, candidates, scan_id,
                            ip_address=host_row["ip_address"])
                    else:
                        await self.scan_host(
                            identity, candidates, scan_id)
                except asyncio.CancelledError:
                    raise
                except Exception as e:
                    if self.coverage["web"]["attempted"] == attempted_before:
                        self.coverage["web"]["attempted"] += 1
                        self.coverage["web"]["failed"] += 1
                        record_failure(
                            self.coverage, "web", host_row["ip_address"],
                            f"{type(e).__name__}: {e}")
                        self._record_limitations([
                            f"Web assessment failed for "
                            f"{host_row['ip_address']}: "
                            f"{type(e).__name__}: {e}. Results for this "
                            "target are incomplete."
                        ])
                    logger.error(f"Web scan failed for {host_row['ip_address']}: {e}")

        # NET-05: bounded scheduling — at most web_concurrency live
        # host tasks, however large the stored inventory is (no
        # task-per-host creation).
        running: set = set()
        try:
            for row in hosts:
                while len(running) >= max(1, self.web_concurrency):
                    _, running = await asyncio.wait(
                        running, return_when=asyncio.FIRST_COMPLETED)
                running.add(asyncio.create_task(scan_one(row)))
            if running:
                await asyncio.wait(running)
        except asyncio.CancelledError:
            for task in running:
                task.cancel()
            await asyncio.gather(*running, return_exceptions=True)
            raise

        # Merge this layer's request counters into the scan's provenance record.
        try:
            await self.db.record_online_lookup(
                scan_id,
                calls=self.lookup_stats.get("calls", 0),
                errors=self.lookup_stats.get("errors", 0),
                disabled=self.offline,
            )
            if self.offline:
                status = {"circl": "disabled", "kev": "disabled",
                          "epss": "disabled"}
            else:
                status = dict(self.lookup_stats.get("source_status") or {})
            if status:
                await self.db.record_enrichment_status(scan_id, status)
        except Exception as e:
            logger.warning(f"Could not record online lookup status for scan {scan_id}: {e}")

        logger.info("Web scanning completed.")
