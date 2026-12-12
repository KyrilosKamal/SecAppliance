import aiohttp
import asyncio
import ssl
import json
from pathlib import Path
from typing import List, Dict, Any, Optional, Set, Tuple

from utils.logger import logger
from core.database import DatabaseManager
from core.online_cve import lookup_with_cache
from core.tls_scanner import (
    analyze_certificate,
    certificate_findings,
    is_ip_address,
    STATIC_LIMITATION,
    cipher_findings,
    protocol_findings,
    scan_ciphers,
    scan_limitations,
    scan_protocols,
)


def _resolve_path(path: str) -> Path:
    """Resolve a config path, honoring relative paths from the project root."""
    if Path(path).is_absolute():
        return Path(path)
    return Path(__file__).parent.parent / path


class WebScanner:
    #: Conventional HTTPS ports: assumed TLS without spending a probe handshake.
    KNOWN_TLS_PORTS = frozenset({443, 8443})

    def __init__(self, db_manager: DatabaseManager, signatures_path: str = "config/signatures.json", timeout: int = 10, accept_invalid_certs: bool = False, tls_probe_timeout: float = 3.0, offline: bool = False, web_concurrency: int = 20, rate_limiter=None):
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
        """
        self.db = db_manager
        self.timeout = aiohttp.ClientTimeout(total=timeout)
        self.signatures = self._load_signatures(signatures_path)
        self.accept_invalid_certs = accept_invalid_certs
        self.tls_probe_timeout = tls_probe_timeout
        self.offline = offline
        self.web_concurrency = max(1, web_concurrency)
        self.rate_limiter = rate_limiter
        # Outbound CIRCL request counters shared with the report's provenance note.
        self.lookup_stats: Dict[str, int] = {"calls": 0, "errors": 0}
        self.session: Optional[aiohttp.ClientSession] = None
        # (host, port) -> whether that service speaks TLS, so each port is probed once
        self._tls_cache: Dict[Tuple[str, int], bool] = {}
        # Track processed vulnerabilities to avoid duplicates
        self.processed_vulns: Set[Tuple[str, int, str]] = set()
        # One local-capability warning per scanner instance, not per host.
        self._tls_local_warned = False
        # Checks that could not run, stored with the scan and shown in the report.
        self.limitations: Set[str] = set()

    def _load_signatures(self, signatures_path: str) -> Dict[str, Any]:
        """
        Load security signatures from a JSON file.

        Args:
            signatures_path: Path to the JSON signature file.

        Returns:
            Dictionary containing signature definitions.
        """
        try:
            with open(_resolve_path(signatures_path), 'r') as f:
                return json.load(f)
        except FileNotFoundError:
            logger.warning(f"Signature file not found at {signatures_path}. Using empty signatures.")
            return {"headers": [], "ports": [], "ssl_errors": []}
        except json.JSONDecodeError as e:
            logger.error(f"Failed to parse signature file: {e}")
            return {"headers": [], "ports": [], "ssl_errors": []}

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

    async def _is_tls_port(self, host: str, port: int) -> bool:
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

        context = self._get_ssl_context(verify=False)
        tls = False
        writer = None
        if self.rate_limiter is not None:
            await self.rate_limiter.acquire()
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=context, server_hostname=host),
                timeout=self.tls_probe_timeout,
            )
            tls = True
        except (OSError, asyncio.TimeoutError) as exc:
            # Refused/reset connections and non-TLS replies both mean plain HTTP.
            logger.debug(f"No TLS detected on {host}:{port}: {exc}")
        except Exception as exc:
            logger.debug(f"TLS probe failed for {host}:{port}: {exc}")
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass

        self._tls_cache[key] = tls
        return tls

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
        url = f"{scheme}://{host}:{port}"
        findings = []
        server_header: Optional[str] = None

        ssl_context = None
        if is_https:
            ssl_context = self._get_ssl_context(verify=not self.accept_invalid_certs)

        try:
            try:
                if self.rate_limiter is not None:
                    await self.rate_limiter.acquire()
                async with self.session.get(url, ssl=ssl_context, allow_redirects=True) as response:
                    headers = response.headers
            except ssl.SSLCertVerificationError as cert_err:
                # Certificate validation failed. Retry without verification so we can
                # still report the security headers; the certificate issue itself is
                # reported separately by check_ssl.
                logger.warning(f"Certificate verification failed for {url} ({cert_err}). Retrying without verification.")
                insecure_context = self._get_ssl_context(verify=False)
                if self.rate_limiter is not None:
                    await self.rate_limiter.acquire()
                async with self.session.get(url, ssl=insecure_context, allow_redirects=True) as response:
                    headers = response.headers

            # Kept alongside the findings: the banner is CIRCL lookup input even
            # when the Server header itself is not a finding.
            server_header = headers.get("Server")

            # Check each security header from signatures
            for header_info in self.signatures.get("headers", []):
                header_name = header_info["name"]

                # HSTS is only meaningful on HTTPS responses
                if header_info.get("https_only", False) and not is_https:
                    continue

                # "absent" headers are findings when missing; "present" headers
                # (e.g. Server) are findings when disclosed.
                expectation = header_info.get("type", "absent")
                is_present = header_name in headers
                is_finding = is_present if expectation == "present" else not is_present
                if not is_finding:
                    continue

                finding_type = "present_header" if expectation == "present" else "missing_header"
                # Create a unique key for deduplication
                dedup_key = (host, port, f"{finding_type}_{header_name}")
                if dedup_key not in self.processed_vulns:
                    self.processed_vulns.add(dedup_key)
                    findings.append({
                        "type": finding_type,
                        "header": header_name,
                        "port": port,
                        "protocol": "https" if is_https else "http",
                        "severity": header_info["severity"],
                        "description": header_info["description"],
                        "remediation": header_info["remediation"],
                        "url": url
                    })
        except asyncio.TimeoutError:
            logger.warning(f"Timeout while checking headers for {url}")
        except Exception as e:
            logger.debug(f"Error checking headers for {url}: {e}")

        return findings, server_header

    @staticmethod
    def _classify_cert_error(error: ssl.SSLCertVerificationError) -> Optional[str]:
        """Map an SSL certificate verification error to a signature error type."""
        message = str(error).lower()
        if "has expired" in message or "expired" in message:
            return "expired_certificate"
        if "self-signed" in message:
            return "self_signed_certificate"
        if "mismatch" in message:
            return "hostname_mismatch"
        if "unable to get local issuer" in message or "unable to get issuer" in message or "not trusted" in message:
            return "untrusted_issuer"
        return None

    async def check_ssl(self, host: str, port: int) -> List[Dict[str, str]]:
        """
        Check SSL/TLS certificate validity and configuration using signatures.json.
        """
        findings = []

        # Inspect the peer certificate first, with verification disabled:
        # getpeercert() returns {} when verify_mode is CERT_NONE, so the DER form is
        # the only way to learn the dates and the issuer/subject. Doing this first
        # also means the date-bearing finding wins the dedup race below.
        context = self._get_ssl_context(verify=False)
        try:
            if self.rate_limiter is not None:
                await self.rate_limiter.acquire()
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=context), timeout=self.timeout.total
            )
            try:
                # The stream transport exposes the TLS object as 'ssl_object'.
                ssl_obj = writer.get_extra_info('ssl_object')
                if ssl_obj:
                    der = ssl_obj.getpeercert(binary_form=True)
                    if der:
                        self._inspect_certificate(findings, host, port, der)
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
        except Exception as e:
            logger.debug(f"SSL certificate inspection failed for {host}:{port}: {e}")

        # Then attempt a verified connection to surface the certificate errors that
        # only the verification machinery can name (hostname, untrusted issuer).
        verify_context = ssl.create_default_context()
        verified = False
        try:
            if self.rate_limiter is not None:
                await self.rate_limiter.acquire()
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=verify_context), timeout=self.timeout.total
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
                self._add_ssl_finding(findings, host, port, error_type)
        except Exception:
            # The handshake never completed (refused, timeout, protocol error).
            pass

        if not verified:
            logger.warning(f"TLS certificate validation failed for {host}:{port}")

        # Protocol versions: three-state results, so a flaky port or a local
        # OpenSSL that cannot speak TLS 1.0/1.1 never produces a false all-clear.
        try:
            protocol_result = await self.scan_protocols(host, port)
        except Exception as exc:  # never let this sink the whole port
            logger.debug(f"TLS protocol probe failed for {host}:{port}: {exc}")
            protocol_result = None
        if protocol_result:
            for finding in protocol_findings(protocol_result):
                self._add_ssl_finding(
                    findings, host, port, finding["type"], dict(finding["extra"])
                )
            self._warn_local_capability(protocol_result)

        # Weak cipher groups: only probed once TLS 1.2 is confirmed, and groups
        # this machine cannot offer are reported as limitations, never as clean.
        cipher_result = None
        if protocol_result:
            try:
                cipher_result = await self.scan_ciphers(host, port, protocol_result)
            except Exception as exc:  # never let this sink the whole port
                logger.debug(f"TLS cipher probe failed for {host}:{port}: {exc}")
        if cipher_result:
            for finding in cipher_findings(cipher_result):
                self._add_ssl_finding(
                    findings, host, port, finding["type"], dict(finding["extra"])
                )

        self._record_limitations(
            scan_limitations(host, port, protocol_result, cipher_result)
        )
        self._record_limitations([STATIC_LIMITATION], log=False)

        return findings

    async def scan_ciphers(self, host: str, port: int, protocol_result: dict) -> dict:
        """Probe the weak cipher groups on this port (thin wrapper for faking)."""
        return await scan_ciphers(
            host, port, protocol_result, self.timeout.total, limiter=self.rate_limiter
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

    async def scan_protocols(self, host: str, port: int) -> dict:
        """Probe TLS 1.0-1.3 on this port (thin wrapper for easy faking)."""
        return await scan_protocols(
            host, port, self.timeout.total, limiter=self.rate_limiter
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

    def _inspect_certificate(self, findings: List, host: str, port: int, der: bytes) -> None:
        """Report everything the certificate itself proves, via tls_scanner."""
        try:
            facts = analyze_certificate(der, host)
        except ValueError as e:
            logger.debug(f"Could not parse the peer certificate for {host}:{port}: {e}")
            return

        for finding in certificate_findings(facts):
            self._add_ssl_finding(
                findings, host, port, finding["type"], dict(finding["extra"])
            )

    def _add_ssl_finding(self, findings: List, host: str, port: int, error_type: str, extra: Dict = None):
        """Helper to add SSL finding from signatures."""
        dedup_key = (host, port, error_type)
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

        findings.append({
            "type": "ssl_error",
            "detail": sig["title"],
            "severity": sig["severity"],
            "description": description,
            "remediation": sig["remediation"],
            "host": f"{host}:{port}",
            "port": port,
            "protocol": "https",
            # Certificate metadata parsed from the DER form (None when unknown).
            "not_after": not_after,
            "days_left": days_left,
            "days_ago": days_ago,
        })

    async def scan_host(self, host: str, ports: List[int], scan_id: int) -> None:
        """
        Scan a single host for web vulnerabilities on specified ports.

        Args:
            host: Target hostname or IP.
            ports: List of ports to scan (typically 80, 443, 8080, 8443).
            scan_id: The ID of the scan this host belongs to.
        """
        # First, we need to get the host_id from the database for this scan and IP
        # We assume the host has already been added by the network scanner.
        # Let's retrieve the host_id.
        cursor = await self.db.connection.execute(
            """
            SELECT id FROM hosts
            WHERE scan_id = ? AND ip_address = ?
            """,
            (scan_id, host)
        )
        row = await cursor.fetchone()
        if not row:
            logger.warning(f"Host {host} not found in database for scan {scan_id}. Skipping web scan.")
            return
        host_id = row[0]
        seen_cves: Set[str] = set()

        for port in ports:
            # Detect the scheme rather than assuming it from the port number, so
            # HTTPS on a non-standard port is scanned as TLS instead of plaintext.
            is_https = await self._is_tls_port(host, port)
            url = f"{'https' if is_https else 'http'}://{host}:{port}"

            try:
                # Check headers
                header_findings, server_header = await self.check_headers(host, port, is_https)
                # Check SSL/TLS (only for HTTPS ports)
                ssl_findings = []
                if is_https:
                    ssl_findings = await self.check_ssl(host, port)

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

                    # Add port/protocol info to the title for better context
                    protocol = "https" if is_https else "http"
                    port_info = f" on Port {port}/{protocol.upper()}"

                    # Only add port info if not already in the title
                    if f"Port {port}" not in title and f"port {port}" not in title.lower():
                        title = f"{title}{port_info}"

                    vuln_rows.append({
                        "title": title,
                        "severity": finding.get("severity", "Info"),
                        "description": finding.get("description", ""),
                        "remediation": finding.get("remediation", ""),
                        "port": finding.get("port"),
                        "protocol": finding.get("protocol"),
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
                            self.session, self.db, server_header, stats=self.lookup_stats
                        )
                    except Exception as lookup_err:
                        logger.warning(f"Online CVE lookup skipped for {url}: {lookup_err}")
                        online = []
                    new_findings = [c for c in online if c["cve_id"] not in seen_cves]
                    if new_findings:
                        try:
                            await self.db.add_online_cves(host_id, new_findings)
                            seen_cves.update(c["cve_id"] for c in new_findings)
                        except Exception as db_err:
                            logger.error(f"Failed to store online CVEs for {url}: {db_err}")

            except Exception as e:
                logger.error(f"Error scanning {url}: {e}")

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

        covered = set() if scanned_ports is None else set(scanned_ports)

        hosts = await self.db.get_hosts(scan_id)
        if not hosts:
            logger.warning(f"No hosts stored for scan {scan_id}; nothing to web-scan.")
            if self.offline:
                await self.db.record_online_lookup(scan_id, calls=0, errors=0, disabled=True)
            return

        open_ports_by_host = await self.db.get_open_port_numbers(scan_id)
        semaphore = asyncio.Semaphore(self.web_concurrency)

        async def scan_one(host_row: Dict[str, Any]) -> None:
            if not host_row["is_alive"]:
                return
            open_ports = open_ports_by_host.get(host_row["id"], set())
            candidates = [
                port for port in ports
                if port in open_ports or port not in covered
            ]
            if not candidates:
                logger.debug(
                    f"Host {host_row['ip_address']} has no open or uncovered web ports; skipping"
                )
                return
            async with semaphore:
                try:
                    # Ports inside a host stay sequential, which keeps the dedup
                    # set and the lookup counters simple.
                    await self.scan_host(host_row["ip_address"], candidates, scan_id)
                except asyncio.CancelledError:
                    raise
                except Exception as e:
                    logger.error(f"Web scan failed for {host_row['ip_address']}: {e}")

        await asyncio.gather(*(scan_one(row) for row in hosts))

        # Merge this layer's request counters into the scan's provenance record.
        try:
            await self.db.record_online_lookup(
                scan_id,
                calls=self.lookup_stats.get("calls", 0),
                errors=self.lookup_stats.get("errors", 0),
                disabled=self.offline,
            )
        except Exception as e:
            logger.warning(f"Could not record online lookup status for scan {scan_id}: {e}")

        logger.info("Web scanning completed.")
