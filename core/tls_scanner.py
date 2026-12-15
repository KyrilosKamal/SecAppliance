"""Pure certificate analysis: no network, no I/O.

Turns a DER-encoded peer certificate into a facts dictionary and derives the
findings that fall out of those facts. ``core.web_scanner`` is the only caller;
keeping the rules here means the report and the tests share one source of truth.
"""
import asyncio
import ipaddress
import os
import ssl
import tempfile
from datetime import datetime, timedelta, timezone

from cryptography import x509

from utils.net_utils import format_target
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import (
    dsa, ec, ed448, ed25519, padding, rsa,
)
from cryptography.x509.oid import ExtensionOID, NameOID

#: A certificate inside this window is reported as expiring soon.
EXPIRING_SOON_DAYS = 30
#: RSA keys below this size are weak.
WEAK_RSA_BITS = 2048
#: EC keys below this size are weak.
WEAK_EC_BITS = 224
#: Signature hashes considered weak.
WEAK_SIGNATURE_HASHES = frozenset({"sha1", "md5"})


def is_ip_address(target: str) -> bool:
    """Return True when the target is a literal IP address."""
    try:
        ipaddress.ip_address(target)
    except (ValueError, TypeError):
        return False
    return True


def hostname_matches(pattern: str, hostname: str) -> bool:
    """Match a SAN/CN pattern against a hostname.

    A wildcard covers exactly one leftmost label: ``*.example.com`` matches
    ``a.example.com`` but neither ``a.b.example.com`` nor ``example.com``.
    """
    pattern = (pattern or "").strip().lower().rstrip(".")
    hostname = (hostname or "").strip().lower().rstrip(".")
    if not pattern or not hostname:
        return False
    if pattern.startswith("*."):
        base = pattern[2:]
        if "." not in base or not base:
            return False
        label, dot, rest = hostname.partition(".")
        return bool(dot) and bool(label) and rest == base
    return pattern == hostname


def _subject_cn(cert) -> str:
    attributes = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(attributes[0].value) if attributes else ""


def _signature_algorithm(cert):
    """Return the signature hash name, tolerating certificates that lack one."""
    try:
        algorithm = cert.signature_hash_algorithm
    except Exception:
        return None
    return algorithm.name.lower() if algorithm is not None else None


def _key_facts(public_key):
    """Return (key_type, key_size) for the certificate's public key."""
    if isinstance(public_key, rsa.RSAPublicKey):
        return "RSA", public_key.key_size
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        return "EC", public_key.key_size
    if isinstance(public_key, dsa.DSAPublicKey):
        return "DSA", public_key.key_size
    if isinstance(public_key, ed25519.Ed25519PublicKey):
        return "Ed25519", None
    if isinstance(public_key, ed448.Ed448PublicKey):
        return "Ed448", None
    return "unknown", None


def _verify_own_signature(cert):
    """Verify the certificate signature with its own public key.

    Returns True/False, or None when verification cannot be performed
    (unknown key/signature type). ``cryptography`` is a declared
    runtime dependency, so this needs no new dependency (TLS-02).
    Issuer == subject alone is only self-*issued*: anyone can mint a
    certificate naming themselves issuer while signing with a
    different key, and that must not be reported as self-signed.
    """
    public_key = cert.public_key()
    signature = cert.signature
    tbs = cert.tbs_certificate_bytes
    try:
        if isinstance(public_key, (ed25519.Ed25519PublicKey,
                                   ed448.Ed448PublicKey)):
            public_key.verify(signature, tbs)
        elif isinstance(public_key, rsa.RSAPublicKey):
            algorithm = cert.signature_hash_algorithm
            if algorithm is None:
                return None
            if cert.signature_algorithm_oid.dotted_string == \
                    "1.2.840.113549.1.1.10":  # RSASSA-PSS
                params = cert.signature_algorithm_parameters
                public_key.verify(signature, tbs, params, algorithm)
            else:
                public_key.verify(
                    signature, tbs, padding.PKCS1v15(), algorithm)
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            algorithm = cert.signature_hash_algorithm
            if algorithm is None:
                return None
            public_key.verify(signature, tbs, ec.ECDSA(algorithm))
        elif isinstance(public_key, dsa.DSAPublicKey):
            algorithm = cert.signature_hash_algorithm
            if algorithm is None:
                return None
            public_key.verify(signature, tbs, algorithm)
        else:
            return None
    except InvalidSignature:
        return False
    except Exception:
        return None
    return True


def analyze_certificate(der: bytes, target: str, now: datetime = None) -> dict:
    """Describe a DER-encoded certificate for a scan target.

    Args:
        der: DER-encoded peer certificate.
        target: The address or hostname the scan used.
        now: Reference time; defaults to the current UTC time.

    Returns:
        A facts dictionary (see the tests for the key set). ``days_left`` is
        negative when the certificate has expired, and is derived once from the
        same delta that produces the "days ago" wording.
    """
    cert = x509.load_der_x509_certificate(der)

    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)

    expires_at = cert.not_valid_after_utc
    starts_at = cert.not_valid_before_utc
    delta = expires_at - now
    # Expiry state comes from the exact timestamp (TLS-01): a certificate
    # that expired an hour ago is expired, not "expiring soon". The day
    # counts are display values only, floored to whole days with a minimum
    # of 1 for any past expiry.
    expired = delta < timedelta(0)
    if expired:
        days_ago = max(1, int(-delta.total_seconds() // 86400))
        days_left = -days_ago
    else:
        days_ago = None
        days_left = delta.days
    not_yet_valid = now < starts_at

    key_type, key_size = _key_facts(cert.public_key())

    san_dns, san_ip, has_san = [], [], False
    try:
        extension = cert.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        )
        has_san = True
        san = extension.value
        san_dns = [str(name).lower() for name in san.get_values_for_type(x509.DNSName)]
        san_ip = [str(address) for address in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        pass

    hostname_checked = False
    hostname_match = None
    if is_ip_address(target):
        # TLS-02 middle ground: a DNS-only certificate scanned by IP is
        # expected noise (nearly every healthy hostname cert would flag),
        # so it stays suppressed. But a certificate that carries IP SANs
        # for OTHER addresses is positive evidence of the wrong cert.
        if san_ip:
            try:
                wanted = str(ipaddress.ip_address(target))
            except ValueError:
                wanted = None
            if wanted is not None:
                hostname_checked = True
                hostname_match = wanted in san_ip
    else:
        hostname_checked = True
        candidates = san_dns if has_san else [value for value in [_subject_cn(cert)] if value]
        hostname_match = any(hostname_matches(pattern, target) for pattern in candidates)

    # TLS-02: self-signed requires issuer == subject AND a signature
    # that verifies with the certificate's own key. Self-issued with
    # an unverifiable/foreign signature is reported as facts only.
    self_issued = cert.issuer == cert.subject
    signature_verified = (
        _verify_own_signature(cert) if self_issued else None)

    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "not_before": starts_at.date().isoformat(),
        "not_before_at": starts_at.isoformat(),
        "checked_at": now.isoformat(),
        "not_after": expires_at.date().isoformat(),
        "days_left": days_left,
        "days_ago": days_ago,
        "expired": expired,
        "not_yet_valid": not_yet_valid,
        "starts_in_days": (
            max(0, (starts_at - now).days) if not_yet_valid else None
        ),
        "self_issued": self_issued,
        "signature_verified": signature_verified,
        "self_signed": bool(self_issued and signature_verified),
        "key_type": key_type,
        "key_size": key_size,
        "signature_algorithm": _signature_algorithm(cert),
        "san_dns": san_dns,
        "san_ip": san_ip,
        "hostname_checked": hostname_checked,
        "hostname_match": hostname_match,
    }


def certificate_findings(facts: dict) -> list:
    """Derive certificate findings from an :func:`analyze_certificate` dict.

    Returns:
        Dictionaries of ``{"type": <signature type>, "extra": {...}}``, in a
        stable order. Types match ``config/signatures.json`` (``ssl_errors``).
    """
    findings = []
    days_left = facts.get("days_left")
    not_after = facts.get("not_after")
    # ``expired`` is authoritative when present (TLS-01); the days_left
    # fallback keeps older facts dicts working.
    expired = facts.get("expired")
    if expired is None:
        expired = days_left is not None and days_left < 0
    days_ago = facts.get("days_ago")
    if days_ago is None and expired and isinstance(days_left, int):
        days_ago = max(1, -days_left)

    if facts.get("not_yet_valid"):
        findings.append({
            "type": "not_yet_valid_certificate",
            "extra": {
                "not_before": facts.get("not_before_at") or facts.get("not_before"),
                "checked_at": facts.get("checked_at"),
                "starts_in_days": facts.get("starts_in_days"),
                "not_after": not_after,
                "days_left": days_left,
            },
        })

    if expired:
        findings.append({
            "type": "expired_certificate",
            "extra": {"not_after": not_after, "days_left": days_left,
                      "days_ago": days_ago},
        })
    elif days_left is not None and days_left <= EXPIRING_SOON_DAYS:
        findings.append({
            "type": "expiring_soon",
            "extra": {"not_after": not_after, "days_left": days_left},
        })

    # Only a verified self-signed certificate (TLS-02); a merely
    # self-issued one (signature_verified False/None) gets no finding.
    if facts.get("self_signed"):
        findings.append({
            "type": "self_signed_certificate",
            "extra": {
                "not_after": not_after,
                "days_left": days_left,
                "signature_verified": facts.get("signature_verified"),
                # An expired certificate says "N days ago" for every finding, so
                # the expired and self-signed wording always agree (fix 1).
                "days_ago": days_ago if expired else None,
            },
        })

    if facts.get("hostname_checked") and facts.get("hostname_match") is False:
        findings.append({
            "type": "hostname_mismatch",
            "extra": {"san_dns": list(facts.get("san_dns") or []),
                      "san_ip": list(facts.get("san_ip") or [])},
        })

    key_type = facts.get("key_type")
    key_size = facts.get("key_size")
    weak_key = (
        (key_type == "RSA" and key_size is not None and key_size < WEAK_RSA_BITS)
        or key_type == "DSA"
        or (key_type == "EC" and key_size is not None and key_size < WEAK_EC_BITS)
    )
    if weak_key:
        findings.append({
            "type": "weak_key",
            "extra": {"key_type": key_type, "key_size": key_size},
        })

    algorithm = facts.get("signature_algorithm")
    if algorithm in WEAK_SIGNATURE_HASHES:
        findings.append({
            "type": "weak_signature_algorithm",
            "extra": {"signature_algorithm": algorithm},
        })

    return findings


# ---------------------------------------------------------------------------
# Protocol version probing (fix 4.1b)
# ---------------------------------------------------------------------------

#: Ordered protocol versions worth probing. SSLv3 is deliberately NOT here:
#: virtually no server still offers it, and modern OpenSSL refuses to speak it,
#: so probing it would only produce noise.
PROTOCOLS = {
    "TLSv1.0": ssl.TLSVersion.TLSv1,
    "TLSv1.1": ssl.TLSVersion.TLSv1_1,
    "TLSv1.2": ssl.TLSVersion.TLSv1_2,
    "TLSv1.3": ssl.TLSVersion.TLSv1_3,
}

#: Reasons that mean the server refused the protocol version.
REJECTED_REASONS = frozenset({
    "TLSV1_ALERT_PROTOCOL_VERSION",
    "SSLV3_ALERT_HANDSHAKE_FAILURE",
    "TLSV1_ALERT_INSUFFICIENT_SECURITY",
})
#: Reasons that mean the LOCAL OpenSSL could not set up the connection.
LOCAL_REASONS = frozenset({
    "NO_PROTOCOLS_AVAILABLE",
    "NO_CIPHERS_AVAILABLE",
    "UNSUPPORTED_PROTOCOL",
})

#: Per-process cache: protocol name -> bool (can this machine speak it?).
_capability_cache = {}
#: Per-process cache: cipher group -> list of cipher names this machine can offer.
_group_cache = {}


def reset_capability_cache() -> None:
    """Forget the local capability self-test results (tests call this)."""
    _capability_cache.clear()
    _group_cache.clear()


def classify_handshake_error(exc: BaseException) -> str:
    """Classify a failed handshake as ``rejected``, ``local`` or ``unknown``.

    Only a genuine protocol/size rejection may become a finding, so anything we
    cannot attribute stays ``unknown`` (reported as ``not_testable``).
    """
    if isinstance(exc, (ConnectionResetError, EOFError, ssl.SSLEOFError)):
        # INV-01: a reset/EOF proves nothing about protocol support — a
        # rate-limiting appliance or a flaky stack does the same. Safe
        # direction is "unknown" (not_testable), never a finding.
        return "unknown"
    if isinstance(exc, ValueError):
        return "local"
    if isinstance(exc, ssl.SSLError):
        reason = getattr(exc, "reason", None) or ""
        if reason in REJECTED_REASONS:
            return "rejected"
        if reason in LOCAL_REASONS:
            return "local"
    return "unknown"


def _client_context(version=None):
    """Build the client context used for every protocol probe."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    if version is not None:
        context.minimum_version = version
        context.maximum_version = version
    try:
        context.set_ciphers("ALL:@SECLEVEL=0")
    except ssl.SSLError:
        # TLS 1.3 ciphers are not controlled by set_ciphers; ignore.
        pass
    return context


def peer_ip_from_transport(transport):
    """Actual connected peer IP from a transport, or None (FIND-02).

    The peername of the established connection is the source of truth
    for endpoint attribution; a validated DNS address is only an
    approved destination, not proof of connection.
    """
    try:
        peer = transport.get_extra_info("peername") if transport else None
    except Exception:
        return None
    if isinstance(peer, (tuple, list)) and peer:
        candidate = str(peer[0]).split("%", 1)[0]
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            return None
    return None


def peer_ip_from_writer(writer):
    """Actual connected peer IP from a stream writer, or None."""
    try:
        peer = writer.get_extra_info("peername") if writer else None
    except Exception:
        return None
    if isinstance(peer, (tuple, list)) and peer:
        candidate = str(peer[0]).split("%", 1)[0]
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            return None
    return None


async def pinned_connect(host, port, context, addresses, timeout=None):
    """Connect to a pre-validated address, preserving SNI (SEC-04).

    ``addresses`` is the scope-validated address set for ``host``; the
    connection goes to one of those addresses (tried in order, last
    error raised), never to whatever system DNS would answer at
    connect time. ``host`` stays the TLS server_hostname so SNI and
    certificate hostname verification still name the intended host.
    For an IP-literal target the literal is the server_hostname only
    when the context verifies hostnames (so an IP SAN can match);
    unverified probes send no IP SNI, as before.
    """
    if not addresses:
        raise OSError(
            f"refusing to connect to {host!r}: no validated addresses "
            "(SEC-04)")
    name = str(host).strip()
    if name.startswith("[") and name.endswith("]"):
        name = name[1:-1]
    name = name.split("%", 1)[0]
    if is_ip_address(name) and not context.check_hostname:
        server_hostname = None
    else:
        server_hostname = name
    # Split the caller's budget across the validated set: a first
    # address that hangs (not just refuses — e.g. a non-local 127.0.0.2
    # on macOS/Windows) must not eat the whole timeout before the
    # serving address is tried. R2 (v3.4.2): floor each attempt at
    # 2 s (3 s/8 = 0.38 s was spurious not-assessed), overall cap
    # timeout + floor so many addresses cannot stretch unboundedly.
    # But callers may wrap us in wait_for(timeout), so while addresses
    # remain, cap an attempt to leave at least one equal share of the
    # caller's budget for them (timeout=2, 2 addresses: first gets
    # 1 s, not the 2 s floor, or the walk never reaches the second).
    if timeout:
        floor = min(2.0, timeout)
        share = timeout / len(addresses)
        per_attempt = max(floor, share)
        start = asyncio.get_running_loop().time()
        deadline = start + timeout + floor
    else:
        per_attempt = None
        deadline = None
    last_error = None
    for index, address in enumerate(addresses):
        attempt_timeout = per_attempt
        if deadline is not None:
            now = asyncio.get_running_loop().time()
            remaining = deadline - now
            if remaining <= 0 and last_error is not None:
                break
            attempt_timeout = min(per_attempt, max(remaining, 0.01))
            if index < len(addresses) - 1:
                budget_left = start + timeout - now
                attempt_timeout = min(
                    attempt_timeout,
                    max(share, budget_left - share))
        try:
            return await asyncio.wait_for(
                asyncio.open_connection(
                    address, port, ssl=context,
                    server_hostname=server_hostname),
                timeout=attempt_timeout)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            # FIND-02: this specific validated address is the peer
            # that produced this error (e.g. presented the rejected
            # certificate); record it on the error so findings from a
            # failed verified handshake keep accurate attribution.
            try:
                exc.peer_ip = str(ipaddress.ip_address(
                    str(address).split("%", 1)[0]))
            except Exception:
                pass
            last_error = exc
    raise last_error


async def _default_connect(host, port, context, addresses=None, timeout=None):
    """Pinned connect; fail closed for an unvalidated hostname.

    An IP-literal target connects to that IP. A hostname without a
    validated address set is never handed to system DNS (SEC-04):
    the caller (web_scanner) validates and pins first.
    """
    if not addresses:
        name = str(host).strip().strip("[]")
        if is_ip_address(name):
            addresses = [name]
        else:
            raise OSError(
                f"refusing to resolve unvalidated hostname {host!r}: "
                "no pinned addresses (SEC-04)")
    return await pinned_connect(host, port, context, addresses, timeout=timeout)


def _effective_connect(connect, addresses, timeout=None):
    """The injected connect seam, or the pinned default (SEC-04)."""
    if connect is not None:
        return connect

    async def pinned(host, port, context):
        return await _default_connect(host, port, context, addresses, timeout=timeout)

    return pinned


async def probe_protocol(host, port, protocol, timeout, connect=None, limiter=None, addresses=None):
    """Probe one protocol version against a target. Never raises.

    Returns:
        ``{"protocol", "state": "accepted"|"rejected"|"not_testable", "detail"}``
    """
    context = _client_context(PROTOCOLS[protocol])
    connect = _effective_connect(connect, addresses, timeout)
    writer = None
    try:
        if limiter is not None:
            await limiter.acquire()
        _reader, writer = await asyncio.wait_for(
            connect(host, port, context), timeout=timeout
        )
        return {"protocol": protocol, "state": "accepted", "detail": "",
                "peer_ip": peer_ip_from_writer(writer)}
    except Exception as exc:
        verdict = classify_handshake_error(exc)
        state = "rejected" if verdict == "rejected" else "not_testable"
        return {
            "protocol": protocol,
            "state": state,
            "detail": f"{verdict}: {type(exc).__name__}: {exc}",
            "peer_ip": getattr(exc, "peer_ip", None),
        }
    finally:
        if writer is not None:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass


async def _capability_self_test(protocol: str) -> bool:
    """Can this machine's OpenSSL speak ``protocol`` at all?

    A loopback TLS server pinned to that exact version is built and connected
    to; if anything fails, the protocol is locally untestable. Tests
    monkeypatch this function.
    """
    version = PROTOCOLS[protocol]
    cert_file = key_file = None
    try:
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.minimum_version = version
        server_context.maximum_version = version
        server_context.set_ciphers("ALL:@SECLEVEL=0")
        try:
            server_context.security_level = 0
        except Exception:
            pass

        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(timezone.utc) - timedelta(days=1))
            .not_valid_after(datetime.now(timezone.utc) + timedelta(days=1))
            .sign(key, hashes.SHA256())
        )
        cert_file = tempfile.NamedTemporaryFile(delete=False, suffix=".pem")
        cert_file.write(cert.public_bytes(serialization.Encoding.PEM))
        cert_file.close()
        key_file = tempfile.NamedTemporaryFile(delete=False, suffix=".key")
        key_file.write(key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ))
        key_file.close()
        server_context.load_cert_chain(cert_file.name, key_file.name)

        async def handler(reader, writer):
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

        server = await asyncio.start_server(handler, "127.0.0.1", 0, ssl=server_context)
        try:
            port = server.sockets[0].getsockname()[1]
            _reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    "127.0.0.1", port, ssl=_client_context(version)
                ),
                timeout=2.0,
            )
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return True
        finally:
            server.close()
            try:
                await server.wait_closed()
            except Exception:
                pass
    except Exception:
        return False
    finally:
        for handle in (cert_file, key_file):
            if handle is not None:
                try:
                    os.unlink(handle.name)
                except OSError:
                    pass


async def _capability_ok(protocol: str) -> bool:
    if protocol not in _capability_cache:
        _capability_cache[protocol] = await _capability_self_test(protocol)
    return _capability_cache[protocol]


async def scan_protocols(host, port, timeout, connect=None, limiter=None, addresses=None):
    """Probe the four protocol versions, with a baseline to avoid false alarms.

    The baseline handshake runs first: if it fails, the port is flaky or not
    TLS, and every protocol is ``not_testable`` rather than ``rejected``.
    """
    connect = _effective_connect(connect, addresses, timeout)

    baseline_writer = None
    baseline_peer = None
    try:
        if limiter is not None:
            await limiter.acquire()
        _reader, baseline_writer = await asyncio.wait_for(
            connect(host, port, _client_context()), timeout=timeout
        )
        baseline_peer = peer_ip_from_writer(baseline_writer)
        baseline_ok = True
    except Exception:
        baseline_ok = False
    finally:
        if baseline_writer is not None:
            try:
                baseline_writer.close()
                await baseline_writer.wait_closed()
            except Exception:
                pass

    if not baseline_ok:
        return {
            "results": {protocol: "not_testable" for protocol in PROTOCOLS},
            "baseline_ok": False,
            "details": {
                protocol: "baseline handshake failed" for protocol in PROTOCOLS
            },
            "peers": {},
            "baseline_peer_ip": None,
        }

    results, details, peers = {}, {}, {}
    for protocol in PROTOCOLS:
        if protocol in ("TLSv1.0", "TLSv1.1") and not await _capability_ok(protocol):
            results[protocol] = "not_testable"
            details[protocol] = f"local OpenSSL cannot speak {protocol}"
            peers[protocol] = None
            continue
        probe = await probe_protocol(
            host, port, protocol, timeout, connect=connect, limiter=limiter
        )
        results[protocol] = probe["state"]
        details[protocol] = probe["detail"]
        peers[protocol] = probe.get("peer_ip")
    return {"results": results, "baseline_ok": True, "details": details,
            "peers": peers, "baseline_peer_ip": baseline_peer}


def protocol_findings(scan_result: dict) -> list:
    """Turn a scan_protocols result into findings (accepted states only)."""
    results = (scan_result or {}).get("results", {}) or {}
    peers = (scan_result or {}).get("peers", {}) or {}
    findings = []
    if results.get("TLSv1.0") == "accepted":
        findings.append({"type": "tls_1_0_enabled",
                         "extra": {"peer_ip": peers.get("TLSv1.0")}})
    if results.get("TLSv1.1") == "accepted":
        findings.append({"type": "tls_1_1_enabled",
                         "extra": {"peer_ip": peers.get("TLSv1.1")}})
    if (
        scan_result.get("baseline_ok")
        and results.get("TLSv1.2") == "rejected"
        and results.get("TLSv1.3") == "rejected"
    ):
        findings.append({"type": "no_modern_tls",
                         "extra": {"peer_ip": peers.get("TLSv1.2")
                                   or peers.get("TLSv1.3")}})
    return findings

# ---------------------------------------------------------------------------
# Weak cipher group probing (fix 4.1c)
# ---------------------------------------------------------------------------

#: Weak cipher groups: name -> (OpenSSL cipher string, finding type).
CIPHER_GROUPS = {
    "NULL": ("eNULL", "weak_cipher_null"),
    "EXPORT": ("EXPORT", "weak_cipher_export"),
    "RC4": ("RC4", "weak_cipher_rc4"),
    "DES": ("DES:!3DES", "weak_cipher_des"),
    "3DES": ("3DES", "weak_cipher_3des"),
    "ANON": ("aNULL:!eNULL", "weak_cipher_anon"),
}


def local_group_ciphers(group: str) -> list:
    """Return the cipher names this machine's OpenSSL can offer for a group.

    An empty list means the group cannot be probed from here (modern OpenSSL
    builds drop RC4, EXPORT and DES). The result is cached per process.
    """
    if group in _group_cache:
        return _group_cache[group]
    names = []
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.set_ciphers(f"{CIPHER_GROUPS[group][0]}:@SECLEVEL=0")
        names = [cipher["name"] for cipher in context.get_ciphers()]
    except Exception:
        names = []
    _group_cache[group] = names
    return names


def _group_context(group: str):
    """Client context pinned to TLS 1.2 and one weak cipher group."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    context.set_ciphers(f"{CIPHER_GROUPS[group][0]}:@SECLEVEL=0")
    return context


async def probe_cipher_group(host, port, group, timeout, connect=None, limiter=None, addresses=None):
    """Probe one weak cipher group against a target. Never raises.

    Returns:
        ``{"group", "state": "accepted"|"rejected"|"not_testable", "cipher",
        "detail"}``. The target is not contacted when this machine cannot offer
        the group, and "accepted" requires the negotiated cipher to belong to
        the group (an offered cipher is not proof of a negotiated one).
    """
    local = local_group_ciphers(group)
    if not local:
        return {
            "group": group, "state": "not_testable", "cipher": None,
            "detail": f"this machine's OpenSSL cannot offer {group} ciphers",
            "peer_ip": None,
        }
    connect = _effective_connect(connect, addresses, timeout)
    writer = None
    try:
        context = _group_context(group)
        if limiter is not None:
            await limiter.acquire()
        _reader, writer = await asyncio.wait_for(
            connect(host, port, context), timeout=timeout
        )
        negotiated = None
        try:
            info = writer.get_extra_info("ssl_object")
            negotiated = info.cipher()[0] if info is not None else None
        except Exception:
            negotiated = None
        if negotiated in local:
            return {"group": group, "state": "accepted", "cipher": negotiated,
                    "detail": "", "peer_ip": peer_ip_from_writer(writer)}
        return {
            "group": group, "state": "not_testable", "cipher": negotiated,
            "detail": "negotiated cipher outside the requested group",
            "peer_ip": peer_ip_from_writer(writer),
        }
    except Exception as exc:
        verdict = classify_handshake_error(exc)
        state = "rejected" if verdict == "rejected" else "not_testable"
        return {
            "group": group, "state": state, "cipher": None,
            "detail": f"{verdict}: {type(exc).__name__}: {exc}",
            "peer_ip": getattr(exc, "peer_ip", None),
        }
    finally:
        if writer is not None:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass


async def scan_ciphers(host, port, protocol_result, timeout, connect=None, limiter=None, addresses=None):
    """Probe every weak cipher group, only when TLS 1.2 was confirmed.

    A server that does not speak TLS 1.2 would fail every pinned-1.2 probe and
    look "rejected" for the wrong reason, so the groups are ``not_testable``
    (and the target is not contacted) unless the protocol scan showed a good
    baseline and an accepted TLS 1.2 handshake.
    """
    protocol_result = protocol_result or {}
    results = (protocol_result.get("results") or {})
    confirmed = bool(protocol_result.get("baseline_ok")) and results.get("TLSv1.2") == "accepted"
    if not confirmed:
        return {
            "results": {group: "not_testable" for group in CIPHER_GROUPS},
            "ciphers": {group: None for group in CIPHER_GROUPS},
            "details": {
                group: "TLS 1.2 was not confirmed on this port" for group in CIPHER_GROUPS
            },
            "peers": {},
        }
    out_results, ciphers, details, peers = {}, {}, {}, {}
    for group in CIPHER_GROUPS:
        probe = await probe_cipher_group(
            host, port, group, timeout, connect=connect, limiter=limiter,
            addresses=addresses
        )
        out_results[group] = probe["state"]
        ciphers[group] = probe["cipher"]
        details[group] = probe["detail"]
        peers[group] = probe.get("peer_ip")
    return {"results": out_results, "ciphers": ciphers, "details": details,
            "peers": peers}


def cipher_findings(scan_result: dict) -> list:
    """Turn a scan_ciphers result into findings (accepted groups only)."""
    results = (scan_result or {}).get("results", {}) or {}
    ciphers = (scan_result or {}).get("ciphers", {}) or {}
    peers = (scan_result or {}).get("peers", {}) or {}
    findings = []
    for group, (_string, finding_type) in CIPHER_GROUPS.items():
        if results.get(group) == "accepted":
            findings.append({
                "type": finding_type,
                "extra": {"group": group, "cipher": ciphers.get(group),
                          "peer_ip": peers.get(group)},
            })
    return findings


#: Always-true limitation of the TLS checks (shown in the report).
STATIC_LIMITATION = "SSLv3 and TLS 1.3 cipher suites are not tested."


def scan_limitations(host, port, protocol_result, cipher_result) -> list:
    """List the TLS checks that could not run for one port.

    Pure: turns the not-testable states of the two scans into readable strings
    so the report never implies a skipped check passed.
    """
    notes = []
    protocol_result = protocol_result or {}
    cipher_result = cipher_result or {}
    where = f"{format_target(host, port)}"

    if protocol_result and not protocol_result.get("baseline_ok"):
        notes.append(
            f"TLS handshake failed on {where}; protocol and cipher checks were skipped."
        )
        return notes

    details = protocol_result.get("details") or {}
    local = sorted(
        protocol for protocol, detail in details.items()
        if isinstance(detail, str) and detail.startswith("local OpenSSL")
    )
    if local:
        notes.append(
            "TLS 1.0/1.1 checks are unavailable on this machine's OpenSSL "
            f"({', '.join(local)})."
        )

    results = cipher_result.get("results") or {}
    cipher_details = cipher_result.get("details") or {}
    for group in CIPHER_GROUPS:
        detail = cipher_details.get(group) or ""
        if results.get(group) != "not_testable":
            continue
        if detail.startswith("TLS 1.2 was not confirmed"):
            notes.append(
                f"TLS 1.2 not confirmed on {where}; cipher checks were skipped."
            )
            break
        if detail.startswith("this machine's OpenSSL"):
            notes.append(f"Cipher group {group} is not testable on this machine.")
    return notes
