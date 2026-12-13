"""Audit-3 Phase I regression tests: SEC-04 + WEB-04.

SEC-04: TLS probes (cert inspection, verified handshake, protocol and
cipher probes, the _is_tls_port probe) must connect only to addresses
validated for that endpoint during HTTP/redirect scope validation,
preserving the hostname as SNI / certificate hostname. A DNS answer
that changes to an excluded address after validation must never be
contacted; with no validated address set the TLS check is not-testable
(fail closed), never a system-DNS fallback.

WEB-04: an https -> https redirect must assess the FINAL TLS endpoint
(not only the original), with findings attributed to the final host
and the original URL as context, subject to the same scope/web-port
rules and own-iteration dedup as the WEB-01 http -> https branch.

No live network: loopback servers on port 0, scripted resolvers,
certificates generated in the pytest workdir.
"""
import asyncio
import datetime as dt
import ipaddress
import ssl

from aiohttp import web
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import core.tls_scanner as tls_scanner
import core.web_scanner as ws
from tests.helpers import fetch_vulnerabilities, open_db, run
from utils.scope import parse_excludes

NOW = dt.datetime.now(dt.timezone.utc)


class _ScriptedResolver:
    """hostname -> list of answers; each call pops the next answer.

    The last answer repeats, so an unexpected extra resolution is
    visible in ``calls`` rather than crashing the scenario.
    """

    def __init__(self, answers):
        self.answers = {host: list(seq) for host, seq in answers.items()}
        self.calls = []

    async def __call__(self, hostname):
        self.calls.append(hostname)
        seq = self.answers[hostname]
        return list(seq.pop(0) if len(seq) > 1 else seq[0])


def _write_cert(workdir, name, *, sans, days_after=30):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, sans[0])])
    san_values = []
    for san in sans:
        try:
            san_values.append(x509.IPAddress(ipaddress.ip_address(san)))
        except ValueError:
            san_values.append(x509.DNSName(san))
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - dt.timedelta(days=30))
        .not_valid_after(NOW + dt.timedelta(days=days_after))
        .add_extension(x509.SubjectAlternativeName(san_values),
                       critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path = workdir / f"{name}.pem"
    key_path = workdir / f"{name}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    return cert_path, key_path


def _server_context(cert_path, key_path, sni_seen=None):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert_path), str(key_path))
    if sni_seen is not None:
        context.sni_callback = (
            lambda _obj, server_name, _ctx: sni_seen.append(server_name))
    return context


async def _serve(app, ssl_context=None):
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0, ssl_context=ssl_context)
    await site.start()
    return runner, site._server.sockets[0].getsockname()[1]


def _app(handler):
    app = web.Application()
    app.router.add_get("/{tail:.*}", handler)
    return app


class _RecordedConnections:
    """Wrap asyncio.open_connection, recording (host, port, SNI)."""

    def __init__(self, monkeypatch):
        self.calls = []
        self._real = asyncio.open_connection

        async def recording(host, port, **kwargs):
            self.calls.append(
                (host, port, kwargs.get("server_hostname")))
            return await self._real(host, port, **kwargs)

        monkeypatch.setattr(asyncio, "open_connection", recording)

    def for_port(self, port):
        return [call for call in self.calls if call[1] == port]


# ---------------------------------------------------------------------------
# SEC-04: TLS probes reuse the validated address set, SNI preserved
# ---------------------------------------------------------------------------
def test_sec04_check_ssl_uses_validated_addresses_not_later_dns(
        workdir, monkeypatch):
    cert_path, key_path = _write_cert(
        workdir, "app", sans=("app.example.test",))

    async def landing(request):
        return web.Response(text="ok", headers={"Server": "nginx"})

    # Allowed during HTTP validation (initial fetch + cert retry);
    # every later answer is excluded. TLS probes must reuse the
    # validated set and never resolve again.
    resolver = _ScriptedResolver({
        "app.example.test": [["127.0.0.1"], ["127.0.0.1"], ["10.9.9.9"]],
    })

    async def scenario():
        runner, port = await _serve(
            _app(landing), _server_context(cert_path, key_path))
        scanner = ws.WebScanner(
            None, offline=True, resolver=resolver,
            exclude=parse_excludes(["10.9.9.0/24"]),
            authorized_targets=["app.example.test"])
        try:
            async with scanner:
                await scanner.check_headers("app.example.test", port, True)
                calls_after_headers = len(resolver.calls)
                recorded = _RecordedConnections(monkeypatch)
                findings = await scanner.check_ssl("app.example.test", port)
            return findings, recorded, port, calls_after_headers
        finally:
            await runner.cleanup()

    findings, recorded, port, calls_after_headers = run(scenario())

    assert "Self-Signed SSL Certificate" in {f["detail"] for f in findings}
    assert len(resolver.calls) == calls_after_headers, \
        "TLS probes must not re-resolve after HTTP validation"
    tls_calls = recorded.for_port(port)
    assert tls_calls, "expected TLS probe connections"
    assert all(host == "127.0.0.1" for host, _port, _sni in tls_calls), \
        f"TLS probes must connect to the validated address: {tls_calls}"
    assert all(sni == "app.example.test"
               for _host, _port, sni in tls_calls), \
        f"SNI/server_hostname must stay the hostname: {tls_calls}"
    assert all(host != "10.9.9.9" for host, _port, _sni in recorded.calls)


def test_sec04_final_redirect_endpoint_addresses_pinned_for_tls(
        workdir, monkeypatch):
    cert_a = _write_cert(workdir, "a", sans=("a.example.test",))
    cert_b = _write_cert(workdir, "b", sans=("b.example.test",),
                         days_after=-1)  # expired
    sni_b = []

    async def scenario():
        async def landing_b(request):
            return web.Response(text="ok", headers={"Server": "nginx"})

        runner_b, port_b = await _serve(
            _app(landing_b),
            _server_context(cert_b[0], cert_b[1], sni_seen=sni_b))

        async def redirect_a(request):
            raise web.HTTPFound(f"https://b.example.test:{port_b}/landing")

        runner_a, port_a = await _serve(
            _app(redirect_a), _server_context(cert_a[0], cert_a[1]))
        # B is allowed during redirect validation, excluded afterwards.
        resolver = _ScriptedResolver({
            "a.example.test": [["127.0.0.1"]],
            "b.example.test": [["127.0.0.1"], ["10.9.9.9"]],
        })
        scanner = ws.WebScanner(
            None, offline=True, resolver=resolver,
            accept_invalid_certs=True,
            exclude=parse_excludes(["10.9.9.0/24"]),
            authorized_targets=["a.example.test", "b.example.test"])
        scanner._authorized_ports = {port_a, port_b}
        try:
            async with scanner:
                await scanner.check_headers("a.example.test", port_a, True)
                recorded = _RecordedConnections(monkeypatch)
                findings = await scanner.check_ssl("b.example.test", port_b)
            return findings, recorded, port_b, resolver
        finally:
            await runner_a.cleanup()
            await runner_b.cleanup()

    findings, recorded, port_b, resolver = run(scenario())

    assert "SSL Certificate Expired" in {f["detail"] for f in findings}
    assert resolver.calls.count("b.example.test") == 1, \
        "final-endpoint TLS probes must reuse the redirect-validated set"
    tls_calls = recorded.for_port(port_b)
    assert tls_calls
    assert all(host == "127.0.0.1" for host, _port, _sni in tls_calls)
    assert all(sni == "b.example.test" for _host, _port, sni in tls_calls)
    assert "b.example.test" in sni_b
    assert all(host != "10.9.9.9" for host, _port, _sni in recorded.calls)


def test_sec04_is_tls_port_probe_is_pinned(workdir, monkeypatch):
    cert_path, key_path = _write_cert(
        workdir, "app", sans=("app.example.test",))

    async def landing(request):
        return web.Response(text="ok")

    resolver = _ScriptedResolver({
        "app.example.test": [["127.0.0.1"], ["10.9.9.9"]],
    })

    async def scenario():
        runner, port = await _serve(
            _app(landing), _server_context(cert_path, key_path))
        scanner = ws.WebScanner(
            None, offline=True, resolver=resolver,
            exclude=parse_excludes(["10.9.9.0/24"]),
            authorized_targets=["app.example.test"])
        try:
            recorded = _RecordedConnections(monkeypatch)
            is_tls = await scanner._is_tls_port("app.example.test", port)
            return is_tls, recorded, port
        finally:
            await runner.cleanup()

    is_tls, recorded, port = run(scenario())
    assert is_tls is True
    assert recorded.for_port(port) == [
        ("127.0.0.1", port, "app.example.test")]


def test_sec04_check_ssl_fails_closed_without_validated_addresses(
        monkeypatch):
    resolver = _ScriptedResolver({
        "app.example.test": [["10.9.9.9"]],
    })

    async def scenario():
        scanner = ws.WebScanner(
            None, offline=True, resolver=resolver,
            exclude=parse_excludes(["10.9.9.0/24"]),
            authorized_targets=["app.example.test"])
        recorded = _RecordedConnections(monkeypatch)
        findings = await scanner.check_ssl("app.example.test", 8443)
        return scanner, findings, recorded

    scanner, findings, recorded = run(scenario())
    assert findings == []
    assert recorded.calls == [], \
        "no TLS connection may be attempted without validated addresses"
    assert any("not tested" in note and "app.example.test" in note
               for note in scanner.limitations), scanner.limitations


def test_sec04_is_tls_port_fails_closed_when_excluded(monkeypatch):
    resolver = _ScriptedResolver({
        "app.example.test": [["10.9.9.9"]],
    })

    async def scenario():
        scanner = ws.WebScanner(
            None, offline=True, resolver=resolver,
            exclude=parse_excludes(["10.9.9.0/24"]),
            authorized_targets=["app.example.test"])
        recorded = _RecordedConnections(monkeypatch)
        # 9443 is not a known-TLS port, so the probe actually runs.
        is_tls = await scanner._is_tls_port("app.example.test", 9443)
        return scanner, is_tls, recorded

    scanner, is_tls, recorded = run(scenario())
    assert is_tls is False
    assert recorded.calls == []
    assert any("not tested" in note for note in scanner.limitations), \
        scanner.limitations


def test_sec04_ip_literal_connects_to_that_ip(workdir, monkeypatch):
    cert_path, key_path = _write_cert(workdir, "ip", sans=("127.0.0.1",))

    async def landing(request):
        return web.Response(text="ok")

    async def scenario():
        runner, port = await _serve(
            _app(landing), _server_context(cert_path, key_path))
        scanner = ws.WebScanner(None, offline=True)
        try:
            recorded = _RecordedConnections(monkeypatch)
            findings = await scanner.check_ssl("127.0.0.1", port)
            return findings, recorded, port
        finally:
            await runner.cleanup()

    findings, recorded, port = run(scenario())
    assert "Self-Signed SSL Certificate" in {f["detail"] for f in findings}
    tls_calls = recorded.for_port(port)
    assert tls_calls
    assert all(host == "127.0.0.1" for host, _port, _sni in tls_calls)
    # The verified handshake names the IP literal so an IP SAN can
    # match; unverified probes send no SNI for an IP literal.
    assert "127.0.0.1" in {sni for _host, _port, sni in tls_calls}
    assert {sni for _host, _port, sni in tls_calls} <= {None, "127.0.0.1"}


def test_sec04_tls_scanner_hostname_without_addresses_fails_closed(
        monkeypatch):
    async def scenario():
        recorded = _RecordedConnections(monkeypatch)
        result = await tls_scanner.scan_protocols(
            "app.example.test", 8443, 1.0)
        return result, recorded

    result, recorded = run(scenario())
    assert result["baseline_ok"] is False
    assert set(result["results"].values()) == {"not_testable"}
    assert recorded.calls == [], \
        "tls_scanner must not fall back to system DNS for a hostname"


def test_sec04_tls_scanner_pinned_addresses_and_sni(workdir, monkeypatch):
    cert_path, key_path = _write_cert(
        workdir, "app", sans=("app.example.test",))

    async def landing(request):
        return web.Response(text="ok")

    async def scenario():
        runner, port = await _serve(
            _app(landing), _server_context(cert_path, key_path))
        try:
            recorded = _RecordedConnections(monkeypatch)
            # First validated address refuses, second serves: the
            # probe must walk the validated set, in order.
            protocols = await tls_scanner.scan_protocols(
                "app.example.test", port, 2.0,
                addresses=["127.0.0.2", "127.0.0.1"])
            ciphers = await tls_scanner.scan_ciphers(
                "app.example.test", port, protocols, 2.0,
                addresses=["127.0.0.1"])
            return protocols, ciphers, recorded, port
        finally:
            await runner.cleanup()

    protocols, _ciphers, recorded, port = run(scenario())
    assert protocols["baseline_ok"] is True
    assert protocols["results"]["TLSv1.2"] == "accepted"
    tls_calls = recorded.for_port(port)
    assert tls_calls
    assert all(host in ("127.0.0.1", "127.0.0.2")
               for host, _port, _sni in tls_calls)
    assert all(sni == "app.example.test"
               for _host, _port, sni in tls_calls)


# ---------------------------------------------------------------------------
# WEB-04: https -> https redirect assesses the final TLS endpoint
# ---------------------------------------------------------------------------
def test_web04_https_redirect_final_endpoint_assessed_and_attributed(
        workdir):
    cert_a = _write_cert(workdir, "a", sans=("a.example.test",))
    cert_b = _write_cert(workdir, "b", sans=("b.example.test",),
                         days_after=-1)  # expired on the final endpoint
    sni_b = []

    async def scenario():
        async def landing_b(request):
            return web.Response(text="ok", headers={"Server": "nginx"})

        runner_b, port_b = await _serve(
            _app(landing_b),
            _server_context(cert_b[0], cert_b[1], sni_seen=sni_b))

        async def redirect_a(request):
            raise web.HTTPFound(f"https://b.example.test:{port_b}/landing")

        runner_a, port_a = await _serve(
            _app(redirect_a), _server_context(cert_a[0], cert_a[1]))
        db = await open_db(workdir / "w.db")
        try:
            scan_id = await db.create_scan("a.example.test")
            await db.add_host_with_ports(
                scan_id, "a.example.test", True, "h", [])
            resolver = _ScriptedResolver({
                "a.example.test": [["127.0.0.1"]],
                "b.example.test": [["127.0.0.1"]],
            })
            scanner = ws.WebScanner(
                db, offline=True, resolver=resolver,
                authorized_targets=["a.example.test", "b.example.test"])
            scanner._authorized_ports = {port_a, port_b}
            async with scanner:
                await scanner.scan_host("a.example.test", [port_a], scan_id)
            rows = await fetch_vulnerabilities(db, scan_id)
            return rows, port_a, port_b
        finally:
            await db.close()
            await runner_a.cleanup()
            await runner_b.cleanup()

    rows, port_a, port_b = run(scenario())

    expired = [row for row in rows
               if "Expired" in row["title"]]
    assert len(expired) == 1, rows
    assert expired[0]["port"] == port_b, \
        "expired-cert finding must be attributed to the final endpoint"
    assert f"https://a.example.test:{port_a}" in expired[0]["description"], \
        "original URL must be preserved as context"
    assert f"https://b.example.test:{port_b}/landing" in \
        expired[0]["description"]
    # The original endpoint is still assessed too (documented choice),
    # exactly once.
    self_signed_a = [row for row in rows
                     if "Self-Signed" in row["title"]
                     and row["port"] == port_a]
    assert len(self_signed_a) == 1, rows
    assert "b.example.test" in sni_b


def _scan_host_fake_final(workdir, *, ports, final_url, is_tls=True,
                          authorized_ports=None, authorized_targets=None):
    """scan_host with faked fetch/TLS assessment; returns check_ssl calls."""
    async def scenario():
        db = await open_db(workdir / "s.db")
        try:
            scan_id = await db.create_scan("10.0.0.1")
            await db.add_host_with_ports(scan_id, "10.0.0.1", True, "h", [])
            scanner = ws.WebScanner(
                db, offline=True,
                authorized_targets=authorized_targets or ["10.0.0.1"])
            scanner.session = object()
            scanner._authorized_ports = set(authorized_ports or ports)
            calls = []

            async def fake_fetch(url, ssl_context, original_port):
                final = final_url(url) if callable(final_url) else final_url
                # Simulate the redirect approval preserving the final
                # endpoint's validated addresses (SEC-04/FIND-03): in
                # production _fetch_headers does this per hop.
                from urllib.parse import urlsplit as _split
                parts = _split(final)
                if parts.hostname:
                    scanner._preserve_validated(
                        parts.hostname,
                        parts.port or (443 if parts.scheme == "https"
                                       else 80),
                        ["10.0.0.1"])
                return {}, final

            async def fake_check_ssl(host, port):
                calls.append((host, port))
                return []

            async def fake_is_tls(host, port):
                return is_tls

            scanner._fetch_headers = fake_fetch
            scanner.check_ssl = fake_check_ssl
            scanner._is_tls_port = fake_is_tls
            await scanner.scan_host("10.0.0.1", ports, scan_id)
            return calls, scanner.limitations
        finally:
            await db.close()
    return run(scenario())


def test_web04_https_to_https_other_host_assessed(workdir):
    calls, _limitations = _scan_host_fake_final(
        workdir, ports=[443],
        final_url="https://b.example.test:443/landing",
        authorized_targets=["10.0.0.1", "b.example.test"])
    assert calls == [("10.0.0.1", 443), ("b.example.test", 443)]


def test_web04_https_final_outside_web_ports_is_limitation(workdir):
    calls, limitations = _scan_host_fake_final(
        workdir, ports=[8443],
        final_url="https://10.0.0.1:443/landing",
        authorized_ports={8443})
    assert calls == [("10.0.0.1", 8443)], \
        "original endpoint assessed, final endpoint not probed"
    assert any("final redirect endpoint" in note
               and "was not tested" in note and "443" in note
               for note in limitations), limitations


def test_web04_own_iteration_endpoint_not_probed_twice(workdir):
    def final_for(url):
        return "https://10.0.0.1:443/landing"

    calls, _limitations = _scan_host_fake_final(
        workdir, ports=[8443, 443], final_url=final_for,
        authorized_ports={8443, 443})
    assert calls == [("10.0.0.1", 8443), ("10.0.0.1", 443)]


def test_web04_https_to_http_downgrade_assesses_original_only(workdir):
    calls, limitations = _scan_host_fake_final(
        workdir, ports=[443],
        final_url="http://10.0.0.1:80/landing",
        authorized_ports={443, 80})
    assert calls == [("10.0.0.1", 443)]
    assert not any("final redirect endpoint" in note
                   for note in limitations)
