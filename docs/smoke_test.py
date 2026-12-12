"""End-to-end smoke test over real loopback sockets.

Starts two servers on ephemeral ports:
  * a TLS server using a self-signed certificate that expired 5 days ago;
  * a plain TCP server that sends an OpenSSH banner.

Then it runs a real scan (`--offline` so nothing leaves the machine) against
those ports, greps the generated HTML report for the expected findings, and
checks the log file contains no ANSI escape sequences.

Usage:
    python docs/smoke_test.py            # single target
    python docs/smoke_test.py --multi    # 127.0.0.1/30 with discovery on
    python docs/smoke_test.py --scope    # refusal paths + one scoped scan
    python docs/smoke_test.py --tls      # TLS certificate, protocol and limitation checks
"""
import asyncio
import datetime as dt
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

REPO = Path(__file__).resolve().parent.parent
BANNER = b"SSH-2.0-OpenSSH_7.2p2\r\n"


def make_expired_self_signed(directory: Path):
    """Write a self-signed certificate that expired five days ago."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=40))
        .not_valid_after(now - dt.timedelta(days=5))
        .sign(key, hashes.SHA256())
    )
    cert_path = directory / "expired.pem"
    key_path = directory / "expired.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


class _Server(threading.Thread):
    """Accept loop on 127.0.0.1:0; subclasses handle one accepted socket."""

    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.sock.settimeout(0.5)
        self.port = self.sock.getsockname()[1]
        self.stop = threading.Event()

    def handle(self, conn):
        conn.close()

    def run(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                self.handle(conn)
            except Exception:
                try:
                    conn.close()
                except Exception:
                    pass

    def shutdown(self):
        self.stop.set()
        try:
            self.sock.close()
        except Exception:
            pass


class TLSServer(_Server):
    def __init__(self, cert_path, key_path):
        super().__init__()
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(str(cert_path), str(key_path))

    def handle(self, conn):
        tls = None
        try:
            tls = self.context.wrap_socket(conn, server_side=True)
            tls.settimeout(0.5)
            try:
                tls.recv(1024)
            except Exception:
                pass
        finally:
            target = tls if tls is not None else conn
            try:
                target.close()
            except Exception:
                pass


class BannerServer(_Server):
    def handle(self, conn):
        try:
            conn.sendall(BANNER)
        finally:
            conn.close()


def _grep(html: str, needle: str, limit: int = 2):
    """Return the report lines containing needle, trimmed."""
    hits = []
    for line in html.splitlines():
        if needle in line:
            hits.append(" ".join(line.split())[:240])
            if len(hits) >= limit:
                break
    return hits


REFUSALS = [
    (["-t", "8.8.8.8"], "--i-have-authorization"),
    (["-t", "127.0.0.0/24", "--max-hosts", "10"], "more than"),
    (["-t", "127.0.0.1", "--exclude", "127.0.0.1"], "excluded"),
    (["-t", "127.0.0.0/30", "-u", "x"], "--creds-all-hosts"),
]


def run_scope_mode() -> int:
    """Exercise the CLI refusal paths and one successful scoped scan."""
    tmp = Path(tempfile.mkdtemp(prefix="secappliance-smoke-"))
    env = dict(os.environ)
    env.pop("SECAPPLIANCE_PASSWORD", None)
    # Keep the scan database, log and backups inside this smoke run.
    env["SECAPPLIANCE_DATA_DIR"] = str(tmp / "data")
    ok = True
    try:
        print(f"temp dir    : {tmp}")
        before = sorted(p.relative_to(tmp).as_posix() for p in tmp.rglob("*"))

        for args, needle in REFUSALS:
            proc = subprocess.run(
                [sys.executable, "main.py", *args], cwd=str(REPO),
                capture_output=True, text=True, env=env, timeout=180,
            )
            combined = proc.stdout + proc.stderr
            errors = [line.strip() for line in combined.splitlines()
                      if line.strip().startswith("Error")]
            # The console wraps long messages, so the needle may land on the
            # continuation line; search the whole output, but expect one error.
            good = proc.returncode == 1 and len(errors) == 1 and needle in combined
            ok = ok and good
            detail = errors[0] if errors else "(no Error line)"
            print(f"[{'OK ' if good else 'FAIL'}] {' '.join(args)}"
                  f" -> exit {proc.returncode}: {detail}")

        after = sorted(p.relative_to(tmp).as_posix() for p in tmp.rglob("*"))
        unchanged = after == before
        ok = ok and unchanged
        print(f"filesystem after refusals: {'unchanged' if unchanged else after}")

        reports = tmp / "reports"
        proc = subprocess.run(
            [sys.executable, "main.py", "-t", "127.0.0.1", "-p", "1", "-w", "1",
             "--offline", "--rate", "50", "--operator", "Smoke Test",
             "-o", str(reports)],
            cwd=str(REPO), capture_output=True, text=True, env=env, timeout=300,
        )
        html_files = sorted(reports.glob("Report_*.html"))
        html = html_files[-1].read_text(encoding="utf-8") if html_files else ""
        has_operator = "Smoke Test" in html
        has_scope = "Scope" in html
        good = proc.returncode == 0 and bool(html_files) and has_operator and has_scope
        ok = ok and good
        print(f"[{'OK ' if good else 'FAIL'}] scoped scan -> exit {proc.returncode}, "
              f"report {html_files[-1].name if html_files else 'MISSING'}")
        print(f"        operator in header: {has_operator} | scope block: {has_scope}")

        print(f"scope mode  : {'PASS' if ok else 'FAIL'}")
        return 0 if ok else 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _serve_tls_in_thread(cert_path: Path, key_path: Path):
    """Run a loopback TLS server (TLS 1.2+, minimal HTTP reply) in a thread."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert_path), str(key_path))
    started = threading.Event()
    state = {}

    async def handler(reader, writer):
        try:
            await asyncio.wait_for(reader.read(2048), 2)
            writer.write(b"HTTP/1.1 200 OK\r\nServer: smoke\r\nContent-Length: 2\r\n"
                         b"Connection: close\r\n\r\nok")
            await writer.drain()
        except Exception:
            pass
        writer.close()

    async def serve():
        server = await asyncio.start_server(handler, "127.0.0.1", 0, ssl=context)
        state["port"] = server.sockets[0].getsockname()[1]
        state["stop"] = asyncio.Event()
        started.set()
        await state["stop"].wait()
        server.close()
        await server.wait_closed()

    state["loop"] = asyncio.new_event_loop()
    thread = threading.Thread(
        target=lambda: state["loop"].run_until_complete(serve()), daemon=True)
    thread.start()
    started.wait(10)

    def stop():
        state["loop"].call_soon_threadsafe(state["stop"].set)
        thread.join(5)

    return state["port"], stop


def run_tls_mode() -> int:
    """Scan a loopback TLS server and check certificate, protocol and limitation output."""
    tmp = Path(tempfile.mkdtemp(prefix="secappliance-smoke-"))
    env = dict(os.environ)
    env.pop("SECAPPLIANCE_PASSWORD", None)
    env["SECAPPLIANCE_DATA_DIR"] = str(tmp / "data")
    env["NO_COLOR"] = "1"
    stop = None
    try:
        print(f"temp dir    : {tmp}")
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
        now = dt.datetime.now(dt.timezone.utc)
        cert = (
            x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=10))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
            .sign(key, hashes.SHA256())
        )
        cert_path, key_path = tmp / "cert.pem", tmp / "key.pem"
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        port, stop = _serve_tls_in_thread(cert_path, key_path)
        print(f"TLS server  : 127.0.0.1:{port} (self-signed, expires in 10 days)")

        reports = tmp / "reports"
        proc = subprocess.run(
            [sys.executable, "main.py", "-t", "127.0.0.1", "-p", str(port),
             "-w", str(port), "--offline", "-o", str(reports)],
            cwd=str(REPO), capture_output=True, text=True, env=env, timeout=300,
        )
        html_files = sorted(reports.glob("Report_*.html"))
        html = html_files[-1].read_text(encoding="utf-8") if html_files else ""
        checks = {
            "scan exit 0": proc.returncode == 0 and bool(html_files),
            "self-signed finding": "Self-Signed SSL Certificate" in html,
            "expiring-soon finding": "Expiring Soon" in html,
            "days left evidence": "days left" in html,
            "no hostname mismatch for an IP target": "hostname_mismatch" not in html
                                                     and "Hostname Mismatch" not in html,
            "scan limitations block": "Scan limitations" in html,
            "static SSLv3/TLS 1.3 note": "SSLv3 and TLS 1.3 cipher suites are not tested." in html,
            "no 'Excellent' wording": "Excellent" not in html,
        }
        ok = True
        for label, good in checks.items():
            ok = ok and good
            print(f"[{'OK ' if good else 'FAIL'}] {label}")
        for needle in ("Scan limitations", "Self-Signed SSL Certificate", "Expiring Soon"):
            for hit in _grep(html, needle, 1):
                print(f"        {hit}")
        log = tmp / "data" / "secappliance.log"
        ansi = log.exists() and "\x1b[" in log.read_text(encoding="utf-8", errors="ignore")
        ok = ok and not ansi
        print(f"ANSI in log : {ansi}")
        print(f"tls mode    : {'PASS' if ok else 'FAIL'}")
        return 0 if ok else 1
    finally:
        if stop is not None:
            stop()
        shutil.rmtree(tmp, ignore_errors=True)
        print(f"temp dir removed: {not tmp.exists()}")


def main() -> int:
    if "--tls" in sys.argv[1:]:
        return run_tls_mode()
    if "--scope" in sys.argv[1:]:
        return run_scope_mode()

    multi = "--multi" in sys.argv[1:]
    sys.path.insert(0, str(REPO))
    from main import get_app_data_dir  # noqa: E402  (path logic must match the CLI)

    tmp = Path(tempfile.mkdtemp(prefix="secappliance-smoke-"))
    # Keep the scan database, log and backups inside this smoke run.
    os.environ["SECAPPLIANCE_DATA_DIR"] = str(tmp / "data")
    cert_path, key_path = make_expired_self_signed(tmp)
    tls_server = TLSServer(cert_path, key_path)
    banner_server = BannerServer()
    tls_server.start()
    banner_server.start()
    reports = tmp / "reports"

    try:
        print(f"TLS server  : 127.0.0.1:{tls_server.port} (expired 5 days)")
        print(f"SSH server  : 127.0.0.1:{banner_server.port} (sends {BANNER!r})")
        print(f"report dir  : {reports}")
        print(f"mode        : {'multi (127.0.0.1/30, discovery on)' if multi else 'single (127.0.0.1)'}")

        cmd = [
            sys.executable, "main.py",
            "-t", "127.0.0.1/30" if multi else "127.0.0.1",
            "-p", f"{tls_server.port},{banner_server.port}",
            "-w", str(tls_server.port),
            "--offline",
            "-o", str(reports),
        ]
        if multi:
            # Only 127.0.0.1 has listeners, so discovery should find 1 of 2 hosts.
            cmd += ["--discovery-timeout", "0.5"]
        print("running     :", " ".join(cmd[1:]))
        proc = subprocess.run(cmd, cwd=str(REPO), capture_output=True, text=True)
        print(f"scan exit   : {proc.returncode}")
        if proc.returncode != 0:
            print(proc.stdout[-2000:])
            print(proc.stderr[-2000:])
            return 1

        discovery_lines = [
            line.strip() for line in proc.stdout.splitlines() if "Host discovery:" in line
        ]
        for line in discovery_lines:
            print(f"discovery   : {line}")

        html_files = sorted(reports.glob("Report_*.html"))
        if not html_files:
            print("NO REPORT GENERATED")
            return 1
        report = html_files[-1]
        html = report.read_text(encoding="utf-8")
        print(f"report      : {report}")
        print(f"report bytes: {len(html)}")

        print("\n=== report greps ===")
        expectations = [
            ("findings: self-signed", "Self-Signed SSL Certificate"),
            ("findings: expired", "SSL Certificate Expired"),
            ("findings: expired 5 days ago", "5 days ago"),
            ("service: SSH (banner)", "SSH-2.0-OpenSSH_7.2p2"),
            ("offline CVE from signatures", "CVE-2016-6210"),
            ("SLA text (High)", "72-hour SLA"),
            ("offline-mode note", "Offline mode."),
            ("SLA legend", "SLA legend"),
        ]
        missing = []
        for label, needle in expectations:
            hits = _grep(html, needle)
            print(f"[{'OK ' if hits else 'MISS'}] {label}: {needle}")
            for hit in hits:
                print(f"        {hit}")
            if not hits:
                missing.append(needle)

        print("\n=== SSH port row ===")
        for hit in _grep(html, f"<td>{banner_server.port}</td>", limit=3):
            print(f"        {hit}")

        print("\n=== host counts ===")
        for label in ("Hosts Alive", "Hosts Probed"):
            match = re.search(
                r'<div class="kpi-value">([^<]+)</div>\s*<div class="kpi-label">'
                + re.escape(label) + "</div>",
                html,
            )
            print(f"        {label}: {match.group(1).strip() if match else 'MISSING'}")

        log_path = get_app_data_dir() / "secappliance.log"
        raw = log_path.read_bytes() if log_path.exists() else b""
        ansi = b"\x1b[" in raw
        print(f"\nlog         : {log_path} ({len(raw)} bytes)")
        print(f"ANSI in log : {ansi}")

        print("\n=== summary ===")
        print(f"missing expectations: {missing if missing else 'none'}")
        print(f"ANSI in log        : {ansi}")
        return 0 if not missing and not ansi else 1
    finally:
        tls_server.shutdown()
        banner_server.shutdown()
        print(f"\ntemp dir    : {tmp}")
        shutil.rmtree(tmp, ignore_errors=True)
        print(f"temp dir removed: {not tmp.exists()}")


if __name__ == "__main__":
    raise SystemExit(main())
