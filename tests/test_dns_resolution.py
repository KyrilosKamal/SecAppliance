"""Tests for bounded reverse DNS that cannot drop a host (fix 2.4).

socket.gethostbyaddr is monkeypatched; no resolver is contacted.
"""
import asyncio
import socket
import threading
import time

import pytest

import core.network_scanner as ns
from tests.helpers import run


class FakeDB:
    def __init__(self):
        self.rows = []

    async def add_host_with_ports(self, scan_id, ip_address, is_alive, hostname, ports):
        self.rows.append({"ip": ip_address, "hostname": hostname, "alive": is_alive})
        return len(self.rows)

    async def add_online_cves(self, host_id, cves):
        pass

    async def record_online_lookup(self, *args, **kwargs):
        return "ok"


def _scanner(**kwargs):
    return ns.NetworkScanner(None, offline=True, **kwargs)


def _patch(monkeypatch, func):
    monkeypatch.setattr(ns.socket, "gethostbyaddr", func)


def test_resolves_a_hostname(monkeypatch):
    _patch(monkeypatch, lambda ip: ("srv1.example", [], [ip]))

    assert run(_scanner().resolve_hostname("10.0.0.1")) == "srv1.example"


@pytest.mark.parametrize(
    "error",
    [socket.herror("h"), socket.gaierror("g"), OSError("plain os error"), ValueError("bad")],
)
def test_any_resolver_failure_falls_back_to_the_ip(monkeypatch, error):
    def boom(ip):
        raise error

    _patch(monkeypatch, boom)

    assert run(_scanner().resolve_hostname("10.0.0.1")) == "10.0.0.1"


@pytest.mark.parametrize("value", [("Anonymous", [], []), ("", [], []), None])
def test_unusable_answers_fall_back_to_the_ip(monkeypatch, value):
    _patch(monkeypatch, lambda ip: value)

    assert run(_scanner().resolve_hostname("10.0.0.1")) == "10.0.0.1"


def _run_without_executor_wait(coro):
    """Run a coroutine without waiting for in-flight executor threads.

    asyncio.run() calls shutdown_default_executor(), which blocks until the
    abandoned resolver thread finishes; that teardown is not part of the lookup.
    """
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


def test_slow_resolver_is_bounded_by_the_timeout(monkeypatch):
    def slow(ip):
        time.sleep(0.5)
        return ("late", [], [ip])

    _patch(monkeypatch, slow)
    scanner = _scanner(dns_timeout=0.1)

    started = time.monotonic()
    result = _run_without_executor_wait(scanner.resolve_hostname("10.0.0.1"))
    elapsed = time.monotonic() - started

    assert result == "10.0.0.1"
    assert elapsed < 0.4, f"resolve took {elapsed:.2f}s despite dns_timeout=0.1"


def test_concurrent_resolutions_are_bounded(monkeypatch):
    lock = threading.Lock()
    state = {"active": 0, "max_active": 0}

    def fake(ip):
        with lock:
            state["active"] += 1
            state["max_active"] = max(state["max_active"], state["active"])
        time.sleep(0.01)
        with lock:
            state["active"] -= 1
        return ("host", [], [ip])

    _patch(monkeypatch, fake)
    scanner = _scanner(dns_concurrency=4)

    async def scenario():
        return await asyncio.gather(
            *(scanner.resolve_hostname(f"10.0.0.{i}") for i in range(1, 51))
        )

    names = run(scenario())

    assert len(names) == 50
    assert state["max_active"] <= 4, f"{state['max_active']} concurrent resolver calls"


def test_scan_host_still_stores_the_host_when_dns_raises_oserror(monkeypatch):
    def boom(ip):
        raise OSError("resolver down")

    _patch(monkeypatch, boom)
    db = FakeDB()
    scanner = ns.NetworkScanner(db, offline=True)

    async def no_ports(ip, port):
        return None

    monkeypatch.setattr(scanner, "scan_port", no_ports)

    run(scanner.scan_host("10.0.0.1", 1, [80]))

    assert len(db.rows) == 1, "a DNS failure must not drop the host"
    assert db.rows[0]["hostname"] == "10.0.0.1"


# --------------------------------------------------------------------------
# a hung resolver must not keep the process alive (real subprocess)
# --------------------------------------------------------------------------
def test_hung_resolver_does_not_delay_process_exit(workdir):
    import subprocess
    import sys
    import time as _time
    from pathlib import Path

    repo = Path(__file__).resolve().parent.parent
    script = workdir / "hung_resolver.py"
    script.write_text(
        "\n".join([
            "import asyncio",
            "import socket",
            "import sys",
            f"sys.path.insert(0, {str(repo)!r})",
            "",
            "def hang(ip):",
            "    import time",
            "    time.sleep(30)",
            "    return ('late', [], [ip])",
            "",
            "socket.gethostbyaddr = hang",
            "",
            "import core.network_scanner as ns",
            "",
            "async def main():",
            "    scanner = ns.NetworkScanner(None, offline=True, dns_timeout=0.2)",
            "    print(await scanner.resolve_hostname('10.0.0.1'))",
            "",
            "asyncio.run(main())",
        ]),
        encoding="utf-8",
    )

    started = _time.monotonic()
    try:
        proc = subprocess.run(
            [sys.executable, str(script)],
            cwd=str(repo),
            capture_output=True,
            text=True,
            timeout=10,
            encoding="utf-8",
        )
    except subprocess.TimeoutExpired:
        pytest.fail("process did not exit: a hung resolver blocked interpreter shutdown")
    elapsed = _time.monotonic() - started

    assert proc.returncode == 0, proc.stderr[-2000:]
    assert proc.stdout.strip() == "10.0.0.1"
    assert elapsed < 3.0, f"process took {elapsed:.1f}s to exit"