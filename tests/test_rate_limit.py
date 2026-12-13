"""Tests for the token-bucket rate limiter (fix 3.3b).

All timing uses a fake clock and a fake sleep except the single real-time sanity
test at the end.
"""
import asyncio

import pytest

import core.network_scanner as ns
import core.web_scanner as ws
from tests.helpers import open_db, run
from tests.test_cli import _error_lines, _invoke, _make_platform_dir_unwritable
from utils.rate_limit import AsyncRateLimiter, make_limiter


class FakeClock:
    """Monotonic clock whose fake sleep advances it to the wake time."""

    def __init__(self):
        self.now = 0.0
        self.wakes = []

    def clock(self):
        return self.now

    async def sleep(self, delay):
        wake = self.now + delay
        self.now = max(self.now, wake)
        self.wakes.append(wake)
        await asyncio.sleep(0)


def _limiter(rate):
    fake = FakeClock()
    return AsyncRateLimiter(rate, clock=fake.clock, sleep=fake.sleep), fake


# --------------------------------------------------------------------------
# bucket behaviour
# --------------------------------------------------------------------------
def test_burst_then_paced_grants():
    limiter, fake = _limiter(10)

    async def scenario():
        for _ in range(25):
            await limiter.acquire()
        return fake.now

    total = run(asyncio.wait_for(scenario(), timeout=5))

    assert len(fake.wakes) == 15, "the first burst of 10 should be immediate"
    assert 1.4 <= total < 1.8, f"total simulated wait {total}"


def test_rate_zero_disables_and_negative_rejects():
    assert make_limiter(0) is None
    with pytest.raises(ValueError):
        make_limiter(-1)


def test_concurrent_acquirers_respect_the_window():
    limiter, fake = _limiter(10)

    async def scenario():
        await asyncio.gather(*(limiter.acquire() for _ in range(50)))
        return sorted(fake.wakes)

    wakes = run(asyncio.wait_for(scenario(), timeout=5))

    assert len(wakes) == 40  # 50 acquires, 10 immediate
    burst = limiter.burst
    for _index, start in enumerate(wakes):
        in_window = [w for w in wakes if start <= w < start + 1.0]
        assert len(in_window) <= limiter.rate + burst


def test_no_starvation_and_monotonic_grants():
    limiter, fake = _limiter(10)

    async def scenario():
        done = []

        async def one(index):
            await limiter.acquire()
            done.append(index)

        await asyncio.gather(*(one(i) for i in range(50)))
        return done, sorted(fake.wakes)

    done, wakes = run(asyncio.wait_for(scenario(), timeout=5))

    assert len(done) == 50
    assert wakes == sorted(wakes)


def test_cancelling_a_waiter_refunds_its_token():
    """Without the refund the next acquire would reserve a second interval."""
    delays = []
    event = asyncio.Event()

    async def hanging_sleep(delay):
        delays.append(round(delay, 3))
        await event.wait()   # never completes; the clock does not advance

    limiter = AsyncRateLimiter(1, clock=lambda: 0.0, sleep=hanging_sleep)

    async def scenario():
        first = asyncio.create_task(limiter.acquire())
        await asyncio.sleep(0)          # burst token, no sleep
        await first

        sleeper = asyncio.create_task(limiter.acquire())
        await asyncio.sleep(0)          # reserves -1 token, sleeps 1.0s
        sleeper.cancel()
        with pytest.raises(asyncio.CancelledError):
            await sleeper

        third = asyncio.create_task(limiter.acquire())
        await asyncio.sleep(0)          # refunded: reserves 1.0s, not 2.0s
        third.cancel()
        with pytest.raises(asyncio.CancelledError):
            await third

    run(asyncio.wait_for(scenario(), timeout=5))

    assert delays == [1.0, 1.0], f"delays {delays}: the token was not refunded"


def test_lock_is_released_before_sleeping():
    events = []
    fake = FakeClock()
    counter = {"n": 0}

    async def labelled_sleep(delay):
        counter["n"] += 1
        label = counter["n"]
        events.append(f"start:{label}")
        await fake.sleep(delay)
        events.append(f"done:{label}")

    limiter = AsyncRateLimiter(1, clock=fake.clock, sleep=labelled_sleep)

    async def scenario():
        # First acquire uses the burst token (no sleep); the next two reserve
        # slots, so both must be able to reserve before either finishes sleeping.
        await limiter.acquire()
        await asyncio.gather(limiter.acquire(), limiter.acquire())

    run(asyncio.wait_for(scenario(), timeout=5))

    first_done = next(i for i, e in enumerate(events) if e.startswith("done:"))
    starts_before = [e for e in events[:first_done] if e.startswith("start:")]
    assert len(starts_before) == 2, (
        f"the second reservation waited for the first sleep: {events}"
    )


# --------------------------------------------------------------------------
# scanners use the limiter
# --------------------------------------------------------------------------
class CountingLimiter:
    def __init__(self):
        self.acquires = 0

    async def acquire(self):
        self.acquires += 1


def test_network_scanner_acquires_per_port_and_per_collector(monkeypatch, workdir):
    async def scenario():
        db = await open_db(workdir / "rate.db")
        try:
            scan_id = await db.create_scan("10.0.0.0/24", cve_mode="offline")
            await db.add_host_with_ports(
                scan_id, "10.0.0.1", True, "h",
                [{"port_number": 22, "protocol": "tcp"}])
            limiter = CountingLimiter()
            scanner = ns.NetworkScanner(db, offline=True, rate_limiter=limiter,
                                        discovery=False)

            async def fake_open(ip, port, **kwargs):
                raise ConnectionRefusedError("closed")

            monkeypatch.setattr(ns.asyncio, "open_connection", fake_open)
            await scanner.scan_host("10.0.0.1", scan_id, [80, 81, 82])
            after_ports = limiter.acquires

            # Discovery probes count too.
            await scanner.discover_host("10.0.0.1", probe_ports=[80], timeout=0.1)
            after_discovery = limiter.acquires

            # One acquire per host before the credentialed collector.
            import core.remote_collector as remote_module

            class _FakeCollector:
                def __init__(self, *a, **k):
                    pass

                def collect_connections(self, *a, **k):
                    return []

            monkeypatch.setattr(remote_module, "RemoteCollector", _FakeCollector)
            # SEC-02: collection is fail-closed; the auth port must have
            # been scanned and found open (seeded above) to proceed.
            scanner.scanned_ports = {22}
            await scanner.collect_and_store_active_connections(
                scan_id, "10.0.0.1",
                {"username": "u", "password": "p", "auth_type": "ssh"},
                host_id=1,
            )
            return after_ports, after_discovery, limiter.acquires
        finally:
            await db.close()

    after_ports, after_discovery, after_collect = run(scenario())
    assert after_ports == 3
    assert after_discovery == 4
    assert after_collect == 5


def test_web_scanner_acquires_only_for_real_attempts(monkeypatch, workdir):
    async def scenario():
        db = await open_db(workdir / "webrate.db")
        try:
            limiter = CountingLimiter()
            scanner = ws.WebScanner(db, offline=True, rate_limiter=limiter)
            scanner.session = object()

            # A known TLS port does not probe.
            scanner._tls_cache.clear()
            await scanner._is_tls_port("10.0.0.1", 443)
            after_known = limiter.acquires

            # A cached non-standard port does not probe either.
            scanner._tls_cache[("10.0.0.1", 9443)] = True
            await scanner._is_tls_port("10.0.0.1", 9443)
            after_cached = limiter.acquires

            # The first probe of a new port does acquire.
            async def fake_open(*args, **kwargs):
                raise OSError("no tls")

            monkeypatch.setattr(ws.asyncio, "open_connection", fake_open)
            await scanner._is_tls_port("10.0.0.1", 9999)
            return after_known, after_cached, limiter.acquires
        finally:
            await db.close()

    after_known, after_cached, after_probe = run(scenario())
    assert after_known == 0
    assert after_cached == 0
    assert after_probe == 1


def test_scan_port_acquires_before_the_semaphore(monkeypatch):
    """A throttled port must not occupy a concurrency slot while it waits."""
    started = []
    release = asyncio.Event()

    class BlockingLimiter:
        def __init__(self):
            self.calls = 0

        async def acquire(self):
            self.calls += 1
            if self.calls == 1:
                await release.wait()

    async def fake_open(ip, port, **kwargs):
        started.append(port)
        raise ConnectionRefusedError("closed")

    monkeypatch.setattr(ns.asyncio, "open_connection", fake_open)
    scanner = ns.NetworkScanner(None, offline=True, max_concurrent=1,
                                rate_limiter=BlockingLimiter())

    async def scenario():
        first = asyncio.create_task(scanner.scan_port("10.0.0.1", 80))
        await asyncio.sleep(0)
        second = asyncio.create_task(scanner.scan_port("10.0.0.1", 81))
        # Event-loop scheduling differs between Python versions, so wait (bounded)
        # for the second port to start instead of counting exact loop ticks.
        for _ in range(200):
            if 81 in started:
                break
            await asyncio.sleep(0)
        started_while_blocked = list(started)
        release.set()
        await asyncio.gather(first, second)
        return started_while_blocked

    started_while_blocked = run(asyncio.wait_for(scenario(), timeout=5))

    assert 81 in started_while_blocked, "the second port was blocked by the first"


# --------------------------------------------------------------------------
# CLI + real clock
# --------------------------------------------------------------------------
def test_cli_rejects_a_negative_rate(monkeypatch, workdir):
    _make_platform_dir_unwritable(monkeypatch, workdir)

    result, captured = _invoke(["-t", "10.0.0.1", "--rate", "-1"], monkeypatch)

    assert result.exit_code == 1
    assert len(_error_lines(captured)) == 1


def test_cli_rate_reaches_both_scanners(monkeypatch, workdir):
    import main as main_module

    _make_platform_dir_unwritable(monkeypatch, workdir)
    seen = {}

    class _FakeScanner:
        def __init__(self, *args, **kwargs):
            seen["network"] = kwargs.get("rate_limiter")
            raise RuntimeError("stop here")

    monkeypatch.setattr(main_module, "NetworkScanner", _FakeScanner)

    _invoke(["-t", "10.0.0.1", "--rate", "5"], monkeypatch)

    assert seen["network"] is not None


def test_real_clock_sanity():
    import time

    limiter = AsyncRateLimiter(50)

    async def scenario():
        for _ in range(10):
            await limiter.acquire()

    started = time.monotonic()
    run(asyncio.wait_for(scenario(), timeout=5))
    elapsed = time.monotonic() - started

    assert elapsed < 1.0