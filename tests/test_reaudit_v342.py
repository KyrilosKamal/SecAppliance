"""v3.4.1 re-audit patch (v3.4.2): rows 1,2,3,4,6,11. Offline."""
import asyncio
import errno
import ssl

import pytest

import core.network_scanner as ns
import core.online_cve as oc
import core.remote_collector as rc
import core.tls_scanner as tls_scanner
from tests.helpers import cve_record, run
from utils.logger import sanitize_log_value


# Row 1: local-policy errnos are not-tested, never silent closed ----------
@pytest.mark.parametrize("err", [errno.EPERM, errno.EACCES])
def test_r1_policy_errno_recorded_not_closed(monkeypatch, err):
    scanner = ns.NetworkScanner(db_manager=None)

    async def blocked(ip, port):
        raise PermissionError(err, "blocked by local policy")

    monkeypatch.setattr(ns.asyncio, "open_connection", blocked)
    assert run(scanner.scan_port("127.0.0.1", 80)) is None
    assert scanner.coverage["failures"]
    assert any("not tested" in n for n in scanner.limitations)


def test_r1_einval_stays_closed(monkeypatch):
    scanner = ns.NetworkScanner(db_manager=None)

    async def bad(ip, port):
        raise OSError(errno.EINVAL, "invalid argument")

    monkeypatch.setattr(ns.asyncio, "open_connection", bad)
    assert run(scanner.scan_port("127.0.0.1", 80)) is None
    assert scanner.coverage["failures"] == []


def test_r1_discovery_probe_policy_errno_recorded(monkeypatch):
    scanner = ns.NetworkScanner(db_manager=None)

    async def blocked(ip, port):
        raise PermissionError(errno.EPERM, "blocked")

    monkeypatch.setattr(ns.asyncio, "open_connection", blocked)
    assert run(scanner._probe_connection("127.0.0.1", 80, 1.0)) is False
    assert scanner.coverage["failures"]


# Row 2: explicit SSH timeouts incl. channel_timeout -----------------------
def test_sec01_ssh_explicit_timeouts(monkeypatch):
    seen = {}

    class FakeSSH:
        def set_missing_host_key_policy(self, policy):
            pass

        def load_system_host_keys(self):
            pass

        def load_host_keys(self, path):
            pass

        def connect(self, target, **kw):
            seen.update(kw)

        def exec_command(self, command, timeout=None):
            class S:
                def read(self):
                    return b"Netid State\n"

                def channel(self):
                    return None
            # _run_ssh_command drains via channel; raise to stop early
            raise rc.paramiko.SSHException("stop after connect")

        def close(self):
            pass

    monkeypatch.setattr(rc.paramiko, "SSHClient", FakeSSH)
    for kwargs in ({"password": "p"}, {"key_file": "k", "passphrase": "x"}):
        seen.clear()
        rc.RemoteCollector().collect_connections(
            "10.0.0.5", "u", auth_type="ssh", **kwargs)
        assert seen["timeout"] == 10
        assert seen["banner_timeout"] == 15
        assert seen["auth_timeout"] == 30
        assert seen["channel_timeout"] == 15


# Row 3: TLS per-attempt floor ---------------------------------------------
def test_r2_tls_floor_multi_address(monkeypatch):
    timeouts = []

    class FakeWriter:
        def close(self):
            pass

        async def wait_closed(self):
            pass

    clock = {"now": 1000.0}

    class FakeLoop:
        def time(self):
            return clock["now"]

    async def recording_wait_for(coro, timeout=None):
        timeouts.append(timeout)
        clock["now"] += timeout  # attempt consumed its whole budget
        coro.close()
        raise ConnectionRefusedError(errno.ECONNREFUSED, "refused")

    monkeypatch.setattr(asyncio, "wait_for", recording_wait_for)
    monkeypatch.setattr(asyncio, "get_running_loop", lambda: FakeLoop())
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    addresses = [f"127.0.0.{i}" for i in range(1, 9)]
    with pytest.raises(ConnectionRefusedError):
        run(tls_scanner.pinned_connect(
            "app.example.test", 443, context, addresses, timeout=3.0))
    assert timeouts and timeouts[0] >= 2.0, timeouts
    # overall cap: total budget bounded, later attempts shrink/stop
    assert sum(timeouts) <= 3.0 + 2.0 + 0.01 or len(timeouts) < 8


def test_r2_tls_slow_first_address_reserves_for_second(monkeypatch):
    # PR46 CI (Win/mac): timeout=2, first address hangs, second
    # serves, caller wraps in wait_for(2) — the 2 s floor must not
    # let the first attempt eat the whole budget.
    timeouts = []
    clock = {"now": 1000.0}

    class FakeLoop:
        def time(self):
            return clock["now"]

    async def hanging_then_ok(coro, timeout=None):
        timeouts.append(timeout)
        clock["now"] += timeout
        coro.close()
        if len(timeouts) == 1:
            raise asyncio.TimeoutError()
        return ("reader", "writer")

    monkeypatch.setattr(asyncio, "wait_for", hanging_then_ok)
    monkeypatch.setattr(asyncio, "get_running_loop", lambda: FakeLoop())
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    result = run(tls_scanner.pinned_connect(
        "app.example.test", 443, context,
        ["127.0.0.2", "127.0.0.1"], timeout=2.0))
    assert result == ("reader", "writer")
    assert timeouts[0] <= 1.0, timeouts


def test_r2_tls_single_address_unchanged(monkeypatch):
    timeouts = []

    async def recording_wait_for(coro, timeout=None):
        timeouts.append(timeout)
        coro.close()
        raise ConnectionRefusedError(errno.ECONNREFUSED, "refused")

    monkeypatch.setattr(asyncio, "wait_for", recording_wait_for)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with pytest.raises(ConnectionRefusedError):
        run(tls_scanner.pinned_connect(
            "app.example.test", 443, context, ["127.0.0.1"], timeout=3.0))
    assert timeouts == [3.0]


# Row 4: CIRCL per-page timeout keeps partial pages -------------------------
class _Resp:
    status = 200

    def __init__(self, chunk):
        self.chunk = chunk

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def json(self, content_type=None):
        return self.chunk


def test_r3_circl_later_page_timeout_keeps_partial(monkeypatch):
    monkeypatch.setattr(oc, "LOOKUP_TIMEOUT", 0.2)
    page1 = [cve_record(f"CVE-{i}", ("2.4.52",), 5.0) for i in range(25)]

    class Session:
        def get(self, url, params=None):
            if (params or {}).get("page", 1) == 1:
                return _Resp(page1)

            class Hang:
                status = 200

                async def __aenter__(self):
                    await asyncio.sleep(10)

                async def __aexit__(self, *a):
                    return False
            return Hang()

    stats = {}
    findings = run(oc.lookup_online_cves(Session(), "Apache/2.4.52",
                                         stats=stats))
    assert len(findings) == 25
    assert stats.get("cap_hit")  # truncation limitation stated
    assert oc.truncation_limitation(stats)


def test_r3_circl_first_page_timeout_is_outage(monkeypatch):
    monkeypatch.setattr(oc, "LOOKUP_TIMEOUT", 0.2)

    class Session:
        def get(self, url, params=None):
            class Hang:
                status = 200

                async def __aenter__(self):
                    await asyncio.sleep(10)

                async def __aexit__(self, *a):
                    return False
            return Hang()

    stats = {}
    assert run(oc.lookup_online_cves(Session(), "Apache/2.4.52",
                                     stats=stats)) == []
    assert stats.get("errors") == 1


# Row 6: bidi / zero-width log escape ---------------------------------------
def test_r5_bidi_zero_width_escaped():
    out = sanitize_log_value("a\u202eb\u200bc\u2066d\ufeffe\u200ff")
    for ch in ("\u202e", "\u200b", "\u2066", "\ufeff", "\u200f"):
        assert ch not in out
    assert "\\u202e" in out
    assert sanitize_log_value("plain text") == "plain text"


# Row 11: annotation ---------------------------------------------------------
def test_r8_stats_annotation_allows_set():
    import inspect
    src = inspect.getsource(oc)
    assert "_distinct_lookup_keys" in src
    # the function holding the set must not annotate stats Dict[str, int]
    # same stats dict holds a set + source_status; helpers must not
    # annotate it Dict[str, int]
    assert "Dict[str, int]" not in src
