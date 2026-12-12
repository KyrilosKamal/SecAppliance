"""Tests for local-address detection (fix 2.1).

psutil is faked: no real interfaces are inspected.
"""
import socket
from types import SimpleNamespace

import pytest

import core.network_scanner as ns
from tests.helpers import run


def _addr(family, address):
    return SimpleNamespace(family=family, address=address)


@pytest.fixture(autouse=True)
def fresh_cache(monkeypatch):
    """Reset the module-level cache before AND after every test.

    monkeypatch restores the old value on teardown; the explicit reset in the
    finally block guarantees a clean module state even if a test mutates it.
    """
    monkeypatch.setattr(ns, "_local_cache", None)
    monkeypatch.setattr(ns.time, "monotonic", lambda: 1000.0)
    try:
        yield
    finally:
        ns._local_cache = None


def _patch_interfaces(monkeypatch, mapping, calls=None):
    def fake_net_if_addrs():
        if calls is not None:
            calls.append(1)
        return mapping

    monkeypatch.setattr(ns.psutil, "net_if_addrs", fake_net_if_addrs)


def test_local_addresses_contains_interfaces_and_loopback(monkeypatch):
    _patch_interfaces(monkeypatch, {
        "lo": [_addr(socket.AF_INET, "127.0.0.1")],
        "eth0": [_addr(socket.AF_INET, "192.168.1.5")],
    })

    addresses = ns.local_addresses()

    assert isinstance(addresses, frozenset)
    assert "192.168.1.5" in addresses
    assert "127.0.0.1" in addresses


def test_own_lan_ip_is_local_but_a_neighbour_is_not(monkeypatch):
    _patch_interfaces(monkeypatch, {
        "eth0": [_addr(socket.AF_INET, "192.168.1.5")],
    })

    assert run(ns.is_local("192.168.1.5")) is True
    assert run(ns.is_local("192.168.1.6")) is False


def test_ipv6_scope_id_is_stripped(monkeypatch):
    _patch_interfaces(monkeypatch, {
        "eth0": [_addr(socket.AF_INET6, "fe80::1%eth0")],
    })

    # The target is written without a scope id, as a CLI user would.
    assert run(ns.is_local("fe80::1")) is True


def test_psutil_failure_falls_back_to_loopback_behaviour(monkeypatch):
    def boom():
        raise OSError("no interfaces")

    monkeypatch.setattr(ns.psutil, "net_if_addrs", boom)

    assert run(ns.is_local("127.0.0.1")) is True
    assert run(ns.is_local("8.8.8.8")) is False


def test_hostname_still_counts_as_local(monkeypatch):
    _patch_interfaces(monkeypatch, {"eth0": [_addr(socket.AF_INET, "192.168.1.5")]})
    monkeypatch.setattr(ns.socket, "gethostname", lambda: "myhost")

    assert run(ns.is_local("myhost")) is True


def test_addresses_are_cached_for_60_seconds(monkeypatch):
    calls = []
    _patch_interfaces(monkeypatch, {"eth0": [_addr(socket.AF_INET, "192.168.1.5")]}, calls)

    assert run(ns.is_local("192.168.1.5")) is True
    assert run(ns.is_local("192.168.1.5")) is True
    assert len(calls) == 1, "interfaces were enumerated more than once inside the TTL"


def test_cache_expires_after_60_seconds(monkeypatch):
    calls = []
    clock = [1000.0]
    monkeypatch.setattr(ns.time, "monotonic", lambda: clock[0])
    _patch_interfaces(monkeypatch, {"eth0": [_addr(socket.AF_INET, "192.168.1.5")]}, calls)

    run(ns.is_local("192.168.1.5"))
    clock[0] += 61.0
    run(ns.is_local("192.168.1.5"))

    assert len(calls) == 2, "the cache never refreshed"
