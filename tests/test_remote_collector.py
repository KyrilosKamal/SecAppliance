"""Tests for core.remote_collector.parse_ss_output.

Pure parsing of `ss -tunp` output: no SSH connection, no I/O, canned text only.
"""
import logging

import pytest

import core.remote_collector as rc
from core.remote_collector import parse_ss_output

HEADER = (
    "Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port  Process"
)

KEYS = {"local_address", "remote_address", "remote_classification", "pid", "process_name", "status"}


def _parse(*lines):
    return parse_ss_output("\n".join(lines))


def test_header_line_is_skipped():
    rows = _parse(
        HEADER,
        'tcp ESTAB 0 0 10.0.0.5:22 10.0.0.9:52134 users:(("sshd",pid=812,fd=3))',
    )
    assert len(rows) == 1
    assert set(rows[0]) == KEYS


def test_five_column_line_is_skipped_without_index_error():
    """The old parser read parts[5] guarded only by len(parts) >= 5."""
    rows = _parse(HEADER, "tcp ESTAB 0 0 10.0.0.5:22")
    assert rows == []


def test_tcp_established_and_listen_states():
    rows = _parse(
        HEADER,
        'tcp ESTAB 0 0 10.0.0.5:22 10.0.0.9:52134 users:(("sshd",pid=812,fd=3))',
        "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*",
    )
    assert [r["status"] for r in rows] == ["ESTABLISHED", "LISTEN"]


def test_udp_unconn_maps_to_a_defined_state():
    rows = _parse(HEADER, "udp UNCONN 0 0 0.0.0.0:68 0.0.0.0:*")
    assert len(rows) == 1
    assert rows[0]["status"] == "UNCONNECTED"
    assert rows[0]["status"] != "UNKNOWN"


def test_ipv6_addresses():
    rows = _parse(
        HEADER,
        'tcp ESTAB 0 0 [::1]:22 [::1]:55123 users:(("sshd",pid=7,fd=3))',
        "udp UNCONN 0 0 [fe80::1%eth0]:5353 [::]:*",
    )
    assert rows[0]["local_address"] == "[::1]:22"
    assert rows[0]["remote_address"] == "[::1]:55123"
    assert rows[0]["remote_classification"] == "LAN"
    # The IPv6 scope id must not break classification.
    assert rows[1]["local_address"] == "[fe80::1%eth0]:5353"
    assert rows[1]["remote_classification"] != "UNKNOWN"


def test_wildcard_peers_are_not_remote_hosts():
    """A wildcard peer is a listening socket, not a reachable host."""
    rows = _parse(
        HEADER,
        "tcp LISTEN 0 128 *:22 *:*",
        "udp UNCONN 0 0 0.0.0.0:68 0.0.0.0:*",
        "tcp LISTEN 0 128 [::]:22 [::]:*",
    )
    assert [r["remote_classification"] for r in rows] == ["N/A", "N/A", "N/A"]
    # The local side is preserved verbatim.
    assert rows[0]["local_address"] == "*:22"
    assert rows[1]["local_address"] == "0.0.0.0:68"
    assert rows[2]["local_address"] == "[::]:22"


def test_real_peers_keep_lan_and_wan():
    rows = _parse(
        HEADER,
        'tcp ESTAB 0 0 10.0.0.5:22 10.0.0.9:52134 users:(("sshd",pid=1,fd=3))',
        'tcp ESTAB 0 0 10.0.0.5:443 8.8.8.8:51234 users:(("nginx",pid=2,fd=3))',
    )
    assert [r["remote_classification"] for r in rows] == ["LAN", "WAN"]


def test_process_column_is_parsed():
    rows = _parse(
        HEADER,
        'tcp ESTAB 0 0 10.0.0.5:22 10.0.0.9:52134 users:(("sshd",pid=812,fd=3))',
    )
    assert rows[0]["pid"] == 812
    assert rows[0]["process_name"] == "sshd"


def test_no_process_column_gives_unknown():
    rows = _parse(HEADER, "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*")
    assert rows[0]["pid"] is None
    assert rows[0]["process_name"] == "Unknown"


def test_multiple_users_takes_the_first():
    rows = _parse(
        HEADER,
        'tcp ESTAB 0 0 10.0.0.5:80 10.0.0.9:44444 '
        'users:(("nginx",pid=101,fd=3),("nginx",pid=102,fd=4))',
    )
    assert rows[0]["pid"] == 101
    assert rows[0]["process_name"] == "nginx"


@pytest.mark.parametrize("text", ["", "\n\n", "garbage line here", "not an ss row at all\n"])
def test_empty_and_garbage_return_empty_list(text):
    assert parse_ss_output(text) == []


def test_skipped_junk_line_logs_one_truncated_debug_record(caplog):
    """Skipped rows are debug-logged once and clipped to ~80 chars."""
    junk = "not an ss row at all " + "y" * 180
    with caplog.at_level(logging.DEBUG, logger="secappliance"):
        assert parse_ss_output(junk) == []

    debug_records = [r for r in caplog.records if r.levelno == logging.DEBUG]
    assert len(debug_records) == 1
    message = debug_records[0].getMessage()
    assert len(message) <= 110, f"skipped line was not clipped: {len(message)} chars"
    assert "y" * 100 not in message


# --------------------------------------------------------------------------
# _collect_ssh wiring: no real network, paramiko.SSHClient is faked
# --------------------------------------------------------------------------
class _FakeStream:
    def __init__(self, text=""):
        self._text = text

    def read(self):
        return self._text.encode("utf-8")


class _FakeSSHClient:
    """Stand-in for paramiko.SSHClient that records calls."""

    connect_error = None
    stdout_text = ""
    instances = []

    def __init__(self):
        self.closed = 0
        self.exec_calls = []
        self.connect_args = None
        _FakeSSHClient.instances.append(self)

    def set_missing_host_key_policy(self, policy):
        self.policy = policy

    def load_system_host_keys(self):
        pass

    def load_host_keys(self, path):
        pass

    def connect(self, target, username=None, password=None, timeout=None, **kwargs):
        self.connect_args = (target, username, timeout)
        if _FakeSSHClient.connect_error is not None:
            raise _FakeSSHClient.connect_error

    def exec_command(self, command, timeout=None):
        self.exec_calls.append((command, timeout))
        return None, _FakeStream(_FakeSSHClient.stdout_text), None

    def close(self):
        self.closed += 1


@pytest.fixture()
def fake_ssh(monkeypatch):
    _FakeSSHClient.instances = []
    _FakeSSHClient.connect_error = None
    _FakeSSHClient.stdout_text = ""
    monkeypatch.setattr(rc.paramiko, "SSHClient", _FakeSSHClient)
    return _FakeSSHClient


def test_collect_ssh_closes_client_when_connect_fails(fake_ssh):
    fake_ssh.connect_error = rc.paramiko.SSHException("no host key")

    result = rc.RemoteCollector()._collect_ssh("10.0.0.1", "user", "pass")

    assert result == []
    assert len(fake_ssh.instances) == 1
    assert fake_ssh.instances[0].closed == 1


def test_collect_ssh_exec_command_uses_timeout_15(fake_ssh):
    fake_ssh.stdout_text = HEADER + "\ntcp ESTAB 0 0 10.0.0.5:22 10.0.0.9:52134"

    rows = rc.RemoteCollector()._collect_ssh("10.0.0.1", "user", "pass")

    client = fake_ssh.instances[0]
    assert client.exec_calls == [("ss -tunp", 15)]
    assert rows and rows[0]["local_address"] == "10.0.0.5:22"
    assert client.closed == 1


def test_collect_ssh_returns_empty_when_parse_yields_nothing(fake_ssh):
    fake_ssh.stdout_text = ""

    result = rc.RemoteCollector()._collect_ssh("10.0.0.1", "user", "pass")

    assert result == []
    assert fake_ssh.instances[0].closed == 1