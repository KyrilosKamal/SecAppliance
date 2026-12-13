"""Phase 4 credentialed-collection hardening tests.

WinRM and SSH transports are faked: no live network, no real credentials.
"""
import json
import logging
import socket

import pytest
from typer.testing import CliRunner

import core.remote_collector as rc
from main import app

runner = CliRunner()
SECRET = "S3cret-Do-Not-Log-42"


# ---------------------------------------------------------------------------
# WinRM fakes
# ---------------------------------------------------------------------------
class _FakeResult:
    def __init__(self, status_code=0, payload=None, std_err=b""):
        self.status_code = status_code
        self.std_out = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        self.std_err = std_err


class _FakeWinRMSession:
    result = None
    error = None
    instances = []

    def __init__(self, endpoint, auth=None, transport=None,
                 server_cert_validation=None, operation_timeout_sec=None,
                 read_timeout_sec=None):
        self.endpoint = endpoint
        self.auth = auth
        self.transport = transport
        self.server_cert_validation = server_cert_validation
        self.operation_timeout_sec = operation_timeout_sec
        self.read_timeout_sec = read_timeout_sec
        _FakeWinRMSession.instances.append(self)

    def run_ps(self, script):
        if _FakeWinRMSession.error is not None:
            raise _FakeWinRMSession.error
        return _FakeWinRMSession.result


@pytest.fixture()
def fake_winrm(monkeypatch):
    _FakeWinRMSession.instances = []
    _FakeWinRMSession.error = None
    _FakeWinRMSession.result = _FakeResult(payload={"connections": [], "processes": []})
    monkeypatch.setattr(rc.winrm, "Session", _FakeWinRMSession)
    return _FakeWinRMSession


def _conn(pid=1234):
    return {
        "LocalAddress": "10.0.0.5", "LocalPort": 5986,
        "RemoteAddress": "8.8.8.8", "RemotePort": 51234,
        "State": 5, "OwningProcess": pid,
    }


def test_winrm_https_endpoint_and_cert_validation_by_default(fake_winrm):
    rc.RemoteCollector()._collect_winrm("10.0.0.5", "admin", SECRET)
    s = fake_winrm.instances[0]
    assert s.endpoint == "https://10.0.0.5:5986/wsman"
    assert s.server_cert_validation == "validate"
    assert s.transport == "ntlm"
    assert s.auth == ("admin", SECRET)


def test_winrm_http_only_with_insecure_flag(fake_winrm):
    rc.RemoteCollector(allow_insecure_winrm_http=True)._collect_winrm("10.0.0.5", "admin", SECRET)
    assert fake_winrm.instances[0].endpoint == "http://10.0.0.5:5985/wsman"


def test_winrm_accept_invalid_certs_flag(fake_winrm):
    rc.RemoteCollector(accept_invalid_certs=True)._collect_winrm("10.0.0.5", "admin", SECRET)
    assert fake_winrm.instances[0].server_cert_validation == "ignore"


@pytest.mark.parametrize("target,expected", [
    ("2001:db8::10", "https://[2001:db8::10]:5986/wsman"),
    ("[2001:db8::10]", "https://[2001:db8::10]:5986/wsman"),
    ("::1", "https://[::1]:5986/wsman"),
])
def test_winrm_ipv6_endpoint_is_bracketed(fake_winrm, target, expected):
    rc.RemoteCollector()._collect_winrm(target, "admin", SECRET)
    assert fake_winrm.instances[0].endpoint == expected


def test_winrm_ipv6_http_endpoint_is_bracketed(fake_winrm):
    rc.RemoteCollector(allow_insecure_winrm_http=True)._collect_winrm("fe80::1", "admin", SECRET)
    assert fake_winrm.instances[0].endpoint == "http://[fe80::1]:5985/wsman"


@pytest.mark.parametrize("username", [".\\admin", "localhost\\admin", "admin"])
def test_winrm_username_is_cleaned(fake_winrm, username):
    rc.RemoteCollector()._collect_winrm("10.0.0.5", username, SECRET)
    assert fake_winrm.instances[0].auth[0] == "admin"


def test_winrm_single_connection_dict_is_normalized(fake_winrm):
    fake_winrm.result = _FakeResult(payload={
        "connections": _conn(), "processes": {"Id": 1234, "Name": "svchost"},
    })
    rows = rc.RemoteCollector()._collect_winrm("10.0.0.5", "admin", SECRET)
    assert len(rows) == 1
    assert rows[0]["local_address"] == "10.0.0.5:5986"
    assert rows[0]["remote_address"] == "8.8.8.8:51234"
    assert rows[0]["process_name"] == "svchost"
    assert rows[0]["pid"] == 1234


def test_winrm_connection_list_and_unknown_process(fake_winrm):
    fake_winrm.result = _FakeResult(payload={
        "connections": [_conn(1), _conn(9999)],
        "processes": [{"Id": 1, "Name": "System"}],
    })
    rows = rc.RemoteCollector()._collect_winrm("10.0.0.5", "admin", SECRET)
    assert [r["process_name"] for r in rows] == ["System", "Unknown"]


def test_winrm_nonzero_status_returns_empty(fake_winrm):
    fake_winrm.result = _FakeResult(status_code=1, payload=b"", std_err=b"Access denied")
    assert rc.RemoteCollector()._collect_winrm("10.0.0.5", "admin", SECRET) == []


def test_winrm_malformed_json_returns_empty(fake_winrm):
    fake_winrm.result = _FakeResult(payload=b"not json at all")
    assert rc.RemoteCollector()._collect_winrm("10.0.0.5", "admin", SECRET) == []


def test_winrm_auth_failure_returns_empty(fake_winrm):
    err = Exception("401 Unauthorized")
    err.status_code = 401
    fake_winrm.error = err
    assert rc.RemoteCollector()._collect_winrm("10.0.0.5", "admin", SECRET) == []


def test_winrm_timeout_returns_empty(fake_winrm):
    fake_winrm.error = socket.timeout("timed out")
    assert rc.RemoteCollector()._collect_winrm("10.0.0.5", "admin", SECRET) == []


def test_winrm_error_log_never_contains_password(fake_winrm, caplog):
    fake_winrm.error = Exception(f"auth failed for password {SECRET}")
    with caplog.at_level(logging.DEBUG, logger="secappliance"):
        rc.RemoteCollector()._collect_winrm("10.0.0.5", "admin", SECRET)
    assert SECRET not in caplog.text


def test_winrm_stderr_log_never_contains_password(fake_winrm, caplog):
    fake_winrm.result = _FakeResult(
        status_code=1, payload=b"", std_err=f"bad password {SECRET}".encode())
    with caplog.at_level(logging.DEBUG, logger="secappliance"):
        rc.RemoteCollector()._collect_winrm("10.0.0.5", "admin", SECRET)
    assert SECRET not in caplog.text


# ---------------------------------------------------------------------------
# SSH fakes
# ---------------------------------------------------------------------------
class _FakeStream:
    def __init__(self, text=""):
        self._text = text

    def read(self):
        return self._text.encode()


class _FakeSSH:
    error = None
    stdout_text = ""
    instances = []

    def __init__(self):
        self.closed = 0
        self.connect_kwargs = None
        _FakeSSH.instances.append(self)

    def set_missing_host_key_policy(self, policy):
        self.policy = policy

    def load_system_host_keys(self):
        pass

    def load_host_keys(self, path):
        pass

    def connect(self, target, **kwargs):
        self.connect_kwargs = {"target": target, **kwargs}
        if _FakeSSH.error is not None:
            raise _FakeSSH.error

    def exec_command(self, command, timeout=None):
        return None, _FakeStream(_FakeSSH.stdout_text), None

    def close(self):
        self.closed += 1


@pytest.fixture()
def fake_ssh(monkeypatch):
    _FakeSSH.instances = []
    _FakeSSH.error = None
    _FakeSSH.stdout_text = ""
    monkeypatch.setattr(rc.paramiko, "SSHClient", _FakeSSH)
    return _FakeSSH


def test_ssh_key_auth_passes_key_filename(fake_ssh):
    rc.RemoteCollector().collect_connections(
        "10.0.0.5", "admin", None, auth_type="ssh", key_file="/keys/id_ed25519")
    kwargs = fake_ssh.instances[0].connect_kwargs
    assert kwargs["key_filename"] == "/keys/id_ed25519"
    # SEC-03: password is not passed at all in key mode (no fallback).
    assert "password" not in kwargs
    assert kwargs.get("passphrase") is None


def test_ssh_password_auth_unchanged(fake_ssh):
    rc.RemoteCollector().collect_connections("10.0.0.5", "admin", SECRET, auth_type="ssh")
    kwargs = fake_ssh.instances[0].connect_kwargs
    assert kwargs["password"] == SECRET
    assert not kwargs.get("key_filename")


def test_ssh_auth_failure_returns_empty_and_closes(fake_ssh):
    fake_ssh.error = rc.paramiko.AuthenticationException("Authentication failed")
    rows = rc.RemoteCollector().collect_connections(
        "10.0.0.5", "admin", None, auth_type="ssh", key_file="/keys/id")
    assert rows == []
    assert fake_ssh.instances[0].closed == 1


def test_ssh_timeout_returns_empty_and_closes(fake_ssh):
    fake_ssh.error = socket.timeout("timed out")
    rows = rc.RemoteCollector()._collect_ssh("10.0.0.5", "admin", SECRET)
    assert rows == []
    assert fake_ssh.instances[0].closed == 1


def test_ssh_malformed_output_returns_empty(fake_ssh):
    fake_ssh.stdout_text = "garbage\nnot ss output\n"
    assert rc.RemoteCollector()._collect_ssh("10.0.0.5", "admin", SECRET) == []


def test_ssh_error_log_never_contains_password(fake_ssh, caplog):
    fake_ssh.error = rc.paramiko.SSHException(f"failed with {SECRET}")
    with caplog.at_level(logging.DEBUG, logger="secappliance"):
        rc.RemoteCollector()._collect_ssh("10.0.0.5", "admin", SECRET)
    assert SECRET not in caplog.text


def test_unsupported_auth_type_returns_empty():
    assert rc.RemoteCollector().collect_connections(
        "10.0.0.5", "admin", SECRET, auth_type="telnet") == []


# ---------------------------------------------------------------------------
# CLI --ssh-key validation (before filesystem/scan work)
# ---------------------------------------------------------------------------
def test_cli_ssh_key_missing_file_rejected(tmp_path):
    result = runner.invoke(app, [
        "-t", "127.0.0.1", "-u", "admin", "-a", "ssh",
        "--ssh-key", str(tmp_path / "nope"), "-o", str(tmp_path / "out"),
    ])
    assert result.exit_code == 1
    assert "ssh-key" in result.output.lower() or "key" in result.output.lower()
    assert not (tmp_path / "out").exists()


def test_cli_ssh_key_requires_ssh_auth_type(tmp_path):
    key = tmp_path / "id"
    key.write_text("not-a-real-key")
    result = runner.invoke(app, [
        "-t", "127.0.0.1", "-u", "admin", "-a", "winrm",
        "--ssh-key", str(key), "-o", str(tmp_path / "out"),
    ])
    assert result.exit_code == 1
    assert not (tmp_path / "out").exists()


def test_cli_ssh_key_requires_username(tmp_path):
    key = tmp_path / "id"
    key.write_text("not-a-real-key")
    result = runner.invoke(app, [
        "-t", "127.0.0.1", "--ssh-key", str(key), "-o", str(tmp_path / "out"),
    ])
    assert result.exit_code == 1
    assert not (tmp_path / "out").exists()
