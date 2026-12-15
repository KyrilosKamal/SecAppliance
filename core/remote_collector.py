import os
import re
import socket
import threading
import time
import paramiko
import winrm
import json
from typing import List, Dict, Any, Optional, Tuple

from utils.logger import logger
from utils.net_utils import map_tcp_state, classify_ip


#: `ss` states the shared TCP table does not define. UDP sockets report UNCONN.
_SS_STATE_OVERRIDES = {"UNCONN": "UNCONNECTED"}

#: First `users:(("name",pid=N,fd=M))` entry on the process column.
_SS_PROCESS_RE = re.compile(r'\(\("(?P<name>[^"]+)",pid=(?P<pid>\d+)')

#: Row 8: hard cap per collected stream; more is truncation, stated.
MAX_COLLECT_BYTES = 4 * 1024 * 1024
#: Total deadline for one remote command (both streams + exit status).
COLLECT_TIMEOUT = 15.0

#: Header tokens; `ss` prints a header row unless -H is used.
_SS_HEADER_TOKENS = frozenset({"netid", "state"})

#: Netid values `ss` can report. Used to reject non-`ss` junk that happens to
#: split into enough columns.
_SS_NETIDS = frozenset({
    "tcp", "udp", "raw", "udplite", "udp-lite", "sctp", "dccp", "mptcp",
    "unix", "netlink", "packet", "bluetooth", "vsock",
})


def _split_host(address: str) -> str:
    """Return the host part of an ss ``address:port`` field."""
    if address.startswith("["):
        host = address[1:].split("]", 1)[0]
    else:
        host = address.rsplit(":", 1)[0]
    # Drop an IPv6 scope id: fe80::1%eth0 -> fe80::1
    return host.split("%", 1)[0]


#: Peer hosts that describe a listener rather than a reachable remote host.
_WILDCARD_HOSTS = frozenset({"", "*", "0.0.0.0", "::"})


def _classify_peer(address: str) -> str:
    """Classify a peer address, or 'N/A' when it is a wildcard/listener peer."""
    host = _split_host(address)
    if host in _WILDCARD_HOSTS:
        return "N/A"
    return classify_ip(host)


def _clip(line: str, limit: int = 80) -> str:
    """Shorten a raw line for a debug message."""
    return line if len(line) <= limit else line[:limit] + "..."


def _parse_process(column: str) -> Tuple[Any, str]:
    """Return (pid, name) from an ss process column, or (None, 'Unknown')."""
    if not column:
        return None, "Unknown"
    match = _SS_PROCESS_RE.search(column)
    if not match:
        return None, "Unknown"
    return int(match.group("pid")), match.group("name")


def parse_ss_output(text: str) -> List[Dict[str, Any]]:
    """Parse ``ss -tunp`` output into connection dictionaries.

    Pure function: no SSH, no I/O. Short or malformed rows are skipped rather
    than raising, because a single unparsable line used to lose every connection
    for the host (the old loop read ``parts[5]`` guarded only by
    ``len(parts) >= 5``).

    Args:
        text: Raw stdout of ``ss -tunp``.

    Returns:
        Dictionaries with local_address, remote_address, remote_classification,
        pid, process_name and status.
    """
    connections: List[Dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue

        # Netid State Recv-Q Send-Q Local Peer Process. maxsplit keeps a process
        # name that happens to contain spaces intact.
        parts = line.split(maxsplit=6)
        if len(parts) < 6:
            logger.debug(f"Skipping short ss line: {_clip(line)!r}")
            continue
        if parts[0].lower() in _SS_HEADER_TOKENS or parts[1].lower() == "state":
            continue
        if parts[0].lower() not in _SS_NETIDS:
            logger.debug(f"Skipping non-ss line: {_clip(line)!r}")
            continue
        if ":" not in parts[4] or ":" not in parts[5]:
            logger.debug(f"Skipping ss line without address:port fields: {_clip(line)!r}")
            continue

        raw_state = parts[1]
        status = _SS_STATE_OVERRIDES.get(raw_state.upper(), map_tcp_state(raw_state))
        if status == "UNKNOWN":
            logger.debug(f"Skipping ss line with unrecognised state: {_clip(line)!r}")
            continue
        pid, process_name = _parse_process(parts[6] if len(parts) > 6 else "")

        connections.append({
            "local_address": parts[4],
            "remote_address": parts[5],
            "remote_classification": _classify_peer(parts[5]),
            "pid": pid,
            "process_name": process_name,
            "status": status,
        })
    return connections


def _scrub(text: object, *secrets: Optional[str]) -> str:
    """Return ``text`` as a string with every secret removed.

    Transport exceptions and remote stderr can echo a credential back;
    they must never reach the log verbatim. Password and SSH key
    passphrase are separate secrets (SEC-03) and both are scrubbed.
    """
    rendered = str(text)
    for secret in secrets:
        if secret:
            rendered = rendered.replace(secret, "[redacted]")
    return rendered


def winrm_endpoint(target_ip: str, insecure_http: bool = False) -> str:
    """Build the WinRM endpoint URL, bracketing IPv6 literals.

    ``https://2001:db8::10:5986/wsman`` is not a valid URL; the host must be
    ``[2001:db8::10]``. Already-bracketed input is kept as-is, and an IPv6
    zone id (``fe80::1%eth0``) is percent-encoded per RFC 6874.
    """
    host = target_ip.strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if ":" in host:  # IPv6 literal
        host = "[" + host.replace("%", "%25") + "]"
    scheme, port = ("http", 5985) if insecure_http else ("https", 5986)
    return f"{scheme}://{host}:{port}/wsman"


#: Structured collection outcomes (REL-02). ``success`` = records,
#: ``success_empty`` = the command ran and observed zero connections;
#: the rest are distinct failures. Success-zero is never a failure.
COLLECTION_STATUSES = (
    "success", "success_empty", "auth_failure", "connection_failure",
    "permission_denied", "unsupported", "parse_error", "timeout",
    "command_failure",
)


class CollectionResult(list):
    """Connection rows plus a structured outcome.

    A ``list`` subclass so existing callers/tests that treat the result
    as a plain list (``== []``, iteration, ``len``) keep working, while
    new callers branch on ``status``/``detail``. ``detail`` is scrubbed
    of the credential before it is stored here.
    """

    def __init__(self, status: str, connections=(), detail: str = ""):
        super().__init__(connections or [])
        self.status = status
        self.detail = detail

    @property
    def connections(self) -> List[Dict[str, Any]]:
        return list(self)

    @property
    def ok(self) -> bool:
        return self.status in ("success", "success_empty")


def _result(status: str, connections=(), detail: str = "",
            secret=None) -> CollectionResult:
    rows = list(connections or [])
    if status == "success" and not rows:
        status = "success_empty"
    secrets = secret if isinstance(secret, (tuple, list)) else (secret,)
    return CollectionResult(status, rows, _scrub(detail, *secrets)[:300])


def parse_netstat_output(text: str) -> List[Dict[str, Any]]:
    """Parse Linux ``netstat -tunp`` output (INV-03 fallback for no ss).

    Pure function. TCP rows carry a State column, UDP rows do not;
    the PID/Program column may be ``-`` without privileges.
    """
    connections: List[Dict[str, Any]] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0].lower() not in ("tcp", "udp",
                                                       "tcp6", "udp6"):
            continue
        local, remote = parts[3], parts[4]
        if ":" not in local or ":" not in remote:
            continue
        rest = parts[5:]
        state = "UNCONNECTED" if parts[0].lower().startswith("udp") else None
        pid: Any = None
        process_name = "Unknown"
        for token in rest:
            if "/" in token:
                pid_text, _, name = token.partition("/")
                if pid_text.isdigit():
                    pid = int(pid_text)
                if name and name != "-":
                    process_name = name
            elif state is None:
                state = map_tcp_state(token)
        connections.append({
            "local_address": local,
            "remote_address": remote,
            "remote_classification": _classify_peer(remote),
            "pid": pid,
            "process_name": process_name,
            "status": state or "UNKNOWN",
        })
    return connections


def _classify_error(exc: BaseException) -> str:
    """Map a transport exception onto a collection status."""
    name = type(exc).__name__.lower()
    text = str(exc).lower()
    code = getattr(exc, "status_code", None)
    if isinstance(exc, (socket.timeout, TimeoutError)) or "timeout" in name \
            or "timed out" in text:
        return "timeout"
    if code == 401 or "authentication" in name or "invalidcredentials" in name \
            or "401" in text or "unauthorized" in text:
        return "auth_failure"
    if code == 403 or isinstance(exc, PermissionError) \
            or "permission" in text or "access is denied" in text:
        return "permission_denied"
    return "connection_failure"


def _classify_command_failure(stderr: str) -> str:
    """Classify a non-zero remote command exit from its stderr."""
    text = stderr.lower()
    if "command not found" in text or "not recognized" in text \
            or "no such file" in text:
        return "unsupported"
    if "401" in text or "unauthorized" in text:
        return "auth_failure"
    if "permission" in text or "access is denied" in text \
            or "operation not permitted" in text:
        return "permission_denied"
    if "timed out" in text or "timeout" in text:
        return "timeout"
    return "command_failure"


class RemoteCollector:
    def __init__(self, accept_unknown_hosts: bool = False, accept_invalid_certs: bool = False,
                 allow_insecure_winrm_http: bool = False):
        """
        Initialize the remote collector.

        Args:
            accept_unknown_hosts: When True, automatically accept unknown SSH host keys.
                When False (default), host keys are verified against known_hosts.
            accept_invalid_certs: When True, skip WinRM TLS certificate validation.
                When False (default), certificates are validated.
            allow_insecure_winrm_http: When True, use plaintext HTTP (port 5985) for WinRM.
                When False (default), WinRM uses HTTPS (port 5986).
        """
        self.accept_unknown_hosts = accept_unknown_hosts
        self.accept_invalid_certs = accept_invalid_certs
        self.allow_insecure_winrm_http = allow_insecure_winrm_http

    def collect_connections(self, target_ip: str, username: str, password: Optional[str] = None,
                            auth_type: str = 'winrm', key_file: Optional[str] = None,
                            passphrase: Optional[str] = None) -> CollectionResult:
        """Collect active connections; see COLLECTION_STATUSES.

        The result is a list of connection dicts carrying ``status``
        and ``detail``: success-with-records, success-zero, and each
        failure class are distinguishable (REL-02).
        """
        if auth_type == 'ssh':
            return self._collect_ssh(target_ip, username, password,
                                     key_file=key_file, passphrase=passphrase)
        elif auth_type == 'winrm':
            return self._collect_winrm(target_ip, username, password)
        logger.error(f"Unsupported auth type: {auth_type}")
        return _result("unsupported", detail=f"unsupported auth type: {auth_type}")

    @staticmethod
    def _run_ssh_command(ssh, command: str, timeout: float = COLLECT_TIMEOUT):
        """Run one bounded command.

        Returns (exit_status, stdout, stderr, truncated). Row 8:
        both streams drain concurrently (sequential stdout-then-stderr
        deadlocks when stderr fills its window), each read is capped
        at MAX_COLLECT_BYTES with truncation flagged (never silently
        parsed as complete), one total deadline covers reads + exit
        status, and an exit-status failure is a failure status (-1),
        never success.
        """
        _stdin, stdout, stderr = ssh.exec_command(command, timeout=timeout)
        results: Dict[str, Any] = {}

        def drain(name, stream):
            try:
                chunks = []
                total = 0
                while stream and total <= MAX_COLLECT_BYTES:
                    try:
                        chunk = stream.read(
                            min(65536, MAX_COLLECT_BYTES + 1 - total))
                    except TypeError:
                        # Minimal stream doubles with read() only.
                        chunk = stream.read()[:MAX_COLLECT_BYTES + 1]
                        chunks.append(chunk if isinstance(chunk, bytes)
                                      else chunk.encode())
                        break
                    if not chunk:
                        break
                    if isinstance(chunk, str):
                        chunk = chunk.encode()
                    chunks.append(chunk)
                    total += len(chunk)
                results[name] = b"".join(chunks)
            except Exception as exc:  # surfaced below as failure
                results[name] = exc

        threads = [threading.Thread(target=drain, args=(name, stream),
                                     daemon=True)
                   for name, stream in (("out", stdout), ("err", stderr))]
        deadline = time.monotonic() + timeout
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(max(0.0, deadline - time.monotonic()))
        if any(thread.is_alive() for thread in threads):
            channel = getattr(stdout, "channel", None)
            if channel is not None and hasattr(channel, "close"):
                try:
                    channel.close()
                except Exception:
                    pass
            raise TimeoutError(
                f"remote command exceeded {timeout:g}s total deadline")
        for name in ("out", "err"):
            if isinstance(results.get(name), Exception):
                raise results[name]
        raw_out = results.get("out") or b""
        raw_err = results.get("err") or b""
        truncated = (len(raw_out) > MAX_COLLECT_BYTES
                     or len(raw_err) > MAX_COLLECT_BYTES)
        out = raw_out[:MAX_COLLECT_BYTES].decode("utf-8", errors="ignore")
        err = raw_err[:MAX_COLLECT_BYTES].decode("utf-8", errors="ignore")
        # No channel object at all (minimal stream doubles): no
        # exit status exists to fail; a present channel whose
        # recv_exit_status raises is a failure (-1, row 8).
        status = 0
        channel = getattr(stdout, "channel", None)
        if channel is not None and hasattr(channel, "recv_exit_status"):
            try:
                status = int(channel.recv_exit_status())
            except Exception:
                status = -1
        return status, out, err, truncated

    def _collect_ssh(self, target_ip: str, username: str, password: Optional[str] = None,
                     key_file: Optional[str] = None,
                     passphrase: Optional[str] = None) -> CollectionResult:
        """Collect via SSH using paramiko (ss, netstat fallback)."""
        ssh = paramiko.SSHClient()
        try:
            if self.accept_unknown_hosts:
                ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            else:
                # Verify host keys against known_hosts to prevent MITM attacks.
                ssh.set_missing_host_key_policy(paramiko.RejectPolicy())
                ssh.load_system_host_keys()
                known_hosts = os.path.expanduser("~/.ssh/known_hosts")
                if os.path.exists(known_hosts):
                    try:
                        ssh.load_host_keys(known_hosts)
                    except (OSError, paramiko.SSHException) as e:
                        logger.warning(f"Failed to load known_hosts from {known_hosts}: {e}")
            # SEC-03: key auth and password auth are mutually exclusive.
            # With a key file, only passphrase= is passed (for an
            # encrypted key) and password is not passed at all, so
            # paramiko can never fall back to password authentication
            # with the key passphrase. Agent/key discovery stays off so
            # collection never silently uses unrelated identities.
            if key_file:
                ssh.connect(target_ip, username=username,
                            key_filename=key_file, passphrase=passphrase,
                            look_for_keys=False, allow_agent=False,
                            timeout=10, banner_timeout=15,
                            auth_timeout=30, channel_timeout=15)
            else:
                ssh.connect(target_ip, username=username, password=password,
                            look_for_keys=False, allow_agent=False,
                            timeout=10, banner_timeout=15,
                            auth_timeout=30, channel_timeout=15)

            status, output, stderr, truncated = self._run_ssh_command(ssh, "ss -tunp")
            if truncated:
                return _result("parse_error", detail="ss output exceeded the collection size cap and was truncated; connections were not assessed from partial output", secret=(password, passphrase))
            if status != 0:
                failure = _classify_command_failure(stderr)
                if failure != "unsupported" and status != 127:
                    detail = (f"ss exited {status}: "
                              f"{stderr.strip() or 'no stderr'}")
                    logger.error(f"SSH collection failed on {target_ip}: "
                                 f"{_scrub(detail, password, passphrase)}")
                    return _result(failure, detail=detail, secret=(password, passphrase))
                # INV-03: ss is missing. Fall back to netstat instead of
                # silently reporting zero connections.
                n_status, n_output, n_stderr, n_truncated = \
                    self._run_ssh_command(ssh, "netstat -tunp")
                if n_truncated:
                    return _result("parse_error", detail="netstat output exceeded the collection size cap and was truncated; connections were not assessed from partial output", secret=(password, passphrase))
                if n_status != 0:
                    detail = ("neither ss nor netstat is available on the "
                              f"host (ss exit {status}, netstat exit "
                              f"{n_status}: {n_stderr.strip()})")
                    logger.error(f"SSH collection unsupported on "
                                 f"{target_ip}: {_scrub(detail, password, passphrase)}")
                    return _result("unsupported", detail=detail,
                                   secret=(password, passphrase))
                rows = parse_netstat_output(n_output)
                if n_output.strip() and not rows and "proto" not in \
                        n_output.lower():
                    return _result("parse_error",
                                   detail="netstat output was not parseable",
                                   secret=(password, passphrase))
                return _result("success", rows,
                               detail="ss unavailable; collected via "
                                      "netstat fallback", secret=(password, passphrase))
            rows = parse_ss_output(output)
            if output.strip() and not rows and "netid" not in output.lower():
                return _result("parse_error",
                               detail="ss output was not parseable",
                               secret=(password, passphrase))
            return _result("success", rows, secret=(password, passphrase))
        except paramiko.AuthenticationException as e:
            logger.error(f"SSH authentication failed on {target_ip}: "
                         f"{_scrub(e, password, passphrase)}")
            return _result("auth_failure", detail=f"SSH authentication "
                           f"failed: {e}", secret=(password, passphrase))
        except Exception as e:
            status = _classify_error(e)
            logger.error(f"SSH collection failed on {target_ip}: "
                         f"{_scrub(e, password, passphrase)}")
            if not self.accept_unknown_hosts and "host key" in str(e).lower():
                logger.error(
                    f"Unknown host key for {target_ip}. Add it to known_hosts "
                    f"(e.g. 'ssh-keyscan {target_ip} >> ~/.ssh/known_hosts') or pass "
                    "--accept-unknown-hosts to skip verification."
                )
            return _result(status, detail=f"SSH collection failed: {e}",
                           secret=(password, passphrase))
        finally:
            # Close even when connect() failed part-way through negotiation.
            try:
                ssh.close()
            except Exception:
                pass

    def _collect_winrm(self, target_ip: str, username: str, password: Optional[str]) -> CollectionResult:
        """Collect via WinRM (Get-NetTCPConnection)."""
        clean_username = username
        if clean_username.startswith(".\\"):
            clean_username = clean_username[2:]
        elif clean_username.startswith("localhost\\"):
            clean_username = clean_username[10:]

        cert_validation = 'ignore' if self.accept_invalid_certs else 'validate'
        if self.accept_invalid_certs:
            # Row 24: mirror the plaintext-HTTP warning; skipping TLS
            # validation must never be silent at runtime.
            logger.warning(
                f"WinRM on {target_ip}: TLS certificate is not validated "
                "(--accept-invalid-certs); a man-in-the-middle could "
                "intercept the NTLM exchange.")

        # HTTPS on 5986 by default so NTLM credentials are never sent in the clear.
        if self.allow_insecure_winrm_http:
            endpoint = winrm_endpoint(target_ip, insecure_http=True)
            logger.warning(
                f"WinRM on {target_ip} uses plaintext HTTP port 5985: NTLM credentials are sent "
                "unencrypted. Drop --allow-insecure-winrm-http to use HTTPS on port 5986."
            )
        else:
            endpoint = winrm_endpoint(target_ip)

        try:
            session = winrm.Session(
                endpoint,
                auth=(clean_username, password),
                transport='ntlm',
                server_cert_validation=cert_validation,
                operation_timeout_sec=30,
                read_timeout_sec=35,
            )
            # @( ) forces arrays: zero connections serialize as [] rather
            # than $null, and ErrorActionPreference Stop makes a failing
            # Get-NetTCPConnection exit non-zero instead of emitting
            # null connections that read as success-zero (INV-03).
            ps_script = """
            $ErrorActionPreference = 'Stop';
            try {
                $connections = @(Get-NetTCPConnection | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess);
                $processes = @(Get-Process | Select-Object Id, Name);
                $result = @{
                    connections = $connections;
                    processes = $processes
                };
                $result | ConvertTo-Json -Compress -Depth 4
            } catch {
                Write-Error $_.Exception.Message;
                exit 1
            }
            """
            result = session.run_ps(ps_script)
            if len(result.std_out or b"") > MAX_COLLECT_BYTES or \
                    len(result.std_err or b"") > MAX_COLLECT_BYTES:
                return _result(
                    "parse_error",
                    detail="WinRM output exceeded the collection size "
                           "cap and was truncated; connections were "
                           "not assessed from partial output",
                    secret=password)

            if result.status_code != 0:
                stderr = result.std_err.decode('utf-8', errors='replace')
                status = _classify_command_failure(stderr)
                detail = (f"WinRM command exited {result.status_code}: "
                          f"{stderr.strip() or 'no stderr'}")
                logger.error(f"WinRM collection failed on {target_ip}. "
                             f"{_scrub(detail, password)}")
                return _result(status, detail=detail, secret=password)

            try:
                data = json.loads(result.std_out.decode('utf-8'))
            except (ValueError, UnicodeDecodeError) as e:
                return _result("parse_error",
                               detail=f"WinRM output was not valid JSON: {e}",
                               secret=password)
            if data is None:
                # A bare null is PowerShell's empty result, not a failure.
                return _result("success_empty",
                               detail="WinRM returned null (zero connections)",
                               secret=password)
            if not isinstance(data, dict):
                return _result("parse_error",
                               detail="WinRM output was not a JSON object",
                               secret=password)

            def _as_list(value):
                if value is None:
                    return []
                if isinstance(value, dict):
                    return [value]
                if isinstance(value, list):
                    return value
                return None

            raw_conns = _as_list(data.get('connections'))
            raw_procs = _as_list(data.get('processes'))
            if raw_conns is None or raw_procs is None:
                return _result("parse_error",
                               detail="WinRM connections/processes had an "
                                      "unexpected shape", secret=password)
            pid_map = {p['Id']: p['Name'] for p in raw_procs
                       if isinstance(p, dict) and 'Id' in p}
            connections = []
            for conn in raw_conns:
                if not isinstance(conn, dict):
                    return _result("parse_error",
                                   detail="WinRM connection entry was not "
                                          "an object", secret=password)
                pid = conn.get('OwningProcess')
                remote_ip = conn.get('RemoteAddress')
                connections.append({
                    "local_address": f"{conn.get('LocalAddress')}:{conn.get('LocalPort')}",
                    "remote_address": f"{conn.get('RemoteAddress')}:{conn.get('RemotePort')}",
                    "remote_classification": classify_ip(remote_ip),
                    "pid": pid,
                    "process_name": pid_map.get(pid, "Unknown"),
                    "status": map_tcp_state(conn.get('State'))
                })
            return _result("success", connections, secret=password)
        except Exception as e:
            status = _classify_error(e)
            status_code = getattr(e, 'status_code', 'N/A')
            logger.error(f"WinRM collection failed on {target_ip} (Code: {status_code}): {_scrub(e, password)}")
            return _result(status, detail=f"WinRM collection failed: {e}",
                           secret=password)
