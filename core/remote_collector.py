import os
import re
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


def _scrub(text: object, secret: Optional[str]) -> str:
    """Return ``text`` as a string with ``secret`` removed.

    Transport exceptions and remote stderr can echo the credential back;
    they must never reach the log verbatim.
    """
    rendered = str(text)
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
                            auth_type: str = 'winrm', key_file: Optional[str] = None) -> List[Dict[str, Any]]:
        """
        Collect active network connections from a remote host.
        """
        if auth_type == 'ssh':
            return self._collect_ssh(target_ip, username, password, key_file=key_file)
        elif auth_type == 'winrm':
            return self._collect_winrm(target_ip, username, password)
        else:
            logger.error(f"Unsupported auth type: {auth_type}")
            return []

    def _collect_ssh(self, target_ip: str, username: str, password: Optional[str] = None,
                     key_file: Optional[str] = None) -> List[Dict[str, Any]]:
        """Collect via SSH using paramiko."""
        connections: List[Dict[str, Any]] = []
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
            # Key auth when a key file is given; the password, if any,
            # is then the key passphrase. Agent/key discovery stays off
            # so collection never silently uses unrelated identities.
            ssh.connect(target_ip, username=username, password=password,
                        key_filename=key_file, look_for_keys=False,
                        allow_agent=False, timeout=10)

            # Bound the command so an unresponsive `ss` cannot hang the worker
            # thread; parsing is a pure function over the resulting text.
            _stdin, stdout, _stderr = ssh.exec_command("ss -tunp", timeout=15)
            output = stdout.read().decode("utf-8", errors="ignore")
            connections = parse_ss_output(output)
        except paramiko.SSHException as e:
            logger.error(f"SSH collection failed on {target_ip}: {_scrub(e, password)}")
            if not self.accept_unknown_hosts and "host key" in str(e).lower():
                logger.error(
                    f"Unknown host key for {target_ip}. Add it to known_hosts "
                    "(e.g. 'ssh-keyscan {target_ip} >> ~/.ssh/known_hosts') or pass "
                    "--accept-unknown-hosts to skip verification."
                )
        except Exception as e:
            logger.error(f"SSH collection failed on {target_ip}: {_scrub(e, password)}")
        finally:
            # Close even when connect() failed part-way through negotiation.
            try:
                ssh.close()
            except Exception:
                pass
        return connections

    def _collect_winrm(self, target_ip: str, username: str, password: Optional[str]) -> List[Dict[str, Any]]:
        """Collect via WinRM."""
        connections = []
        # Clean username
        clean_username = username
        if clean_username.startswith(".\\"):
            clean_username = clean_username[2:]
        elif clean_username.startswith("localhost\\"):
            clean_username = clean_username[10:]

        cert_validation = 'ignore' if self.accept_invalid_certs else 'validate'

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
            ps_script = """
            $connections = Get-NetTCPConnection | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess;
            $processes = Get-Process | Select-Object Id, Name;
            $result = @{
                connections = $connections;
                processes = $processes
            };
            $result | ConvertTo-Json -Compress
            """
            result = session.run_ps(ps_script)

            if result.status_code == 0:
                data = json.loads(result.std_out.decode('utf-8'))

                # Normalize PowerShell JSON to list (it might be a dict if single item)
                raw_conns = data.get('connections', [])
                if isinstance(raw_conns, dict):
                    raw_conns = [raw_conns]

                raw_procs = data.get('processes', [])
                if isinstance(raw_procs, dict):
                    raw_procs = [raw_procs]

                pid_map = {p['Id']: p['Name'] for p in raw_procs}

                for conn in raw_conns:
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
            else:
                logger.error(f"WinRM collection failed on {target_ip}. Code: {result.status_code}. Error: {_scrub(result.std_err.decode('utf-8', errors='replace'), password)}")
        except Exception as e:
            status_code = getattr(e, 'status_code', 'N/A')
            logger.error(f"WinRM collection failed on {target_ip} (Code: {status_code}): {_scrub(e, password)}")
        return connections
