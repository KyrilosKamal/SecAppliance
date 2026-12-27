# SSH Dependency (OpenSSH client)

SecAppliance v4.0.1 uses the **system OpenSSH client** (`ssh`) for all
credentialed collection (Linux SSH assessment and Windows OpenSSH +
PowerShell assessment). No SSH executable is bundled or silently installed.

## Detection (startup, fail-closed)

When credentials are used, the CLI verifies the client before scanning:

1. Resolve `--ssh-executable` > `SECAPPLIANCE_SSH_EXECUTABLE` > PATH search
   (platform-aware; `PATHEXT` honoured on Windows).
2. Execute `<ssh> -V` (5s timeout); parse the version
   (`OpenSSH_10.6p2`, `OpenSSH_for_Windows_9.5p1`, …).
3. Require **OpenSSH ≥ 8.4** (all features used — `StrictHostKeyChecking=yes`,
   `IdentitiesOnly`, `SSH_ASKPASS_REQUIRE=force` — are supported; anything
   modern qualifies).
4. On failure, exit 1 with install instructions (below). Success prints:
   `SSH client: /usr/bin/ssh (OpenSSH_10.6p2 …)`.

`secappliance_auth::detect_ssh_client` / `find_ssh_executable` implement
this; a missing client in unit tests asserts the actionable error.

## Installation

- **Linux**: `sudo apt install openssh-client` (Debian/Ubuntu) or your
  distro's OpenSSH client package (`openssh-clients` on Fedora/RHEL).
- **Windows (operator)**: Settings → Apps → Optional features → *OpenSSH
  Client*, or PowerShell (elevated):
  `Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0`.
  Verify with `ssh -V` in a new terminal.
- **Windows (target)**: see `scripts/windows/setup-openssh-server.ps1`
  and `docs/WINDOWS_VALIDATION.md`.

## Configuration

```bash
secappliance scan -t HOST -u USER --ssh-executable /path/to/ssh ...
# or: SECAPPLIANCE_SSH_EXECUTABLE=/path/to/ssh secappliance scan ...
```

- **Host keys**: always `StrictHostKeyChecking=yes` with
  `UserKnownHostsFile=~/.ssh/known_hosts` (override per-run is not offered;
  use `--ssh-port` only for the port). Unknown or changed keys fail closed;
  there is no auto-trust flag. Populate known_hosts out-of-band after
  verifying the fingerprint through a trusted channel:
  `ssh-keyscan -p 22 HOST >> ~/.ssh/known_hosts`.
- **Key auth** (preferred): `--ssh-key ~/.ssh/id_ed25519` with
  `IdentitiesOnly=yes` and public-key-only authentication. Use `ssh-agent`
  to unlock encrypted keys when available. On Unix, an explicitly supplied
  key passphrase is passed through the same private askpass helper as login
  passwords; `SECAPPLIANCE_PASSWORD` can supply it, but is visible in the
  operator process environment. On non-Unix operator hosts, use an unencrypted
  key or unlock the key with `ssh-agent`.
- **Password auth**: supported only on Unix operator hosts. Passwords are
  never placed in argv or the child environment. The secret is written to a
  `0600` file inside an unpredictable `0700` temporary directory created
  atomically; the helper and secret file are removed when the SSH operation
  ends. Prefer the no-echo prompt over `SECAPPLIANCE_PASSWORD`, which is
  visible in the operator process environment. Non-Unix operators must use
  SSH key authentication.
- **Injection hardening**: hostnames/usernames are validated before argv
  construction (leading-dash/whitespace/`@` rejected), the destination is
  a single `user@host` argv entry, and commands are passed as one argv
  element to `ssh` (no local shell is involved).

## Troubleshooting

| Symptom | Fix |
|---|---|
| `SSH client: … not found` at startup | Install per above, or pass `--ssh-executable`. |
| `Host key verification failed` | Key not in known_hosts — verify fingerprint out-of-band, then `ssh-keyscan`. Never bypass. |
| `REMOTE HOST IDENTIFICATION HAS CHANGED` | Host key changed: investigate before updating known_hosts. |
| `Permission denied (publickey)` | Wrong key/passphrase or server `AuthorizedKeysFile` mismatch (Windows admins use `administrators_authorized_keys`). |
| Password authentication rejected on non-Unix operator | Configure SSH key authentication; no password is passed through the process environment. |
| `timed out` | Check reachability/port (`--ssh-port`), firewall, sshd listening. |
