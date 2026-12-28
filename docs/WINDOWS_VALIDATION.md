# Windows Validation Status

**Status: live Windows validation performed on ONE real host (2026-12-28);
full matrix still pending.** Scan 13 from a Kali VM operator against the
owner's Windows host (OpenSSH_for_Windows_9.5, Administrator key auth,
host-key fingerprint verified out-of-band): scan completed, Windows
assessment ran, no limitations, findings SMB HIGH / RPC MEDIUM /
NetBIOS MEDIUM, Risk Index 24. Exact Windows edition/build and PowerShell
version were not recorded — to capture on next run. Server 2019/2022 and
Win10/11 matrix below remains pending; do not claim full compatibility.
Known issue parked by owner: wrong SSH key produced an empty report —
to reproduce and fix before next release.

## Test infrastructure (ready)

Password-auth live checks require a Unix operator host because the secure
askpass helper is Unix-only. On Windows operator hosts, use a key without a
passphrase or unlock an encrypted key with `ssh-agent`.

- `crates/secappliance-windows/tests/live_windows.rs` — four `#[ignore]`d
  live tests (env-gated, see file header):
  1. `live_assessment_distinguishes_module_statuses` — full
     inventory/network/security/events + discovery against a real host;
     asserts per-module statuses (success vs permission-restricted vs
     unsupported are distinguished, never collapsed).
  2. `live_unknown_host_key_is_rejected` — empty known_hosts ⇒
     `host_key_failure` (fail-closed).
  3. `live_invalid_credentials_are_auth_failure` — wrong password ⇒
     `auth_failure` (dedicated lockout-safe test account only).
  4. `live_powershell_json_and_exit_codes` — pwsh/powershell detection,
     JSON round-trip with unicode, non-zero exit surfacing.
- `scripts/windows/setup-openssh-server.ps1` — elevated, idempotent
  target preparation (installs OpenSSH Server capability, starts sshd,
  firewall rule, prints authorized_keys locations). Creates no accounts.
- Self-hosted procedure (GitHub-hosted Windows runners cannot provide
  Server 2019/2022 targets): provision each Windows version (VM or
  dedicated hardware) with OpenSSH Server, then from the operator:
  `ssh-keyscan` after out-of-band fingerprint verification, populate
  `SECA_WIN_*` env (see test file), run
  `cargo test -p secappliance-windows --test live_windows -- --ignored --nocapture`,
  and record results in the matrix below.

## Validation matrix (to execute and record)

| Check | Server 2019 | Server 2022 | Windows 10 | Windows 11 |
|---|---|---|---|---|
| OpenSSH Server install + key auth | ☐ pending | ☐ pending | ☐ pending | ☐ pending |
| Password auth (Unix operator askpass only) | ☐ pending | ☐ pending | ☐ pending | ☐ pending |
| Unknown host key rejected | ☐ pending | ☐ pending | ☐ pending | ☐ pending |
| Changed host key rejected | ☐ pending | ☐ pending | ☐ pending | ☐ pending |
| Connect/command timeout | ☐ pending | ☐ pending | ☐ pending | ☐ pending |
| Interrupted connection | ☐ pending | ☐ pending | ☐ pending | ☐ pending |
| PowerShell Core (pwsh) detection | ☐ pending | ☐ pending | ☐ pending | ☐ pending |
| Windows PowerShell detection | ☐ pending | ☐ pending | ☐ pending | ☐ pending |
| EncodedCommand + JSON (incl. unicode) | ☐ pending | ☐ pending | ☐ pending | ☐ pending |
| stdout/stderr separation, exit codes | ☐ pending | ☐ pending | ☐ pending | ☐ pending |
| Oversized output cap | ☐ pending | ☐ pending | ☐ pending | ☐ pending |
| Malformed JSON handling | ☐ pending | ☐ pending | ☐ pending | ☐ pending |
| Inventory (OS/build/arch/hotfixes/software/services/startup/users/admins) | ☐ pending | ☐ pending | ☐ pending | ☐ pending |
| Network (interfaces/IP/DNS/gateway/listening/firewall/connections) | ☐ pending | ☐ pending | ☐ pending | ☐ pending |
| Security (Defender/firewall/UAC/RDP/SMB/TLS/audit policy) | ☐ pending | ☐ pending | ☐ pending | ☐ pending |
| Event logs (Security/System/PowerShell-Operational, windowed+capped) | ☐ pending | ☐ pending | ☐ pending | ☐ pending |
| Standard-user permission handling | ☐ pending | ☐ pending | ☐ pending | ☐ pending |
| Admin-user full collection | ☐ pending | ☐ pending | ☐ pending | ☐ pending |
| Invalid credentials | ☐ pending | ☐ pending | ☐ pending | ☐ pending |
| Restricted event-log permissions | ☐ pending | ☐ pending | ☐ pending | ☐ pending |

Record for every executed cell: date, Windows build (`winver`), OpenSSH
Server version (`sshd -V` equivalent), PowerShell version, operator
account type, and the test output. Only then may FEATURE_PARITY.md mark
Windows rows Complete.

## Additional checklist (per Windows version)

Automated CI (GitHub-hosted `windows-latest`) covers compilation and the
non-ignored unit/integration tests only. Everything below requires a real
Windows target (Server 2019, Server 2022, Windows 10, Windows 11) with
OpenSSH Server and PowerShell; WinRM must not be enabled or used.

### Installation and execution (operator host and target)

- [ ] Release archive extracts; `secappliance.exe --version` prints `4.0.1`.
- [ ] `secappliance.exe scan --help` lists the `--windows-*` options.
- [ ] Loopback scan produces HTML+JSON+SARIF reports; exit code 0.
- [ ] Signature config is found beside the binary (or via
      `SECAPPLIANCE_CONFIG_DIR`); missing config is reported, not silent.
- [ ] Scan database is created in the per-user data directory with
      restrictive permissions; reports are not world-readable.

### SSH connectivity and authentication

- [ ] `scripts/windows/setup-openssh-server.ps1` runs elevated, is
      idempotent on a second run, and creates no accounts.
- [ ] Key auth works for a standard user and for an administrator
      (`%ProgramData%\ssh\administrators_authorized_keys`).
- [ ] Unknown and changed host keys are rejected (fail-closed); no
      auto-trust prompt is bypassed.
- [ ] Wrong credentials produce `auth_failure` and do not lock out the
      dedicated test account after the documented number of attempts.
- [ ] Password auth from a Unix operator (askpass) works; from a Windows
      operator it fails closed with the ssh-agent/key guidance.
- [ ] Encrypted key via `ssh-agent` works; passphrase never appears in
      argv, environment, logs, or reports.

### Privilege boundaries and error handling

- [ ] Standard-user collection reports `permission_restricted` modules
      instead of failing the whole scan or silently omitting them.
- [ ] Admin collection returns full inventory/network/security/events.
- [ ] Connect timeout, command timeout, and interrupted connection each
      surface as distinct, bounded errors (no hang).
- [ ] Oversized output is capped; malformed PowerShell JSON is reported
      as a collection failure, never as empty/clean data.
- [ ] A scan with any failed module is `partial`, never `completed`.

### Logging

- [ ] Verbose logging shows module statuses without leaking passwords,
      passphrases, or private-key material.
- [ ] Report limitations list every failed/restricted module by name.

### Cleanup

- [ ] Remove the test account's authorized key (and the account itself
      if created for validation).
- [ ] Remove test reports, scan database, and temporary files.
- [ ] If OpenSSH Server was installed only for validation, disable the
      service and remove the firewall rule; record that this was done.
- [ ] Confirm no WinRM listener/service was enabled at any point.
