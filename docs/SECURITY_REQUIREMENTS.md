# Security Requirements (Rust Edition)

Carried over from the Python controls; verified by unit tests where noted.

- **Authorization/scope**: external targets require `--i-have-authorization`;
  excludes and `--max-hosts` enforced before contact; hostname resolutions
  pinned and re-validated; web redirects only follow in-scope destinations;
  credentials never sent to a range without `--creds-all-hosts`, nor to a
  host whose auth port was not scanned open.
- **Credentials**: passwords never in argv/logs/reports (prompt or
  `SECAPPLIANCE_PASSWORD` env; key passphrase separate). Password auth
  uses a 0600 askpass file read by a helper (password not present in the
  child environment on Linux/macOS; deleted after use; key auth
  recommended for Windows operators). Host/username values are validated
  against option injection before argv construction.
- **SSH host keys**: `StrictHostKeyChecking=yes` + explicit
  `UserKnownHostsFile`. Unknown/changed keys fail closed — there is no
  auto-trust flag in v4.0.0 (`--accept-unknown-hosts` from v3 is removed;
  see MIGRATION_NOTES).
- **WinRM removed**: no plaintext-HTTP NTLM path exists.
- **Remote execution**: read-only by default; PowerShell via
  `-EncodedCommand`, no `-ExecutionPolicy` bypass flag, script blocks
  require explicit opt-in crates-side; Windows module never modifies
  settings, creates accounts, or elevates.
- **Bounds**: global rate limiter, bounded concurrency, connect/DNS/
  command timeouts, per-stream output caps (4 MiB), event-log windows
  and record caps.
- **Storage/reports**: parameterized SQL; owner-only data/report dirs
  (0700, POSIX); HTML escaping of all untrusted values; secrets scrubbed
  from errors.
- **Offline default**: zero external calls unless `--online` (CIRCL/KEV/EPSS).
- **Rust safety**: no `unsafe` in workspace code; errors are typed
  (`thiserror`), no panics on expected paths.
