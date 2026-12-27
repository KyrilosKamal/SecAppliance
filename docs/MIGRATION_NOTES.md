# Migration Notes — Python v3.4.2 → Rust v4.0.0

- **Branch/layout**: the Python implementation has been **removed** from
  the `rust-rewrite` branch (v4.0.0 is Rust-only; see
  docs/PYTHON_REMOVAL.md). It remains archived on the `main` branch and in
  git history for reference. The Rust workspace is the whole application:
  `cargo build --release --workspace` produces the `secappliance` binary.
- **WinRM removed**: `-a winrm`, `--allow-insecure-winrm-http`, and the
  `pywinrm` dependency are gone. Windows assessment is OpenSSH +
  PowerShell (`--windows-assessment`). `--auth-type` now accepts only
  `ssh` (the default).
- **`--accept-unknown-hosts` removed**: v4 never auto-trusts SSH host
  keys. Add keys to `~/.ssh/known_hosts` out-of-band (`ssh-keyscan`).
- **`--accept-invalid-certs`** retained for web/TLS checks only.
- **Database**: same SQLite table set (schema v8). The Rust binary takes
  a `.bak-v8` copy before migrating and never deletes an existing DB.
  Python-created databases open read/write compatibly; new Rust fields
  (windows assessment JSON) are stored in `notes_json`/report files, not
  new columns, to keep one schema.
- **TLS legacy probing** requires the `openssl` CLI on PATH; without it
  those checks are reported *not-testable* (honest limitation, as in Python).
- **SSH transport** requires the OpenSSH client on the operator machine;
  it is detected and version-checked (≥ 7.4) at startup when credentials
  are used — see docs/SSH_DEPENDENCY.md for install/config/troubleshooting
  and the `--ssh-executable` / `SECAPPLIANCE_SSH_EXECUTABLE` overrides.
- **Live-platform validation still pending**: mocked/fake-runner unit
  tests prove logic, not Windows compatibility. Before claiming support,
  run against Windows Server 2019/2022 and Windows 10/11 with OpenSSH
  Server enabled: valid key auth, password auth, unknown/changed host
  keys, low-privilege account, no PowerShell, command timeout,
  malformed/oversized output, interrupted connection. Record results in
  FEATURE_PARITY.md and only then mark Windows complete.
- **Removed Python-only quirks**: none known; exit codes 0/1/2/130 and
  `--format html|json|sarif|all`, `--fail-on` preserved.
