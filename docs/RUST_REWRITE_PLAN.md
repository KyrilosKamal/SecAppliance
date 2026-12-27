# Rust Rewrite Plan — SecAppliance v4.0.0 (Rust Edition)

The Python implementation (v3.4.2) remains on `main` and in Git history for
archival reference; the `rust-rewrite` branch contains the Rust-only
application. The Rust workspace lives under `crates/` and is not released
until the acceptance criteria in `RELEASE_READINESS.md` pass.

## Phases

| Phase | Scope | Status |
|---|---|---|
| 1 | Repository audit + architecture docs | Complete (this set) |
| 2 | Workspace foundation: core models, scope, CLI, config, logging | Complete |
| 3 | Network engine: DNS, discovery, TCP scan, banners, rate limit | Complete |
| 4 | Web + TLS assessment | Complete (legacy protocol/cipher probing via `openssl s_client` when present, else recorded as not-testable) |
| 5 | Vulnerability intelligence: offline signatures + banner CVE DB, optional CIRCL/KEV/EPSS | Complete |
| 6 | Remote assessment: Linux SSH, Windows OpenSSH + PowerShell (no WinRM) | Complete (unit-tested with fakes; live Windows validation still required — see MIGRATION_NOTES) |
| 7 | Storage (SQLite, schema-compatible) + HTML/JSON/SARIF reporting | Complete |
| 8 | Hardening: cargo fmt/clippy/test, security regression tests | Format, Clippy, dependency audit, Docker, and Linux/macOS tests pass in CI; Windows CI exposed an assertion mismatch now corrected in the follow-up; live Windows matrix remains pending |

## Acceptance criteria

- `cargo build --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` pass.
- CLI reproduces the Python `scan` option set (see FEATURE_PARITY) plus
  Windows options, with exit codes 0/1/2/130 preserved.
- No WinRM code or dependency.
- Loopback smoke scan produces HTML+JSON+SARIF and a `partial` status when
  any collection fails (never silently `completed`).
