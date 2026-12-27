# Rust Rewrite Plan — SecAppliance v4.0.0 (Rust Edition)

The Python implementation (v3.4.2) is preserved in place. The Rust rewrite
lives in a Cargo workspace under `crates/` (branch `rust-rewrite`) and is
not released until the acceptance criteria in `FEATURE_PARITY.md` pass.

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
| 8 | Hardening: cargo fmt/clippy/test, security regression tests | `cargo test --workspace` green; rustfmt/clippy components unavailable in the build environment (no rustup) — run them in CI before release; live-platform matrix pending |

## Acceptance criteria

- `cargo build --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` pass.
- CLI reproduces the Python `scan` option set (see FEATURE_PARITY) plus
  Windows options, with exit codes 0/1/2/130 preserved.
- No WinRM code or dependency.
- Loopback smoke scan produces HTML+JSON+SARIF and a `partial` status when
  any collection fails (never silently `completed`).
