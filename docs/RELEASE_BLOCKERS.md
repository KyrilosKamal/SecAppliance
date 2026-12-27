# Release Blockers — v4.0.0

| # | Limitation | Status | Evidence / required action |
|---|---|---|---|
| 1 | Rust formatting and lint gates | Passing in CI at `eaa322e` (run 52093226156) | `.github/workflows/rust-ci.yml` runs rustfmt and Clippy with warnings denied. |
| 2 | Windows live validation (Server 2019/2022, Win10/11) | **OPEN — release blocker** | `crates/secappliance-windows/tests/live_windows.rs` and `docs/WINDOWS_VALIDATION.md`; run against real targets and record the results. |
| 3 | System OpenSSH client dependency | Implemented; live transport validation pending | Startup version detection, strict known_hosts, validated argv, bounded execution. Unix password and key-passphrase askpass use a private 0700 directory and 0600 secret file; non-Unix operator hosts require key authentication, with encrypted keys unlocked by ssh-agent. |
| 4 | Dependency audit | Passing in CI at `eaa322e` (run 52093226156) | `cargo audit`; the `chrono` unmaintained advisory (RUSTSEC-2026-0543) was resolved by removing `chrono` (std time only) — confirm warning-free on the next CI run. |
| 5 | Feature coverage | Rust-native parity tests and documented limitations | `docs/FEATURE_PARITY.md`; verify every supported feature with Rust tests/fixtures. Do not execute or depend on the archived Python implementation. |
| 6 | Python footprint in v4 | **Resolved by design; verify active paths** | Rust-only source, build, CI, test, packaging, runtime. Historical v2/v3 release notes and migration records may mention Python, but must not be invoked or required. |
| 7 | Release asset publication | Configured; tag-run verification pending | Tag-triggered cross-platform builds followed by a single GitHub Release publication job. |

v4.0.0 must not be tagged as a stable release while blocker #2 remains open
or while current CI reports unresolved security or build failures.
