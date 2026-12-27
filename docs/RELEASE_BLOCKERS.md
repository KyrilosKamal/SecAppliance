# Release Blockers — v4.0.1

| # | Limitation | Status | Evidence / required action |
|---|---|---|---|
| 1 | Rust formatting and lint gates | Passing locally and in CI on the v4.0.1 line | `.github/workflows/rust-ci.yml` runs rustfmt and Clippy with warnings denied. |
| 2 | Windows live validation (Server 2019/2022, Win10/11) | **OPEN — release blocker** | `crates/secappliance-windows/tests/live_windows.rs` and `docs/WINDOWS_VALIDATION.md`; run against real targets and record the results. |
| 3 | System OpenSSH client dependency | Implemented; live transport validation pending | Startup version detection, strict known_hosts, validated argv, bounded execution. Unix password and key-passphrase askpass use a private 0700 directory and 0600 secret file; non-Unix operator hosts require key authentication, with encrypted keys unlocked by ssh-agent. |
| 4 | Dependency audit | Passing locally and in CI on the v4.0.1 line | `cargo audit` exit 0 (224 deps, 0 vulnerabilities, 0 warnings); `chrono` (RUSTSEC-2026-0543) removed, std time only. |
| 5 | Feature coverage | Rust-native parity tests and documented limitations | `docs/FEATURE_PARITY.md`; verify every supported feature with Rust tests/fixtures. Do not execute or depend on the archived Python implementation. |
| 6 | Python footprint in v4 | **Resolved by design; verify active paths** | Rust-only source, build, CI, test, packaging, runtime. Historical v2/v3 release notes and migration records may mention Python, but must not be invoked or required. |
| 7 | Release asset publication | Verified on v4.0.0/v4.0.1 tag runs (archives + SHA256SUMS published) | Tag-triggered cross-platform builds followed by a single GitHub Release publication job. |

While blocker #2 remains open, Windows assessment must not be claimed
as validated; releases carry that limitation explicitly.
