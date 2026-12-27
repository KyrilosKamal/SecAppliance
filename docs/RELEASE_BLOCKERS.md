# Release Blockers — v4.0.0

| # | Limitation | Status | Evidence / resolution |
|---|---|---|---|
| 1 | rustfmt/clippy unavailable locally; no Rust CI | **Resolved** | Isolated rustup stable installed for the dev pass; `cargo fmt --check` + clippy `-D warnings` clean locally; `.github/workflows/rust-ci.yml` added (fmt/clippy/check/test on Linux+Windows+macOS/audit, cache, artifact test results). Re-run on CI infrastructure before tagging. |
| 2 | Windows live validation (Server 2019/2022, Win10/11) not performed | **OPEN — release blocker** | Infrastructure delivered: `tests/live_windows.rs` (4 env-gated live tests), `scripts/windows/setup-openssh-server.ps1`, matrix in `docs/WINDOWS_VALIDATION.md`. No Windows target was available; every matrix cell remains ☐ pending. Windows support must not be claimed until executed and recorded. |
| 3 | System OpenSSH client dependency implicit/unvalidated | **Resolved** | Startup detection (`detect_ssh_client`): explicit `--ssh-executable` / `SECAPPLIANCE_SSH_EXECUTABLE` / platform PATH+PATHEXT search, `ssh -V` execution + version parse, ≥7.4 floor, actionable errors; host/username argv-injection validation; password moved out of the child environment (0600 askpass file on Unix). See `docs/SSH_DEPENDENCY.md`. |
| 4 | Dependency audit status unknown | **Resolved** | `cargo audit` exit 0 after rusqlite 0.32→0.44 fixed RUSTSEC-2026-0459 (medium). 0 vulnerabilities; 1 allowed warning (chrono unmaintained, no fixed upgrade — risk accepted in RELEASE_READINESS.md). |
| 5 | Python suite parity re-verification | **Partially verified** | Rust loopback smoke + unit suite green; full Python-vs-Rust fixture diff (identical environments) not executed — tracked in FEATURE_PARITY.md. |

| 6 | Python footprint in the Rust release (runtime/deps/build/CI) | **Resolved** | Python implementation removed from `rust-rewrite` (archived on `main` + git history only; see docs/PYTHON_REMOVAL.md). No `.py` files, no Python CI/Dockerfile/packaging; Rust-only CI incl. release-binary and Docker jobs; grep verification recorded in PYTHON_REMOVAL.md. |

v4.0.0 must not be tagged while blocker #2 (and any unresolved #4 finding
above low/info) remains open.
