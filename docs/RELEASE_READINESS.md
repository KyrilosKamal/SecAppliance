# Release Readiness — SecAppliance v4.0.0 (Rust Edition)

**Verdict: NOT release-ready.** One blocker remains open (live Windows
validation). Everything verifiable in this environment passes; do not tag
v4.0.0 until the Windows matrix in `docs/WINDOWS_VALIDATION.md` is executed.

## Acceptance criteria

| Requirement | Criteria | Status | Evidence |
|---|---|---|---|
| Rust formatting | CI passes | ✅ locally green, CI defined | `cargo fmt --all -- --check` clean (rustup stable 1.101 / rustfmt 1.12); `.github/workflows/rust-ci.yml` fmt job |
| Clippy | No unresolved warnings | ✅ locally green, CI defined | `cargo clippy --workspace --all-targets --all-features -- -D warnings` clean |
| Workspace tests | All pass | ✅ | `cargo test --workspace --all-features`: **36 passed, 0 failed, 4 ignored** (ignored = live-Windows tests requiring a real target) |
| Dependency audit | No unresolved critical/high | ✅ | `cargo audit` (0.23.0, advisory DB 2026): **0 vulnerabilities**, exit 0. Initial run found RUSTSEC-2026-0459 (medium, libsqlite3-sys 0.30.1) → fixed by rusqlite 0.32→0.44. One allowed warning: chrono unmaintained (RUSTSEC-2026-0543, no fixed upgrade; chrono used only for timestamps — risk accepted, revisit if a maintained replacement is adopted) |
| Windows Server testing | Actual environments tested | ❌ **BLOCKER** | No Server 2019/2022 target available; suite + setup script + matrix ready in docs/WINDOWS_VALIDATION.md |
| Windows desktop testing | Supported versions tested | ❌ **BLOCKER** | Same — Win10/11 matrix pending |
| SSH dependency | Detection + docs verified | ✅ | Startup `ssh -V` detection (≥7.4), `--ssh-executable`/`SECAPPLIANCE_SSH_EXECUTABLE`, platform PATH+PATHEXT, injection validation, 0600 askpass file; unit tests + manual CLI checks; docs/SSH_DEPENDENCY.md |
| Feature parity | All features accounted for | ✅ accounted | docs/FEATURE_PARITY.md (Windows row explicitly Pending live validation) |
| Security regression | Required tests pass | ✅ (unit/fixture scope) | Scope/redirect/host-key/credential/offline tests in workspace suite; loopback smoke via binary |
| Database | Migration + backup verified | ✅ | Storage tests: fresh create, schema-v8 roundtrip, pre-migration `.bak-v<N>` backup with data preserved, integrity check |
| Reporting | HTML/JSON/SARIF verified | ✅ | Report unit tests (escaping, SARIF shape) + binary loopback smoke producing all three formats |
| Documentation | Guides updated | ✅ | SSH_DEPENDENCY, WINDOWS_VALIDATION, CI_VALIDATION, RELEASE_BLOCKERS, RELEASE_READINESS + updated parity/migration/security docs |

## Outstanding (must close before tagging)

1. Execute `docs/WINDOWS_VALIDATION.md` matrix on Server 2019, Server 2022,
   Windows 10, Windows 11 (or formally narrow claimed platform support).
2. Confirm `rust-ci.yml` green on GitHub Actions (incl. Windows/macOS jobs).
3. Optional: full Python-vs-Rust fixture diffing on identical lab targets.
