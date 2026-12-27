# Release Readiness — SecAppliance v4.0.0 (Rust Edition)

**Verdict: NOT release-ready.** Live Windows validation remains outstanding.
Do not publish v4.0.0 until the Windows validation matrix is executed or the
supported-platform claims are formally narrowed and documented.

## Acceptance criteria

| Requirement | Criteria | Current evidence / status |
|---|---|---|
| Rust formatting | `cargo fmt --all -- --check` passes | Previously reported clean; must be confirmed by GitHub Actions for this commit |
| Clippy | Workspace has no denied warnings | Previously reported clean; must be confirmed by GitHub Actions for this commit |
| Workspace tests | All non-ignored tests pass on Ubuntu, Windows, macOS | 39 passed, 0 failed, 4 ignored on Ubuntu and macOS at `8ebe108`; Windows exposed a test assertion mismatch, corrected in the follow-up commit; rerun required |
| Dependency audit | No unresolved unacceptable advisories | CI found 0 vulnerabilities; one accepted warning remains: `chrono 0.4.46` is marked unmaintained (RUSTSEC-2026-0543; no fixed upgrade available) |
| Windows Server 2019/2022 | Real target validation | **OPEN — release blocker** |
| Windows 10/11 | Real target validation | **OPEN — release blocker** |
| SSH transport | Strict host-key checking, secure credential handling, timeouts, output caps | Unix password and key-passphrase askpass hardened in this pass; non-Unix askpass authentication now fails closed and requires SSH agent for encrypted keys; live transport tests still required |
| Feature coverage | Every supported feature maps to Rust implementation and Rust-native regression tests | `docs/FEATURE_PARITY.md`; no Python execution or test comparison is part of v4 |
| Database | Schema-v8 migration, backup, integrity | Existing storage tests; confirm in CI |
| Reporting | HTML/JSON/SARIF output and escaping | Existing report tests and CLI loopback smoke; confirm in CI |
| Release pipeline | Tag builds all OS binaries and publishes assets | Workflow configured; must verify with a release-candidate tag after CI gates pass |

## Outstanding release blockers

1. Execute the live Windows matrix in `docs/WINDOWS_VALIDATION.md` on
   Windows Server 2019, Server 2022, Windows 10, and Windows 11, or explicitly
   narrow the support matrix.
2. Confirm the latest GitHub Actions run is green on all three operating
   systems, including formatting, Clippy, tests, dependency audit, and Docker.
3. Validate the tag-based release workflow using a release-candidate tag;
   confirm that Linux, Windows, and macOS archives are attached to a GitHub
   Release and that no release is published from an unvalidated commit.

Do not mark any untested platform or capability as verified. v4 build, test,
CI, packaging, installation, runtime, and release remain Rust-only.
