# Release Readiness — SecAppliance v4.0.0 (Rust Edition)

**Verdict: NOT release-ready.** Live Windows validation remains outstanding.
Do not publish v4.0.0 until the Windows validation matrix is executed or the
supported-platform claims are formally narrowed and documented.

## Acceptance criteria

| Requirement | Criteria | Current evidence / status |
|---|---|---|
| Rust formatting | `cargo fmt --all -- --check` passes | Confirmed: GitHub Actions run 52093226156 at `eaa322e`, Format check passed |
| Clippy | Workspace has no denied warnings | Confirmed: run 52093226156 at `eaa322e`, Clippy (deny warnings) passed |
| Workspace tests | All non-ignored tests pass on Ubuntu, Windows, macOS | Confirmed: run 52093226156 at `eaa322e`, workspace tests passed on ubuntu-latest, windows-latest, and macos-latest; local Ubuntu run 39 passed at `eaa322e` (40 after the timestamp regression test), 0 failed, 4 ignored (live-Windows tests) |
| Dependency audit | No unresolved unacceptable advisories | CI at `eaa322e` found 0 vulnerabilities and one warning: `chrono 0.4.46` unmaintained (RUSTSEC-2026-0543, no fixed upgrade). `chrono` has since been removed (std time only); confirm `cargo audit` is warning-free on the next CI run |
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
2. ~~Confirm the latest GitHub Actions run is green~~ Done for `eaa322e`
   (run 52093226156: formatting, Clippy, tests on all three operating
   systems, dependency audit, and Docker all passed; release-build and
   publish were skipped because that run was not a version tag). Re-confirm
   on the exact commit that is eventually tagged.
3. Validate the tag-based release workflow using a release-candidate tag;
   confirm that Linux, Windows, and macOS archives are attached to a GitHub
   Release and that no release is published from an unvalidated commit.

Do not mark any untested platform or capability as verified. v4 build, test,
CI, packaging, installation, runtime, and release remain Rust-only.
