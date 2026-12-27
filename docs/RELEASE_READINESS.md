# Release Readiness — SecAppliance v4.0.1 (Rust Edition)

**Verdict: CONDITIONALLY READY — v4.0.1 published with restricted claims.**
Live Windows validation remains outstanding (PENDING), so Windows assessment
support is explicitly not claimed as validated; the release notes and this
document state that limitation. Other pending items remain: SSH live
transport tests, database validation confirmation, and reporting
validation confirmation (see table) — not all gates are verified.

## Acceptance criteria

| Requirement | Criteria | Current evidence / status |
|---|---|---|
| Rust formatting | `cargo fmt --all -- --check` passes | Confirmed locally and in CI on the v4.0.1 line (PR #63 merge `73259f3`, tag run 52128056319) |
| Clippy | Workspace has no denied warnings | Confirmed locally and in CI on the v4.0.1 line |
| Workspace tests | All non-ignored tests pass on Ubuntu, Windows, macOS | 40 passed, 0 failed, 4 ignored (live-Windows tests) locally; CI workspace tests passed on ubuntu-latest and windows-latest (required) and macos-latest (non-required since 2026-12-27, GitHub macOS runner capacity) |
| Dependency audit | No unresolved unacceptable advisories | `cargo audit` exit 0, 224 dependencies, 0 vulnerabilities, 0 warnings. `chrono` (RUSTSEC-2026-0543 unmaintained) was removed; std time only |
| Windows Server 2019/2022 | Real target validation | **OPEN — release blocker** |
| Windows 10/11 | Real target validation | **OPEN — release blocker** |
| SSH transport | Strict host-key checking, secure credential handling, timeouts, output caps | Unix password and key-passphrase askpass hardened in this pass; non-Unix askpass authentication now fails closed and requires SSH agent for encrypted keys; live transport tests still required |
| Feature coverage | Every supported feature maps to Rust implementation and Rust-native regression tests | `docs/FEATURE_PARITY.md`; no Python execution or test comparison is part of v4 |
| Database | Schema-v8 migration, backup, integrity | Existing storage tests; confirm in CI |
| Reporting | HTML/JSON/SARIF output and escaping | Existing report tests and CLI loopback smoke; confirm in CI |
| Release pipeline | Tag builds all OS binaries and publishes assets | Verified: v4.0.0 and v4.0.1 tag runs built Linux/Windows/macOS archives and published them with SHA256SUMS (v4.0.1 run 52128056319) |

## Outstanding release blockers

1. Execute the live Windows matrix in `docs/WINDOWS_VALIDATION.md` on
   Windows Server 2019, Server 2022, Windows 10, and Windows 11, or explicitly
   narrow the support matrix.
2. ~~Confirm the latest GitHub Actions run is green~~ Done for `eaa322e`
   (run 52093226156: formatting, Clippy, tests on all three operating
   systems, dependency audit, and Docker all passed; release-build and
   publish were skipped because that run was not a version tag). Re-confirm
   on the exact commit that is eventually tagged.
3. ~~Validate the tag-based release workflow~~ Done: v4.0.0/v4.0.1 tag runs
   attached Linux, Windows, and macOS archives plus SHA256SUMS to their
   GitHub Releases.

Do not mark any untested platform or capability as verified. v4 build, test,
CI, packaging, installation, runtime, and release remain Rust-only.

## v4.0.1 release integrity notes (2026-12-27 audit)

- v4.0.1 was built from commit `73259f3`; `main` contains subsequent
  documentation/workflow changes only. Existing release assets and the
  `v4.0.1` tag must remain untouched; assets were not rebuilt from `main`.
- The published v4.0.1 `SHA256SUMS` entries carry a `dist/` path prefix, so
  `sha256sum -c SHA256SUMS` fails in a plain download directory (hashes
  themselves verified correct by independent download). The workflow now
  generates bare filenames; this applies to future releases only.
- Windows: GitHub Actions runner tests and Windows binary compilation are
  verified; actual remote assessment against live Windows Server
  2019/2022 and Windows 10/11 targets remains **PENDING / NOT TESTED**.
- Linux: documented floor remains **glibc 2.35+**. Symbol inspection shows
  a highest required symbol of GLIBC_2.34, but runtime testing was only on
  a glibc 2.39 host, so 2.34 compatibility is not claimed.
