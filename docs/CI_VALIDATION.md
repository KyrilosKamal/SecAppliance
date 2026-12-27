# CI Validation — Rust-only v4.0.1

Workflow: `.github/workflows/rust-ci.yml`.

| Job | Trigger | Command / output |
|---|---|---|
| Format | Branch pushes, pull requests, and version tags | `cargo fmt --all -- --check` |
| Clippy | Branch pushes, pull requests, and version tags | `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` |
| Workspace check/tests | Ubuntu, Windows, macOS | `cargo check --workspace --all-targets --all-features --locked`; `cargo test --workspace --all-features --locked` |
| Dependency audit | Branch pushes, pull requests, and version tags | `cargo audit` |
| Docker | Branch pushes, pull requests, and version tags | Build image; run `--version` and `scan --help`; assert non-root user, writable `/app`, readable signature config, non-writable binary, and no Python interpreter in the image |
| Release build | `v*` tags, pull requests, manual dispatch | Build and package native binaries for Linux (Ubuntu 22.04, glibc 2.35 baseline), Windows, macOS. Pull-request/dispatch runs verify packaging only and publish nothing |
| GitHub Release publish | `v*` tags only, after all release builds succeed | Upload all three platform archives (binary + signature JSON files + SHA-256 checksums) to the matching GitHub Release |

The release workflow is tag-triggered independently of branch path filters. A
version tag such as `v4.0.1` therefore starts the CI gates and release jobs.
The publish job alone receives `contents: write`; all other jobs retain
read-only repository permissions. Manual `workflow_dispatch` runs are only
available once this workflow file is on the default branch.

## Local verification

Run these commands from the repository root with a stable Rust toolchain and
the `rustfmt` and `clippy` components installed:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo check --workspace --all-targets --all-features --locked
cargo test --workspace --all-features --locked
cargo audit
```

The test workflow retains per-platform logs as GitHub Actions artifacts.
The CI configuration installs and invokes only Rust tooling and the GitHub
Actions/Docker tooling required for the corresponding jobs. No Python runtime,
package manager, test runner, or Python-based comparison is part of v4 CI.

## Release limitations

A green CI run does not substitute for live Windows target validation. The
ignored live tests in `crates/secappliance-windows/tests/live_windows.rs`
require real Windows OpenSSH Server targets. Follow
[`WINDOWS_VALIDATION.md`](WINDOWS_VALIDATION.md) and record results before
claiming support for a Windows version.
