# CI Validation — Rust-only v4.0.0

Workflow: `.github/workflows/rust-ci.yml`.

| Job | Trigger | Command / output |
|---|---|---|
| Format | Branch pushes, pull requests, and version tags | `cargo fmt --all -- --check` |
| Clippy | Branch pushes, pull requests, and version tags | `cargo clippy --workspace --all-targets --all-features -- -D warnings` |
| Workspace check/tests | Ubuntu, Windows, macOS | `cargo check --workspace --all-targets --all-features`; `cargo test --workspace --all-features` |
| Dependency audit | Branch pushes, pull requests, and version tags | `cargo audit` |
| Docker | Branch pushes, pull requests, and version tags | Build image and run `secappliance --version` |
| Release build | `v*` tags | Build and package native binaries for Linux, Windows, macOS |
| GitHub Release publish | After all release builds succeed | Upload all three platform archives (binary + signature JSON files + SHA-256 checksums) to the matching GitHub Release |

The release workflow is tag-triggered independently of branch path filters. A
version tag such as `v4.0.0` therefore starts the CI gates and release jobs.
The publish job alone receives `contents: write`; all other jobs retain
read-only repository permissions.

## Local verification

Run these commands from the repository root with a stable Rust toolchain and
the `rustfmt` and `clippy` components installed:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo check --workspace --all-targets --all-features
cargo test --workspace --all-features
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
