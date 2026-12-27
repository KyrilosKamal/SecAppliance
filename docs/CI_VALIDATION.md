# CI Validation

Workflow: `.github/workflows/rust-ci.yml` (separate from the Python CI in
`ci.yml`, which still runs the preserved Python suite).

| Job | Command | Gate |
|---|---|---|
| Format | `cargo fmt --all -- --check` | fails the workflow |
| Clippy | `cargo clippy --workspace --all-targets --all-features -- -D warnings` | fails |
| Check | `cargo check --workspace --all-targets --all-features` | fails |
| Test | `cargo test --workspace --all-features` on Ubuntu/Windows/macOS; log uploaded as artifact `test-results-<os>` | fails |
| Audit | `cargo audit` (cargo-audit via taiki-e/install-action) | fails on vulnerabilities |

Toolchain: `dtolnay/rust-toolchain@stable` (+ rustfmt/clippy components
where required), dependencies cached with `Swatinem/rust-cache`.

## Local verification (2026 release-hardening pass)

Run in the development environment with an isolated rustup toolchain
(stable 1.101, rustfmt 1.12, clippy 0.1.101 — the base image's bundled
cargo lacked the fmt/clippy components):

- `cargo fmt --all` applied; `--check` clean afterwards.
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`
  clean (fixed: dead HSTS helper code, manual-map, `&PathBuf`→`&Path`,
  unused imports/deps, `rust-version` workspace inheritance). The single
  remaining `#[allow(deprecated)]` covers rustls `ring::default_provider`
  with a technical justification at the site.
- `cargo test --workspace --all-features` green (see RELEASE_READINESS.md
  for counts).
- `cargo audit`: see RELEASE_READINESS.md for the recorded result.

Release job (tag-triggered `v*`): builds `--release` binaries per OS and
uploads them as artifacts. Docker job builds the Rust-native image and
smoke-runs `secappliance --version` in the container. No step installs or
invokes Python (verified by grep; see docs/PYTHON_REMOVAL.md).

Note: formatting was produced by rustfmt 1.12 (stable). Other rustfmt
versions may reflow differently; CI pins the stable toolchain channel so
results are reproducible.
