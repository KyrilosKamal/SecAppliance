# Python Removal — v4.0.0 is Rust-only

SecAppliance v4.0.0 (Rust Edition) contains **no Python code, dependencies,
build steps, or test infrastructure**. Build, test, CI, install, runtime,
and release use Cargo/rustc/rustfmt/Clippy/cargo-audit only.

## Removed from the `rust-rewrite` branch

- Python sources: `main.py`, `core/`, `utils/`, `reporting/`, `tests/`,
  `config/__init__.py`, `docs/smoke_test.py`
- Python packaging/deps: `pyproject.toml`, `requirements.txt`,
  `requirements-dev.txt`, `pytest.ini`, `MANIFEST.in`, `SecAppliance.spec`
  (PyInstaller), the Python CI workflow (`.github/workflows/ci.yml`),
  `pip/networkx`-era entry points
- Python-based Dockerfile (replaced with a multi-stage Rust build;
  runtime image is Debian slim + the native binary + OpenSSH client +
  OpenSSL CLI, both documented external dependencies)

## Archival location (historical only, not part of the release)

The Python v3.4.2 implementation remains available for reference on the
**`main` branch** of this repository (and in git history). It is not
imported, executed, built, tested, or required by the Rust application in
any way, and release success does not depend on it.

## Remaining historical mentions

A small number of documentation files mention the predecessor for context
(parity/migration history): `docs/FEATURE_PARITY.md`,
`docs/MIGRATION_NOTES.md`, `docs/release-notes-*.md`, `CHANGELOG.md`, and
comments in Rust sources noting where behaviour was carried over. These
are records, not dependencies: greppable as prose only, never executed.

`config/signatures.json` and `config/cve_signatures.json` are **data
files** consumed by the Rust binary (offline vulnerability signatures);
they are not Python code.

## Verification (release-hardening pass)

- `grep -rni python .github/workflows/ Dockerfile scripts/ Cargo.toml crates/*/Cargo.toml`
  → no matches in build/CI/deploy paths (the word appears only in
  documentation prose listed above).
- `grep -rn "python" crates/ --include=*.rs` → comments only; no
  `Command::new("python…")` or subprocess invocation anywhere in `crates/`.
- Workspace builds/tests with no Python installed or invoked:
  `cargo build/test/clippy/fmt/audit` (see docs/RELEASE_READINESS.md).
- Runtime externals (explicit, documented): system OpenSSH client (SSH
  assessment), OpenSSL CLI (optional legacy TLS probes). Nothing else.
