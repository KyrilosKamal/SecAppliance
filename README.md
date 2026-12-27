<div align="center">

# SecAppliance

**Asynchronous Network Security Scanner for Authorized Vulnerability Assessment**

[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Rust CI](https://github.com/KyrilosKamal/SecAppliance/actions/workflows/rust-ci.yml/badge.svg)](https://github.com/KyrilosKamal/SecAppliance/actions/workflows/rust-ci.yml)

SecAppliance v4.0.0 is a **native Rust application**: host discovery, TCP
scanning, banner/service fingerprinting, web and TLS assessment, offline
vulnerability signatures with optional online enrichment, credentialed
Linux SSH and Windows OpenSSH + PowerShell assessment, SQLite scan history,
and HTML/JSON/SARIF executive reports. A default scan makes **zero external
calls**.

> **Authorized use only.** Scan only systems you own or have explicit
> written permission to test.

</div>

---

## Requirements

| Requirement | Details |
|---|---|
| Rust | 1.89+ (to build) — release binaries need no toolchain |
| OpenSSH client | Only for credentialed SSH/Windows assessment; detected and version-checked (≥ 7.4) at startup. See [docs/SSH_DEPENDENCY.md](docs/SSH_DEPENDENCY.md) |
| OpenSSL CLI | Optional; used for legacy TLS protocol/cipher probes (recorded *not testable* when absent) |
| Windows targets | OpenSSH Server (in-box capability on Server 2019+ / Windows 10+) |

The application is a single native executable. It does not require, invoke,
or embed any other runtime.

## Installation

```bash
# From source (Cargo puts the binary in ~/.cargo/bin):
cargo install --git https://github.com/KyrilosKamal/SecAppliance.git --branch rust-rewrite --path crates/secappliance-cli

# Or build in this checkout and install:
./scripts/install.sh            # -> ~/.local/bin/secappliance
# or: cargo build --release --workspace && cp target/release/secappliance ~/.local/bin/

# Or Docker:
docker build -t secappliance .
```

Verify: `secappliance --version` → `secappliance 4.0.0`.

## Usage

```bash
secappliance scan --target 192.168.1.0/24 --format all
secappliance scan --target 10.0.0.5 --ports 1-1024 --web-ports 80,443 \
  --operator alice --i-have-authorization --fail-on high
# Online CVE enrichment (opt-in; offline is the default):
secappliance scan --target 10.0.0.5 --online
# Linux SSH assessment (key in known_hosts first; never auto-trusted):
secappliance scan --target 10.0.0.5 -p 22 -u admin --ssh-key ~/.ssh/id_ed25519 --creds-all-hosts
# Windows assessment over OpenSSH + PowerShell:
secappliance scan --target 10.0.0.5 -p 22 --windows-assessment --i-have-authorization \
  --windows-username administrator --ssh-key ~/.ssh/id_ed25519 \
  --windows-collect inventory,network,security,events --format all
```

Passwords are never accepted as command-line arguments: use key
authentication, the `SECAPPLIANCE_PASSWORD` environment variable, or the
no-echo prompt. Exit codes: `0` success, `1` error, `2` usage/`--fail-on`
gate, `130` cancelled.

### Key options

`--target/-t`, `--ports/-p`, `--web-ports/-w`, `--output-dir/-o`,
`--username/-u`, `--auth-type/-a ssh`, `--ssh-key`, `--ssh-executable`,
`--online/--offline`, `--exclude`, `--max-hosts`, `--creds-all-hosts`,
`--i-have-authorization`, `--rate`, `--concurrency`, `--operator`,
`--format html|json|sarif|all`, `--fail-on`, `--config`,
`--windows-assessment`, `--ssh-port`, `--windows-username`,
`--windows-auth key|password`, `--windows-collect`, `--windows-event-hours`,
`--windows-event-max`. Full list: `secappliance scan --help`.

## Architecture

Cargo workspace (Tokio, Clap, Serde, Reqwest/rustls, rusqlite):

| Crate | Responsibility |
|---|---|
| `secappliance-core` | models, scope/authorization, coverage |
| `secappliance-network` | DNS, discovery, TCP scan, banners |
| `secappliance-scanner` | orchestration bounds: rate limiter, semaphores |
| `secappliance-web` | HTTP assessment, scoped redirects, header values |
| `secappliance-tls` | certificates, protocol/cipher probes |
| `secappliance-vuln` | offline signatures + banner CVE DB; opt-in CIRCL/KEV/EPSS |
| `secappliance-auth` | OpenSSH transport (strict host keys), Linux assessment |
| `secappliance-windows` | Windows OpenSSH + PowerShell assessment |
| `secappliance-storage` | SQLite (schema-v8 compatible), backup-before-migration |
| `secappliance-report` | HTML / JSON / SARIF |
| `secappliance-cli` | the `secappliance` binary |

## Development

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo audit
```

CI (`.github/workflows/rust-ci.yml`) runs all of the above on Linux,
Windows, and macOS, and builds release binaries on version tags. No other
tooling is required to build, test, or release.

## Status & documentation

- [Feature parity](docs/FEATURE_PARITY.md) — Python v3.4.2 → Rust mapping
  (the Python implementation is archived on the `main` branch; see
  [docs/PYTHON_REMOVAL.md](docs/PYTHON_REMOVAL.md))
- [Release readiness](docs/RELEASE_READINESS.md) — **not yet release-ready**
  (live Windows validation pending)
- [Windows validation](docs/WINDOWS_VALIDATION.md) ·
  [SSH dependency](docs/SSH_DEPENDENCY.md) ·
  [CI validation](docs/CI_VALIDATION.md) ·
  [Architecture](docs/ARCHITECTURE.md) ·
  [Security requirements](docs/SECURITY_REQUIREMENTS.md) ·
  [Migration notes](docs/MIGRATION_NOTES.md)

## License

MIT — see [LICENSE](LICENSE).
