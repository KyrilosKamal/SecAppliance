<div align="center">

# SecAppliance

**Network Security Scanner for Authorized Vulnerability Assessment — v4.0.1 Rust Edition**

[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Rust CI](https://github.com/KyrilosKamal/SecAppliance/actions/workflows/rust-ci.yml/badge.svg)](https://github.com/KyrilosKamal/SecAppliance/actions/workflows/rust-ci.yml)

SecAppliance v4.0.1 is a **native Rust application**: host discovery, TCP
scanning, banner/service fingerprinting, web and TLS assessment, offline
vulnerability signatures with optional online enrichment, credentialed
Linux SSH and Windows OpenSSH + PowerShell assessment, SQLite scan history,
and HTML/JSON/SARIF executive reports. A default scan makes **zero external
calls**.

> **Authorized use only.** Scan only systems you own or have explicit
> written permission to test.

</div>

---

## Table of Contents

1. [Requirements](#requirements)
2. [Step 1 — Install the Rust toolchain](#step-1--install-the-rust-toolchain)
3. [Step 2 — Build and install](#step-2--build-and-install)
4. [Step 3 — Verify the installation](#step-3--verify-the-installation)
5. [Step 4 — Run your first scan](#step-4--run-your-first-scan)
6. [Step 5 — Optional: SSH / Windows assessment setup](#step-5--optional-ssh--windows-assessment-setup)
7. [Step 6 — Run the full test suite](#step-6--run-the-full-test-suite)
8. [Usage reference](#usage-reference)
9. [Configuration](#configuration)
10. [Output files & data storage](#output-files--data-storage)
11. [Architecture](#architecture)
12. [Troubleshooting](#troubleshooting)
13. [Status & documentation](#status--documentation)

## Requirements

| Requirement | Details |
|---|---|
| Rust | 1.89+ (to build) — release binaries need no toolchain |
| Linux prebuilt archive | glibc 2.35+ (built on Ubuntu 22.04) |
| OpenSSH client | Only for credentialed SSH/Windows assessment; detected and version-checked (≥ 7.4) at startup. See [docs/SSH_DEPENDENCY.md](docs/SSH_DEPENDENCY.md) |
| OpenSSL CLI | Optional; used for legacy TLS protocol/cipher probes (recorded *not testable* when absent) |
| Windows targets | OpenSSH Server (in-box capability on Server 2019+ / Windows 10+) |

The application is a single native executable. It does not require, invoke,
or embed any other runtime.

## Step 1 — Install the Rust toolchain

```bash
# Linux / macOS:
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
# Windows: download and run rustup-init.exe from https://rustup.rs
# Then add the lint/format components used by CI:
rustup component add rustfmt clippy
cargo install cargo-audit        # optional locally; CI installs it too
rustc --version                  # expect >= 1.89
cargo --version
```

## Step 2 — Build and install

Pick **one** method:

```bash
# A) Install from GitHub (binary lands in ~/.cargo/bin):
cargo install --git https://github.com/KyrilosKamal/SecAppliance.git --locked secappliance-cli

# B) Build in this checkout and install to ~/.local/bin:
git clone https://github.com/KyrilosKamal/SecAppliance.git && cd SecAppliance
./scripts/install.sh
#    (equivalent manual steps:)
#    cargo build --release --workspace --locked
#    cp target/release/secappliance ~/.local/bin/

# C) Docker (multi-stage Rust build; runtime image includes the binary + signatures):
docker build -t secappliance .
docker run --rm secappliance scan --help
```

> The signature databases (`signatures.json`, `cve_signatures.json`) are
> embedded in the binary, so every install method works out of the box.
> On-disk files take precedence when present: release archives include
> `config/` beside the binary, and `SECAPPLIANCE_CONFIG_DIR` can point to a
> directory with custom signature files to override the embedded copies.

## Step 3 — Verify the installation

```bash
secappliance --version     # expect: secappliance 4.0.1
secappliance scan --help   # option list incl. --windows-* options
```

## Step 4 — Run your first scan

```bash
# Basic network + web/TLS scan (offline by default, zero external calls):
secappliance scan --target 192.168.1.0/24 --format all

# Single host, explicit ports, operator + authorization attestation:
secappliance scan --target 10.0.0.5 --ports 1-1024 --web-ports 80,443 \
  --operator alice --i-have-authorization

# Exclude ranges / cap hosts / limit rate (be polite on production nets):
secappliance scan --target 10.0.0.0/24 --exclude 10.0.0.9 --max-hosts 50 --rate 100

# CI gate: exit 2 if any finding is High or above:
secappliance scan --target 10.0.0.5 --fail-on high

# Opt in to online CVE enrichment (CIRCL + CISA KEV + FIRST EPSS):
secappliance scan --target 10.0.0.5 --online
```

Then open `reports/secappliance-<id>.html` (or `.json` / `.sarif`).

**Exit codes:** `0` success · `1` error · `2` usage error or `--fail-on` gate
met · `130` cancelled (Ctrl-C).

## Step 5 — Optional: SSH / Windows assessment setup

Only needed for credentialed collection. Host keys are **never**
auto-trusted — a key must already be in `known_hosts` or the connection
fails closed.

```bash
# 1) On the operator machine: generate a key (once) and verify the
#    target's SSH fingerprint through a trusted channel, then pin it:
ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519
ssh-keyscan -p 22 10.0.0.5 >> ~/.ssh/known_hosts

# 2) Linux target: copy the public key over (normal ssh works first):
ssh-copy-id -i ~/.ssh/id_ed25519.pub admin@10.0.0.5

# 3) Run credentialed collection (one host, or --creds-all-hosts for ranges;
#    credentials are only sent if the SSH port was scanned and found open):
secappliance scan --target 10.0.0.5 -p 22 -u admin \
  --ssh-key ~/.ssh/id_ed25519 --creds-all-hosts
```

**Windows target setup** (on the Windows host, elevated PowerShell):

```powershell
PowerShell -ExecutionPolicy Bypass -File scripts\windows\setup-openssh-server.ps1
# installs/enables OpenSSH Server, starts sshd, opens the firewall,
# and prints where authorized_keys go (Administrators use
# %ProgramData%\ssh\administrators_authorized_keys)
```

```bash
# Windows assessment from the operator:
secappliance scan --target 10.0.0.5 -p 22 --windows-assessment \
  --i-have-authorization --windows-username administrator \
  --ssh-key ~/.ssh/id_ed25519 \
  --windows-collect inventory,network,security,events --format all
# Windows operator hosts must use SSH keys (password askpass is Unix-only).
```

Full details: [docs/SSH_DEPENDENCY.md](docs/SSH_DEPENDENCY.md) ·
[docs/WINDOWS_VALIDATION.md](docs/WINDOWS_VALIDATION.md). Note: live
Windows validation (Server 2019/2022, Windows 10/11) is still pending —
see [docs/RELEASE_READINESS.md](docs/RELEASE_READINESS.md).

## Step 6 — Run the full test suite

```bash
cargo fmt --all -- --check                                       # formatting
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo check --workspace --all-targets --all-features --locked
cargo test --workspace --all-features --locked                            # unit + integration + smoke
cargo audit                                                      # dependency vulnerabilities

# Quick functional smoke of the release binary:
cargo build --release --workspace --locked
./target/release/secappliance scan --target 127.0.0.1 \
  --ports 22,80,443 --format all -o reports
```

Expected: fmt/clippy/check clean; tests pass (the 4 live-Windows tests are
`#[ignore]`d until run against a real Windows host); `cargo audit` exit 0
with no warnings (`chrono`, unmaintained per RUSTSEC-2026-0543, was removed
in favour of std time). CI runs exactly these steps
on Linux, Windows, and macOS — see `.github/workflows/rust-ci.yml`.

## Usage reference

Passwords are never accepted as command-line arguments. On Unix operator
hosts, use the no-echo prompt for login passwords; `SECAPPLIANCE_PASSWORD`
is supported but visible in the operator process environment. Windows
operator hosts must use SSH keys; unlock encrypted keys with `ssh-agent`.

| Option | Meaning |
|---|---|
| `--target/-t` | IP, CIDR, or hostname (required) |
| `--ports/-p`, `--web-ports/-w` | TCP ports / web ports to scan |
| `--output-dir/-o` | Report directory (default `reports/`) |
| `--format` | `html` \| `json` \| `sarif` \| `all` (default `html`) |
| `--username/-u`, `--ssh-key`, `--ssh-executable` | SSH credentials/client |
| `--auth-type/-a` | `ssh` only (WinRM removed in v4.0.0) |
| `--windows-assessment`, `--ssh-port`, `--windows-username`, `--windows-auth`, `--windows-collect`, `--windows-event-hours`, `--windows-event-max`, `--windows-allow-scripts` | Windows OpenSSH + PowerShell assessment |
| `--online` / `--offline` | Online CVE enrichment on/off (offline default) |
| `--exclude`, `--max-hosts`, `--creds-all-hosts` | Scope & credential safety |
| `--i-have-authorization`, `--operator` | Attestation recorded in reports |
| `--rate`, `--concurrency` | Connection rate limit / parallel connections |
| `--discovery-timeout`, `--discovery-ports`, `--no-discovery`, `--dns-timeout` | Discovery/resolution tuning |
| `--accept-invalid-certs`, `--force` | Insecure-TLS override / large-target override |
| `--fail-on` | Exit 2 when a finding meets the severity threshold |
| `--config` | TOML config file (see below) |
| `--verbose/-v` | Debug logging |

## Configuration

Environment variables: `SECAPPLIANCE_DATA_DIR` (scan database location),
`SECAPPLIANCE_PASSWORD` (SSH password or key passphrase; avoid because it is visible in the operator process environment),
`SECAPPLIANCE_SSH_EXECUTABLE` (explicit `ssh` path),
`SECAPPLIANCE_CONFIG_DIR` (signature files location).

Optional TOML config (`--config file.toml`, CLI flags win); see
[examples/config.toml](examples/config.toml):

```toml
rate = 100.0
concurrency = 100
format = "all"
online = false
ssh_port = 22
windows_assessment = false
```

## Output files & data storage

- Reports: `reports/secappliance-<scan_id>.html/.json/.sarif`
  (0600 permissions); Windows/Linux assessment JSON alongside them.
- Scan history: SQLite database in the per-user data directory
  (`~/.local/share/SecAppliance/secappliance.db` on Linux;
  override with `SECAPPLIANCE_DATA_DIR`). Schema-v8 compatible with the
  previous generation; a `.bak-v<N>` backup is taken before migration.
- A scan with any failed check is reported as `partial`, never silently
  `completed`, and failures are listed under Scan Limitations.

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

## Troubleshooting

| Symptom | Fix |
|---|---|
| `cargo: command not found` | Install Rust (Step 1) and reopen the terminal. |
| `SSH client … not found` at startup | Install `openssh-client`, or pass `--ssh-executable /path/to/ssh`. |
| `Host key verification failed` | Pin the key first: verify fingerprint out-of-band, then `ssh-keyscan >> ~/.ssh/known_hosts`. Never bypass. |
| `target is outside internal ranges` | Add `--i-have-authorization` if you are authorized to scan it. |
| Signature warnings / no findings from banners | Embedded signatures are used by default; if you set `SECAPPLIANCE_CONFIG_DIR`, check it points to valid signature JSON files. |
| TLS checks show `not_testable` | Install the `openssl` CLI for legacy protocol/cipher probes (optional). |
| `partial` scan status | Some checks failed — see Scan Limitations in the report; the scan is honestly marked incomplete. |
| Windows assessment `permission_restricted` | Use an authorized/admin test account; restricted modules are reported, not hidden. |

## Status & documentation

- [Feature parity](docs/FEATURE_PARITY.md) — predecessor → Rust mapping
  (the previous Python implementation is archived on the `main` branch; see
  [docs/PYTHON_REMOVAL.md](docs/PYTHON_REMOVAL.md))
- [Release readiness](docs/RELEASE_READINESS.md) — **not yet release-ready**
  (live Windows validation pending)
- [Windows validation](docs/WINDOWS_VALIDATION.md) ·
  [SSH dependency](docs/SSH_DEPENDENCY.md) ·
  [CI validation](docs/CI_VALIDATION.md) ·
  [Python removal](docs/PYTHON_REMOVAL.md) ·
  [Architecture](docs/ARCHITECTURE.md) ·
  [Security requirements](docs/SECURITY_REQUIREMENTS.md) ·
  [Migration notes](docs/MIGRATION_NOTES.md)

## License

MIT — see [LICENSE](LICENSE).
