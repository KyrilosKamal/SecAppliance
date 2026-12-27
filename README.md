<div align="center">

# SecAppliance

**Asynchronous Network Security Scanner for Authorized Vulnerability Assessment**

🌐 **[Website](https://kyriloskamal.github.io/SecAppliance/)** ·
📦 **[Latest Release](https://github.com/KyrilosKamal/SecAppliance/releases/latest)** ·
📝 **[Changelog](CHANGELOG.md)** ·
🔒 **[Security Policy](SECURITY.md)**

[![Python Version](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![CI](https://github.com/KyrilosKamal/SecAppliance/actions/workflows/ci.yml/badge.svg)](https://github.com/KyrilosKamal/SecAppliance/actions/workflows/ci.yml)

SecAppliance is an asynchronous network security scanner designed for authorized vulnerability assessments.

It discovers live hosts, scans ports, grabs service banners, checks web services and TLS configurations, maps findings to known CVEs, optionally performs authenticated audits over SSH/WinRM, and generates executive HTML reports.

> **Authorized use only.** Scan only systems you own or have explicit written permission to test.

![SecAppliance demo — offline loopback scan and executive report](docs/demo.gif)

*Sample executive report from a loopback fixture scan (expired self-signed TLS service, plain HTTP service and SSH banner on 127.0.0.1, offline mode, operator `sample`). Full sample: [docs/sample-report.html](docs/sample-report.html).*

</div>

---

## SecAppliance v4.0.0 — Rust Edition (branch `rust-rewrite`)

A complete Rust rewrite now lives in `crates/` (Cargo workspace, 11 crates)
alongside the preserved Python v3.4.2 implementation. WinRM is removed;
Windows assessment is OpenSSH + PowerShell (`--windows-assessment`).

```bash
cargo build --release --workspace
./target/release/secappliance --version            # secappliance 4.0.0
./target/release/secappliance scan -t 192.168.1.0/24 --format all -o reports
# Windows host (OpenSSH Server required; host key must already be in known_hosts):
./target/release/secappliance scan -t 10.0.0.5 -p 22 --windows-assessment \
  --i-have-authorization --windows-username administrator --ssh-key ~/.ssh/id_ed25519 \
  --windows-collect inventory,network,security,events --format all
```

Status is tracked honestly in `docs/FEATURE_PARITY.md` (live Windows
Server 2019/2022 + Windows 10/11 validation is still pending — mocked
tests do not prove platform compatibility). See `docs/RUST_REWRITE_PLAN.md`,
`docs/ARCHITECTURE.md`, `docs/SECURITY_REQUIREMENTS.md`,
`docs/DEPENDENCY_ANALYSIS.md`, and `docs/MIGRATION_NOTES.md`.
Python v3.4.2 documentation follows below.

---

## Table of Contents

| | |
|---|---|
| [Key Features](#key-features) | [Requirements](#requirements) |
| [Installation](#installation) | [CLI Usage](#cli-usage) |
| [Usage Examples](#usage-examples) | [Environment Variables](#environment-variables) |
| [Data Storage](#data-storage) | [CVE Data Sources](#cve-data-sources) |
| [Executive Reports](#executive-reports) | [Output Formats](#output-formats) |
| [Exit Codes](#exit-codes) | [Project Architecture](#project-architecture) |
| [Development and Testing](#development-and-testing) | [Releases](#releases) |
| [Known Limitations](#known-limitations) | [Security Considerations](#security-considerations) |
| [Legal Disclaimer](#legal-disclaimer) | [License](#license) |

---

## Key Features

| Area | What it does |
|---|---|
| 🔍 **Scanning** | Async host discovery, port scanning, banner grabbing, rate limiting |
| 🌐 **Web & TLS** | Security-header value validation, scope-checked redirects, certificate/protocol/cipher checks |
| 🛡️ **Vulnerabilities** | Offline signatures always; opt-in online CIRCL CVE + KEV/EPSS with `--online` |
| 🔑 **Credentialed audit** | SSH/WinRM collection, fail-closed, credentials never on the command line |
| 📊 **Reporting** | Executive HTML + JSON + SARIF, Risk Index (heuristic), honest scan limitations |
| 🔒 **Safe by default** | Zero external calls by default, pinned/scope-validated connections, owner-only data |

### Scanning Engine
- **Asynchronous scanning:** Host discovery followed by a bounded worker pool for scanning ports and hosts.
- **Rate limiting:** `--rate` controls the maximum number of new connection attempts per second, including online enrichment requests (CIRCL/KEV/EPSS) and credentialed collection.
- **Host discovery:** Identifies responsive hosts before scanning their services.

### Web and TLS Security Checks
- Security header analysis with **value validation** (HSTS max-age, X-Frame-Options, X-Content-Type-Options, CSP directives incl. `frame-ancestors`, Referrer-Policy) — an ineffective value such as `Strict-Transport-Security: max-age=0` is reported, not passed.
- **Scope-checked redirects:** HTTP redirects are followed manually (max 5 hops); destinations outside the authorized scope or excluded are never contacted and are recorded as scan limitations.
- Certificate analysis, including expiration (exact-timestamp, sub-day accurate), not-yet-valid detection, key size, signature algorithm, SAN, and hostname/IP-SAN matching.
- Detection of obsolete TLS protocol versions (TLS 1.0 and TLS 1.1).
- Weak cipher group checks: NULL, EXPORT, RC4, DES, 3DES, and anonymous.

### Honest and Transparent Results
Every TLS probe is classified as:
- `accepted`
- `rejected`
- `not testable`

Checks that could not run are listed in the report's **Scan Limitations** section. An empty result is never automatically presented as secure.

Host scans and web assessments are counted (attempted / succeeded / failed /
skipped, with affected targets and reasons). Any failure makes the scan status
**`partial`** instead of `completed`, and a coverage/completeness line beside
the risk gauge states what was actually assessed (probed / alive / failed /
skipped-not-testable, offline or online). Failures never change the Risk
Index (heuristic) — they shrink what it covers, and the report says so. Scans
recorded before this accounting report completeness as unknown.

### Vulnerability Detection
- Bundled offline vulnerability signatures are always evaluated.
- **Privacy-first default (v3.0.0): a default scan makes zero external calls.**
- Optional live CVE lookup (CIRCL) with KEV/EPSS enrichment, only with `--online`.

### Credentialed Auditing
- SSH and WinRM collection of active connections.
- Credentials are never accepted through command-line arguments.
- Guards prevent credentials from being sent across an entire IP range accidentally.

### Scope and Accountability
- `--exclude` excludes addresses or CIDR ranges, including resolved addresses of hostname targets: hostnames resolve once, excluded addresses are dropped, and connections are pinned to the approved IPs, with the URL hostname preserved for the Host header and TLS SNI, so virtual-hosted sites answer for the requested name.
- `--max-hosts` limits the number of hosts scanned.
- `--i-have-authorization` records an authorization attestation.
- `--operator` records the operator's name in the report.
- Reports document the scan scope and operator without storing credentials.

### Executive HTML Reporting
- One findings list drives the totals, breakdown, and Risk Index (heuristic).
- Recommendations are grouped by issue and affected `ip:port` targets.
- Remediation guidance is included with findings.

### Safe Data Storage
- SQLite database with batched writes.
- Versioned database migrations.
- Automatic `.bak-v<N>` backup before database migration.

### Secure Defaults
- SSH host keys are verified against `known_hosts`.
- WinRM and web certificates are validated.
- Passwords are never accepted on the command line.

---

## Requirements

| Requirement | Version / Details |
|---|---|
| Python | 3.11 or higher |
| Operating Systems | Linux, Windows, macOS |
| Runtime dependencies | `requirements.txt` |
| Development dependencies | `requirements-dev.txt` |

Python 3.11+ is required by the pinned dependency set:

- `platformdirs` 4.14.5 requires Python 3.11+.
- `click` 8.5.1, `aiohttp` 3.14.5, and `typer` 0.28.0 require Python 3.10+.
- `cryptography` 51.0.1 is used to parse peer certificates and ships abi3 wheels covering Python 3.11–3.13.

---

## Installation

### Option A: pipx / pip (recommended for using the scanner)

SecAppliance is not on PyPI yet, so install it straight from GitHub.
[pipx](https://pipx.pypa.io/) gives it its own isolated environment and puts
the `secappliance` command on your PATH:

```bash
pipx install git+https://github.com/KyrilosKamal/SecAppliance.git@v3.4.2
secappliance --version   # SecAppliance 3.4.2
```

Or, inside a virtual environment you manage yourself:

```bash
pip install git+https://github.com/KyrilosKamal/SecAppliance.git@v3.4.2
secappliance --version   # SecAppliance 3.4.2
```

### Option B: Docker

```bash
docker build -t secappliance .
docker run --rm secappliance --help
docker run --rm --network host secappliance --target 192.168.1.0/24
```

Reports are written inside the container; mount a volume to keep them:
`docker run --rm -v "$PWD/reports:/app/reports" --network host secappliance --target 192.168.1.0/24`

### Option C: clone and run from source (for development)

SecAppliance **must run inside a virtual environment**.

Using a virtual environment is important because:

- Host Python installations may be externally managed (PEP 668 on Debian/Ubuntu).
- `pip` may not be installed globally.
- Installing pinned dependencies over system packages can break other tools.
- The pinned dependency set requires Python 3.11+, which may differ from the system default.

### 1. Clone the repository

```bash
git clone https://github.com/KyrilosKamal/SecAppliance.git
cd SecAppliance
```

### 2. Create and activate a virtual environment

**Linux / macOS**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

**Windows — Command Prompt**

```cmd
python -m venv .venv
.venv\Scripts\activate
```

**Windows — PowerShell**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### 3. Verify the virtual environment

```bash
python -c "import sys; print(sys.prefix)"
```

### 4. Install dependencies

```bash
pip install --upgrade pip
pip install -r requirements.txt
```

All dependencies are strictly pinned for reproducible builds. Upgrade and re-pin them deliberately after testing. The same pinned set is declared in `pyproject.toml`, so `pip install .` from the clone also works and provides the `secappliance` command.

### 5. Install development dependencies (optional)

To run the test suite:

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

The scanner itself requires only `requirements.txt` (or the equivalent `pip install .`).

---

## CLI Usage

```bash
secappliance [OPTIONS]
```

From a source checkout without installing, `python main.py [OPTIONS]` is equivalent.

### Command-Line Options

| Flag | Type | Description | Default |
|---|---|---|---|
| `--target`, `-t` | str | Target IP address or CIDR range (required) | N/A |
| `--ports`, `-p` | str | Port range to scan, e.g. `1-65535`, `80,443,8080` | `1-1024` |
| `--web-ports`, `-w` | str | Comma-separated web ports (1–65535) | `80,443,8080,8443` |
| `--username`, `-u` | str | Remote SSH/WinRM username | None |
| `--creds-all-hosts` | bool | Send credentials to every alive host exposing the authentication service | False |
| `--auth-type`, `-a` | `winrm` \| `ssh` | Authentication protocol for credentialed deep collection | `winrm` |
| `--ssh-key`, `--key-file` | path | SSH private key for credentialed collection (requires `-u` and `-a ssh`); `SECAPPLIANCE_PASSWORD` is the key passphrase if set |
| `--output-dir`, `-o` | path | Output directory for reports | `reports` |
| `--verbose`, `-v` | bool | Enable detailed debug logging | False |
| `--accept-unknown-hosts` | bool | Automatically accept unknown SSH host keys (insecure) | False |
| `--accept-invalid-certs` | bool | Skip TLS validation for WinRM/web checks (insecure) | False |
| `--allow-insecure-winrm-http` | bool | Allow WinRM over plaintext HTTP 5985 (insecure) | False |
| `--force` | bool | Allow scanning CIDR ranges larger than `/16` and workloads above 10,000,000 connection attempts | False |
| `--online` | bool | Enable online CVE (CIRCL) + KEV/EPSS lookups; vendor/product identifiers leave the machine (version matched locally) | False |
| `--offline` | bool | Explicit offline mode (the default); local signatures only. Cannot combine with `--online` | False |
| `--no-discovery` | bool | Store every address in the range, even those that do not respond | False |
| `--discovery-timeout` | float | Seconds to wait for a host to respond during discovery (must be > 0) | `2.0` |
| `--discovery-ports` | str | Extra discovery probe ports, added to the defaults (22, 80, 443, 445, 3389); requested web ports are always probed too | None |
| `--exclude` | str | Address or CIDR to exclude (repeatable) | None |
| `--max-hosts` | int | Refuse scans exceeding this number of hosts | `0` (unlimited) |
| `--i-have-authorization` | bool | Attest authorization for scanning targets outside internal ranges | False |
| `--rate` | float | Maximum new outbound connection attempts per second across the run, including CIRCL/KEV/EPSS enrichment requests and credentialed collection | `0` (unlimited; `--concurrency`/timeouts still bound the run) |
| `--concurrency` | int | Maximum concurrent port-scan connections; clamped to the process file-descriptor budget where exposed | `200` |
| `--dns-timeout` | float | Seconds to wait for one DNS lookup, forward (hostname pinning, redirect scope checks, CLI pre-resolution) or reverse (must be > 0) | `2.0` |
| `--operator` | str | Operator name recorded in the report | Current OS user |
| `--format` | `html` \| `json` \| `sarif` \| `all` | Report format(s) to write | `html` |
| `--fail-on` | `critical` \| `high` \| `medium` \| `low` | Exit with code 2 after writing reports if any finding is at or above this severity | None |
| `--version` | bool | Print the SecAppliance version and exit | False |

---

## Usage Examples

### 1. Fast unauthenticated subnet scan

```bash
python main.py -t 192.168.1.0/24
```

### 2. Custom port range and output directory

```bash
python main.py -t 10.0.0.1 -p 1-65535 -o ./my_reports
```

### 3. Credentialed WinRM deep audit

Set the password through an environment variable:

```bash
export SECAPPLIANCE_PASSWORD='your-password'
python main.py -t 10.0.0.5 -u admin -a winrm
```

### 4. Verbose scan of a single host

```bash
python main.py -t 10.0.0.1 -p 1-65535 -v
```

### 5. Large range with limits and an audit trail

```bash
python main.py -t 10.20.0.0/23 \
  --exclude 10.20.1.0/28 \
  --max-hosts 600 \
  --rate 100 \
  --operator "A. Analyst"
```

### 6. Air-gapped or privacy-sensitive scan

```bash
python main.py -t 192.168.1.0/24 --offline
```

In offline mode, no online CVE lookup request is made.

### 7. Check an HTTPS service by hostname

Hostname checks only run when the target is specified by hostname.

```bash
python main.py -t www.example.org -p 443 -w 443 --i-have-authorization
```

### 8. Machine-readable output with a CI gate

```bash
python main.py -t 192.168.1.0/24 --offline --format all --fail-on high
```

Writes the HTML, JSON and SARIF reports, then exits with code 2 if any
finding is HIGH or CRITICAL (exit 0 otherwise, exit 1 when the scan
could not run), so a CI job can tell "scan ran and found problems" from
"scan could not run". See [Exit Codes](#exit-codes) for the full
contract, including the exit-2 collision with CLI usage errors.

---

## Environment Variables

SecAppliance supports the following environment variables:

| Variable | Purpose |
|---|---|
| `SECAPPLIANCE_PASSWORD` | Password for credentialed scans |
| `SECAPPLIANCE_DATA_DIR` | Custom application data directory |
| `NO_COLOR` | Disable colored log output |

### Password Handling

Credentials are never accepted through command-line arguments.

The password is read from `SECAPPLIANCE_PASSWORD`, or prompted interactively without echo when the variable is unset.

Example:

```bash
export SECAPPLIANCE_PASSWORD='your-password'
```

PowerShell:

```powershell
$env:SECAPPLIANCE_PASSWORD = "your-password"
```

### Data Directory Configuration

The scan database, log, and migration backups are stored in the per-user data directory:

- **Linux:** `~/.local/share/SecAppliance/`
- **macOS:** `~/Library/Application Support/SecAppliance/`
- **Windows:** `%LOCALAPPDATA%\SecAppliance`

Earlier versions doubled the Windows path
(`%LOCALAPPDATA%\SecAppliance\SecAppliance`, a `platformdirs`
appauthor artefact). The first run without `SECAPPLIANCE_DATA_DIR`
copies any data found in that legacy directory into the single
directory above — merging without overwriting, logging what it did,
and never deleting the old directory. If both directories already
contain data, the new one is used and the legacy one is left in place
with a warning; merge or remove it manually. If the copy fails, the
legacy directory keeps being used so existing scan data stays
reachable, and the migration is retried on the next run.

Generated reports remain relative to the current directory.

Set `SECAPPLIANCE_DATA_DIR` to specify a custom directory. It takes precedence over the platform default. Home-directory markers (`~`) and relative paths are resolved.

An unusable value produces an error instead of silently falling back.

**PowerShell**

```powershell
$env:SECAPPLIANCE_DATA_DIR = "D:\scanner-data"
```

**Bash**

```bash
export SECAPPLIANCE_DATA_DIR="$HOME/scanner-data"
```

---

## CVE Data Sources

SecAppliance uses two vulnerability data sources.

### Offline Signatures

- A small set of banner signatures (7 entries) in the versioned data file `config/cve_signatures.json` (database version/date shown in every report).
- Matching is by affected version range, so fixed versions do not match.
- Always evaluated.
- Available without an internet connection.
- Newly published CVEs require manual updates to that file.
- Separately, `config/signatures.json` holds the web/TLS finding rules (security headers, risky ports, SSL/TLS error texts) — it does not contain CVE signatures.

### Online CIRCL Lookup

Online lookup is **opt-in since v3.0.0**: it runs only when you pass `--online`. A default scan makes zero external calls and uses the local signature database only.

The vendor/product identifiers parsed from service banners are sent to `vulnerability.circl.lu` (the version is matched locally and is not sent); CISA KEV is a plain catalog download and FIRST EPSS receives only the matched CVE IDs. See [SECURITY.md](SECURITY.md) for the exact endpoints and data sent. Records are matched locally against their CPEs and affected version ranges; each finding is labelled with how it matched (`cpe`/`range`/`exact`, high confidence, or `product`-only, low confidence). Matched CVEs are enriched with CISA Known Exploited Vulnerabilities (KEV) status and FIRST EPSS scores (cached for 7 days; unknown stays "Unknown" when a source cannot be reached), and known-exploited findings sort first.

If CIRCL cannot be reached:

- The scan continues.
- Offline signatures are still evaluated.
- The report states that the online layer was unavailable and offline signatures were used.

`--offline` remains as an explicit offline switch (same as the default); combining it with `--online` is an error.

In offline mode, nothing about your targets is sent anywhere, and the report's Scan Limitations section states that online sources were not queried.

---

## Executive Reports

SecAppliance generates an executive HTML report containing the scan results, findings, risk information, and remediation guidance.

### Report Contents

| Section | Description |
|---|---|
| Header | Target, operator, risk grade, and scan information |
| Scope | Exclusions, limits, rate, discovery, offline mode, and insecure options used |
| KPIs | Hosts Alive, Hosts Probed, open ports, total findings, confirmed online CVEs (+ product-only informational subtotal), port-exposure subtotal, and coverage/completeness beside the risk gauge |
| Recommendations | Issues grouped with affected targets and remediation guidance |
| CVE Findings | Online and offline vulnerability matches, with SLA guidance |
| Web and TLS Findings | Security findings with supporting evidence |
| Findings Summary | Explicit scan outcome |
| Scan Limitations | Checks that could not run during the scan |
| Active Connections | Active connections and derived ports per host |
| Collection Status | Result of authenticated collection |

### Findings Summary

The report explicitly distinguishes between:

- No hosts responded.
- No open ports were found in the scanned range.
- No findings were identified by the checks that ran.

### Scan Limitations

The report lists checks that could not run, such as cipher groups unavailable in the local OpenSSL build, failed host/web assessments with their targets and reasons, and signature-validation failures.

It also includes permanent notes that SSLv3 and TLS 1.3 cipher suites are not tested, and that **web coverage is static/configuration only** (security headers, TLS certificate/protocol/cipher configuration, Server disclosure). **Not tested:** SQL injection, XSS, authentication bypass, SSRF, file upload, business logic, and API/DAST active exploitation.

Port-exposure findings carry `source: exposure` with their own subtotal beside the risk gauge. Exposure means the port was reachable; protocol configuration (for example SMB dialect or RDP NLA) was not verified and is not claimed. Severities are unchanged by this labelling.

### Collection Status

Authenticated collection is structured, so success-with-records,
success-with-zero-connections and each failure class are distinguishable
in the report and JSON (`collection_status`):

- `success` — records observed
- `success_empty` — collection ran and observed zero connections (not a failure)
- `auth_failure`, `connection_failure`, `permission_denied`, `unsupported`,
  `parse_error`, `timeout`, `command_failure` — classified failures
- `no_service` — auth port scanned and closed; nothing sent
- `not_scanned` — auth port never scanned; nothing sent (fail-closed)
- `skipped`, `no_data`, `failed` (legacy/generic)

SSH collection checks the `ss` exit status and stderr and falls back to
`netstat` when `ss` is missing; WinRM forces array output so zero
connections is `[]`, and a failing `Get-NetTCPConnection` is classified,
never a silent empty success.

> **Risk Index (heuristic):** `min(100, int(1.5 × Σ weights))` over the
> canonical findings, with weights CRITICAL 15, HIGH 8, MEDIUM 4, LOW 1,
> INFO 0.5 per finding. Grade: A <20, B 20–39, C 40–59, D 60–79, F ≥80.
> It is a triage heuristic over the checks that ran — not a measured
> probability or loss expectancy — and the completeness line beside it
> states what was actually assessed. Online CVE matches are provided for
> context and are not included in the Risk Index or totals. JSON keeps
> the historical `risk_score` field and adds the same value as
> `risk_index`.

---

## Output Formats

`--format` selects which reports are written to the output directory
(default `html`, exactly as before). `all` writes every format with the
same `Report_<scan_id>_<timestamp>` stem:

| Format | File | Contents |
|---|---|---|
| `html` | `Report_<id>_<timestamp>.html` | Executive report described above |
| `json` | `Report_<id>_<timestamp>.json` | Versioned (`schema_version: 1`) machine-readable report |
| `sarif` | `Report_<id>_<timestamp>.sarif` | SARIF 2.1.0 for CI dashboards (GitHub code-scanning upload not yet verified) |

All formats are built from the same findings list, so totals, severity
breakdown and Risk Index always agree. No format contains credentials.
Reports are written atomically (temporary file + rename, owner-only
`0600` on POSIX), so a failed write never leaves a truncated report.

**JSON** carries the scan metadata (id, target, operator, recorded scope,
start/end, status — `partial` when any check failed), a summary (hosts
alive/probed, open ports, total findings, severity breakdown, Risk
Index (`risk_score` + `risk_index` alias)/grade, per-source enrichment
status (`enrichment_status`: circl/kev/epss ok/unavailable/disabled), exposure subtotal, confirmed vs product-only online CVE
counts, coverage counters and the completeness line), the findings,
recommendations, offline and online CVE findings, scan limitations,
collection status, and the hosts/ports inventory. Adding these summary
fields is backward compatible: existing fields keep their meaning, except
`online_cve_findings_count`, which now counts confirmed version matches
only (product-only matches moved to `online_product_only_count`;
`online_cve_total_count` is their sum).

**SARIF** maps each finding title to a deduplicated rule (stable slug
`ruleId`, severity in rule/result properties) and each finding to a
result: CRITICAL/HIGH → `error`, MEDIUM → `warning`, LOW/INFO → `note`.
Network findings have no source file, so the result location is the
affected `ip:port` as the artifact URI, with no fabricated file path or
line number. Scan limitations, coverage and completeness travel in the
run properties.

**`--fail-on <severity>`** works with every format: after the reports are
written, the process exits with code **2** if any finding is at or above
the threshold, and 0 otherwise. High-confidence online CVE version-range
matches count toward the gate and appear in SARIF; low-confidence
product-only matches are informational and never gate. Online CVEs remain
excluded from report totals and the Risk Index. Cancelling a scan
(Ctrl-C) records it as `cancelled` with the coverage gathered so far,
generates no report, and exits with code **130**.

---

## Exit Codes

| Code | Meaning |
|---|---|
| 0 | Success: the scan ran, reports were written, and the `--fail-on` gate (if set) was not met. Also `--help` / `--version`. |
| 1 | The scan could not run or failed: a runtime error (for example the database or output directory is unusable), or a validation error detected by SecAppliance itself (invalid port, invalid `--format`/`--fail-on` value, scope/authorization refusal, unusable `SECAPPLIANCE_DATA_DIR`, …). One clean `Error: …` line is printed, with no traceback unless `--verbose` (debug logging) is given. |
| 2 | Either the `--fail-on` gate was met (reports were written first; a finding is at or above the threshold) **or** a CLI usage error detected by the argument parser (unknown option, missing `--target`, a value of the wrong type). |
| 130 | Cancelled by the user (Ctrl-C / `KeyboardInterrupt`), including at the password prompt. A scan that had started is recorded as `cancelled` with the coverage gathered so far and no report is generated. |

Exit code **2 is deliberately shared** between the `--fail-on` gate and
argument-parser usage errors. That collision is kept for compatibility
(2 is the parser's conventional usage-error code, and scripts already
rely on 2 for the gate), so a CI job that must distinguish them should
check whether the reports were written, or validate its arguments
beforehand. SecAppliance's own validation errors exit 1, not 2.

---

## Project Architecture

```text
SecAppliance/
├── config/
│   └── signatures.json          # Header, port and SSL/TLS finding rules
│
├── core/
│   ├── coverage.py              # Attempted/succeeded/failed/skipped
│   │                            # accounting, partial status, completeness
│   ├── signatures.py            # Shared signature validation at load
│   ├── database.py              # Async SQLite manager, batched writes,
│   │                            # migrations and backups
│   ├── network_scanner.py       # Discovery, port scanning, banners,
│   │                            # reverse DNS
│   ├── web_scanner.py           # Headers, certificates, protocols,
│   │                            # cipher findings and limitations
│   ├── tls_scanner.py           # TLS helpers, certificate analysis,
│   │                            # protocol and cipher probes
│   ├── online_cve.py            # CIRCL lookup, caching and outage detection
│   ├── vuln_lookup.py           # Offline CVE signature DB + range matching
│   ├── versioning.py            # Version parsing/comparison/ranges
│   ├── enrichment.py            # CISA KEV + FIRST EPSS enrichment
│   ├── remote_collector.py      # SSH/WinRM connection collector
│   └── report_generator.py      # Findings, recommendations and HTML reports
│
├── reporting/
│   └── templates/               # executive_report.html + style.css
│
├── utils/                       # Logger, network utilities, scope,
│                                # rate limiting
│
├── tests/                       # Offline pytest suite (1115 tests)
│
├── docs/
│   ├── REVIEW_FIXES.md          # Engineering log
│   ├── TODO.md
│   ├── sample-report.html       # Sanitized sample executive report
│   ├── report-screenshot.png    # Screenshot of the sample report
│   └── smoke_test.py
│
├── main.py                      # CLI entry point (also the `secappliance` command)
├── pyproject.toml               # Packaging: metadata, deps, console script
├── CHANGELOG.md
├── SECURITY.md
├── CONTRIBUTING.md
├── LICENSE
├── requirements.txt             # Pinned runtime dependencies
├── requirements-dev.txt         # Test dependencies
└── SecAppliance.spec            # PyInstaller single-file build
```

---

## Development and Testing

### Install Development Dependencies

```bash
pip install -r requirements.txt -r requirements-dev.txt
```

### Run the Test Suite

```bash
python -m pytest -q
```

The test suite contains 1115 tests and runs offline without requiring a live network.

### Smoke Tests

Run the following commands from the project root:

| Command | Purpose |
|---|---|
| `python docs/smoke_test.py` | Real loopback scan of a single target |
| `python docs/smoke_test.py --multi` | Scan `127.0.0.1/30` with discovery |
| `python docs/smoke_test.py --scope` | CLI refusal paths and one scoped scan |
| `python docs/smoke_test.py --tls` | Certificate, protocol, and limitation output |

### Verification

CI runs the test suite on Python 3.11, 3.12, and 3.13 on Linux, and on
Python 3.13 on Windows and macOS. A separate CI packaging job builds
the wheel and sdist, installs the wheel into a clean virtual
environment outside the repository, and smoke-tests the installed
`secappliance` command (`--version`, `--help`, and a loopback scan
whose reports are checked) from a temporary working directory.

For development guidelines and verification details, see:

- [CONTRIBUTING.md](CONTRIBUTING.md) — Development rules, tests-first workflow, no live network tests, and reporting standards.
- [docs/REVIEW_FIXES.md](docs/REVIEW_FIXES.md) — Engineering fixes and how each was verified.

---

## Releases

See [CHANGELOG.md](CHANGELOG.md) for the complete release history.

**Latest documented release: 3.4.2**

Version 3.4.2 (v3.4.1 re-audit patch): local-policy port blocks
(`EPERM`/`EACCES`) are not-tested partial, never silent closed;
explicit SSH banner/auth/channel timeouts; TLS per-address 2 s
floor; CIRCL per-page timeout keeping gathered records; bidi/
zero-width log escaping. See
[docs/release-notes-v3.4.2.md](docs/release-notes-v3.4.2.md).

Version 3.4.1 (multi-model audit decisions, rows 29/37/6): CGNAT
`100.64.0.0/10` is no longer internal — scanning it needs
`--i-have-authorization` (behavior change); new `--concurrency`
flag (default 200, fd-clamped; `--rate` default stays unlimited);
CIRCL lookups paginate (25/page) to a 200-record cap with the
truncation limitation stated. See
[docs/release-notes-v3.4.1.md](docs/release-notes-v3.4.1.md).

Version 3.4.0 (multi-model audit, Phases C+D) hardens the
credentialed collector (bounded SSH/WinRM output, no stream
deadlock, exit-status failures stated), local data handling
(data-directory ownership/symlink checks, unique temp fallback,
owner-only creation, WAL), and online/reporting surfaces
(known-product allowlist + distinct-lookup cap for `--online`,
SARIF partial fingerprints, SHA-pinned CI actions). Phase A+B
shipped as v3.3.5. See
[docs/release-notes-v3.4.0.md](docs/release-notes-v3.4.0.md).

Version 3.3.2 is a patch release (audit 7) fixing scope and
assessment correctness: redirect DNS-rebinding can no longer escape
the originally approved address set (FIND-03), IPv4-mapped/6to4
addresses no longer bypass IPv4 exclusions (FIND-05), the operator
hostname is preserved as the HTTP Host / TLS SNI / certificate
identity (FIND-04), every validated TLS backend is assessed
(FIND-06), and banner-read cancellation closes the socket (FIND-07).
See [docs/release-notes-v3.3.2.md](docs/release-notes-v3.3.2.md).

Version 3.3.1 is a patch release (audits 4 and 5) fixing endpoint
attribution: findings from a final redirect endpoint no longer
inherit the original host's IP (FIND-01; per-finding endpoint
identity, additive schema migration 8), and `target_ip` now records
the actual connected peer instead of the first validated DNS
answer, with unknown peers shown explicitly as unknown (FIND-02).
See [docs/release-notes-v3.3.1.md](docs/release-notes-v3.3.1.md).

Version 3.3.0 is the audit-3 release (Phases I, K, L). Highlights: **TLS probes are pinned to scope-validated addresses** (SEC-04) — certificate inspection, the verified handshake and the protocol/cipher probes previously connected to the hostname and let system DNS answer again at connect time; the validated address set is now preserved per endpoint and every TLS connection is pinned to it with the hostname preserved as SNI/certificate hostname, failing closed (not tested) when no validated set is available; an **https → https redirect now assesses the final TLS endpoint** as well as the original (WEB-04), with findings attributed to the final host and the original URL as context, or a not-tested limitation when the final endpoint is outside the authorized scope/web ports; **report generation streams** (PERF-02) — paginated retrieval, one aggregate pass, then per-format re-streaming (incremental JSON/SARIF, chunked HTML) written atomically in chunks, so a synthetic 5,000-host / 50,000-finding scan generates all three reports (~200 MB of output) with ~62 MB peak process RSS versus ~932 MB of traced allocations on the previous materializing path, with byte-identical output on the same database modulo the generation timestamp; and the **sample report and screenshot were regenerated** from a current loopback fixture scan showing the Risk Index (heuristic) wording. Online CVE lookup remains opt-in (`--online`, since 3.0.0); a default scan makes zero external calls. See [docs/release-notes-v3.3.0.md](docs/release-notes-v3.3.0.md).

---

## Known Limitations

Understanding the scanner's limitations is important when interpreting results.

### 1. Scanning Limitations

- **Discovery relies on probe ports.** A host whose firewall drops every probe port is skipped; non-answering does not prove a host is dead, and the report says so. Requested web ports are always probed; add more with `--discovery-ports`, or use `--no-discovery`. Overlapping targets are deduplicated by address, and a workload estimate is printed before every scan. It is approximate, not an upper bound: it counts port attempts, discovery, web fetches, redirect hops (up to 5 per fetch), TLS fan-out (approx. 11 handshakes per TLS web port), credentialed collection and online enrichment, with the `--rate` floor; estimates above 10,000,000 attempts need `--force`, so the gate now trips earlier than the old hosts × ports math for web/TLS-heavy scans.
- **Windows firewall behavior:** Windows often drops SYN packets to closed ports instead of resetting them. This is why the default discovery timeout is 2.0 seconds.
- **TCP only:** UDP scanning and OS fingerprinting are not supported.
- **Passive banner grabbing:** Banner grabbing on non-HTTP ports is passive. Service identification relies on the banner and port number.
- **HTTP/HTTPS detection:** Ports 443 and 8443 are assumed to use TLS. Other web ports receive a short TLS handshake probe, adding one extra handshake per non-standard port.
- **Rate limiting scope:** `--rate` limits connection attempts, not packets. It covers port/discovery/web/TLS probes, redirect hops, credentialed collection connections, and CIRCL/KEV/EPSS enrichment requests (cache hits make no request). DNS lookups and internal operations of `paramiko`/`pywinrm` after connecting are not throttled.
- **DNS:** Forward and reverse lookups are bounded by `--dns-timeout` (default 2.0s) and run off the event loop in a daemon thread. Threads can outlive a timeout but never block process exit. Timeout, NXDOMAIN (name does not exist), no address records, and resolver failure are reported distinctly.

**Example scan duration:**

A `-p 1-1024` scan against a `/24` involves approximately 260,000 connection attempts. At `--rate 100`, it takes roughly 43 minutes.

### 2. TLS Limitations

- SSLv3 is not tested.
- TLS 1.3 cipher suites are not configurable or tested.
- TLS 1.0/1.1 and RC4/EXPORT/DES/3DES checks require a local OpenSSL build capable of supporting them.
- Modern OpenSSL builds often cannot perform these checks. Such results are reported as `not testable`, never as clean.
- Cipher checks cover TLS 1.2 only and run only after TLS 1.2 is confirmed on the port.
- Hostname matching runs for hostname targets. Scanning by IP reports a mismatch only when the certificate carries IP SANs for other addresses; a DNS-only certificate scanned by IP is not flagged.
- Weak key, SHA-1, and EC-192 rules are unit-tested with stub facts because the `cryptography` backend refuses to build such certificates.

### 3. Web Coverage Limitations

Web checks are **static/configuration only**: security headers (with value
validation), TLS certificate/protocol/cipher configuration, and Server
disclosure. The following are **not tested** and their absence from a report
is not evidence of safety: SQL injection, XSS, authentication bypass, SSRF,
file upload, business logic, and API/DAST active exploitation. Every report
states this in Scan Limitations.

### 4. CVE Data Limitations

- The offline CVE database is the 7-entry signature file `config/cve_signatures.json`.
- Newly published CVEs require manual updates.
- Online matching evaluates CPEs and version ranges when records provide them; records without machine-readable versions are kept as low-confidence product-only matches, labelled informational, excluded from the Online CVEs KPI (counted separately), and never gate `--fail-on`. Banner matching cannot see distro backported fixes.
- Both signature files are validated at load (required fields, severity enum, duplicates, version ranges). Invalid entries are dropped and recorded as scan limitations — an invalid severity is never silently treated as INFO.
- Online matching can produce missed or spurious matches.

Treat online CVE matches as investigation leads, not definitive conclusions.

### 5. Credentials and Scope Limitations

- Authenticated collection requires reachable services and valid credentials.
- WinRM over HTTPS with a self-signed certificate fails unless `--accept-invalid-certs` is used.
- Unknown SSH hosts are rejected unless their keys exist in `known_hosts` or `--accept-unknown-hosts` is enabled.
- `--accept-unknown-hosts` is insecure.

**Credential behavior across ranges:**

- Credentials are opt-in for ranges.
- Using `-u` with a CIDR requires `--creds-all-hosts`.
- Credentials are sent only to hosts whose authentication port was scanned and found open.
- Otherwise nothing is sent: a scanned-but-closed auth port records
  `no_service`, and an auth port that was never scanned records
  `not_scanned`. This fail-closed rule applies to every host,
  single-host scans included.

**Authorization behavior:**

- `--i-have-authorization` is an attestation recorded with the scan, not a technical access-control block.
- Internal hostnames other than `localhost` count as external and require the flag.

**Credential storage:**

The following information is never written to the database, report, or log:

- Username.
- Password.
- Anything read from the password environment variable.

### 6. Platform Limitations

On Windows the data directory is `%LOCALAPPDATA%\SecAppliance`. Data
left by earlier versions in the doubled
`%LOCALAPPDATA%\SecAppliance\SecAppliance` directory is copied over
automatically on the first run (see
[Data Directory Configuration](#data-directory-configuration)); the
old directory is never deleted automatically.

### 7. Testing Limitations

The test suite runs offline against fakes and loopback servers.

It does not replace a real scan of a lab target. Use `docs/smoke_test.py` and your own lab for real-world testing.

---

## Security Considerations

Before running SecAppliance, understand the following behaviors:

- **Online CVE lookup is opt-in (`--online`, since v3.0.0).** Only then are vendor/product identifiers parsed from banners sent to `vulnerability.circl.lu` (version matched locally), the CISA KEV catalog downloaded, and matched CVE IDs sent to FIRST EPSS. A default scan sends nothing externally. Exact endpoints, data sent, caches and credential handling are documented in [SECURITY.md](SECURITY.md).
- **Reports contain metadata.** The operator name, scan scope, and discovered hosts are included. Treat generated reports as confidential.
- **Database migrations create backups.** Existing databases are migrated and backed up the first time a newer version opens them. Backups use the `<name>.bak-v<N>` naming format and are stored next to the database.
- **Risk Index values can change between versions.** Totals and the heuristic index may differ as new checks add findings.
- **Scan data permissions:** On POSIX the data directory is kept owner-only (`0700`, tightened with a warning when it pre-exists with broader permissions) and the database, backups, log, caches and reports are owner-only (`0600`) where feasible. On Windows these mode bits are a no-op and NTFS ACLs govern.
- **Insecure options should be used carefully.** Options such as `--accept-unknown-hosts` and `--accept-invalid-certs` weaken validation.

---

## Legal Disclaimer

> **Authorized use only.** SecAppliance is intended for security testing of systems you own or have explicit permission to audit.
>
> Scanning systems without prior written permission may be illegal. The developers assume no liability for misuse.

---

## License

<div align="center">

SecAppliance is released under the **MIT License**.

See [LICENSE](LICENSE) for the full license text.

</div>
