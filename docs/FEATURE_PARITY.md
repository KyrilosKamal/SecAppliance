# Feature Parity — Python v3.4.2 → Rust v4.0.0

> The Python implementation was removed from this branch when v4.0.0 went
> Rust-only (archived on `main`; see docs/PYTHON_REMOVAL.md). This table
> is the historical parity record.

| Python feature | Rust implementation | Status | Tests |
|---|---|---|---|
| Async host discovery + TCP port scan (`core/network_scanner.py`) | `secappliance-network` (bounded semaphore, timeouts) | Complete | `crates/secappliance-network` unit tests; CLI loopback smoke |
| Banner grabbing / service ID | `secappliance-network::banner` | Complete | unit tests (parse) |
| Scope: excludes, max-hosts, internal-target attestation (`utils/scope.py`) | `secappliance-core::scope` | Complete | core unit tests |
| Rate limiting (`utils/rate_limit.py`) | `secappliance-scanner::RateLimiter` | Complete | scanner unit tests |
| Web headers with value validation, scoped redirects (`core/web_scanner.py`, `config/signatures.json` headers) | `secappliance-web` + `secappliance-vuln` header rules | Complete | web unit tests |
| TLS cert/protocol/cipher checks (`core/tls_scanner.py`, ssl_errors signatures) | `secappliance-tls` (rustls capture + x509-parser; openssl s_client probes when available) | Complete* | tls unit tests (cert parse); *legacy probes not-testable without openssl binary — recorded as limitation |
| Offline port-exposure signatures (445/…) | `secappliance-vuln` port rules | Complete | vuln unit tests |
| Offline banner CVE signatures (`config/cve_signatures.json`) | `secappliance-vuln::cve_db` (same file format) | Complete | vuln unit tests |
| Online CIRCL/KEV/EPSS opt-in (`core/online_cve.py`) | `secappliance-vuln::online` (reqwest, only with `--online`) | Complete | unit tests for response parsing; live API not exercised in CI |
| SSH credentialed collection (`core/remote_collector.py` SSH path) | `secappliance-auth` (system ssh, strict host keys, startup `-V` detection ≥7.4, argv-injection validation) | Complete | auth unit tests (argv, version parse, injection, detection); live sshd not in CI |
| WinRM collection | **Removed by design (v4.0.0)** — replaced by Windows OpenSSH + PowerShell | N/A | windows unit tests assert no WinRM |
| Windows assessment (new) | `secappliance-windows` | **Real-host validated on one configuration (2026-12-28, Scan 13); full matrix pending** | live Kali→Windows SSH key-auth assessment completed; see docs/WINDOWS_VALIDATION.md — do not claim full Windows compatibility until the matrix is executed |
| SQLite schema v8 + migrations + backups (`core/database.py`) | `secappliance-storage` (same tables; `.bak-v<N>` before migration) | Complete | storage integration test |
| Coverage/completeness accounting (`core/coverage.py`) | `secappliance-core::coverage` | Complete | core unit tests |
| HTML report (`reporting/templates/executive_report.html`) | `secappliance-report` (escaped, self-contained) | Complete | report unit tests (escaping) |
| JSON + SARIF reports | `secappliance-report` | Complete | report unit tests |
| CLI (`main.py` scan options) | `secappliance-cli` (clap) | Complete | `secappliance --help`, `--version` smoke |
| `--fail-on` exit-2 gate, exit codes 0/1/2/130 | `secappliance-cli` | Complete | cli unit tests |
| Data-dir env `SECAPPLIANCE_DATA_DIR`, owner-only dirs | `secappliance-cli`/`secappliance-core::paths` | Complete | unit tests |

Breaking changes are listed in MIGRATION_NOTES.md. Anything not marked
Complete above must not be claimed complete.
