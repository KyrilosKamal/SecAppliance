<div align="center">

# SecAppliance

![Python Version](https://img.shields.io/badge/python-3.11%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Code Review](https://img.shields.io/badge/code%20review-25%20items%20resolved-success)


</div>

**SecAppliance** is a professional-grade network security scanner designed for automated vulnerability assessment and reconnaissance. It combines high-performance asynchronous scanning with offline CVE mapping and credentialed auditing.


##  Key Features
- **Async Scanning**: High-performance, asynchronous scanning engine for rapid target assessment.
- **Offline CVE Mapping**: Localized, signature-based vulnerability detection requiring no external API dependencies.
- **🌐 Online CVE Lookup**: Resolves service banners and headers against the CIRCL Vulnerability-Lookup API for live CVE discovery.
- **Credentialed Audit Mode**: Supports SSH and WinRM for deep, authenticated configuration auditing.
- **HTML Reporting**: Automated, professional-grade executive reports in HTML format.
- **Connection Status Reporting**: Reports distinguish `success`, `skipped` (remote target, no credentials), `failed` (remote management unreachable or credentials rejected), `permission_denied` (insufficient local privileges), and `no_data` instead of collapsing every outcome into "failed".
- **CLI Interface**: Intuitive command-line interface for seamless integration into automation workflows.
- **Secure by Default**: SSH host keys are verified against `known_hosts`, and WinRM/web TLS certificates are validated by default. Passwords are never accepted via CLI arguments.

## Prerequisites
- Python **3.11** or higher. The pinned dependency set requires it (`platformdirs` 4.14.5 needs 3.11+; `click` 8.5.1, `aiohttp` 3.14.5, and `typer` 0.28.0 need 3.10+).

## Installation

SecAppliance **must** run inside a virtual environment. It is not optional:

- The host Python is usually externally managed (PEP 668 on Debian/Ubuntu, and
  `pip` is often absent entirely), so a global `pip install` fails or is refused.
- `requirements.txt` pins exact versions; installing those over your system
  packages can break other tools on the machine.
- The pinned set requires Python 3.11+, which may differ from the system default.

Every `python main.py` command further down assumes the environment below is
active. If you prefer not to activate it, call the interpreter directly:
`.venv/bin/python main.py ...` (Windows: `.venv\Scripts\python main.py ...`).

1. Clone the repository:
   ```bash
   git clone https://github.com/KyrilosKamal/SecAppliance.git
   cd SecAppliance
   ```

2. Create and activate a virtual environment:
   ```bash
   # Linux / macOS
   python3 -m venv .venv
   source .venv/bin/activate

   # Windows (Command Prompt)
   python -m venv .venv
   .venv\Scripts\activate

   # Windows (PowerShell)
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1

   # Verify you are inside the environment before continuing:
   python -c "import sys; print(sys.prefix)"
   ```

3. Install dependencies:
   ```bash
   pip install --upgrade pip
   pip install -r requirements.txt
   ```
   *(All dependencies are strictly pinned for reproducible builds. To upgrade, test, and re-pin deliberately).*

   The scanner itself needs only `requirements.txt`. To run the test suite, install the development requirements as well:
   ```bash
   pip install -r requirements-dev.txt
   python -m pytest -q
   ```

## CLI Usage

```bash
python main.py [OPTIONS]
```

| Flag | Type | Description | Default |
| :--- | :--- | :--- | :--- |
| `--target`, `-t` | str | Target IP address or CIDR range (required) | N/A |
| `--ports`, `-p` | str | Port range to scan (e.g. `1-65535`, `80,443,8080`) | 1-1024 |
| `--web-ports`, `-w` | str | Comma-separated list of web ports to scan (1-65535) | 80,443,8080,8443 |
| `--username`, `-u` | str | Remote SSH/WinRM username | None |
| `--auth-type`, `-a` | `winrm`\|`ssh` | Auth protocol for credentialed deep collection | winrm |
| `--output-dir`, `-o` | path | Output directory for reports | reports |
| `--verbose`, `-v` | bool | Enable detailed debug logging | False |
| `--accept-unknown-hosts` | bool | Auto-accept unknown SSH host keys (insecure) | False |
| `--accept-invalid-certs` | bool | Skip TLS validation for WinRM/web checks (insecure) | False |
| `--allow-insecure-winrm-http` | bool | Allow WinRM over plaintext HTTP 5985 (insecure) | False |
| `--force` | bool | Allow scanning CIDR ranges larger than `/16` | False |
| `--offline` | bool | Disable online CVE lookups; use the local signature database only | False |
| `--version` | bool | Print the SecAppliance version and exit | False |

> **Password Handling**: Credentials are never accepted on the command line. The password is read from the `SECAPPLIANCE_PASSWORD` environment variable, or prompted interactively without echo when unset.
>
> **CVE Data Sources**: Online lookup against the CIRCL Vulnerability-Lookup API is **on by default**, and the bundled offline signatures are the **always-available fallback** — they are evaluated regardless of network availability. If CIRCL cannot be reached, the scan still completes and the report states that the online layer was unavailable and the offline signatures were used. Pass `--offline` to make no outbound request at all: in that mode nothing about your targets leaves the machine and only the local database is used.
> 
> **Data Directory**: The scan database and log file live in the per-user data directory (`~/.local/share/SecAppliance/` on Linux, or `%LOCALAPPDATA%\SecAppliance` on Windows). Generated reports stay relative to the current directory.

### Usage Examples

1. **Fast unauthenticated subnet scan**:
   ```bash
   python main.py -t 192.168.1.0/24
   ```
2. **Custom port range + output dir**:
   ```bash
   python main.py -t 10.0.0.1 -p 1-65535 -o ./my_reports
   ```
3. **Credentialed WinRM deep audit (secure password handling)**:
   ```bash
   export SECAPPLIANCE_PASSWORD='secret123'
   python main.py -t 10.0.0.5 -u admin -a winrm
   ```
4. **Verbose scan of a single host with a wide port range**:
   ```bash
   python main.py -t 10.0.0.1 -p 1-65535 -v
   ```

## Project Architecture
```text
SecAppliance/
├── config/              # JSON configuration files (signatures.json)
├── core/                # Core scanning logic
│   ├── database.py      # Async SQLite manager (batched writes, single write lock)
│   ├── network_scanner.py # Network scanning & banner grabbing
│   ├── remote_collector.py# SSH/WinRM configuration collector
│   ├── report_generator.py# HTML report generation logic
│   ├── vuln_lookup.py   # Local CVE signature matching
│   └── web_scanner.py   # Web-specific vulnerability scanner
├── reporting/           # HTML/CSS templates for executive reports
├── tests/               # Pytest suite (offline; no live network access)
├── utils/               # Utility functions (logger, net_utils)
├── main.py              # CLI entry point
├── requirements.txt     # Strictly pinned project dependencies
├── requirements-dev.txt # Test-only dependencies (pytest)
├── pytest.ini           # Pytest configuration
├── REVIEW_FIXES.md      # Engineering log: 25-point code review & fixes
├── LICENSE              # MIT license text
└── SecAppliance.spec    # PyInstaller configuration (single-file build)
```

## Engineering Log & Changelog

This project underwent a rigorous 25-point architectural and security review. All Critical, Major, and Improvement items have been resolved.

**To read the detailed decisions, trade-offs, and verification methods for every fix (including DB indexes, concurrency locks, and event-loop blocking), please see [REVIEW_FIXES.md](REVIEW_FIXES.md).**

### Latest Updates (v2.3.1)

- **CI fix**: the `--offline` test asserted on rendered `--help` text, which rich lays out according to terminal width and colour settings and which collapsed on a narrow non-tty CI runner. The option is now asserted on the command signature instead, which is the stable contract.

### Latest Updates (v2.3.0)

- **Online by Default, Offline as Guaranteed Fallback**: Online CIRCL lookups remain the default CVE source and the bundled offline signatures are always evaluated, so a scan never loses its CVE findings when the network or the public API is unavailable. A new `--offline` flag disables the online layer entirely for air-gapped or privacy-sensitive environments.
- **Fallback Is Visible**: Each scan records which source produced its data. The report states when online lookup was disabled (`--offline`) or when CIRCL was unreachable and the offline signatures were used as the fallback, instead of silently showing an empty online table.
- **Outage Detection**: CIRCL request failures (HTTP errors, timeouts, malformed payloads) are now counted separately from "no matching CVEs", which is what makes the fallback state reliable.

### Latest Updates (v2.2.0)

- **Test Suite & CI**: Added an offline pytest suite (152 tests) covering the database layer, banner/CVE matching, web-scanner header and TLS logic, and report generation. GitHub Actions now runs it on Python 3.11 and 3.13 (previously the CI only ran a compile check).
- **TLS Detection**: HTTPS is no longer inferred from the port number alone — non-standard web ports are probed with a short TLS handshake and scanned accordingly.
- **Connection Status Accuracy**: The report now distinguishes `skipped`, `failed` and `permission_denied` collection instead of reporting them all as failures.
- **SSL Finding Titles**: Certificate findings are now labelled by their human-readable title (e.g. "SSL Certificate Expired") rather than their internal type.
- **CLI**: Added a `--version` flag.
- **Maintenance**: Removed unused `DatabaseManager` methods and unused imports; fixed the PyInstaller spec to a valid single-file build; added the missing `LICENSE` file.

### Previous Releases (v2.0.0 – v2.1.0)

- **Security Hardening**: Removed plaintext WinRM by default (requires `--allow-insecure-winrm-http`), eliminated the `--password` CLI flag entirely, and fixed SSL checks reporting `verified=True` on failed handshakes.
- **Concurrency & Stability**: Implemented a robust `asyncio.Lock` for SQLite writes to prevent silent data loss during concurrent rollbacks. Eliminated Event Loop blocking (SSH/WinRM, psutil, DNS).
- **Performance**: Replaced per-row commits with batched transactions (`executemany`), reducing a /24 scan commit time from ~14.8s to ~1.8s. Added SQLite indexes for all report/host lookups.
- **Report Accuracy**: CVE findings now affect the risk score and vulnerability counts. Fixed HSTS/Server header false positives. Derived ports (open but unconnected) are now explicitly labeled and no longer fabricated as active connections.
- **Operations**: Data paths (DB, logs) moved to per-user OS directories (`platformdirs`). Requirements are strictly pinned. Dead code and unused dependencies removed.
- **Online CVE Layer**: Added live CVE lookups via the CIRCL API with a 7-day SQLite cache, client-side version filtering, and dedicated report sections. Fixed connection mapping for remote unauthenticated hosts to correctly populate Derived Ports.

## Known Limitations
- **Authenticated collection requires reachable services**: SSH/WinRM connection collection only succeeds when the target exposes those services and valid credentials are provided.
- **WinRM SSL validation**: When WinRM runs over HTTPS with a self-signed certificate, collection fails until `--accept-invalid-certs` is used.
- **SSH host key verification**: New hosts not present in `known_hosts` are rejected by default. Use `ssh-keyscan` or `--accept-unknown-hosts` (insecure).
- **Offline CVE database**: Relies on local `config/signatures.json`; newly published CVEs require manual signature updates.
- **HTTP/HTTPS detection**: Ports 443 and 8443 are assumed TLS. Every other web port is probed with a short TLS handshake (`tls_probe_timeout`, default 3s), so HTTPS on a non-standard port is detected correctly — at the cost of one extra handshake per non-standard port.
- **Test coverage is unit-level**: The pytest suite runs fully offline against in-memory fakes. It covers the database layer, CVE matching, web-scanner logic and report generation, but it does not replace a real scan against a lab target. Treat `REVIEW_FIXES.md` as the record of how the 25 review fixes were verified.

## Legal Disclaimer
**Authorized use only.** This tool is for security testing of systems you own or have explicit permission to audit. Scanning without prior written permission is illegal. The developers assume no liability for misuse.

## License
MIT — see [LICENSE](LICENSE).
