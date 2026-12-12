\<div align="center"\>

# SecAppliance

Python Version License Tests

\</div\>

**SecAppliance** is an asynchronous network security scanner for authorised vulnerability assessment. It finds live hosts, scans ports, grabs banners, checks web services and TLS configuration, maps what it finds to known CVEs, optionally audits hosts over SSH/WinRM, and writes an executive HTML report.

> **Authorised use only.** Scan only systems you own or have written permission to test.

## Key Features

- **Async scanning engine**: host discovery first, then a bounded worker pool for ports and hosts. `--rate` caps new connection attempts per second.
- **Web and TLS checks**: security headers, certificate analysis (expiry, key size, signature algorithm, SAN, hostname for named targets), obsolete protocol versions (TLS 1.0/1.1) and weak cipher groups (NULL, EXPORT, RC4, DES, 3DES, anonymous).
- **Honest results**: every TLS probe is *accepted*, *rejected* or *not testable*. Checks that could not run are listed in a **Scan limitations** box in the report; an empty result is never presented as "secure".
- **CVE mapping**: bundled offline signatures (always evaluated) plus an optional live lookup against the CIRCL Vulnerability-Lookup API (`--offline` disables it).
- **Credentialed audit**: SSH and WinRM collection of active connections, with guards so credentials never go to a whole range by accident.
- **Scope and accountability**: `--exclude`, `--max-hosts`, `--i-have-authorization` (a recorded attestation) and `--operator`; the report records who ran the scan and with what scope (never credentials).
- **Executive HTML report**: one findings list drives the totals, the breakdown and the risk score; recommendations are grouped with the affected `ip:port` targets and remediation text.
- **Safe storage**: SQLite with batched writes, versioned migrations and an automatic `.bak-v<N>` backup before a database is migrated.
- **Secure by default**: SSH host keys are verified against `known_hosts`, WinRM/web certificates are validated, and passwords are never accepted on the command line.

## Prerequisites

- Python **3.11** or higher. The pinned dependency set requires it (`platformdirs` 4.14.5 needs 3.11+; `click` 8.5.1, `aiohttp` 3.14.5, and `typer` 0.28.0 need 3.10+; `cryptography` 51.0.1 is used to parse peer certificates and ships abi3 wheels covering 3.11–3.13).

## Installation

SecAppliance **must** run inside a virtual environment. It is not optional:

- The host Python is usually externally managed (PEP 668 on Debian/Ubuntu, and `pip` is often absent entirely), so a global `pip install` fails or is refused.
- `requirements.txt` pins exact versions; installing those over your system packages can break other tools on the machine.
- The pinned set requires Python 3.11+, which may differ from the system default.

Every `python main.py` command further down assumes the environment below is active. If you prefer not to activate it, call the interpreter directly: `.venv/bin/python main.py ...` (Windows: `.venv\Scripts\python main.py ...`).

1. Clone the repository:\
   git clone https://github.com/KyrilosKamal/SecAppliance.git\
   cd SecAppliance
2. Create and activate a virtual environment:\
   \# Linux / macOS\
   python3 -m venv .venv\
   source .venv/bin/activate\
   \
   \# Windows (Command Prompt)\
   python -m venv .venv\
   .venv\\Scripts\\activate\
   \
   \# Windows (PowerShell)\
   python -m venv .venv\
   .\\.venv\\Scripts\\Activate.ps1\
   \
   \# Verify you are inside the environment before continuing:\
   python -c "import sys; print(sys.prefix)"
3. Install dependencies:\
   pip install --upgrade pip\
   pip install -r requirements.txt

   *(All dependencies are strictly pinned for reproducible builds. To upgrade, test, and re-pin deliberately).*

   The scanner itself needs only `requirements.txt`. To run the test suite, install the development requirements as well:\
   pip install -r requirements-dev.txt\
   python -m pytest -q

## CLI Usage

```
python main.py [OPTIONS]
```

| Flag | Type | Description | Default |
| :--- | :--- | :--- | :--- |
| `--target`, `-t` | str | Target IP address or CIDR range (required) | N/A |
| `--ports`, `-p` | str | Port range to scan (e.g. `1-65535`, `80,443,8080`) | 1-1024 |
| `--web-ports`, `-w` | str | Comma-separated list of web ports to scan (1-65535) | 80,443,8080,8443 |
| `--username`, `-u` | str | Remote SSH/WinRM username | None |
| `--creds-all-hosts` | bool | Send credentials to every alive host that exposes the auth service | False |
| `--auth-type`, `-a` | `winrm`\|`ssh` | Auth protocol for credentialed deep collection | winrm |
| `--output-dir`, `-o` | path | Output directory for reports | reports |
| `--verbose`, `-v` | bool | Enable detailed debug logging | False |
| `--accept-unknown-hosts` | bool | Auto-accept unknown SSH host keys (insecure) | False |
| `--accept-invalid-certs` | bool | Skip TLS validation for WinRM/web checks (insecure) | False |
| `--allow-insecure-winrm-http` | bool | Allow WinRM over plaintext HTTP 5985 (insecure) | False |
| `--force` | bool | Allow scanning CIDR ranges larger than `/16` | False |
| `--offline` | bool | Disable online CVE lookups; use the local signature database only | False |
| `--no-discovery` | bool | Store every address in the range, even ones that do not answer | False |
| `--discovery-timeout` | float | Seconds to wait for a host to answer during discovery (must be \> 0) | 2.0 |
| `--exclude` | str | Address or CIDR to leave out of the scan (repeatable) | none |
| `--max-hosts` | int | Refuse to scan when the target expands to more than this many hosts | 0 (unlimited) |
| `--i-have-authorization` | bool | Attest that you are authorised to scan a target outside internal ranges | False |
| `--rate` | float | Maximum new outbound connection attempts per second across the whole run | 0 (unlimited) |
| `--operator` | str | Name recorded in the report as the person who ran the scan | current OS user |
| `--version` | bool | Print the SecAppliance version and exit | False |

Environment variables: `SECAPPLIANCE_PASSWORD` (credentialed scans), `SECAPPLIANCE_DATA_DIR` (data directory), `NO_COLOR` (plain log output).

> **Password Handling**: Credentials are never accepted on the command line. The password is read from the `SECAPPLIANCE_PASSWORD` environment variable, or prompted interactively without echo when unset.

> **CVE Data Sources**: Online lookup against the CIRCL Vulnerability-Lookup API is **on by default**, and the bundled offline signatures are the **always-available fallback** — they are evaluated regardless of network availability. If CIRCL cannot be reached, the scan still completes and the report states that the online layer was unavailable and the offline signatures were used. Pass `--offline` to make no outbound request at all: in that mode nothing about your targets leaves the machine and only the local database is used.

> **Data Directory**: The scan database, log and migration backups live in the per-user data directory (`~/.local/share/SecAppliance/` on Linux, or `%LOCALAPPDATA%\SecAppliance` on Windows). Generated reports stay relative to the current directory.

> Set **`SECAPPLIANCE_DATA_DIR`** to choose that directory explicitly; it wins over the platform location, and `~` and relative paths are resolved. An unusable value is an error, not a fallback:

```
$env:SECAPPLIANCE_DATA_DIR = "D:\scanner-data"   # PowerShell
export SECAPPLIANCE_DATA_DIR="$HOME/scanner-data"   # bash
```

### Usage Examples

1. **Fast unauthenticated subnet scan**:\
   python main.py -t 192.168.1.0/24
2. **Custom port range + output dir**:\
   python main.py -t 10.0.0.1 -p 1-65535 -o ./my\_reports
3. **Credentialed WinRM deep audit (secure password handling)**:\
   export SECAPPLIANCE\_PASSWORD='secret123'\
   python main.py -t 10.0.0.5 -u admin -a winrm
4. **Verbose scan of a single host with a wide port range**:\
   python main.py -t 10.0.0.1 -p 1-65535 -v
5. **Large range with limits and an audit trail**:\
   python main.py -t 10.20.0.0/23 --exclude 10.20.1.0/28 --max-hosts 600 --rate 100 --operator "A. Analyst"
6. **Air-gapped / privacy-sensitive run (nothing leaves the machine)**:\
   python main.py -t 192.168.1.0/24 --offline
7. **Check a HTTPS service by name** (hostname checks only run for hostname targets):\
   python main.py -t www.example.org -p 443 -w 443 --i-have-authorization

## What the Report Contains

- Header with the target, operator, risk grade and a **Scope** block (excludes, limits, rate, discovery, offline mode, which insecure options were used).
- KPIs: **Hosts Alive** (answered) and **Hosts Probed** (examined), open ports, total findings.
- **Recommendations** (grouped by issue, with affected targets and remediation), **CVE findings** (offline and online, with SLA guidance), **web and TLS findings** with the evidence inline.
- **Findings Summary** states: *no hosts responded*, *no open ports in the scanned range*, or *no findings from the checks that ran*.
- **Scan limitations**: the checks that could not run on this scan (for example cipher groups this machine's OpenSSL cannot offer) and the permanent note that SSLv3 and TLS 1.3 cipher suites are not tested.
- **Active connections / derived ports** per host, and the collection status (`success`, `skipped`, `failed`, `permission_denied`, `no_service`, `no_data`).

Online CVE matches are shown for context and are **not** included in the risk score or totals.

## Project Architecture

```
SecAppliance/
├── config/                # signatures.json (offline CVEs, port and SSL/TLS finding texts)
├── core/
│   ├── database.py        # Async SQLite manager: batched writes, one write lock, migrations + backups
│   ├── network_scanner.py # Discovery, port scan, banners, reverse DNS (bounded)
│   ├── web_scanner.py     # Headers, certificate/protocol/cipher findings, limitations
│   ├── tls_scanner.py     # Pure TLS helpers: certificate analysis, protocol and cipher probes
│   ├── online_cve.py      # CIRCL lookup with cache and outage detection
│   ├── vuln_lookup.py     # Offline signature matching
│   ├── remote_collector.py# SSH/WinRM connection collector
│   └── report_generator.py# Findings list, recommendations, report states, HTML rendering
├── reporting/templates/   # executive_report.html + style.css
├── utils/                 # logger, net_utils, scope (exclude/max-hosts/authorization), rate_limit
├── tests/                 # Offline pytest suite (526 tests, no live network)
├── docs/                  # REVIEW_FIXES.md (engineering log), TODO.md, smoke_test.py
├── main.py                # CLI entry point
├── CHANGELOG.md  SECURITY.md  CONTRIBUTING.md  LICENSE
├── requirements.txt       # Pinned runtime dependencies
├── requirements-dev.txt   # Test dependencies
└── SecAppliance.spec      # PyInstaller single-file build
```

## Development and Verification

```
pip install -r requirements.txt -r requirements-dev.txt
python -m pytest -q                      # 526 tests, offline
python docs/smoke_test.py                # real loopback scan: single target
python docs/smoke_test.py --multi        # 127.0.0.1/30 with discovery
python docs/smoke_test.py --scope        # CLI refusal paths + one scoped scan
python docs/smoke_test.py --tls          # certificate, protocol and limitation output
```

The suite passes on Python 3.11, 3.12 and 3.13 and CI runs it on 3.11 and 3.13. See [CONTRIBUTING.md](CONTRIBUTING.md) for the ground rules (tests first, no live network, never report a skipped check as clean) and [docs/REVIEW\_FIXES.md](docs/REVIEW_FIXES.md) for how each fix was verified.

## Releases

The full history is in [CHANGELOG.md](CHANGELOG.md). Latest: **2.6.0** (TLS hardening: certificate analysis, protocol and cipher checks, scan limitations, `SECAPPLIANCE_DATA_DIR`).

**Behavior to know about**

- **Online CVE lookup is on by default.** Product/version strings parsed from banners are sent to `vulnerability.circl.lu` unless you pass `--offline`.
- **Reports contain metadata**: the operator name, the scope and the hosts found. Treat them as confidential.
- **Existing databases are migrated and backed up** the first time a newer version opens them (`<name>.bak-v<N>` next to the database).
- Totals and risk scores can differ between versions because new checks add findings.

## Known Limitations

**Scanning**

- **Discovery relies on its probe ports.** A host whose firewall drops every probe port looks dead and is skipped; use `--no-discovery` or raise `--discovery-timeout`. Windows often drops the SYN to a closed port instead of resetting it, which is why the default timeout is 2.0 s.
- **TCP only.** There is no UDP scan and no OS fingerprinting.
- **Banner grabbing is passive** on non-HTTP ports; service identification relies on the banner and the port number.
- **HTTP/HTTPS detection**: ports 443 and 8443 are assumed TLS; every other web port gets a short TLS handshake probe (one extra handshake per non-standard port).
- **`--rate`** **counts connection attempts, not packets.** Reverse DNS, redirects followed by `aiohttp`, CIRCL lookups and the internals of `paramiko`/`pywinrm` are not throttled. Example: `-p 1-1024` on a `/24` is about 260,000 attempts, so `--rate 100` takes roughly 43 minutes.
- **Reverse DNS threads can outlive a timeout.** The lookup is bounded and runs in a daemon thread that never blocks process exit.

**TLS**

- **SSLv3 is not tested**, and TLS 1.3 cipher suites are not configurable or tested.
- **TLS 1.0/1.1 and RC4/EXPORT/DES/3DES checks need a local OpenSSL that can speak them.** Modern OpenSSL builds often cannot; those results are reported as *not testable* (and listed under Scan limitations), never as clean.
- **Cipher checks cover TLS 1.2 only** and run only after TLS 1.2 was confirmed on the port.
- **Hostname matching only runs for hostname targets.** Scanning by IP never reports a hostname mismatch.
- **Weak key / SHA-1 / EC-192 rules are unit-tested with stub facts**, because the `cryptography` backend refuses to build such certificates.

**CVE data**

- **Offline database** is `config/signatures.json`; newly published CVEs need manual updates.
- **Online matching is approximate**: it compares the first two version components as text and does not evaluate version ranges, so expect both missed and spurious matches. Treat online matches as leads, not conclusions.

**Credentials and scope**

- **Authenticated collection needs reachable services** and valid credentials. WinRM over HTTPS with a self-signed certificate fails until `--accept-invalid-certs` is used; unknown SSH hosts are rejected unless they are in `known_hosts` (or `--accept-unknown-hosts`, insecure).
- **Credentials are opt-in for ranges.** `-u` with a CIDR needs `--creds-all-hosts`, and credentials are only sent to hosts whose auth port was scanned and found open (otherwise `no_service`).
- **`--i-have-authorization`** **is an attestation, not a block.** It is recorded with the scan. Internal hostnames other than `localhost` count as external and need the flag.
- **What is never stored**: the username, the password and anything read from the environment are not written to the database, the report or the log.

**Platform**

- **Windows data directory is doubled** (`...\SecAppliance\SecAppliance`) by the default `platformdirs` call. Existing databases are still found; use `SECAPPLIANCE_DATA_DIR` for an explicit location. Tracked in [docs/TODO.md](docs/TODO.md).

**Testing**

- The suite runs offline against fakes and loopback servers. It does not replace a real scan of a lab target; use `docs/smoke_test.py` and your own lab for that.

## Legal Disclaimer

**Authorized use only.** This tool is for security testing of systems you own or have explicit permission to audit. Scanning without prior written permission is illegal. The developers assume no liability for misuse.

## License

MIT - see [LICENSE](LICENSE).
