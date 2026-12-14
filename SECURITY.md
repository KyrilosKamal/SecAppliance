# Security Policy

SecAppliance is a security-testing tool: it connects to the targets you point it
at, and it stores what it finds. This page covers how to report a vulnerability
in SecAppliance itself and exactly how the tool treats your data. It describes
the implementation as shipped; where behaviour is opt-in, it says so.

## Supported versions

Only the latest release series receives fixes. Please update to the newest
tag before reporting.

| Version | Supported |
| :--- | :--- |
| 3.4.x | Yes |
| < 3.4 | No |

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Use GitHub's
private vulnerability reporting for this repository (Security tab → *Report a
vulnerability*) and include:

- the version (`secappliance --version` or `python main.py --version`), your
  Python version and OS;
- the command line used (remove credentials and target names you cannot share);
- what you expected, what happened, and a minimal way to reproduce it.

You will get an acknowledgement, and a fix or a mitigation will be published in a
new release. Please allow a reasonable time before disclosing details publicly.

## Network behaviour: offline by default, online is opt-in

Since v3.0.0 a default scan makes **zero external calls**. Online CVE
enrichment runs only when you pass `--online` (`--offline` is the explicit
default; combining the two is an error). With `--online`, and only then, the
tool contacts exactly these endpoints:

| Endpoint | What is sent | What comes back |
| :--- | :--- | :--- |
| `https://vulnerability.circl.lu/api/vulnerability/` | `vendor`, `product`, `per_page=25` and `page` query parameters (paginated, max 200 records per lookup) derived from a parsed service banner / `Server` header. The banner **version is not sent**; version matching happens locally against the returned records. No target address, hostname, operator or credential is sent. | CVE records for that vendor/product |
| `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | Nothing target-specific: a plain catalog download, no parameters. | CISA Known Exploited Vulnerabilities catalog |
| `https://api.first.org/data/v1/epss` | `cve=` with the comma-separated CVE IDs that matched. No target data. | FIRST EPSS scores for those CVEs |

KEV/EPSS enrichment runs only inside the online lookup path, after a CIRCL
match. Every online failure degrades to "unknown" plus a report note; it never
invents a value and never fails the scan. Reports record the CVE mode and, in
offline mode, state in Scan Limitations that online sources were not queried.

## Caches

Online results are cached locally for **7 days** so repeat scans do not
re-query:

- CIRCL findings: the `cve_cache` table in the scan database, keyed by
  `product/version`. Empty results are not cached (an outage must not be
  remembered as "no CVEs").
- KEV catalog: `kev_cache.json` in the data directory.
- EPSS scores: `epss_cache.json` in the data directory.

Cache files contain CVE IDs and enrichment values only — no target addresses
or credentials. Deleting them (or the database) forces a fresh lookup on the
next `--online` scan.

## What is stored locally

Everything stays on the operator's machine:

- **Data directory:** `SECAPPLIANCE_DATA_DIR` when set (an unusable explicit
  value is an error, never silently replaced); otherwise the per-user platform
  directory (`~/.local/share/SecAppliance` on Linux,
  `~/Library/Application Support/SecAppliance` on macOS,
  `%LOCALAPPDATA%\SecAppliance` on Windows; data in the legacy doubled
  `%LOCALAPPDATA%\SecAppliance\SecAppliance` directory is copied over
  once, never deleted), falling back to
  `~/.secappliance`, then a temporary directory, with each fallback logged.
  Created directories use mode `0700` on POSIX; an existing directory
  with broader permissions is tightened to `0700` best-effort, with a
  warning when it cannot be. The database, backups, log, enrichment
  caches and reports are kept owner-only (`0600`) on POSIX where
  feasible; on Windows NTFS ACLs govern. Reports are written
  atomically (temporary file + rename).
- **Contents:** the SQLite database (`secappliance.db`: scans, scope record,
  hosts, ports/banners, findings, online CVEs, coverage counters and scan
  limitations), the log (`secappliance.log`), migration backups
  (`secappliance.db.bak-v<N>` next to the database, created before a schema
  migration), and the two enrichment cache files above.
- **Reports** are written to `--output-dir` (default `reports/`) and contain
  the operator name, target and scope, hosts, open ports, banners, findings,
  coverage/completeness and limitations. Treat reports and the database as
  confidential: they are an inventory of the scanned network.

## Credential handling

- **Credentials are never accepted on the command line** (no `--password`
  flag, so secrets stay out of the process list and shell history). The
  password is read from `SECAPPLIANCE_PASSWORD` or prompted for without echo.
  When the environment variable is used, the CLI prints a warning that it is
  visible in the process environment and the no-echo prompt is preferred.
- With `--ssh-key`, no prompt is shown and `SECAPPLIANCE_PASSWORD`, if set, is
  the key passphrase. The SSH agent and default key discovery are disabled, so
  unrelated identities are never used silently; the key file's contents are
  never read by SecAppliance itself, logged or stored.
- The username, password/passphrase and key contents are **never written to
  the database, the report or the log**. Transport errors and remote stderr
  are scrubbed of the password before logging.
- Range scans require `--creds-all-hosts` before credentials are sent to more
  than one host, and credentials go only to hosts whose authentication port
  was scanned and found open — for every host, single-host scans
  included. A scanned-but-closed auth port records `no_service`; an
  auth port that was never scanned records `not_scanned`. In both
  cases nothing is sent.
- **SSH** host keys are verified against `known_hosts` by default.
  **WinRM** uses HTTPS on port **5986** with certificate validation by
  default, so NTLM credentials are not sent in the clear.

## Insecure options (explicit opt-in, recorded in the report)

| Option | Effect |
| :--- | :--- |
| `--accept-unknown-hosts` | Accept unknown SSH host keys (disables MITM protection for credentialed SSH collection). |
| `--accept-invalid-certs` | Skip TLS certificate validation for WinRM and web header checks. Certificate findings from the dedicated TLS checks are still reported. |
| `--allow-insecure-winrm-http` | WinRM over plaintext HTTP on port 5985; NTLM credentials are sent unencrypted. A warning is logged. |

Any of these used in a scan is listed in the report's Scope section.

## Authorised use only

Scan only systems you own or have written permission to test. The
`--i-have-authorization` flag is an attestation that is recorded with the scan;
it does not grant or enforce any permission. Targets outside internal ranges
require the flag.

## TLS probes, data at rest, and logs

Certificate-inspection and protocol/cipher probes connect with
verification disabled so they can observe what a target presents;
trust decisions (issuer/hostname) use a separate verifying
handshake. The wire presentation a probe sees is therefore not
authenticated by that probe itself — an active man-in-the-middle
could present a different certificate to the probe than to real
clients, and findings describe the presented wire presentation.

Scan data is **not encrypted at rest**: the database, reports and
logs rely on owner-only POSIX permissions (0700/0600) and your
disk encryption. Anyone who can read the data directory can read
the inventory of the scanned network.

Treat `--verbose` logs as sensitive: debug logs contain target
addresses, banners and finding details. Log files are created
owner-only on POSIX, but sharing a verbose log shares target data.
