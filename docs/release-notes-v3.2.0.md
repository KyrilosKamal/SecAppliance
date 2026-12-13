# SecAppliance v3.2.0 — Security & Reliability

Audit-2 release (Phases E–H): security hardening, detection
correctness, reliability, and packaging. The theme is fail-closed
behaviour and honest reporting — where a check cannot run or a
destination cannot be validated, the scan now says so instead of
proceeding. A default scan still makes **zero external calls**;
online CVE lookup remains opt-in (`--online`, since v3.0.0).

## Highlights

### Phase E — security hardening

- **Redirects and web targets are scope-validated and pinned.**
  Every redirect hop (same-host and authorized-hostname hops
  included) is resolved and exclusion-checked; any excluded address
  in the answer — mixed A/AAAA included — rejects the hop. Each
  connection is pinned to the validated addresses (no DNS cache, no
  connection reuse), with the URL hostname preserved for the Host
  header and TLS SNI. An unvalidated hostname fails closed instead
  of falling back to system DNS. The initial web target is validated
  and pinned the same way.
- **Credentialed collection is fail-closed for every host**,
  single-host scans included (see Compatibility below).
- **SSH key passphrase is separate from the login password.** Key
  mode passes `passphrase=` to paramiko and does not pass `password`
  at all, so there is no password-auth fallback with the passphrase.
  Both secrets are scrubbed from logs and error details.
- **A failed database backup aborts migration** (see Compatibility).

### Phase F — detection correctness

- **CVE version matching** preserves hyphen/tilde pre-releases
  (`1.0.0-rc1` < `1.0.0`), still discards distro suffixes and
  `+build` metadata, and treats an unrecognized suffix as ambiguous
  — never final-release equality, with confidence downgraded.
  Banner parsing keeps pre-releases so they cannot match
  final-release CVEs.
- **Proper CPE 2.3 parsing**: backslash-escaped colons/backslashes,
  wildcard `*` is at most a low-confidence informational match,
  NA `-` never matches, and part/vendor/product are validated
  against the queried product.
- **Online lookup truncation is reported**: a capped CIRCL lookup
  adds a "results are not complete" limitation to HTML/JSON/SARIF.
- **Web checks follow the effective policy**: HSTS is evaluated on
  the final HTTPS response after an http→https redirect (with the
  final endpoint's TLS assessed when in scope, otherwise stated as
  not tested); CSP evaluation honours `script-src` over
  `default-src`, `-elem`/`-attr` and `style-src` chains, first-wins
  duplicates, multi-header intersection, and nonce/hash making
  `'unsafe-inline'` ineffective for scripts; Referrer-Policy
  `unsafe-url` is a valid-but-weak Low finding, last recognized
  token wins.
- **Self-signed means verified**: reported only when the signature
  verifies with the certificate's own key. Issuer == subject alone
  is self-issued — recorded in facts, not a self-signed finding.

### Phase G — reliability

- **Cancellation is recorded honestly**: Ctrl-C during a scan
  persists status `cancelled` with the coverage and limitations
  gathered so far, generates no report, and exits **130**
  (previously exit 0, and a cancelled coroutine could be recorded
  as `failed`).
- **Forward DNS is bounded** by the new `--dns-timeout` (default
  2.0s, shared with reverse DNS): hostname pinning, redirect and
  initial-target scope checks, and CLI pre-resolution (now
  non-blocking). Timeout, NXDOMAIN, no address records, and
  resolver failure are worded distinctly.
- **Data permissions**: an existing data directory is validated and
  tightened to `0700` on POSIX (best-effort, warning when it cannot
  be); database, migration backups, log, enrichment caches, and
  reports are `0600` where feasible. Windows is a graceful no-op.
- **Scope record** stores the full network port list (additive
  `ports`, `ports_count` kept), the `force` flag, and
  `dns_timeout`; `resolved_addresses` is always recorded for
  hostname targets from the scanner's pinned answer.
- **Atomic report writes**: HTML/JSON/SARIF and enrichment caches
  are written to a temporary file and moved into place with
  `os.replace`; a mid-write failure leaves no truncated final file.
- **Enrichment is single-flighted and statused**: concurrent
  CIRCL/KEV/EPSS cache misses make one external request per
  banner/CVE set, and per-source status (ok/unavailable/disabled)
  is recorded (schema migration 7) and shown in the HTML report,
  JSON `enrichment_status`, SARIF properties, and limitations.
- **Risk Index (heuristic)**: the gauge is renamed, with the formula
  and weights published in the README and the report. JSON keeps
  `risk_score` and adds the `risk_index` alias (same value).
- **Honest workload estimate**: labelled approximate, not an upper
  bound, and now includes TLS fan-out (approx. 11 handshakes per
  TLS web port), redirect hops (up to 5 per fetch), credentialed
  collection, and online enrichment request classes. `--rate` also
  paces CIRCL/KEV/EPSS enrichment requests.

### Phase H — packaging

- **CI covers the documented matrix exactly**: Python 3.11/3.12/3.13
  on Ubuntu, 3.13 on Windows and macOS. A new packaging job builds
  the wheel and sdist, checks their contents, installs the wheel
  into a clean venv outside the repository, and smoke-tests the
  installed `secappliance` command from a temporary directory.
- **Windows data directory is no longer doubled** (see
  Compatibility).
- **Exit-code contract documented** in the README: 0 success,
  1 runtime/SecAppliance validation error, 2 the `--fail-on` gate
  met **or** a CLI usage (argument-parser) error (collision
  explicit, kept for compatibility), 130 cancelled. Runtime
  failures exit 1 with one clean `Error: …` line and no traceback
  unless `--verbose`.

## Compatibility / behaviour changes

Read these before upgrading; several are deliberately fail-closed.

- **SEC-02 — credentials are no longer sent to unscanned auth
  ports.** Credentials go only to hosts whose SSH/WinRM port was
  scanned and found open, for every host including single-host
  scans. Scanned-but-closed records `no_service`; never-scanned
  records the new `not_scanned` status (database, JSON
  `collection_status`, HTML, limitations) and nothing is sent.
  Previously an unscanned auth port — and any single-host scan —
  attempted collection anyway. If your workflow relied on that,
  include the auth port in `--ports`. `--creds-all-hosts` is now
  enforced against the final resolved/pinned host set in both the
  CLI and the scanner, so a hostname resolving to more than one
  address requires the opt-in.
- **SSH passphrase separation.** With `--ssh-key`,
  `SECAPPLIANCE_PASSWORD` (if set) is the key passphrase only; it is
  no longer also tried as a login password. Key-only setups that
  silently fell back to password auth will now fail authentication
  instead — use a working key, or password auth without
  `--ssh-key`.
- **Cancelled scans**: status `cancelled`, no report, exit code
  **130**. Scripts that treated a Ctrl-C'd run as success (exit 0)
  will now see the cancellation.
- **Risk Index rename**: display wording only. JSON keeps
  `risk_score` and adds `risk_index` with the same value, so
  existing parsers keep working.
- **The `--force` estimate gate trips earlier.** The 10,000,000-
  attempt workload estimate now counts TLS fan-out, redirect hops,
  credentialed collection, and enrichment, so web/TLS-heavy scans
  that previously passed may now require `--force`. The estimate is
  approximate, not an upper bound.
- **Windows data-directory migration.** The data directory is now
  `%LOCALAPPDATA%\SecAppliance`. On first run, data in the legacy
  doubled `%LOCALAPPDATA%\SecAppliance\SecAppliance` directory is
  copied into the single directory (merge, never overwrite, old
  directory never deleted, migration logged). If both hold data the
  new one wins with a warning; a failed copy keeps using the legacy
  directory and retries next run. `SECAPPLIANCE_DATA_DIR` is
  unchanged and still fail-closed.
- **Database migration 7 + backup-abort.** Opening an existing
  database migrates it (migration 7 records per-source enrichment
  status) after a verified pre-migration backup. If that backup
  fails or cannot be verified, the migration now **aborts** instead
  of warning and migrating anyway; an existing backup is verified
  and never overwritten, and a corrupt one aborts instead of being
  trusted. Fresh databases are unaffected. Fix the backup problem
  (permissions, disk space, corrupt `.bak-v<N>` file) and re-run.

## Known limitations

- **TCP-connect only**: no UDP scanning, no OS fingerprinting.
  Banner grabbing on non-HTTP ports is passive.
- **Small offline database**: 7 curated signatures in
  `config/cve_signatures.json`; depth comes from `--online`
  CPE/range matching. Banner matching cannot see distro
  **backported fixes**, so a version match is a lead to verify, not
  proof of vulnerability.
- **Host/SNI pinning tradeoff, now preserved**: connections are
  pinned to scope-validated addresses, but the URL hostname is kept
  for the Host header and TLS SNI, so virtual-hosted sites answer
  for the requested name. The tradeoff that remains is that a name
  whose DNS answer changes mid-scan is not re-resolved — the
  validated, pinned answer is used for the whole scan, by design.
- **Report memory**: reports still materialize hosts/findings in
  memory; pagination/streaming for very large inventories is
  deferred.
- **Static web coverage only**: headers, TLS configuration, and
  Server disclosure. Not tested: SQL injection, XSS, authentication
  bypass, SSRF, file upload, business logic, and API/DAST active
  exploitation. Every report states this in Scan Limitations.
- Discovery can miss firewalled hosts that drop every probe port
  (web ports are always probed; `--discovery-ports` adds more,
  `--no-discovery` stores every address). Non-answering does not
  prove a host is dead.
- Some TLS checks depend on the local OpenSSL build; where a check
  cannot run the report says `not testable`, never clean. SSLv3 and
  TLS 1.3 cipher suites are not tested.

## Install / verify

```bash
pipx install git+https://github.com/KyrilosKamal/SecAppliance.git@v3.2.0
secappliance --version   # SecAppliance 3.2.0
python -m pytest -q      # 947 tests, offline
```

Or with pip inside a virtual environment:
`pip install git+https://github.com/KyrilosKamal/SecAppliance.git@v3.2.0`.
SecAppliance is not on PyPI yet. Python 3.11+ required.

---
Authorized use only: scan only systems you own or have written
permission to test. Full history: CHANGELOG.md
