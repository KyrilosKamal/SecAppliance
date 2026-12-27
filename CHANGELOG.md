## [Unreleased] — Security remediation

- Redirect scope enforcement by resolved IP with connection pinning (SEC-01).
- IPv4-mapped IPv6 normalization in scope/exclusions (SEC-02).
- Standards-compliant TLS hostname matching (SEC-03) and certificate chain trust validation with self-signed/untrusted findings (SEC-04); revocation unsupported and reported as such.
- Release pipeline: tag-push-only publishing, no asset overwrite, SHA-pinned actions, bare-filename SHA256SUMS (SEC-05).
- SECURITY.md supported versions corrected to 4.0.x (SEC-06).

## [4.0.1] — Report & first-run fixes (2026-12-27)

- HTML report rebuilt to the executive layout: header, scope table, Risk
  Index with grade badge, KPI strip, open-ports table, finding cards,
  online CVE table, scan limitations.
- Signature databases are embedded in the binary, so `cargo install`
  works without a `config/` directory beside the executable (on-disk
  files still take precedence).
- Top-level `--help` now explains the scan flags and shows examples.
- Docs: fixed `cargo install --git` command (package name, not `--path`).

## [4.0.0] — Rust Edition (2026-12-27)

- Complete Rust rewrite in a Cargo workspace (`crates/secappliance-*`):
  core, network, scanner, web, tls, vuln, auth, windows, storage, report, cli.
- **Breaking**: WinRM removed (no `pywinrm`, no `-a winrm`,
  no `--allow-insecure-winrm-http`). Windows assessment is now OpenSSH +
  PowerShell (`--windows-assessment`, `--ssh-port`, `--windows-username`,
  `--windows-auth`, `--windows-collect`); SSH host keys are never
  auto-trusted (`--accept-unknown-hosts` removed).
- SQLite schema v8 table set preserved; `.bak-v<N>` backup before migration.
- Exit codes 0/1/2/130 and `--format html|json|sarif|all`, `--fail-on` preserved.
- Live Windows platform validation (Server 2019/2022, Windows 10/11)
  is still pending; Windows assessment is unit-tested with fakes and
  the live suite is ready in `docs/WINDOWS_VALIDATION.md`.
- CI hardening: GitHub Actions moved to Node 24 majors
  (`checkout@v7`, `upload-artifact@v7`, `download-artifact@v8`); the
  release-packaging matrix also builds on pull requests/manual dispatch
  (publishing stays tag-only); Docker smoke asserts non-root execution
  and that no Python interpreter is present in the image.
- `chrono` removed (unmaintained, RUSTSEC-2026-0543); timestamps use
  std time only. All documented build/test commands use `--locked`.

# Changelog

All notable changes to SecAppliance are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/). Engineering detail (problem, fix and
how each change was verified) is in [docs/REVIEW_FIXES.md](docs/REVIEW_FIXES.md).

## [Unreleased]

## [3.4.2] - 2026-12-15

Patch release: confirmed items from three independent re-audits of
v3.4.1 (ChatGPT/Claude/DeepSeek, 39 claims verified claim-by-claim;
no Critical/High). Decision-gated items are not in this patch.

### Fixed
- **Local-policy port blocks are not "closed" (R1).** `EPERM`/`EACCES`
  (local firewall/EDR/VPN policy) now record not-tested partial
  coverage with a limitation, like resource exhaustion. `EINVAL`
  stays closed.
- **Explicit SSH timeouts (SEC-01).** `banner_timeout=15`,
  `auth_timeout=30`, `channel_timeout=15` passed explicitly; a
  stalled channel-open no longer sits on Paramiko's 3600 s default.
- **TLS per-address floor (R2).** Pinned-connect attempts get at
  least 2 s each (was budget/addresses, e.g. 0.38 s at 8 records),
  with an overall cap of budget + floor.
- **CIRCL per-page timeout (R3).** Timeout applies per page, not
  over all pages plus rate waits; a later-page timeout keeps
  gathered records and states the truncation limitation.
  First-page timeout remains an outage.
- **Log sanitizer bidi/zero-width (R5).** U+200B-200F, U+202A-202E,
  U+2066-2069 and U+FEFF are escaped in log values.
- Stats annotation widened to `Dict[str, Any]` (R8); IPv6/root
  test skips for contributor environments (R9).

## [3.4.1] - 2026-12-14

Patch release: the three remaining multi-model audit decisions
(rows 29/37/6), taken at the recommended defaults.

### Changed
- **CGNAT is no longer internal (row 29, behavior change).**
  `100.64.0.0/10` removed from internal ranges: it is ISP shared
  address space, so scanning it now requires
  `--i-have-authorization`, like public space.
- **`--concurrency` flag (row 37).** Maximum concurrent port-scan
  connections, default 200 (unchanged), still clamped to the
  process file-descriptor budget. `--rate` default stays 0
  (unlimited), documented as bounded by concurrency/timeouts.
- **CIRCL pagination (row 6).** Online lookups fetch pages of 25
  (`page`/`per_page`) up to a 200-record cap (was 25); hitting the
  cap states the truncation limitation. Extra pages acquire the
  shared `--rate` limiter and count as calls.

## [3.4.0] - 2026-12-14

Minor release (multi-model audit, Phases C+D): collector/local-data
hardening and online/reporting fixes from four independent audits
of v3.3.4 (A+B shipped as v3.3.5). Default scans still make zero
external calls.

### Fixed
- **Bounded SSH/WinRM collection (row 8).** Concurrent stream
  drain (no deadlock), 4 MB cap with truncation as a stated parse
  limitation, total deadline, exit-status failure never success.
- **Data-dir ownership (row 7).** Symlinked/other-owned data dirs
  rejected (env) or skipped (candidates); temp fallback is unique
  `mkdtemp`, never the predictable shared path.
- **Perms races (row 30).** Log/DB created 0600, dirs 0700, legacy
  migration doesn't follow symlinks, shared output dir warns.
- **Warnings (rows 24, 25, 31).** WinRM invalid-certs, env key
  passphrase, and broad `--ssh-key` permissions all warn.
- **platformdirs (row 28)** non-import errors log distinctly;
  **row 17** pinned_connect owns timeout; **row 19** enrichment
  session timeout; **row 20** unknown severity -> LOW.
- **Online amplification (row 5).** Known-product allowlist only
  (`HTTP/1.1` never queried), 50 distinct-lookup cap per scan,
  empty results count, cap hit is a stated limitation.
- **SARIF (row 40)** partialFingerprints + bracketed IPv6 URIs;
  README code-scanning claim softened until upload-tested.
- **WAL (row 14)** with standalone verified migration backups and
  owner-only sidecars; **CI actions SHA-pinned (row 23)**;
  live CI badge + IPv6 skip helper (row 41); SECURITY.md
  wire-presentation / at-rest / verbose-log sentences
  (rows 43, 47, 48).

## [3.3.5] - 2026-12-14

Patch release (multi-model audit, Phases A+B): hostile-input and
silent false-clean fixes verified from four independent audits of
v3.3.4. No new features; default scans still make zero external
calls.

### Fixed
- **NAT64/IPv4-compatible `--exclude` bypass (row 1).**
  `64:ff9b::10.0.0.1`, `64:ff9b:1:a00:1::` and `::10.0.0.1` slipped
  past `10.0.0.0/8`. All transition forms unwrap in normalization,
  classification and counting, both directions; `::`/`::1` never
  unwrap; Teredo and RFC 6052 network-specific prefixes remain
  documented non-unwrapped.
- **Special-use DNS guard (row 2).** Hostname answers landing on
  loopback, link-local/metadata, multicast or unspecified space
  are dropped and stated (localhost→loopback and RFC1918 stay
  allowed; IP literals are the operator's explicit choice).
- **Banner ReDoS / digit cap / alias boundary (rows 3, 26, 35).**
  Banner parsing caps input at 256 chars; version digit runs over
  18 are unparseable instead of raising; offline aliases require
  a left word boundary (`xnginx` no longer matches).
- **Log injection + Rich markup crash (rows 13, 27).** Log
  formatters escape control characters centrally; interpolated
  console values are markup-escaped.
- **Port errors as "closed" (row 4).** Resource exhaustion
  retries with backoff, then records not-tested/partial instead
  of closed; concurrency clamps to the fd budget.
- **TLS honesty (rows 10, 11, 12).** Probe timeouts state
  not-tested and are not cached; trust-handshake failures state
  trust not assessed; HTTPS→HTTP downgrades are a Medium finding
  plus limitation.
- **Port dedup + pre-resolved re-filter (rows 9, 16).**

## [3.3.4] - 2026-12-13

Patch release (audit 9): exact mapped-target host counting and
explicit TLS certificate-inspection failure states. No new
features; default scans still make zero external calls.

### Fixed
- **Audit-9 NEW-04 — IPv4-mapped host counting undercounted.**
  `count_hosts()` normalized a mapped target to IPv4, so
  `::ffff:192.0.2.0/120` counted 254 (the IPv4 /24) while the
  scanner expands the IPv6 range and yields 255 hosts; `/126`
  counted 2 vs the scanner's 3. A `--max-hosts` cap could
  therefore admit one host more than allowed. Mapped targets now
  preserve their original IPv6 host interval (like 6to4 since
  NEW-02), with IPv4 exclusions translated into the mapped
  interval; `/120`, `/126`, `/127` and `/128` counts match
  `network.hosts()` exactly, including the exact `--max-hosts`
  boundary.
- **Audit-9 NEW-05 — TLS failure states were conflated.** A
  connected backend presenting no peer certificate, TLS being
  unavailable on the connection, or a non-`ValueError` analyser
  exception was reported as "could not connect". Certificate
  inspection now ends in an explicit state —
  `connection_failed`, `certificate_missing`,
  `certificate_unparseable`, `certificate_analysis_failed` or
  `certificate_inspected` — each non-inspected state recording
  its own precise not-tested limitation.

## [3.3.3] - 2026-12-13

Patch release (audit 8): scope consistency and TLS reporting
accuracy. No new features; default scans still make zero
external calls.

### Fixed
- **Audit-8 NEW-02 — 6to4 scope classification was inconsistent.**
  Address-level checks unwrapped 6to4 (`2002:0a14:1e28::1` embeds
  10.20.30.40), but `normalize_network()` only unwrapped
  IPv4-mapped networks, so `is_internal_target()` treated a 6to4
  target embedding a private IPv4 as external and `count_hosts()`
  ignored IPv4 exclusions for 6to4 targets (and 6to4 exclusions
  for IPv4 targets). 6to4 networks now normalize to their
  embedded IPv4 network, and host counting translates IPv4
  exclusions into the target's transition-form address space
  without undercounting the IPv6 range the scanner expands.
  Teredo remains deliberately not unwrapped.
- **Audit-8 NEW-03 — unparseable TLS certificate reported as
  inspected.** `_check_ssl_pinned` marked a backend inspected as
  soon as DER bytes arrived; if certificate parsing then failed,
  the not-tested limitation was lost. `_inspect_certificate()`
  now returns success/failure and only a successfully analysed
  certificate counts as inspected; an unparseable certificate
  records a precise not-tested limitation. The
  certificate-inspection limitation no longer overstates that
  protocol/cipher configuration was not assessed — those probes
  run independently and report their own limitations.

### Corrected
- **Audit-8 NEW-01 — v3.3.2 release body.** The published
  v3.3.2 release notes body was corrected after publication
  (owner/repository spelling `KyrilosKamal`); no code or tag
  change.

## [3.3.2] - 2026-12-13

Patch release (audit 7): scope and assessment correctness. No new
features; default scans still make zero external calls.

### Fixed
- **Audit-7 FIND-06 — every validated TLS backend assessed.** TLS
  assessment connected to the first answering validated address only,
  so a misconfigured second backend behind one name (e.g. a redirect
  destination) went unreported. Each validated address now gets its
  own pinned assessment with per-peer-IP attribution; a backend that
  cannot be assessed is a stated not-tested limitation.
- **Audit-7 FIND-07 — banner-read cancellation leaked the writer.**
  `scan_port` now closes the connection in a `finally`, including on
  cancellation.
- **Audit-7 FIND-04 — operator hostname identity in web scans.** A
  hostname target was web-scanned by IP, so Host/SNI/certificate
  verification named the IP and virtual-hosted services were missed.
  The operator-supplied hostname is now the web identity, pinned to
  each host row's validated IP; reverse DNS is never substituted.
  Findings keep correct target_host/target_ip attribution.
- **Audit-7 FIND-03 — redirect DNS-rebinding scope escape.** A redirect
  to an authorized hostname was accepted on hostname equality even when
  DNS then resolved outside the originally approved address set. The
  approved set per hostname is now preserved (supplied from
  target-resolution, or pinned at first validated resolution) and every
  redirect/initial answer must stay inside it or an authorized network;
  otherwise the hop is not followed and is recorded as a limitation.
- **Audit-7 FIND-05 — IPv4-mapped/6to4 exclusion bypass.**
  `::ffff:10.20.30.40` and 6to4 forms embedding an excluded IPv4
  address bypassed IPv4 exclusions. Scope checks now compare the
  unwrapped IPv4 form (and mapped-form exclusions match plain IPv4).
  Teredo is not unwrapped (its embedded fields do not plainly name the
  destination).

### Changed
- Coverage gate ratcheted 84% -> 89% (measured 90.09%; a 90% floor
  would leave under 0.1pt margin for platform-specific skips).

## [3.3.1] - 2026-12-13

Patch release (audits 4 and 5): correct endpoint attribution for
web/TLS findings. No new features; default scans still make zero
external calls.

### Fixed
- **Audit-5 FIND-02 — actual connected peer IP attribution.**
  `target_ip` was the endpoint's first scope-validated DNS address
  (`validated[0]`), which is not necessarily the address that
  answered when a hostname resolves to several validated addresses.
  Findings now record the actual peer of the connection that
  produced them: HTTP header findings from the aiohttp connection
  transport, TLS certificate findings from the inspection writer,
  verified-handshake findings from the specific address that
  presented the rejected certificate, and protocol/cipher findings
  from their own probe connections. An unknown peer stays NULL and
  is shown explicitly as unknown in HTML/JSON/SARIF — never
  substituted with another endpoint's IP. No schema change
  (migration-8 columns reused); legacy rows are unchanged. Scope,
  DNS validation, pinning, SNI and authorization are unchanged.
- **Audit-4 FIND-01 — redirect endpoint target attribution.**
  `scan_host()` stored every web finding under the original host's
  `host_id`, so TLS/header findings from a final redirect endpoint
  inherited the original host's IP address in reports. Findings now
  carry their actual endpoint identity (`target_host`, `target_ip`,
  `target_url`, `original_url`, `final_url`; schema migration 8,
  additive and nullable — legacy rows report under the host identity
  exactly as before). HTML groups and labels findings by the
  effective target IP; JSON findings and SARIF results/properties
  carry the endpoint identity additively. Scope, DNS validation,
  pinning and authorization behavior are unchanged.

## [3.3.0] - 2026-12-13

Audit-3 release (Phases I, K, L): TLS pinning + final-endpoint
assessment, report streaming, and sample report/screenshot
regeneration. Default scans still make zero external calls; online
CVE lookup remains opt-in (`--online`).

### Fixed
- **Audit-3 Phase I — TLS pinning + final-endpoint assessment**
  (external audit, verified in code; audit-3 IDs, unrelated to the
  earlier SEC-04/WEB-04 notes):
  - SEC-04 (P1): TLS probes no longer bypass the validated DNS pin.
    Certificate inspection, the verified handshake, the protocol and
    cipher probes and the non-standard-port TLS probe previously
    connected to the hostname, letting system DNS answer again at
    connect time — a changed answer could take the scanner to an
    address that was never scope/exclusion-checked. The validated
    address set is now preserved per endpoint (initial target and
    final redirect endpoint) from HTTP/redirect validation and every
    TLS connection is pinned to it, with the hostname preserved as
    SNI / certificate hostname. With no validated set available the
    TLS check is recorded as not tested (fail closed, no system-DNS
    fallback); IP-literal targets connect to that IP.
  - WEB-04 (P2): an https -> https redirect now assesses the final
    TLS endpoint, not only the original. TLS assessment follows the
    final URL regardless of the original scheme: a differing final
    endpoint inside the authorized scope/web ports is assessed with
    findings attributed to the final host and the original URL as
    context (the original endpoint is still assessed too, deduped per
    endpoint, and an endpoint that gets its own iteration is not
    probed twice); a final endpoint outside the scope/web ports is
    recorded as a not-tested limitation, as in the WEB-01
    http -> https branch.
- **Audit-3 Phase K — report streaming** (external audit, verified
  in code; audit-3 PERF-02, the report-materialization residual
  deferred since PERF-01):
  - PERF-02: report generation no longer materializes complete
    datasets. For a file-backed database, `generate_reports` streams
    in a worker thread over a read-only connection: paginated
    (`fetchmany`) retrieval, one aggregate pass for totals/Risk
    Index/recommendations/SARIF rules/gate counts, then per-format
    re-streaming — incremental JSON and SARIF encoding and chunked
    HTML rendering (Jinja `generate()` over lazy paginated
    iterables) — written atomically in chunks (`0600`, temp file +
    `os.replace`, as before). Peak memory tracks page size plus
    per-distinct-title grouping state, not inventory size: a
    synthetic 5,000-host / 50,000-finding scan generates all three
    reports (~200 MB of output) with ~62 MB peak process RSS,
    versus ~932 MB of traced allocations on the materializing path.
  - Report content, schema and ordering are unchanged: streamed
    HTML/JSON/SARIF are byte-identical to the previous builders on
    the same database, modulo the generation timestamp (pinned by
    regression tests; primary-key tiebreakers now make previously
    unspecified tie order deterministic). Risk Index, coverage,
    limitations, enrichment status and `gate_findings` are identical.
  - `generate_reports` now returns `findings_count` and per-severity
    `gate_counts` instead of materialized findings lists
    (`gate_count_at_or_above` drives `--fail-on`); report formats are
    validated before any file is written. The materializing builders
    remain as the compatibility/reference path for in-memory or fake
    databases. Residual: grouping state (recommendation targets,
    SARIF rules) scales with distinct finding titles/targets, and
    the HTML/JSON host inventory holds one page of hosts at a time.

### Changed
- **Audit-3 Phase L — sample report + screenshot regeneration**:
  `docs/sample-report.html` and `docs/report-screenshot.png` were
  regenerated from a current loopback fixture scan (expired
  self-signed TLS service, plain HTTP service and SSH banner on
  127.0.0.1, offline mode, operator `sample`), so they show the
  current report layout and the **Risk Index (heuristic)** wording
  instead of the pre-rename "Risk Score". Every finding in the
  sample is produced by the scanner against those local fixture
  services; no external data is presented. A regression test guards
  the committed sample against going stale again.

## [3.2.0] - 2026-12-13

Security and reliability release: audit-2 Phases E–H (security
hardening, detection correctness, reliability, packaging). Default
scans still make zero external calls; online CVE lookup remains
opt-in (`--online`).

### Fixed
- **Audit-2 Phase H — packaging, data directory, exit codes**
  (external audit, verified in code):
  - CI: Python 3.12 joins the test matrix (Ubuntu 3.11/3.12/3.13,
    Windows 3.13, macOS 3.13), backing the README's 3.11–3.13 claim
    exactly. A new packaging job builds the wheel and sdist
    (`python -m build`), checks their contents, installs the wheel
    into a clean venv outside the repository, and smoke-tests the
    installed `secappliance` command (`--version`, `--help`, loopback
    scan with reports asserted) from a temporary working directory.
  - DOC-01: the Windows data directory is no longer doubled —
    `%LOCALAPPDATA%\SecAppliance` via `platformdirs`
    `appauthor=False`. Data in the legacy
    `%LOCALAPPDATA%\SecAppliance\SecAppliance` directory is copied
    into the single directory on first run (merge, never overwrite,
    old directory never deleted, migration logged); if both hold
    data the new one wins with a warning, and a failed copy keeps
    using the legacy directory and retries next run.
    `SECAPPLIANCE_DATA_DIR` is unchanged and still fail-closed.
  - API-01: the exit-code contract is documented in the README —
    0 success, 1 runtime/SecAppliance validation error, 2 the
    `--fail-on` gate met **or** a CLI usage (argument-parser) error
    (collision explicit, kept for compatibility), 130 cancelled.
    Runtime failures now exit 1 with one clean `Error: …` line and
    no traceback unless `--verbose` (previously an unhandled
    traceback).
- **Audit-2 Phase G — reliability** (external audit, verified in code):
  - Cancellation: Ctrl-C / `KeyboardInterrupt` / `CancelledError`
    during a scan now persists status `cancelled` (never left
    `running`, never `completed`/`failed`) with the coverage and
    limitations gathered so far, generates no report, prints a clear
    message and exits **130** (previously exit 0, and a cancelled
    coroutine could be recorded as `failed`).
  - NET-01: forward DNS is bounded everywhere by the new
    `--dns-timeout` (default 2.0s, shared with reverse DNS) via
    `asyncio.wait_for` — hostname pinning, web redirect/initial-target
    scope checks and CLI pre-resolution (now non-blocking). Timeout,
    NXDOMAIN (name does not exist), no address records and resolver
    failure are worded distinctly in limitations and CLI errors.
  - DATA-01: an existing data directory is validated and tightened
    to `0700` on POSIX (best-effort, warning when it cannot be);
    the database, migration backups, log, enrichment caches and
    reports are `0600` where feasible. Windows is a graceful no-op.
  - SCOPE-01: the scope record stores the full network port list
    (additive `ports`, `ports_count` kept), the `force` flag and
    `dns_timeout`, and `resolved_addresses` is always recorded for
    hostname targets from the scanner's pinned answer, not only
    when the CLI pre-resolved.
  - Atomic report writes: HTML/JSON/SARIF (and enrichment caches)
    are written to a temporary file in the same directory and moved
    into place with `os.replace`; a mid-write failure leaves no
    truncated final file.
  - ENRICH-01: concurrent CIRCL/KEV/EPSS cache misses are
    single-flighted (one external request per banner/CVE set), and
    per-source status (`circl`/`kev`/`epss`: ok/unavailable/disabled,
    schema migration 7) is recorded and shown in the HTML report,
    JSON `enrichment_status`, SARIF properties and limitations.
  - RISK-01: the gauge is presented as **Risk Index (heuristic)**
    with the formula and weights published in the README and the
    report; JSON keeps `risk_score` and adds the `risk_index` alias.
  - PERF-01: the workload estimate is honest — labelled approximate,
    not an upper bound — and includes TLS fan-out (approx. 11
    handshakes per TLS web port), redirect hops (up to 5 per fetch),
    credentialed collection and online enrichment request classes.
    The 10,000,000-attempt `--force` gate therefore trips earlier
    than the old hosts × ports math for web/TLS-heavy scans.
    `--rate` now also paces CIRCL/KEV/EPSS enrichment requests.
- **Audit-2 Phase F — detection correctness** (external audit, verified
  in code):
  - CVE-01: hyphen/tilde pre-releases are preserved
    (`1.0.0-rc1` < `1.0.0`, `1.0.0-alpha.2`, beta/dev/snapshot/pre),
    attached forms still work, distro suffixes (`2.4.57-1ubuntu` ==
    `2.4.57`) and `+build` metadata are still discarded, and an
    unrecognized suffix is ambiguous — never final-release equality,
    with confidence downgraded in offline/online matching. Banner
    parsing keeps pre-releases so they cannot match final-release CVEs.
  - CVE-02: proper CPE 2.3 parsing — backslash-escaped colons and
    backslashes in components, wildcard `*` is at most a
    low-confidence informational match (never high), NA `-` never
    matches, and part/vendor/product are validated against the
    queried product (a record for a different product does not match
    or fall back to a product-only guess).
  - CVE-03: online lookup truncation is reported — stats record
    records returned and a cap-hit flag, and a capped lookup adds a
    "results are not complete" limitation to HTML/JSON/SARIF.
  - WEB-01: HSTS is evaluated on the final HTTPS response after an
    http→https redirect; the final endpoint's TLS is assessed when it
    is inside the authorized scope/web ports and otherwise stated as
    not tested in the limitations. Findings preserve original + final
    URL and are attributed to the final protocol/port.
  - WEB-02: effective CSP — `script-src` overrides `default-src` for
    scripts, `script-src-elem`/`-attr` and `style-src` chains are
    considered, duplicate directives are first-wins, multiple CSP
    headers intersect (a weak source is a finding only when every
    policy effectively allows it), and a nonce/hash makes
    `'unsafe-inline'` ineffective for scripts per spec.
  - WEB-03: Referrer-Policy `unsafe-url` is a valid-but-weak Low
    finding (`weak_header`); the last recognized token wins.
  - TLS-02: self-signed is reported only when the signature verifies
    with the certificate's own key (`cryptography` is already a
    declared dependency); issuer == subject alone is self-issued,
    recorded in facts but not a self-signed finding.
- **Audit-2 Phase E — security hardening** (external audit, verified in code):
  - SEC-01: redirect destinations are always resolved and
    exclusion-checked — same-host and authorized-hostname hops no longer
    bypass resolution. Any excluded address in the answer (mixed
    A/AAAA included) rejects the hop. Each hop's connection is pinned
    to the validated addresses via a per-fetch aiohttp resolver
    (`PinnedResolver`, no DNS cache, no connection reuse), with the URL
    hostname preserved for the Host header and TLS SNI; an unvalidated
    hostname fails closed instead of using system DNS. The initial web
    target is validated and pinned the same way.
  - SEC-02: credentialed collection is fail-closed for every host,
    single-host scans included. Credentials are sent only when the auth
    port was scanned and found open; scanned-but-closed records
    `no_service`, never-scanned records the new `not_scanned` status
    (DB, JSON `collection_status`, HTML, limitations). Previously an
    unscanned auth port — and any single-host scan — attempted
    collection anyway. `--creds-all-hosts` is now enforced against the
    final resolved/pinned host set in both the CLI and the scanner, so
    a hostname resolving to more than one address requires the opt-in.
  - SEC-03: the SSH key passphrase is a separate credential field from
    the login password. Key mode passes `passphrase=` to paramiko and
    does not pass `password` at all, so there is no password-auth
    fallback with the passphrase; both secrets are scrubbed from logs
    and error details.
  - DB-01: a failed or unverifiable pre-migration database backup now
    aborts the migration (previously it logged a warning and migrated
    anyway). The backup is taken before any DDL, written to a temporary
    sibling, verified (exists, non-empty, SQLite header, `quick_check`),
    and only then moved into place; an existing backup is verified and
    never overwritten, and a corrupt one aborts instead of being
    trusted. Fresh databases are unaffected.

## [3.1.1] - 2026-12-13

### Fixed
- **Closed web ports no longer mark scans partial.** aiohttp wraps a
  refused connection in `ClientConnectorError`, so the bare
  `ConnectionRefusedError` skip handler never fired and any scan with a
  closed uncovered web port (8080/8443) was reported `partial` with
  web failures. A refused connection proves no web service is there:
  it is now recorded as skipped (still stated in limitations), while
  other connector errors remain failures. Found in the v3.1.0
  post-release install smoke. 2 regression tests (789 total).

## [3.1.0] - 2026-12-12

### Added
- **Project website** (`docs/index.html`): single-file landing page for
  GitHub Pages (privacy-first positioning, install/quick-start, honest
  limitations), served from `docs/` with `.nojekyll`. Live at
  https://kyriloskamal.github.io/SecAppliance/ (GitHub Pages enabled,
  serving `main` → `docs/`).
- **Website install steps**: the site's Install section is now a numbered
  four-step guide (check Python 3.11+, pick pipx / pip-in-venv / clone,
  verify with `secappliance --version`, first scan) matching the README.

### Fixed
- **Audit Phase A — scope enforcement** (external audit, verified in code):
  - SEC-03: range-size limit is now address-count based (65,536) for both
    families; an IPv6 /64 no longer slips past the old prefix-length check.
  - SEC-04: host counting uses range arithmetic; a fully excluded large
    range counts instantly instead of enumerating every address.
  - SEC-01: HTTP redirects are followed manually (max 5 hops) with every
    destination scope-checked; out-of-scope/excluded redirects are not
    contacted and are recorded as scan limitations, and header findings
    are attributed to the final URL.
  - SEC-02: hostname targets are resolved once, excluded resolved
    addresses are dropped, and connections are pinned to the approved
    addresses; the resolution is recorded in the scope and limitations.
  - NET-02: a single target whose selected ports are all closed still gets
    its uncovered web ports assessed.
  - Verified with 35 regression tests plus 2 end-to-end integration tests
    (CLI → scope/resolution/exclusion → banner scan → web/TLS → offline
    CVE → HTML/JSON/SARIF → `--fail-on` exit → limitations; 683 tests
    total).

  - **Audit Phase B — detection correctness** (external audit, verified
    in code):
    - TLS-01: a certificate expired less than 24 hours ago is reported as
      expired (High), not "expiring soon"; expiry state comes from the
      exact timestamp.
    - TLS-03: not-yet-valid certificates produce a dedicated finding with
      activation/check timestamps.
    - TLS-02: scanning by IP reports a mismatch only when the certificate
      carries IP SANs for other addresses; DNS-only certificates stay
      unflagged.
    - WEB-01: IPv6 literals (including zone ids) are bracketed in every
      constructed URL.
    - WEB-02: security headers are validated by value — `HSTS max-age=0`,
      invalid X-Frame-Options/X-Content-Type-Options, weak CSP directives
      and invalid Referrer-Policy are findings carrying the observed
      value. Referrer-Policy is now checked (Low).
    - WEB-03: CSP `frame-ancestors` suppresses the missing
      X-Frame-Options finding; missing CSP is Medium, not High.
    - TLS-04: the TLS-port probe tolerates legacy TLS, so a TLS-1.0-only
      service on a nonstandard port is identified as TLS, not HTTP.
    - INV-01: handshake resets/EOF are `not_testable`, never proof a
      protocol is rejected.
    - INV-02: certificate errors classify by OpenSSL verify code first,
      message text only as fallback.
    - CVE-01: high-confidence online CVE version-range matches appear in
      SARIF and trip `--fail-on`; low-confidence product-only matches
      remain informational and never gate. Totals/risk-score exclusion
      unchanged.
    - CVE-03: offline matches on distro-suffixed banner versions are
      medium confidence with a possible-backport note.

- **Audit Phase C — reliability & honesty** (external audit, verified
    in code):
    - REL-01: host scans and web assessments are counted
      (attempted/succeeded/failed/skipped, with affected targets and
      reasons in Scan Limitations); any failure makes the scan status
      `partial` instead of unconditional `completed`, other hosts
      continue, and counters persist with the scan (schema migration 6,
      `coverage_json`). Ordinary skips (discovery-dead, closed web
      port) do not make a scan partial. Backward compatible: old scans
      report completeness as unknown; `completed` keeps its meaning.
    - REL-02/INV-03: credentialed collection returns a structured
      result (success, success-zero, auth/connection/permission/
      unsupported/parse/timeout/command failure) and the caller
      branches on it — success-zero is never `failed`. WinRM null
      connections normalize to `[]` and a failing
      `Get-NetTCPConnection` is classified, not a silent empty success;
      SSH checks the `ss` exit status/stderr and falls back to
      `netstat` when `ss` is missing.
    - INV-05: both signature files are validated at load by a shared
      validator (required fields, severity enum, duplicates, CVE
      ranges); invalid entries are dropped and recorded as scan
      limitations. An invalid severity is never silently INFO.
    - RISK-01: port-exposure findings carry `source: exposure` in
      HTML/JSON/SARIF with a separate subtotal; wording states protocol
      configuration (SMB dialect, RDP NLA) was not verified.
      Severities unchanged.
    - RISK-02: a coverage/completeness line beside the risk gauge
      (probed/alive, host and web counters, skipped/not-testable,
      offline/online). Failures shrink coverage, never the score.
    - WEB-04: static web-coverage note in report limitations, README
      and website — tested headers/TLS/Server disclosure vs explicitly
      untested SQL injection, XSS, authentication bypass, SSRF, file
      upload, business logic and API/DAST.
    - DOC-01: `SECURITY.md` rewritten to match the implementation
      (3.0.x supported, `--online` opt-in, exact CIRCL/KEV/EPSS
      endpoints and data sent, 7-day caches, local storage, credential
      handling, insecure options).
    - DOC-02: `docs/TODO.md` stale CI-quality line removed; audit
      phase state synced.
    - CVE-04: product-only online matches are labelled informational,
      excluded from the Online CVEs KPI (separate subtotal; total also
      reported) and their severity tag states the version was not
      confirmed. JSON summary gains additive fields;
      `online_cve_findings_count` now counts confirmed matches only.
    - Verified with 38 regression tests plus 1 end-to-end integration
      test (injected host + web failure → `partial` + completeness,
      malformed signatures, structured success-zero collection,
      exposure subtotal, coverage note, HTML/JSON/SARIF, `--fail-on`;
      774 tests total).

  - **Audit Phase D — polish** (external audit, verified in code):
    - **Discovery (NET-01):** new `--discovery-ports` adds probe ports to
      the defaults (22, 80, 443, 445, 3389), and requested web ports are
      always unioned into the discovery set, so a host answering only on
      e.g. 8080 is no longer skipped as dead. Reports state that
      non-answering does not prove a host is dead/offline. The effective
      probe set is recorded in the scan scope.
    - **Deduplication (NET-03):** overlapping targets (`/24` + `/25` +
      single address, hostname resolving into a range) scan each expanded
      address once. The seen set is bounded by the 65,536-address cap
      unless `--force` is used.
    - **Bounded web scheduling (NET-05):** web assessments run at most
      the configured web-concurrency-many live host tasks regardless of inventory
      size; no task-per-host creation.
    - **Workload preflight (PERF-02):** every run prints a workload
      estimate (hosts × ports, plus discovery/web attempts and the
      `--rate` time floor) before touching the filesystem; estimates
      above 10,000,000 connection attempts are refused without `--force`.
    - **IPv6 display (INV-04):** `format_target` brackets IPv6 literals
      (`[2001:db8::1]:443`, zone ids percent-encoded) in recommendations,
      SARIF URIs/names/messages, finding hosts, limitations and the HTML
      template. Raw ip/port fields are unchanged.
    - **Report performance (PERF-01, safe wins only):** identical banners
      are matched against the offline CVE DB once per report,
      recommendation target dedup is O(1), and signature DB info is read
      once. Totals unchanged. Residual: the report still materializes
      hosts/findings in memory; pagination/streaming remains deferred.
    - 12 regression tests + 1 end-to-end integration test (787 total).

## [3.0.0] - 2026-12-12

Stable production release: packaging, JSON/SARIF output, detection depth,
credentialed/CI hardening, and a privacy-first default.

### Breaking
- **Online CVE lookup is now opt-in.** A default scan makes **zero
  external calls** — no CIRCL, no CISA KEV, no FIRST EPSS — and uses only
  the local signature database. Pass `--online` to enable online
  enrichment (banner/version strings then leave the machine).
  **Migration:** scripts that relied on the old online-by-default
  behaviour must add `--online`. `--offline` still works as an explicit
  offline switch; combining `--online` and `--offline` is an error.
  Reports record the mode and state in Scan Limitations when online
  sources were not queried, so absence of online findings is never read
  as a clean result.
- A warning is printed when the credential password comes from
  `SECAPPLIANCE_PASSWORD` (visible in the process environment); the
  no-echo prompt is preferred.

### Added
- **CI and supply-chain hardening (Phase 5).** New `quality` CI job:
  ruff lint (pyflakes-equivalent + pycodestyle errors + bugbear; the one
  duplicate dict key it found is fixed), mypy on the gradual scope in
  `pyproject.toml` (`core/versioning.py`, `core/enrichment.py`,
  `utils/scope.py` — clean), pip-audit over the pinned runtime and dev
  dependencies (no known vulnerabilities at introduction), and a
  coverage gate (floor 84%, measured 86.3%, ratchets up only). Test
  matrix now also runs Windows and macOS (Python 3.13) alongside Linux
  3.11/3.13. `.github/dependabot.yml` watches pip and GitHub Actions
  weekly. SARIF output is validated in tests against the vendored
  official SARIF 2.1.0 JSON schema (offline, no network).
- **Credentialed collection hardening (Phase 4).** SSH key authentication
  via `--ssh-key`/`--key-file` (requires `-u` and `-a ssh`, validated
  before any filesystem access; `SECAPPLIANCE_PASSWORD` becomes the key
  passphrase and no prompt is shown; agent/key discovery disabled so
  unrelated identities are never used silently). WinRM endpoints now
  bracket IPv6 literals (`https://[2001:db8::10]:5986/wsman`).
  Transport errors and remote stderr are scrubbed of the password before
  logging. Mocked WinRM/SSH tests (success, auth failure, timeout,
  malformed output, endpoint/cert selection) lift
  `core/remote_collector.py` coverage from 60% to 91%.
- **Detection depth (Phase 3).** Real version parsing/comparison and
  affected-range matching (`core/versioning.py`) replace text-prefix
  comparison everywhere. The 7 offline CVE signatures moved from code
  into the versioned data file `config/cve_signatures.json`
  (db version/date shown in reports; a missing/corrupt file becomes a
  scan limitation, not a silent "no CVEs"), matched by range so fixed
  versions no longer flag. Online CIRCL records are matched against
  their CPEs and version ranges, each finding labelled
  `cpe`/`range`/`exact` (high confidence) or `product`-only (low).
  Banner parsing and the CPE vendor/product map now cover IIS, vsftpd,
  Exim, Postfix, Samba and MySQL alongside OpenSSH/Apache/nginx.
  Matched online CVEs are enriched with CISA KEV status and FIRST EPSS
  scores (7-day cache, fail-open to "Unknown", known-exploited first;
  database migration 5). Default and `--offline` scans make zero network calls (see Breaking).
- **JSON and SARIF report formats** (`--format html|json|sarif|all`,
  default `html`, unchanged): all formats are built from the same findings
  list as the HTML report, so totals, breakdown and risk score always
  agree, and `--format all` writes them with one
  `Report_<scan_id>_<timestamp>` stem. The JSON report is versioned
  (`schema_version: 1`) and carries scan metadata, summary, findings,
  recommendations, offline/online CVE findings, scan limitations,
  collection status and the hosts/ports inventory. The SARIF 2.1.0 report
  deduplicates rules by finding title, maps CRITICAL/HIGH → `error`,
  MEDIUM → `warning`, LOW/INFO → `note`, and locates each result at the
  affected `ip:port` URI (no fabricated file paths or line numbers).
  Neither format contains credentials.
- **`--fail-on critical|high|medium|low`**: after the reports are
  written, exit with code 2 if any finding is at or above the threshold
  (0 otherwise; 1 remains usage/scan errors), for CI gating. Invalid
  `--format`/`--fail-on` values are rejected before any filesystem access.
- **`pyproject.toml`** (setuptools): the project is now installable with
  `pip install .` / `pipx install git+https://github.com/KyrilosKamal/SecAppliance.git`,
  providing a `secappliance` console command (`main:app`). The version is
  single-sourced from `main.__version__`; the pinned runtime dependencies are
  declared identically to `requirements.txt` (a test enforces the match), and
  `config/signatures.json` plus `reporting/templates/` ship as package data,
  so an installed copy works outside the repository. `requirements.txt` and
  `python main.py` keep working unchanged.
- **Sample report** (`docs/sample-report.html`, sanitized loopback scan) and a
  screenshot of it in the README.
- Draft v2.6.0 release notes (`docs/release-notes-v2.6.0.md`).

### Fixed
- **Recommendations cover every finding.** They were grouped from
  port-exposure findings only, so a scan whose findings were web/TLS or
  CVE matches showed "No specific recommendations identified…" despite
  having findings (visible in the sample report). Findings now carry
  description/remediation for web and CVE sources too, and
  recommendations group all of them.
- README accuracy: `config/signatures.json` holds header/port/SSL
  finding rules, not CVEs (offline CVE signatures are the separate
  `config/cve_signatures.json`).

## [2.6.0] - 2026-12-12

TLS hardening release. All changes are additive: existing commands keep working
and existing databases are migrated (and backed up) automatically.

### Added
- **`SECAPPLIANCE_DATA_DIR`** selects the data directory (database, log, migration
  backups). It wins over the platform location; `~` and relative paths are
  resolved; an unusable value is an error, never a silent fallback.
- **Certificate analysis** (`core/tls_scanner.py`): key type and size, signature
  algorithm, SAN list, validity, and new findings for certificates expiring within
  30 days, weak keys (RSA < 2048, EC < 224, DSA) and weak signatures (SHA-1, MD5),
  each with the evidence inline.
- **TLS protocol checks**: TLS 1.0 and 1.1 enabled, and no modern TLS (1.2/1.3).
  Every probe has three outcomes - accepted, rejected or not testable - and a
  baseline handshake runs first, so a flaky or non-TLS port is never reported as
  "protocol disabled".
- **Weak cipher groups**: NULL, EXPORT, RC4, DES, 3DES and anonymous suites,
  probed with a client pinned to TLS 1.2, only after TLS 1.2 was confirmed. A
  finding requires the negotiated cipher to belong to the group, and groups the
  local OpenSSL cannot offer are reported as not testable.
- **Scan limitations**: checks that could not run (and the permanent note that
  SSLv3 and TLS 1.3 cipher suites are not tested) are stored with the scan
  (database migration 4, `scans.notes_json`) and shown in a "Scan limitations" box
  in the report, so a skipped check is never read as a clean result.
- `docs/smoke_test.py --tls`: real loopback end-to-end check for the TLS output.
- `SECURITY.md`, `CONTRIBUTING.md`, `.gitattributes`.

### Changed
- Hostname matching runs **only for hostname targets**. Scanning by IP no longer
  reports `hostname_mismatch` (it fired on almost every healthy certificate).
- Totals and risk scores can differ from v2.5.0 reports of the same scan, because
  the new TLS findings are counted.
- `REVIEW_FIXES.md` moved to `docs/REVIEW_FIXES.md`; the README now links to this
  changelog instead of embedding the release history.
- Source files normalised to LF line endings.

### Fixed
- A rate-limiter test depended on exact event-loop timing and failed on Python
  3.11; it now waits (bounded) for the condition. The product code was unaffected.
- Test certificates and keys are written only inside the pytest working directory;
  key material is ignored by git.

### Behavior to know about
- **Online CVE lookup is still on by default**: banner and version strings are sent
  to `vulnerability.circl.lu` unless you pass `--offline`.
- Reports show the operator name, the scope and the limitations, so sharing a
  report shares that metadata.
- TLS 1.0/1.1 and RC4/EXPORT/DES/3DES results depend on the scanning machine's
  OpenSSL. Where it cannot test them the report says so.

## [2.5.0] - 2026-12-09

### Added
- **Host discovery** before port scanning (`--no-discovery`, `--discovery-timeout`):
  only hosts that answer are stored, scanned and counted.
- **Scope controls**: `--exclude`, `--max-hosts`, `--rate`, `--i-have-authorization`
  (an attestation recorded with the scan), `--operator`.
- **`--creds-all-hosts`**: credentials for a range are refused without it, and are
  only sent to hosts whose SSH/WinRM port was scanned and found open (`no_service`
  status otherwise).
- **Schema migrations** (`schema_version`), one transaction each, with an automatic
  `<name>.bak-v<N>` copy of an existing database before it is migrated.
- Per-host connection rows (`active_connections.host_id`) and a Host column in the
  report; the operator and scope are recorded with every scan (never credentials).
- Report: grouped recommendations with affected `ip:port` targets and remediation
  text, honest empty states, **Hosts Alive** and **Hosts Probed** KPIs.

### Changed
- One findings list drives the total, the breakdown and the risk score; port
  exposure findings are included. Online CVE matches stay out of the score.
- Ports are scanned through a bounded worker pool and hosts through a concurrency
  limit instead of one coroutine per port.
- Web scans only test ports that are open (or that the port scan never covered).
- Reverse DNS is bounded and can never drop a host or delay process exit.
- `is_local` recognises the machine's own interface addresses.

### Fixed
- Multi-host detection counted `/31` as a single host, which let credentials reach
  two hosts without `--creds-all-hosts`.
- The "Excellent Security Posture" box no longer appears when no host answered.

## [2.4.0] - 2026-12-09

### Added
- Host discovery, bounded port and host concurrency, bounded reverse DNS, web
  scanning restricted to listening ports, and the Hosts Alive / Hosts Probed
  report numbers (the 2.5.0 work in its first form).

## [2.3.2] - 2026-12-09

### Fixed
- **TLS certificate inspection**: the peer certificate is read as DER via the
  `ssl_object` extra info and parsed with `cryptography`; expiry date, days left
  and self-signed status now work (the old unverified probe always got `{}`).
- **SSH `ss` parsing** no longer raises `IndexError` on a 5-column row; handles UDP,
  IPv6, wildcard peers and the process column; bounded exec timeout; client closed
  in `finally`.
- **One clean error** for invalid ports (previously an extra empty error line).
- **Data directory fallback** when the per-user directory cannot be created;
  arguments are validated before any filesystem access.
- **Anchored service detection** (`"Welcome to my sshop"` is no longer SSH) and a
  single port map.
- **Case-insensitive SLA text** in the report, with one SLA legend per CVE table.
- **No ANSI colour codes** when output is not a terminal or `NO_COLOR` is set.

## [2.3.1] - 2026-12-07

### Fixed
- CI: the `--offline` test asserted on rendered `--help` text, which depends on the
  terminal width; it now checks the command signature.

## [2.3.0] - 2026-12-07

### Added
- `--offline` flag: no outbound CVE request at all. Online lookup stays the default
  and the bundled signatures remain the always-available fallback.
- The report states whether online lookup was disabled or CIRCL was unreachable.
- CIRCL request failures are counted separately from "no matching CVEs".

## [2.2.0] - 2026-12-07

### Added
- Offline pytest suite and CI on Python 3.11 and 3.13; `--version` flag; `LICENSE`.
- TLS probing for non-standard web ports instead of inferring HTTPS from the port.
- Connection status distinguishes `skipped`, `failed` and `permission_denied`.

### Changed
- Certificate findings use human-readable titles; PyInstaller spec fixed.

## [2.1.0] - 2026-11-09

### Added
- Online CVE layer (CIRCL API) with a 7-day SQLite cache and client-side version
  filtering; derived ports are labelled instead of being shown as connections.

## [2.0.0] - 2026-11-08

### Security
- Plaintext WinRM disabled by default (`--allow-insecure-winrm-http`); the
  `--password` flag removed (use `SECAPPLIANCE_PASSWORD` or the prompt); SSL checks no
  longer report `verified=True` after a failed handshake.

### Changed
- Batched SQLite transactions and indexes, an `asyncio.Lock` around writes, no
  event-loop blocking in SSH/WinRM, psutil and DNS calls; per-user data paths via
  `platformdirs`; pinned requirements; CVE findings counted in the risk score.

[2.6.0]: https://github.com/KyrilosKamal/SecAppliance/releases/tag/v2.6.0
[2.5.0]: https://github.com/KyrilosKamal/SecAppliance/releases/tag/v2.5.0
[2.4.0]: https://github.com/KyrilosKamal/SecAppliance/releases/tag/v2.4.0
[2.3.2]: https://github.com/KyrilosKamal/SecAppliance/releases/tag/v2.3.2
[2.3.1]: https://github.com/KyrilosKamal/SecAppliance/releases/tag/v2.3.1
[2.3.0]: https://github.com/KyrilosKamal/SecAppliance/releases/tag/v2.3.0
[2.2.0]: https://github.com/KyrilosKamal/SecAppliance/releases/tag/v2.2.0
[2.1.0]: https://github.com/KyrilosKamal/SecAppliance/releases/tag/v2.1.0
[2.0.0]: https://github.com/KyrilosKamal/SecAppliance/releases/tag/v2.0.0
