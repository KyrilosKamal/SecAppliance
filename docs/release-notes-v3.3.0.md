# SecAppliance v3.3.0 — TLS Pinning, Final-Endpoint Assessment & Report Streaming

Audit-3 release (Phases I, K, L): a TLS scope-validation fix, a
detection-coverage fix, report generation that no longer scales
memory with inventory size, and a regenerated sample report. A
default scan still makes **zero external calls**; online CVE lookup
remains opt-in (`--online`, since v3.0.0).

## Highlights

### Phase I — TLS pinning + final-endpoint assessment

- **SEC-04 — TLS probes no longer bypass the validated DNS pin.**
  HTTP and redirect fetches were already pinned to scope-validated
  addresses, but every TLS connection — certificate inspection, the
  verified handshake, the protocol/cipher probes and the
  non-standard-port TLS probe — connected to the hostname, letting
  system DNS answer again at connect time. A changed answer could
  have taken the scanner to an address that was never
  scope/exclusion-checked. The validated address set is now
  preserved per endpoint (initial target and final redirect
  endpoint) and every TLS connection is pinned to it, with the
  hostname preserved as SNI / certificate hostname. With no
  validated set available the TLS check is recorded as not tested
  (fail closed, no system-DNS fallback); IP-literal targets connect
  to that IP.
- **WEB-04 — an https → https redirect now assesses the final TLS
  endpoint**, not only the original. TLS assessment follows the
  final URL regardless of the original scheme: a differing final
  endpoint inside the authorized scope/web ports is assessed with
  findings attributed to the final host and the original URL as
  context (the original endpoint is still assessed too, deduped per
  endpoint, and an endpoint that gets its own iteration is not
  probed twice); a final endpoint outside the scope/web ports is
  recorded as a not-tested limitation, as in the http → https
  branch.

### Phase K — report streaming (PERF-02)

- **Report generation no longer materializes complete datasets.**
  For a file-backed database, `generate_reports` streams in a
  worker thread over a read-only connection: paginated
  (`fetchmany`) retrieval, one aggregate pass for totals / Risk
  Index / recommendations / SARIF rules / gate counts, then
  per-format re-streaming — incremental JSON and SARIF encoding
  and chunked HTML rendering — written atomically in chunks
  (`0600`, temp file + `os.replace`, as before).
- **Measured:** a synthetic 5,000-host / 50,000-finding scan
  generates all three reports (~200 MB of output) with ~62 MB peak
  process RSS, versus ~932 MB of traced allocations on the
  previous materializing path (tracemalloc peak on the streaming
  path: ~9 MB). Peak memory now tracks page size plus
  per-distinct-title grouping state, not inventory size.
- **Output is unchanged:** streamed HTML/JSON/SARIF are
  byte-identical to the previous builders on the same database,
  modulo the generation timestamp (pinned by regression tests;
  primary-key tiebreakers now make previously unspecified tie
  order deterministic). Risk Index, coverage, limitations,
  enrichment status and `gate_findings` are identical.

### Phase L — sample report + screenshot regeneration

- `docs/sample-report.html` and `docs/report-screenshot.png` were
  regenerated from a current loopback fixture scan (expired
  self-signed TLS service, plain HTTP service and SSH banner on
  127.0.0.1, offline mode, operator `sample`), so they show the
  current report layout and the **Risk Index (heuristic)** wording
  instead of the pre-rename "Risk Score". Every finding in the
  sample is produced by the scanner against those local fixture
  services; no external data is presented.

## Compatibility / behaviour changes

- **No report schema change.** HTML/JSON/SARIF content, schema and
  ordering are unchanged (byte-identical output on the same
  database, modulo the generation timestamp). Existing parsers
  keep working, including JSON `risk_score` / `risk_index`.
- **Internal API change:** `generate_reports` now returns
  `findings_count` and per-severity `gate_counts` instead of
  materialized findings lists (`gate_count_at_or_above` drives
  `--fail-on`), and report formats are validated before any file
  is written. This affects code importing SecAppliance internals;
  the CLI contract (flags, exit codes, report files) is unchanged.
- **TLS checks fail closed without a validated address set.** A
  hostname whose addresses cannot be scope-validated records the
  TLS check as not tested instead of connecting via system DNS.
  Scans of resolvable, in-scope targets are unaffected.
- **More TLS findings are possible on redirecting HTTPS sites:**
  the final endpoint is now assessed as well as the original, so
  totals and the Risk Index can rise for such targets. That is
  previously-missed coverage, not a scoring change.

## Known limitations

- **TCP-connect only**: no UDP scanning, no OS fingerprinting.
  Banner grabbing on non-HTTP ports is passive; service probes for
  silent banners remain planned.
- **Small offline database**: 7 curated signatures in
  `config/cve_signatures.json`; depth comes from `--online`
  CPE/range matching. Banner matching cannot see distro
  **backported fixes**, so a version match is a lead to verify, not
  proof of vulnerability.
- **Report grouping state**: streaming removed the
  inventory-proportional materialization, but recommendation
  grouping (distinct targets per title) and SARIF rules still
  scale with distinct finding titles/targets, and the
  materializing builder path remains for in-memory/fake databases.
  A disk-spooled grouping pass would remove the last
  inventory-proportional state.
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
- Not on PyPI yet: install is from GitHub (below).

## Install / verify

```bash
pipx install git+https://github.com/KyrilosKamal/SecAppliance.git@v3.3.0
secappliance --version   # SecAppliance 3.3.0
python -m pytest -q      # 972 tests, offline
```

Or with pip inside a virtual environment:
`pip install git+https://github.com/KyrilosKamal/SecAppliance.git@v3.3.0`.
SecAppliance is not on PyPI yet. Python 3.11+ required.

---
Authorized use only: scan only systems you own or have written
permission to test. Full history: CHANGELOG.md
