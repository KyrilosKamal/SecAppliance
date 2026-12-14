# SecAppliance v3.3.5 — Hostile-Input & False-Clean Fixes

Patch release (multi-model audit, Phases A+B): correctness and
honesty fixes verified claim-by-claim from four independent model
audits of v3.3.4. No new features. A default scan still makes
**zero external calls**; online CVE lookup remains opt-in
(`--online`, since v3.0.0).

## Fixed — Phase A: hostile input & scope

- **NAT64 / IPv4-compatible exclusion bypass.** `64:ff9b::10.0.0.1`,
  `64:ff9b:1:a00:1::` and `::10.0.0.1` were not excluded by
  `10.0.0.0/8` (only mapped/6to4 unwrapped). All transition forms
  now unwrap in address/network normalization, internal-target
  classification and host counting, in both directions. `::` and
  `::1` never unwrap. RFC 6052 network-specific NAT64 prefixes and
  Teredo remain documented non-unwrapped forms.
- **Banner-parser ReDoS.** A hostile `Server` header made the
  product-token regex quadratic (~0.2 s/host at 8 KB, `--online`
  only). Banner input is capped at 256 characters before parsing.
- **Huge-digit version crash.** A 5000-digit version component hit
  Python's int digit limit and raised out of version comparison.
  Digit runs over 18 (or versions over 128 chars) are unparseable.
- **Offline alias boundary.** `xnginx/1.18.0` matched the nginx
  signature; aliases now require a left word boundary.
- **Log injection.** Banners and remote stderr reached logs raw
  (ANSI clear-screen, OSC, forged CRLF log lines). Log formatters
  now escape control characters centrally.
- **Rich markup crash.** `[/foo]` in a target/port/exception
  crashed the CLI with `MarkupError`; interpolated console values
  are escaped.

## Fixed — Phase B: silent false-clean

- **Port errors reported as "closed".** Local resource exhaustion
  (EMFILE/ENOBUFS/EADDRNOTAVAIL) and unexpected errors now retry
  with backoff where applicable and record a not-tested
  limitation + partial coverage instead of a silent closed port.
  Connection concurrency is clamped to the fd budget
  (`RLIMIT_NOFILE` minus reserve). Refused/timeout/unreachable
  remain ordinary closed/filtered results.
- **Duplicate ports** are deduplicated at parse time (operator order preserved).
- **TLS probe timeout** on a non-standard port was cached as
  "not TLS". Timeouts now record a not-tested limitation and are
  not cached; refused/protocol errors still identify plain HTTP.
- **Certificate-trust handshake failures** (non-certificate
  errors after successful inspection) now state that issuer/
  hostname trust was not assessed.
- **HTTPS→HTTP downgrade redirects** produce an explicit
  Medium finding plus limitation; header posture is still
  evaluated on the final response, and HSTS absence on plaintext
  no longer reads as the HTTPS endpoint being clean.
- **Pre-resolved targets re-filtered.** Caller-supplied pinned
  addresses pass the same exclusion filtering as fresh DNS
  answers inside the scanner.
- **Special-use DNS guard.** Hostname answers landing on
  loopback, link-local (including cloud metadata
  169.254.169.254), multicast or unspecified space are dropped
  and stated, never silently contacted — including NAT64/mapped
  embeddings of those addresses. `localhost` may still resolve
  to loopback, private RFC1918 answers stay allowed for internal
  assessments, and naming the IP literal directly remains the
  operator's explicit choice.

The CI coverage gate remains 89% (measured 90.09%).

## Compatibility

- **Additive only.** No schema change (schema v8), no report
  format change; one new finding type
  (`https_downgrade_redirect`) in existing fields.
- **Behavior changes to know:** a hostname resolving only to
  special-use addresses is now refused (name the IP literal if
  intended); scans that previously read "completed" despite
  resource-exhaustion port errors now read "partial"; duplicate
  ports probe once.

## Known limitations

- **Teredo and RFC 6052 network-specific NAT64 prefixes are not
  unwrapped** in scope checks.
- Where a producing connection's peer address is unavailable,
  the finding records the IP as **unknown** rather than
  guessing from DNS answers (since v3.3.1).
- **TCP-connect only**: no UDP scanning, no OS fingerprinting.
- **Small offline database**: 7 curated signatures; banner
  matching cannot see distro **backported fixes**.
- **Static web coverage only**: headers, TLS configuration,
  and Server disclosure. Not tested: SQL injection, XSS,
  authentication bypass, SSRF, file upload, business logic,
  and API/DAST active exploitation.
- Not on PyPI yet: install is from GitHub (below).

## Install / verify

```bash
pipx install git+https://github.com/KyrilosKamal/SecAppliance.git@v3.3.5
secappliance --version   # SecAppliance 3.3.5
python -m pytest -q      # 1075 tests, offline, 90.09% coverage
```

Or with pip inside a virtual environment:
`pip install git+https://github.com/KyrilosKamal/SecAppliance.git@v3.3.5`.
SecAppliance is not on PyPI yet. Python 3.11+ required.

---
Authorized use only: scan only systems you own or have written
permission to test. Full history: CHANGELOG.md
