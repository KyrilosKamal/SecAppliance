# SecAppliance v3.3.2 — Scope & Assessment Correctness

Patch release (audit 7): five correctness fixes from a full
repository review — two scope-enforcement gaps and three
assessment/reliability defects. No new features, no severity or
scoring changes. A default scan still makes **zero external
calls**; online CVE lookup remains opt-in (`--online`, since
v3.0.0).

## Fixed

- **FIND-03 — redirect DNS rebinding can no longer escape the
  authorized scope.** A redirect to an authorized hostname was
  accepted on hostname equality even when DNS then resolved to an
  address outside the originally approved set. The approved
  address set per hostname is now preserved (supplied from target
  resolution, or pinned at first validated resolution) and every
  redirect/initial answer must stay inside it or an authorized
  network; otherwise the hop is not followed and is recorded as a
  scan limitation.
- **FIND-05 — IPv4-mapped/6to4 addresses no longer bypass IPv4
  exclusions.** `::ffff:10.20.30.40` and 6to4 forms embedding an
  excluded IPv4 address were compared as IPv6 and slipped past
  IPv4 exclusion networks. Scope checks now compare the unwrapped
  IPv4 form, and mapped-form exclusions also match plain IPv4.
- **FIND-04 — operator hostname identity preserved in web scans.**
  A hostname target was web-scanned by IP, so the HTTP Host
  header, TLS SNI and certificate verification named the IP and
  virtual-hosted services were assessed as the default vhost (or
  missed). The operator-supplied hostname is now the web identity,
  pinned to each host row's validated IP; reverse DNS is never
  substituted for it. Finding attribution (target_host/target_ip,
  actual connected peer) is unchanged.
- **FIND-06 — every validated TLS backend assessed.** TLS
  assessment connected to the first answering validated address
  only, so a misconfigured second backend behind one name (for
  example a redirect destination) went unreported. Each validated
  address now gets its own pinned certificate/protocol/cipher
  assessment with per-peer-IP attribution; a backend that cannot
  be assessed is a stated not-tested limitation, never silently
  represented by another backend.
- **FIND-07 — banner-read cancellation no longer leaks the
  socket.** `scan_port` now closes the connection in a `finally`,
  including when cancelled during banner reading.

Exclusion enforcement, per-hop DNS validation, connection
pinning, timeouts, rate limiting, credential handling and the
offline default are otherwise unchanged. The CI coverage gate
ratchets from 84% to 89% (measured 90.09%).

## Compatibility

- **Additive only.** No schema change (schema v8), no report
  format change; existing HTML/JSON/SARIF consumers keep working.
- **Stricter scope, by design.** Redirects whose DNS answers move
  outside the originally approved set are now not followed and
  reported as limitations. If a target legitimately rotates
  addresses mid-scan, authorize the network or re-run.
- **More complete TLS results.** Multi-address endpoints may now
  produce per-backend findings that a single-backend check missed.
  That is the correction, not a scoring change.

## Known limitations

- **Teredo addresses are not unwrapped** in exclusion checks:
  their embedded fields do not plainly name the destination.
- Where a producing connection's peer address is unavailable,
  the finding records the IP as **unknown** rather than guessing
  from DNS answers (since v3.3.1).
- **TCP-connect only**: no UDP scanning, no OS fingerprinting.
  Banner grabbing on non-HTTP ports is passive; service probes
  for silent banners remain planned.
- **Small offline database**: 7 curated signatures in
  `config/cve_signatures.json`; depth comes from `--online`
  CPE/range matching. Banner matching cannot see distro
  **backported fixes**, so a version match is a lead to verify,
  not proof of vulnerability.
- **Static web coverage only**: headers, TLS configuration, and
  Server disclosure. Not tested: SQL injection, XSS,
  authentication bypass, SSRF, file upload, business logic, and
  API/DAST active exploitation. Every report states this in
  Scan Limitations.
- Not on PyPI yet: install is from GitHub (below).

## Install / verify

```bash
pipx install git+https://github.com/KyrilosKamal/SecAppliance.git@v3.3.2
secappliance --version   # SecAppliance 3.3.2
python -m pytest -q      # 1007 tests, offline, 90.09% coverage
```

Or with pip inside a virtual environment:
`pip install git+https://github.com/KyrilosKamal/SecAppliance.git@v3.3.2`.
SecAppliance is not on PyPI yet. Python 3.11+ required.

---
Authorized use only: scan only systems you own or have written
permission to test. Full history: CHANGELOG.md
