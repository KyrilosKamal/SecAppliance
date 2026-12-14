# SecAppliance v3.3.4 — Counting & TLS Failure States

Patch release (audit 9): two correctness fixes from the v3.3.3
re-review — one host-counting undercount and one TLS reporting
conflation. No new features, no severity or scoring changes. A
default scan still makes **zero external calls**; online CVE
lookup remains opt-in (`--online`, since v3.0.0).

## Fixed

- **NEW-04 — IPv4-mapped targets are counted exactly.**
  `count_hosts()` normalized a mapped target to IPv4, so
  `::ffff:192.0.2.0/120` counted 254 hosts (the IPv4 /24) while
  the scanner expands the IPv6 range itself and yields 255;
  `/126` counted 2 against the scanner's 3. A `--max-hosts` cap
  could therefore admit one host more than the operator allowed.
  Mapped targets now preserve their original IPv6 host interval
  (as 6to4 targets already did since NEW-02), and IPv4
  exclusions are translated into the mapped interval. Counts
  for `/120`, `/126`, `/127` and `/128` match
  `network.hosts()` exactly, including the exact `--max-hosts`
  boundary.
- **NEW-05 — TLS certificate-inspection failures are explicit.**
  A connected backend presenting no peer certificate, TLS being
  unavailable on the connection, or an unexpected analyser
  exception was reported as "could not connect", hiding what
  actually failed. Inspection now ends in one explicit state —
  `connection_failed`, `certificate_missing`,
  `certificate_unparseable`, `certificate_analysis_failed` or
  `certificate_inspected` — and each non-inspected state records
  its own precise not-tested limitation for that backend.
  Protocol/cipher probes still run independently and report
  their own limitations.

Scope, exclusion enforcement, per-hop DNS validation,
connection pinning, SNI/certificate hostname, timeouts, rate
limiting, cancellation, credential handling and the offline
default are otherwise unchanged. The CI coverage gate remains
89% (measured 90.22%).

## Compatibility

- **Additive only.** No schema change (schema v8), no report
  format change; existing HTML/JSON/SARIF consumers keep
  working.
- **Exact host caps.** A mapped target at the `--max-hosts`
  boundary is now refused/allowed by the count the scanner
  would actually expand; a scan previously admitted one host
  over a cap set to the old undercount will now be refused.
- **More accurate TLS limitations.** A backend with a missing,
  unparseable or unanalysable certificate is named as such
  instead of as unreachable.

## Known limitations

- **Teredo addresses are not unwrapped** in scope checks:
  their embedded fields do not plainly name the destination.
- Where a producing connection's peer address is unavailable,
  the finding records the IP as **unknown** rather than
  guessing from DNS answers (since v3.3.1).
- **TCP-connect only**: no UDP scanning, no OS fingerprinting.
  Banner grabbing on non-HTTP ports is passive; service probes
  for silent banners remain planned.
- **Small offline database**: 7 curated signatures in
  `config/cve_signatures.json`; depth comes from `--online`
  CPE/range matching. Banner matching cannot see distro
  **backported fixes**, so a version match is a lead to verify,
  not proof of vulnerability.
- **Static web coverage only**: headers, TLS configuration,
  and Server disclosure. Not tested: SQL injection, XSS,
  authentication bypass, SSRF, file upload, business logic,
  and API/DAST active exploitation. Every report states this
  in Scan Limitations.
- Not on PyPI yet: install is from GitHub (below).

## Install / verify

```bash
pipx install git+https://github.com/KyrilosKamal/SecAppliance.git@v3.3.4
secappliance --version   # SecAppliance 3.3.4
python -m pytest -q      # 1037 tests, offline, 90.22% coverage
```

Or with pip inside a virtual environment:
`pip install git+https://github.com/KyrilosKamal/SecAppliance.git@v3.3.4`.
SecAppliance is not on PyPI yet. Python 3.11+ required.

---
Authorized use only: scan only systems you own or have written
permission to test. Full history: CHANGELOG.md
