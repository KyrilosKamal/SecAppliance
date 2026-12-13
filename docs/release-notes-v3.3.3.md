# SecAppliance v3.3.3 — Scope Consistency & TLS Reporting

Patch release (audit 8): two correctness fixes from the v3.3.2
re-review — one scope-classification inconsistency and one TLS
reporting inaccuracy. No new features, no severity or scoring
changes. A default scan still makes **zero external calls**;
online CVE lookup remains opt-in (`--online`, since v3.0.0).

## Fixed

- **NEW-02 — 6to4 scope classification is now consistent.**
  Address-level exclusion checks already unwrapped 6to4
  (`2002:0a14:1e28::1` embeds 10.20.30.40), but network-level
  normalization only unwrapped IPv4-mapped networks. A 6to4
  target embedding a private IPv4 was therefore treated as
  external by the internal-target check, and host counting
  ignored IPv4 exclusions for 6to4 targets (and 6to4 exclusions
  for IPv4 targets). 6to4 networks now normalize to their
  embedded IPv4 network (`2002:0a00::/24` is `10.0.0.0/8`), and
  host counting translates IPv4 exclusions into the target's
  transition-form address space without undercounting the IPv6
  range the scanner actually expands.
- **NEW-03 — an unparseable TLS certificate is no longer
  reported as inspected.** A backend was marked inspected as
  soon as certificate DER bytes arrived; if parsing then
  failed, the not-tested limitation was silently lost. Only a
  successfully parsed and analysed certificate now counts as
  inspected, and an unparseable certificate records a precise
  not-tested limitation for that backend. The
  certificate-inspection limitation also no longer overstates
  that protocol/cipher configuration was not assessed — those
  probes run independently and report their own limitations.

## Corrected

- **NEW-01 — v3.3.2 release body.** The published v3.3.2
  release notes body was corrected after publication
  (owner/repository spelling `KyrilosKamal`); no code or tag
  change.

Scope, exclusion enforcement, per-hop DNS validation,
connection pinning, SNI/certificate hostname, timeouts, rate
limiting, cancellation, credential handling and the offline
default are otherwise unchanged. The CI coverage gate remains
89% (measured 90.27%).

## Compatibility

- **Additive only.** No schema change (schema v8), no report
  format change; existing HTML/JSON/SARIF consumers keep
  working.
- **Consistent scope, by design.** A 6to4 target embedding an
  internal IPv4 no longer needs the authorization attestation
  an external target requires, and `--max-hosts`/workload
  counting now subtracts transition-form exclusions the
  scanner would have applied per address.
- **More accurate TLS limitations.** A backend whose
  certificate cannot be parsed now appears as not tested for
  certificate checks instead of silently clean.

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
pipx install git+https://github.com/KyrilosKamal/SecAppliance.git@v3.3.3
secappliance --version   # SecAppliance 3.3.3
python -m pytest -q      # 1022 tests, offline, 90.27% coverage
```

Or with pip inside a virtual environment:
`pip install git+https://github.com/KyrilosKamal/SecAppliance.git@v3.3.3`.
SecAppliance is not on PyPI yet. Python 3.11+ required.

---
Authorized use only: scan only systems you own or have written
permission to test. Full history: CHANGELOG.md
