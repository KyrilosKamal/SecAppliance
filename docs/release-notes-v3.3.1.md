# SecAppliance v3.3.1 — Correct Endpoint Attribution

Patch release (audits 4 and 5): two correctness fixes to how
web/TLS findings are attributed to the endpoint that produced
them. No new features, no severity or scoring changes. A default
scan still makes **zero external calls**; online CVE lookup
remains opt-in (`--online`, since v3.0.0).

## Fixed

- **FIND-01 — final redirect endpoint findings no longer inherit
  the original host's IP.** `scan_host()` stored every web finding
  under the original host's `host_id`, so TLS/header findings from
  a final redirect endpoint were reported under the original
  host's IP address. Findings now carry their actual endpoint
  identity — `target_host`, `target_ip`, `target_url`,
  `original_url`, `final_url` — stored per finding (schema
  **migration 8**, additive and nullable). HTML groups and labels
  findings by the effective target IP; JSON findings and SARIF
  results/properties carry the endpoint identity additively.
- **FIND-02 — `target_ip` is the actual connected peer, not the
  first validated DNS answer.** When a hostname resolves to
  several scope-validated addresses, the first answer is not
  necessarily the address that answered. Findings now record the
  peer of the connection that produced them: HTTP header findings
  from the aiohttp connection transport, TLS certificate findings
  from the inspection connection, verified-handshake findings
  from the specific address that presented the rejected
  certificate, and protocol/cipher findings from their own probe
  connections. An unknown peer stays NULL and is shown explicitly
  as unknown in HTML/JSON/SARIF — never substituted with another
  endpoint's IP. No schema change (migration-8 columns reused).

Scope, exclusion enforcement, per-hop DNS validation, connection
pinning, SNI/certificate hostname, timeouts, rate limiting,
cancellation, credential handling and the offline default are
unchanged.

## Compatibility

- **Additive only.** Report identity fields are new; existing
  HTML/JSON/SARIF consumers keep working, including JSON
  `risk_score` / `risk_index`.
- **Legacy databases unchanged.** Migration 8 adds nullable
  columns; previously stored findings report under the host
  identity exactly as before (byte-identical output), with no
  guessed backfill of historical target information.
- **Attribution can change for redirecting / multi-address
  targets** — findings now appear under the endpoint and peer
  that actually produced them. That is the correction, not a
  scoring change.

## Known limitations

- Where a producing connection's peer address is unavailable
  (for example an injected session or a transport without
  peername), the finding records the IP as **unknown** rather
  than guessing from DNS answers.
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
pipx install git+https://github.com/KyrilosKamal/SecAppliance.git@v3.3.1
secappliance --version   # SecAppliance 3.3.1
python -m pytest -q      # 985 tests, offline, 90.00% coverage
```

Or with pip inside a virtual environment:
`pip install git+https://github.com/KyrilosKamal/SecAppliance.git@v3.3.1`.
SecAppliance is not on PyPI yet. Python 3.11+ required.

---
Authorized use only: scan only systems you own or have written
permission to test. Full history: CHANGELOG.md
