# SecAppliance v3.1.0 — Audit Hardening

Four audit phases (scope enforcement, detection correctness,
reliability & honesty, polish) on top of v3.0.0. The theme: a report
must never imply a check passed when it did not run, and a finding
must never claim more than was verified. Default scans still make
**zero external calls**; online CVE/KEV/EPSS enrichment remains
opt-in via `--online`.

## Highlights

- **Partial scans are labelled partial.** Host/web
  attempted/succeeded/failed/skipped counters with affected targets
  and reasons are recorded (schema migration 6); any failure makes
  the status `partial`, never unconditional `completed`. A
  coverage/completeness line sits beside the risk gauge — failures
  shrink coverage, not the score.
- **Structured credentialed collection.** SSH/WinRM collection now
  distinguishes success, success-with-zero-connections, auth failure,
  connection failure, permission denied, unsupported, parse error,
  timeout and command failure. WinRM null results and
  `Get-NetTCPConnection` failures are classified, SSH checks `ss`
  exit status/stderr with a `netstat` fallback. Success-zero is
  never reported as failure.
- **Exposure honesty.** Port-exposure findings carry
  `source: exposure` with a separate subtotal in HTML/JSON/SARIF and
  wording that protocol configuration (SMB dialect, RDP NLA, …) was
  not verified. Severities unchanged.
- **Scope enforcement.** Redirects are followed manually with every
  destination scope-checked; hostname targets are resolved once and
  pinned (excluded resolved addresses are never contacted);
  range-size limits are address-count based for IPv4 and IPv6; host
  counting is range arithmetic.
- **Detection correctness.** TLS expiry/not-yet-valid, IP-SAN
  mismatch rules, IPv6 URL bracketing, security-header value
  validation (including Referrer-Policy), CSP `frame-ancestors`,
  legacy-TLS probe tolerance, `not_testable` handshake states,
  verify-code-first certificate classification, high-confidence
  online CVE matches in SARIF/`--fail-on`, distro-backport
  medium-confidence labelling. Product-only online matches are
  labelled informational and excluded from the Online CVE KPI.
- **Signature validation.** Both signature files are validated at
  load (required fields, severity enum, duplicates, affected
  ranges); invalid entries are dropped with a scan limitation —
  an invalid severity is never silently INFO.
- **Discovery & workload.** New `--discovery-ports`; requested web
  ports are always discovery probes, so an 8080-only host is not
  skipped as dead; non-answering is stated as not-proven-dead.
  Overlapping targets scan each address once. Web scheduling is
  bounded regardless of inventory size. Every run prints a workload
  estimate (hosts × ports + discovery/web, with the `--rate` floor);
  estimates above 10,000,000 attempts need `--force`.
- **IPv6 display.** `[2001:db8::1]:443` bracketing in
  recommendations, SARIF, finding hosts, limitations and the HTML
  report; raw ip/port fields unchanged.
- **Docs.** `SECURITY.md` rewritten to match the implementation
  exactly (supported versions, `--online` endpoints and data sent,
  7-day caches, local storage, credential handling, insecure
  options). Reports carry a static web-coverage note: headers/TLS/
  Server disclosure are tested; SQL injection, XSS, auth bypass,
  SSRF, file upload, business logic and API/DAST are not.

## Compatibility notes

- JSON report fields are additive, except the Online CVE KPI count
  now counts confirmed matches only (product-only matches have their
  own subtotal). Finding `source` for port exposure is now
  `exposure` (was `port`).
- Scan status can now be `partial`; scripts checking for exactly
  `completed` should treat `partial` as "finished with failures —
  see limitations".
- Database schema migrates automatically to v6 (backup taken first,
  as with previous migrations). Old scans report completeness as
  unknown.
- `--force` also covers workloads above 10,000,000 attempts.

## Known limitations

TCP-connect only (no UDP, no OS fingerprinting); banner-based
identification cannot see distro backported fixes; the offline CVE
database holds 7 curated signatures (depth comes from `--online`);
hostname pinning means HTTP Host/TLS SNI use the pinned IP, so
virtual-hosted sites may return their default vhost; reports
materialize hosts/findings in memory (pagination deferred); the
Windows data directory is doubled (`…\SecAppliance\SecAppliance`,
use `SECAPPLIANCE_DATA_DIR` for an explicit path).

## Install

```bash
pipx install git+https://github.com/KyrilosKamal/SecAppliance.git@v3.1.0
# or
pip install git+https://github.com/KyrilosKamal/SecAppliance.git@v3.1.0
```

Not on PyPI. `python main.py` from a clone keeps working.

## Verify

```bash
secappliance --version   # SecAppliance 3.1.0
python -m pytest -q      # 787 tests, offline
```

787 offline tests; CI on Ubuntu (Python 3.11/3.13), Windows and
macOS, plus a quality job (ruff, mypy, pip-audit, coverage gate).

---
Authorized use only: scan only systems you own or have written
permission to test. Full history: CHANGELOG.md
