# SecAppliance v3.4.1 — Scope & Concurrency Decisions

Patch release closing the three remaining multi-model audit
decisions (rows 29/37/6), taken at the recommended defaults.
A default scan still makes **zero external calls**; online CVE
lookup remains opt-in (`--online`, since v3.0.0).

## Changed

- **CGNAT is no longer internal (row 29, behavior change).**
  `100.64.0.0/10` is ISP shared address space, not your LAN, so it
  was removed from the internal ranges: scanning it now requires
  `--i-have-authorization`, like public space. Transition forms
  embedding a CGNAT address (e.g. `::ffff:100.64.0.1`) follow.
- **`--concurrency` flag (row 37).** Maximum concurrent port-scan
  connections, default 200 (unchanged), validated ≥ 1, and still
  clamped to the process file-descriptor budget where the
  platform exposes one. `--rate` keeps its default of 0
  (unlimited), now documented as bounded by `--concurrency` and
  timeouts.
- **CIRCL pagination (row 6).** The CIRCL Vulnerability-Lookup API
  paginates list endpoints with `page`/`per_page`, so online
  lookups now fetch pages of 25 up to a **200-record cap** (was a
  single 25-record page). A short page stops fetching; hitting
  the cap states the truncation limitation in the report. Extra
  pages acquire the shared `--rate` limiter and count as calls.

## Known limitations

- **Teredo and RFC 6052 network-specific NAT64 prefixes are not
  unwrapped** in scope checks.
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
pipx install git+https://github.com/KyrilosKamal/SecAppliance.git@v3.4.1
secappliance --version   # SecAppliance 3.4.1
python -m pytest -q      # 1104 tests, offline, 89.95% coverage
```

Or with pip inside a virtual environment:
`pip install git+https://github.com/KyrilosKamal/SecAppliance.git@v3.4.1`.
SecAppliance is not on PyPI yet. Python 3.11+ required.

---
Authorized use only: scan only systems you own or have written
permission to test. Full history: CHANGELOG.md
