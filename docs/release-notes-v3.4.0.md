# SecAppliance v3.4.0 — Collector, Online & Reporting Hardening

Minor release (multi-model audit, Phases C+D): collector and
local-data hardening plus online/reporting fixes, verified
claim-by-claim from four independent model audits of v3.3.4
(Phase A+B shipped as v3.3.5). A default scan still makes
**zero external calls**; online CVE lookup remains opt-in
(`--online`, since v3.0.0).

## Fixed — Phase C: collector & local data

- **Bounded credentialed collection.** SSH stdout/stderr now drain
  concurrently (sequential draining could deadlock), each stream
  is capped at 4 MB with truncation reported as a parse limitation
  instead of silently parsing partial output, one total deadline
  covers reads + exit status, and an exit-status failure is a
  failure — never success. WinRM output over the cap is likewise
  a stated parse error.
- **Data-directory ownership.** A symlinked data directory or one
  owned by another local user is rejected (explicit
  `SECAPPLIANCE_DATA_DIR` errors; implicit candidates are skipped
  with a warning). The temp fallback is a unique `mkdtemp`
  directory, never the predictable shared `SecAppliance` path.
- **Permission races.** Log and database files are created
  owner-only (0600) from the first byte, directories 0700;
  legacy migration no longer follows symlinks; an existing
  broader-permission output directory warns instead of being
  silently used or force-tightened.
- **Credential warnings.** A key passphrase taken from
  `SECAPPLIANCE_PASSWORD` now warns like the password case;
  `--ssh-key` files with group/other permissions warn;
  `--accept-invalid-certs` (WinRM) warns at runtime that the TLS
  certificate is not validated.
- **platformdirs failures are visible.** Only a missing
  platformdirs is silent; other errors log distinctly instead of
  masquerading as "not installed".
- **One-liners:** `pinned_connect` owns its timeout/cleanup (no
  outer `wait_for` socket-leak window); the enrichment session has
  an explicit timeout; unknown severities normalize to LOW, not
  INFO, so they cannot escape a `--fail-on low` gate.

## Fixed — Phase D: online & reporting

- **`--online` amplification.** Only known products are queried:
  a hostile banner such as `HTTP/1.1 ...` no longer becomes a
  CIRCL lookup for vendor `http`, and distinct banner lookups are
  capped per scan (50; empty results count toward the cap, cap
  hits are a stated scan limitation).
- **SARIF fingerprints.** Results carry
  `partialFingerprints` (`secappliance/v1`, SHA-256 of
  title+target+source); IPv6 targets use bracketed URIs.
  GitHub code-scanning upload remains unverified and the README
  no longer claims it.
- **SQLite WAL.** The database runs in WAL mode so report readers
  don't block writers across concurrent processes; migration
  backups remain standalone verified files (no WAL sidecars),
  and `-wal`/`-shm` sidecars are kept owner-only.
- **CI supply chain.** `actions/checkout` and
  `actions/setup-python` are pinned to verified commit SHAs.
  README uses a live CI badge instead of a static test count.
- **SECURITY.md** now states the TLS-probe wire-presentation
  caveat, that scan data is not encrypted at rest, and that
  verbose logs are sensitive.

The CI coverage gate remains 89%.

## Compatibility

- **Additive only.** No schema change (schema v8); SARIF gains
  `partialFingerprints`. The database file switches to WAL
  journal mode (transparent to SQLite readers).
- **Behavior changes to know:** symlinked or other-owned data
  directories are refused/skipped; unknown banner products are
  no longer queried online; distinct online lookups cap at 50
  per scan; unknown severities count as LOW.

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
pipx install git+https://github.com/KyrilosKamal/SecAppliance.git@v3.4.0
secappliance --version   # SecAppliance 3.4.0
python -m pytest -q      # 1099 tests, offline, 89.97% coverage
```

Or with pip inside a virtual environment:
`pip install git+https://github.com/KyrilosKamal/SecAppliance.git@v3.4.0`.
SecAppliance is not on PyPI yet. Python 3.11+ required.

---
Authorized use only: scan only systems you own or have written
permission to test. Full history: CHANGELOG.md
