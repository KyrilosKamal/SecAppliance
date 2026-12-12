# TODO

## Audit phases

- **Phase A — scope enforcement** (SEC-01..04, NET-02): done, merged.
- **Phase B — detection correctness** (TLS/WEB/INV-01/02, CVE-01/03): done, merged.
- **Phase C — reliability & honesty** (REL-01/02, INV-03/05, RISK-01/02,
  WEB-04, DOC-01/02, CVE-04): PR #20, CI green, merge pending.
- **Phase D — polish** (NET-01/03/05, PERF-01/02, INV-04): implemented
  in `fix/audit-phase-d-polish`; see `docs/REVIEW_FIXES.md`.

## Deferred items

- **Windows data directory is doubled** (`…\SecAppliance\SecAppliance`). Fix with `appauthor=False` plus a migration of the old database. `SECAPPLIANCE_DATA_DIR` gives an explicit path, but the default platformdirs location is unchanged.
- **Weak key / SHA-1 / EC-192 rules are tested with stub facts only**: the `cryptography` backend refuses to build such certificates.
- **Offline CVE database is small** (7 signatures in `config/cve_signatures.json`): expand coverage of classic banner CVEs, each range sourced. (CPE/range online matching and KEV/EPSS enrichment landed in 3.0.0; service probes for silent banners remain planned.)
- **Output formats**: CSV exporter and a `diff` command between two scans. (JSON/SARIF exporters and the `--fail-on <severity>` exit code landed in 3.0.0.)

- **Report pagination/streaming** for very large inventories
  (PERF-01 residual: safe wins done in Phase D; the report still
  materializes hosts/findings in memory).
