# TODO

## Deferred items

- **Windows data directory is doubled** (`…\SecAppliance\SecAppliance`). Fix with `appauthor=False` plus a migration of the old database. `SECAPPLIANCE_DATA_DIR` gives an explicit path, but the default platformdirs location is unchanged.
- **Weak key / SHA-1 / EC-192 rules are tested with stub facts only**: the `cryptography` backend refuses to build such certificates.
- **Offline CVE database is small** (7 signatures in `config/cve_signatures.json`): expand coverage of classic banner CVEs, each range sourced. (CPE/range online matching and KEV/EPSS enrichment landed in 3.0.0; service probes for silent banners remain planned.)
- **Output formats**: CSV exporter and a `diff` command between two scans. (JSON/SARIF exporters and the `--fail-on <severity>` exit code landed in 3.0.0.)
- **CI quality gates**: lint/type checks and `pip-audit` in CI. (`pyproject.toml` and the `secappliance` console script landed in 3.0.0.)
