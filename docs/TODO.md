# TODO

## Deferred items

- **Windows data directory is doubled** (`…\SecAppliance\SecAppliance`). Fix with `appauthor=False` plus a migration of the old database. `SECAPPLIANCE_DATA_DIR` gives an explicit path, but the default platformdirs location is unchanged.
- **Weak key / SHA-1 / EC-192 rules are tested with stub facts only**: the `cryptography` backend refuses to build such certificates.
- **Online CVE lookup is on by default**: banner and version strings go to `vulnerability.circl.lu` unless `--offline` is passed. Consider making it opt-in (`--online`) in the next major version.
- **CVE matching is crude**: the online layer compares the first two version components as text and the offline database has a handful of signatures. Planned: CPE-based lookup with real version ranges (NVD), CISA KEV and EPSS enrichment.
- **Output formats**: CSV exporter and a `diff` command between two scans. (JSON/SARIF exporters and the `--fail-on <severity>` exit code landed in the Unreleased Phase 2 change.)
- **CI quality gates**: lint/type checks and `pip-audit` in CI. (`pyproject.toml` and the `secappliance` console script landed in the Unreleased packaging change.)
