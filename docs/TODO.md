# TODO

## Audit phases

- **Audit Phases A–D** (scope enforcement, detection correctness,
  reliability & honesty, polish): done; shipped in v3.1.0 (v3.1.1
  closed-port patch on top).
- **Audit-2 Phases E–H** (security hardening, detection correctness,
  reliability, packaging): done; ship in v3.2.0. See
  `docs/REVIEW_FIXES.md` and `CHANGELOG.md`.

## Deferred items

- **UDP scanning and OS fingerprinting**: not supported; scanning is
  TCP-connect only with passive banner grabbing.
- **Offline CVE database is small** (7 signatures in
  `config/cve_signatures.json`): expand coverage of classic banner
  CVEs, each range sourced. Service probes for silent banners remain
  planned. (CPE/range online matching and KEV/EPSS enrichment landed
  in 3.0.0.)
- **Weak key / SHA-1 / EC-192 rules are tested with stub facts only**:
  the `cryptography` backend refuses to build such certificates.
- **Output formats**: CSV exporter and a `diff` command between two
  scans. (JSON/SARIF exporters and the `--fail-on <severity>` exit
  code landed in 3.0.0.)
- **Report grouping-state bound** (PERF-02 residual): report
  generation streams paginated rows and chunked HTML/JSON/SARIF
  output, but recommendation grouping (distinct targets per title)
  and SARIF rules still scale with distinct finding titles/targets,
  and the materializing builder path remains for in-memory/fake
  databases. A disk-spooled grouping pass would remove the last
  inventory-proportional state.
- **Package restructure / PyPI publication**: install is from GitHub
  (`pipx`/`pip` with a version tag) until then.
- **Sample report and screenshot regeneration**: `docs/sample-report.html`
  and `docs/report-screenshot.png` predate the Risk Index rename and
  later report wording; regenerate from a current loopback scan.
