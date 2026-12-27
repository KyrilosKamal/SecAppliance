# TODO

## Audit phases

- **Audit Phases A–D** (scope enforcement, detection correctness,
  reliability & honesty, polish): done; shipped in v3.1.0 (v3.1.1
  closed-port patch on top).
- **Audit-2 Phases E–H** (security hardening, detection correctness,
  reliability, packaging): done; shipped in v3.2.0. See
  `docs/REVIEW_FIXES.md` and `CHANGELOG.md`.
- **Audit-3 Phases I, K, L** (TLS pinning + final-endpoint
  assessment, report streaming, sample report/screenshot
  regeneration): done; ship in v3.3.0. See `docs/REVIEW_FIXES.md`
  and `CHANGELOG.md`.

- **Audit-7 FIND-03/04/05/06/07** (redirect rebinding, hostname
  identity, mapped exclusions, all TLS backends, writer cleanup):
  done locally, unreleased. Branch protection remains a repo-settings
  decision for the owner, not code.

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
- **Native distribution**: produce signed or checksummed platform archives
  from GitHub Releases, then consider native package-manager manifests
  (winget, Homebrew, distro packages). v4 is distributed as Rust binaries;
  Python package publication is not part of the project roadmap.
- **Active web testing (DAST)**: web coverage is static/configuration
  only (headers, TLS configuration, Server disclosure); SQL
  injection, XSS, authentication bypass, SSRF, file upload, business
  logic and API/DAST active exploitation are not tested.
