# SecAppliance v3.0.0 — Stable Production

Privacy-first stable release. Everything since 2.6.0 (packaging,
JSON/SARIF output, detection depth, credentialed and CI hardening) plus
one deliberate breaking change.

## Breaking change — read this first

**Online CVE lookup is now opt-in.** A default scan makes **zero
external calls**: no CIRCL, no CISA KEV, no FIRST EPSS. It uses only the
bundled local signature database, and the report's Scan Limitations
section states that online sources were not queried, so an absence of
online findings is never read as a clean result.

- Migration: if your scripts relied on online-by-default enrichment, add
  `--online`.
- `--offline` still works as an explicit offline switch (identical to
  the default). Combining `--online` and `--offline` is an error.
- With `--online`, banner/version strings are sent to
  `vulnerability.circl.lu`, CISA KEV and FIRST EPSS for enrichment.
- A warning is printed when the credential password comes from
  `SECAPPLIANCE_PASSWORD` (visible in the process environment); prefer
  the no-echo prompt.

## Highlights since 2.6.0

- **Installable packaging**: `pyproject.toml`, `secappliance` console
  command, package data shipped correctly (works outside the repo).
- **JSON + SARIF reports** (`--format html|json|sarif|all`) built from
  the same findings list as the HTML report, plus `--fail-on <severity>`
  exit code 2 for CI gating.
- **Detection depth**: real version parsing and affected-range matching
  (fixed versions no longer flag), offline signatures in the versioned
  `config/cve_signatures.json`, online CPE/range matching with labelled
  confidence, KEV + EPSS enrichment (cached, fail-open to "Unknown").
- **Credentialed hardening**: SSH key auth (`--ssh-key`), WinRM IPv6
  endpoints, secrets scrubbed from error logs; collector coverage 91%.
- **CI/supply-chain**: Linux 3.11/3.13 + Windows/macOS test matrix,
  quality job (ruff, mypy, pip-audit, coverage gate), Dependabot,
  SARIF validated against the official 2.1.0 schema in tests.
- Recommendations now cover every finding, not only port exposure.

## Install

```bash
pipx install git+https://github.com/KyrilosKamal/SecAppliance.git@v3.0.0
# or
pip install git+https://github.com/KyrilosKamal/SecAppliance.git@v3.0.0
```

Not on PyPI. `python main.py` from a clone keeps working.

## Verify

```bash
secappliance --version   # SecAppliance 3.0.0
secappliance --help      # shows --online (opt-in) and --offline
python -m pytest -q      # 646 tests, offline
python docs/smoke_test.py --tls
```

A default scan of your own lab target should print "Offline mode
(default): no external calls" and record `cve_mode: offline` in the
JSON report; add `--online` only when you want CIRCL/KEV/EPSS
enrichment.

---
Authorized use only: scan only systems you own or have written
permission to test. Full history: CHANGELOG.md
