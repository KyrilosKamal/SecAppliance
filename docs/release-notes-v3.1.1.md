# SecAppliance v3.1.1 — Closed-Port Partial Fix

Patch release on v3.1.0, found by installing v3.1.0 from its tag and
running a loopback smoke scan.

## Fixed

- **Closed web ports no longer mark scans `partial`.** aiohttp wraps
  a refused connection in `ClientConnectorError`, so the handler that
  records a closed uncovered web port (8080/8443) as *skipped* never
  fired; instead those ports counted as web failures and ordinary
  scans reported `partial`. A refused connection proves no web
  service listens there, so it is now skipped (and still stated in
  the scan limitations), while other connector errors — timeouts,
  resets — remain failures that mark the scan partial.

## Verify

```bash
pipx install git+https://github.com/KyrilosKamal/SecAppliance.git@v3.1.1
secappliance --version   # SecAppliance 3.1.1
python -m pytest -q      # 789 tests, offline
```

Everything else is unchanged from v3.1.0 (audit Phases A–D: scope
enforcement, detection correctness, reliability & honesty, polish;
default scans make zero external calls, `--online` opts in).

---
Authorized use only: scan only systems you own or have written
permission to test. Full history: CHANGELOG.md
