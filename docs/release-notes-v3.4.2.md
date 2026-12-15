# SecAppliance v3.4.2 — Re-Audit Patch

Patch release with the confirmed items from three independent
re-audits of v3.4.1 (ChatGPT, Claude, DeepSeek — 39 claims verified
claim-by-claim against the code; no Critical or High survived).
A default scan still makes **zero external calls**; online CVE
lookup remains opt-in (`--online`, since v3.0.0).

## Fixed

- **Local-policy port blocks are not "closed" (R1).** Connect
  failures with `EPERM`/`EACCES` — a local firewall, EDR or VPN
  policy blocking the attempt — now record not-tested partial
  coverage with a stated limitation instead of silently reading as
  a closed port. `EINVAL` stays closed (bad address family, not
  policy).
- **Explicit SSH timeouts (SEC-01).** Credentialed SSH collection
  now passes `banner_timeout=15`, `auth_timeout=30` and
  `channel_timeout=15` explicitly, so a stalled channel-open
  confirmation cannot hold a host slot on Paramiko's 3600 s
  channel default.
- **TLS per-address floor (R2).** Pinned TLS connects floor each
  validated-address attempt at 2 s (previously budget/addresses —
  0.38 s per address on an 8-record host, producing spurious
  not-assessed results), bounded by an overall cap of budget +
  floor.
- **CIRCL per-page timeout (R3).** The online lookup timeout now
  applies per page instead of wrapping all pages plus rate-limiter
  waits. A later-page timeout keeps the records already gathered
  and states the truncation limitation; a first-page timeout is
  still reported as an outage.
- **Log sanitizer bidi/zero-width (R5).** Unicode bidi controls
  and zero-width characters (U+200B-200F, U+202A-202E,
  U+2066-2069, U+FEFF) in untrusted values are escaped in logs.
- Stats-dict annotation widened to `Dict[str, Any]` (R8);
  contributor-environment test skips for missing IPv6 loopback
  and root (R9).

## Known limitations

- Decision-gated re-audit items are deliberately not in this
  patch: Windows ACL inspection, ruleset approval requirements,
  link-local/metadata literal prompts, and the `--rate` default
  (reaffirmed 2026-12-14).
- Teredo, UDP scanning, DAST, encryption at rest and the exit-2
  contract remain documented limitations, unchanged.

## Verification

- 1114 passed, 1 skipped; 90.08% line coverage (gate 89%).
- CI: Ubuntu (Python 3.11-3.13), Windows, macOS, packaging,
  quality (ruff, mypy, pip-audit, coverage gate).
