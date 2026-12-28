# Final Security Audit — main @ adb6101 (2026-12-28)

Scope: merged PRs #69–#77 and the security-sensitive code they touch.
Method: code inspection + test evidence. A control is marked verified only
with a test or inspected code path, not because its PR merged.

## Evidence run
- `cargo test --locked --workspace`: **53 passed, 0 failed, 4 ignored**
  (4 ignored = live-Windows tests requiring a real host).
- `cargo audit`: 224 dependencies, no vulnerabilities reported.
- CI: 6 required checks green on every merge; macOS tests best-effort
  (`continue-on-error`, runner capacity), macOS release binary build
  **unverified** (cancelled in queue on recent runs; it built for v4.0.1).

## 1. Windows assessment integrity — verified (tests)
- Failed discovery module stays visible (PR #77; previously dropped, could
  make `complete()` true on a partial assessment — fixed + regression test).
- Auth failure and malformed PowerShell output: never complete, never a
  clean zero-finding assessment (PR #77 tests).
- Report shows per-module collection status; JSON sidecar carries full
  results; sidecar write errors propagate (PR #74).
- Live evidence: one real host, credentialed assessment complete
  (docs/WINDOWS_VALIDATION.md, Scan 13).
- NOT TESTED live: wrong key (parked by owner), standard user,
  unknown/changed host key, timeout, other Windows versions.

## 2. Database → report — verified (tests)
- Hostile stored strings (script/img payloads in target, hostname, banner,
  finding fields) render escaped in HTML; SARIF stays valid (PR #76).
- Severity CSS class is allowlisted; unknown severity shown in KPI and
  mapped to SARIF `note` (PR #71).
- `javascript:` target_url is stored/rendered as text, never as a link href
  (report emits no finding links).

## 3. File/database security — verified (code + tests, PR #71)
- Report/DB/backup creation: `create_new` + mode 0600 at creation,
  permissions tightened via handle before write, symlink destinations
  rejected, backup overwrite refused, partial backup removed on failure,
  permission errors propagated, schema errors propagated.
- Residual: symlink check-then-open race window remains theoretically
  (path-based); accepted for a local single-operator tool.

## 4. Network/TLS — verified (tests, PR #69 SEC-01..04)
- Redirects: per-hop DNS revalidation, any unauthorized IP rejects,
  connection pinned to validated IP, http/https only, max 5, `no_proxy()`.
- IPv4-mapped IPv6 normalized before scope checks.
- TLS: SAN-first hostname validation, CN only when SAN absent, single-label
  wildcard, IP SANs, chain verified vs Mozilla roots, revocation
  explicitly unsupported (documented).

## 5. SSH/credentials — verified (code + tests)
- `StrictHostKeyChecking=yes` always; unknown/changed host keys rejected;
  no auto-trust (asserted in tests).
- Auth failure is an explicit error, never successful collection.
- NOT TESTED live: wrong-key behavior end-to-end (parked), timeouts.

## 6. Release pipeline — verified (code, PR #69 SEC-05)
- All workflow `uses:` SHA-pinned (0 unpinned, checked 2026-12-28).
- Publish only on version-tag pushes, tag == trigger commit, no overwrite
  of existing assets, bare-filename SHA256SUMS with self-check.
- macOS release binary: built for v4.0.1; recent runs cancelled in queue —
  current-main macOS release build unverified.

## Recommendation
**GO WITH ACCEPTED LIMITATIONS** for a v4.0.2, pending owner approval:
accepted limitations are the parked wrong-key live repro, single-host
Windows validation, unverified current-main macOS release build, and
unsupported certificate revocation. No release without owner go-ahead;
published v4.0.1 tag/assets remain untouched until then.
