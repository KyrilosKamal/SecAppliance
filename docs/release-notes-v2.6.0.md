# SecAppliance v2.6.0 — TLS Hardening

> Draft release notes, ready to paste into the GitHub Release for the
> existing `v2.6.0` tag. Source: the 2.6.0 section of `CHANGELOG.md`.
> Delete this blockquote when publishing.

TLS hardening release. All changes are additive: existing commands keep working
and existing databases are migrated (and backed up) automatically.

### Added
- **`SECAPPLIANCE_DATA_DIR`** selects the data directory (database, log, migration
  backups). It wins over the platform location; `~` and relative paths are
  resolved; an unusable value is an error, never a silent fallback.
- **Certificate analysis** (`core/tls_scanner.py`): key type and size, signature
  algorithm, SAN list, validity, and new findings for certificates expiring within
  30 days, weak keys (RSA < 2048, EC < 224, DSA) and weak signatures (SHA-1, MD5),
  each with the evidence inline.
- **TLS protocol checks**: TLS 1.0 and 1.1 enabled, and no modern TLS (1.2/1.3).
  Every probe has three outcomes - accepted, rejected or not testable - and a
  baseline handshake runs first, so a flaky or non-TLS port is never reported as
  "protocol disabled".
- **Weak cipher groups**: NULL, EXPORT, RC4, DES, 3DES and anonymous suites,
  probed with a client pinned to TLS 1.2, only after TLS 1.2 was confirmed. A
  finding requires the negotiated cipher to belong to the group, and groups the
  local OpenSSL cannot offer are reported as not testable.
- **Scan limitations**: checks that could not run (and the permanent note that
  SSLv3 and TLS 1.3 cipher suites are not tested) are stored with the scan
  (database migration 4, `scans.notes_json`) and shown in a "Scan limitations" box
  in the report, so a skipped check is never read as a clean result.
- `docs/smoke_test.py --tls`: real loopback end-to-end check for the TLS output.
- `SECURITY.md`, `CONTRIBUTING.md`, `.gitattributes`.

### Changed
- Hostname matching runs **only for hostname targets**. Scanning by IP no longer
  reports `hostname_mismatch` (it fired on almost every healthy certificate).
- Totals and risk scores can differ from v2.5.0 reports of the same scan, because
  the new TLS findings are counted.
- `REVIEW_FIXES.md` moved to `docs/REVIEW_FIXES.md`; the README now links to this
  changelog instead of embedding the release history.
- Source files normalised to LF line endings.

### Fixed
- A rate-limiter test depended on exact event-loop timing and failed on Python
  3.11; it now waits (bounded) for the condition. The product code was unaffected.
- Test certificates and keys are written only inside the pytest working directory;
  key material is ignored by git.

### Behavior to know about
- **Online CVE lookup is still on by default**: banner and version strings are sent
  to `vulnerability.circl.lu` unless you pass `--offline`.
- Reports show the operator name, the scope and the limitations, so sharing a
  report shares that metadata.
- TLS 1.0/1.1 and RC4/EXPORT/DES/3DES results depend on the scanning machine's
  OpenSSL. Where it cannot test them the report says so.

## Install

Python 3.11 or newer is required. Clone the repository, create a virtual
environment, and install the pinned dependencies:

```bash
git clone https://github.com/KyrilosKamal/SecAppliance.git
cd SecAppliance
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

## Verify

```bash
python main.py --version   # SecAppliance 2.6.0
```

**Authorized use only.** Scan only systems you own or have explicit written
permission to test.
