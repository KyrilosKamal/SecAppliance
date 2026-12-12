# Security Policy

SecAppliance is a security-testing tool: it connects to the targets you point it
at, and it stores what it finds. This page covers how to report a vulnerability
in SecAppliance itself and how the tool treats your data.

## Supported versions

Only the latest release receives fixes. Please update to the newest tag before
reporting.

| Version | Supported |
| :--- | :--- |
| 2.6.x | Yes |
| < 2.6 | No |

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Use GitHub's
private vulnerability reporting for this repository (Security tab → *Report a
vulnerability*) and include:

- the version (`python main.py --version`) and your Python version and OS;
- the command line used (remove credentials and target names you cannot share);
- what you expected, what happened, and a minimal way to reproduce it.

You will get an acknowledgement, and a fix or a mitigation will be published in a
new release. Please allow a reasonable time before disclosing details publicly.

## What the tool stores and sends

- **Credentials are never accepted on the command line.** The password is read
  from `SECAPPLIANCE_PASSWORD` or prompted without echo, and it is never written
  to the database, the report or the log.
- **Scan data stays local.** The database, log and migration backups live in the
  per-user data directory (or `SECAPPLIANCE_DATA_DIR`). Created directories use
  mode `0700` on POSIX.
- **Online CVE lookup is on by default.** Product and version strings parsed from
  banners are sent to `vulnerability.circl.lu`. Pass `--offline` to send nothing.
- **Reports contain metadata.** The HTML report shows the operator name, the scan
  scope and the hosts and open ports found. Treat it as confidential.
- **Secure by default.** SSH host keys are checked against `known_hosts`; WinRM
  and web TLS certificates are validated. The insecure options
  (`--accept-unknown-hosts`, `--accept-invalid-certs`,
  `--allow-insecure-winrm-http`) are opt-in and are listed in the report.

## Authorised use only

Scan only systems you own or have written permission to test. The
`--i-have-authorization` flag is an attestation that is recorded with the scan;
it does not grant or enforce any permission.
