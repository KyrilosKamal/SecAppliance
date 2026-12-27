# Architecture (Rust Edition)

Cargo workspace; no circular dependencies (cli → scanner/report/storage →
network/web/tls/vuln/auth/windows → core).

- **secappliance-core** — shared models (Finding, Severity, Coverage),
  scope validation (CIDR/excludes/host-count/internal ranges), version
  compare, HTML escaping, data-dir resolution. No I/O beyond paths.
- **secappliance-network** — DNS resolution (Tokio), host expansion,
  bounded TCP connect scan, banner grab + service fingerprinting.
- **secappliance-scanner** — orchestration: bounded worker pool
  (semaphore), token-bucket rate limiter shared by all outbound
  connection attempts, per-host workflow, coverage recording.
- **secappliance-web** — HTTP/HTTPS fetch (reqwest/rustls), manual
  redirect following (max 5) with scope checks, header extraction.
- **secappliance-tls** — rustls handshake with a capturing verifier
  (peer cert DER → x509-parser), plus `openssl s_client` probes for
  legacy protocols/cipher groups when the binary exists. Outcomes are
  classified accepted/rejected/not-testable; never merged.
- **secappliance-vuln** — offline signatures (`config/signatures.json`:
  headers/ports/ssl_errors) and banner CVE DB (`config/cve_signatures.json`,
  same range format as Python); optional online enrichment (CIRCL, CISA
  KEV, FIRST EPSS) only when `--online`.
- **secappliance-auth** — SSH transport via the system OpenSSH client:
  strict host-key checking against known_hosts, public-key-only auth
  (`-i key -o IdentitiesOnly=yes`, BatchMode when no passphrase prompt is
  needed), password and key-passphrase auth via a private 0700 askpass
  directory with a 0600 secret file on Unix (never argv or child environment);
  non-Unix operators require key auth and ssh-agent for encrypted keys.
  Bounded concurrent connections; a small async connection pool reuses
  one `ssh` invocation per command (OpenSSH has no persistent session
  API for one-shot exec; reuse = pooled config + bounded fan-out).
  Linux assessment collects OS/kernel/services/listeners read-only.
- **secappliance-windows** — Windows assessment over the same SSH
  transport: PowerShell detection (pwsh → powershell), EncodedCommand
  execution, JSON parsing, output caps/timeouts; discovery, inventory,
  network, security (evidence-based rules only), and bounded event-log
  collection. Independent of the scanner core; findings are plain
  `secappliance_core::Finding`s so the report engine consumes them.
- **secappliance-storage** — rusqlite (bundled SQLite), schema v8 table
  set compatible with the Python DB name-for-name; `.bak-v<N>` backup
  before applying migrations; parameterized queries only.
- **secappliance-report** — HTML (self-contained, all values escaped),
  JSON, SARIF writers driven by one findings list.
- **secappliance-cli** — clap `scan` command mirroring the Python CLI,
  plus `--windows-assessment/--ssh-port/--windows-username/--windows-auth/--windows-collect`.
  Exit codes: 0 ok, 1 error, 2 usage/`--fail-on` gate, 130 cancelled.

Concurrency: every network operation is bounded by fixed semaphores;
no unbounded task spawning. Cancellation: Ctrl-C aborts the Tokio
runtime tasks and the scan is recorded `cancelled`, never `completed`.
