# Dependency Analysis

| Crate | Purpose | Notes / limitations |
|---|---|---|
| tokio | async runtime | — |
| clap (derive) | CLI | mirrors Python typer options |
| serde / serde_json | serialization, JSON/SARIF | — |
| thiserror / anyhow | errors | typed crate errors; anyhow only at CLI boundary |
| tracing / tracing-subscriber | logging | — |
| reqwest (rustls-tls, json) | HTTP fetch + online enrichment | rustls cannot negotiate TLS 1.0/1.1 or legacy ciphers — see below |
| tokio-rustls + rustls | TLS cert capture | capturing verifier records peer DER; validation outcome kept separate from "handshake succeeded" |
| x509-parser | certificate parsing | expiry, SAN, issuer, key size |
| openssl (CLI binary, optional runtime) | legacy TLS probes | `openssl s_client` per protocol/cipher-group when present on PATH; absent ⇒ probes recorded *not-testable*, never passed |
| rusqlite (bundled) | SQLite | avoids system-sqlite variance; schema-compatible with Python v8 |
| ipnet | CIDR math | used by core scope checks |
| base64 | PowerShell EncodedCommand | UTF-16LE encoding |
| rpassword | no-echo password prompt | never argv |

Deliberately not used:

- **mainline `ssh` crates (russh)**: evaluated; API churn (0.67.x) and
  known-hosts plumbing made the system-OpenSSH-client transport the
  lower-risk choice. Limitation: operator machine needs an `ssh`
  binary; Unix password and encrypted-key passphrase auth use a private askpass
  directory; non-Unix operators require key authentication. Windows targets need OpenSSH Server (in-box
  capability on Server 2019+/Win10+).
- **Tera/Askama**: HTML report is a small fixed template; hand-escaped
  string building avoids a template-engine dependency and its escaping
  pitfalls. Revisit if reports grow conditionals.
- **sqlx**: rusqlite's synchronous API inside `spawn_blocking` is simpler
  for this write volume; async SQLx compile time/codegen not justified.
- **pywinrm**: removed with WinRM (v4 breaking change).
