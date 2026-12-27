# Security Remediation — post-v4.0.1 (2026-12-27)

| ID | Finding | Status | Remediation | Tests |
|---|---|---|---|---|
| SEC-01 | Redirect DNS-rebinding / scope bypass (High) | FIXED AND TESTED | Every hop resolved fresh; hop rejected if any resolved IP unauthorized/excluded; connection pinned to validated address via reqwest `resolve` (Host/SNI preserved); http/https only; max 5 hops | Live TcpListener integration tests incl. rebinding simulation, pinned Host; env-proxy bypass found and fixed (no_proxy). SNI not live-tested |
| SEC-02 | IPv4-mapped IPv6 exclusion bypass (Medium) | FIXED AND TESTED | `normalize_ip`/`normalize_net` in exclusion, parsing, expansion, internal check | Mapped host/CIDR, ordinary v6, boundary, mixed lists |
| SEC-03 | TLS hostname matching (Medium) | FIXED AND TESTED | SAN-primary `hostname_matches`: single-label wildcard, case-insensitive, trailing dot, IP SAN, no substring, CN only without SAN | Wildcard/suffix/substring/IP/case tests |
| SEC-04 | TLS chain trust (Medium) | FIXED AND TESTED | WebPkiServerVerifier vs Mozilla roots; `chain_trusted`, self-signed + untrusted findings; `certificate_valid` requires expiry+hostname+trusted chain; revocation reported unsupported | Generated test-CA fixture tests: trusted/missing-intermediate/self-signed/untrusted/expired/not-yet-valid/hostname-mismatch/IP-SAN; SAN-presence CN-fallback rules fixture-tested |
| SEC-05 | Release pipeline (High) | FIXED BUT NOT FULLY TESTED | Tag-push-only publish, no `--clobber`, refuse overwrite, tag==trigger commit, actions SHA-pinned, bare SHA256SUMS | YAML + CI; live publish not tested |
| SEC-06 | Documentation (Low) | FIXED | SECURITY.md 4.0.x; readiness limitations preserved | Review |

Residual risk: live Windows validation, SSH live transport, database and
reporting confirmation remain pending. Revocation checking unsupported.
IDNA Unicode names compared as punycode only.
