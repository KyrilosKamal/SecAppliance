//! Windows Remote Assessment via OpenSSH + PowerShell (no WinRM).
//! Read-only by default; requires explicit authorization; findings are
//! produced only by evidence rules in `security`.

pub mod authentication;
pub mod connection;
pub mod discovery;
pub mod event_logs;
pub mod inventory;
pub mod models;
pub mod network;
pub mod powershell;
pub mod security;

use models::{AssessmentResult, WindowsError};
use powershell::PowerShellExecutor;
use secappliance_auth::SshRunner;
use std::sync::Arc;

pub use authentication::{WindowsAuth, WindowsAuthMethod};
pub use event_logs::EventLogOptions;
pub use models::{CollectionStatus, ModuleResult};

pub struct AssessOptions {
    pub collect: Vec<String>,
    pub allow_scripts: bool,
    pub event_options: EventLogOptions,
    pub max_connections: usize,
}

impl Default for AssessOptions {
    fn default() -> Self {
        Self {
            collect: models::ALL_MODULES.iter().map(|s| s.to_string()).collect(),
            allow_scripts: false,
            event_options: EventLogOptions::default(),
            max_connections: 5,
        }
    }
}

/// Assess one Windows host. `authorized` must be true (caller passes the
/// attestation state); the module never silently proceeds without it.
pub async fn assess_windows(
    runner: Arc<dyn SshRunner>,
    host: &str,
    authorized: bool,
    opts: &AssessOptions,
) -> Result<AssessmentResult, WindowsError> {
    if !authorized {
        return Err(WindowsError::Unauthorized);
    }
    let ex = PowerShellExecutor::new(runner, host, opts.allow_scripts);
    let mut result = AssessmentResult {
        host: host.into(),
        hostname: None,
        powershell_executable: None,
        modules: vec![],
        findings: vec![],
    };
    // Discovery informs hostname + PowerShell availability for every run.
    let disc = discovery::collect_discovery(&ex).await;
    if let Some(d) = &disc.data {
        result.hostname = d
            .get("hostname")
            .and_then(|v| v.as_str())
            .map(str::to_string);
    }
    result.powershell_executable = ex.executable();
    if ex.executable().is_none() {
        // PowerShell unavailable: every requested module is unsupported,
        // stated plainly instead of a fake-empty success.
        for name in &opts.collect {
            result.modules.push(ModuleResult::failed(
                name,
                CollectionStatus::Unsupported,
                "PowerShell unavailable on target (no pwsh/powershell found)",
            ));
        }
        return Ok(result);
    }
    // Discovery failure must stay visible: a failed module, never dropped
    // (dropping it could make complete() true on a partial assessment).
    result.modules.push(disc);
    for name in &opts.collect {
        let m = match name.as_str() {
            "inventory" => inventory::collect_inventory(&ex).await,
            "network" => network::collect_network(&ex).await,
            "security" => {
                let m = security::collect_security(&ex).await;
                if m.status.ok() {
                    if let Some(d) = &m.data {
                        result.findings.extend(security::assess_security(d, host));
                    }
                }
                m
            }
            "events" => event_logs::collect_event_logs(&ex, &opts.event_options).await,
            other => ModuleResult::failed(
                other,
                CollectionStatus::Unsupported,
                format!("unknown collection module {other}"),
            ),
        };
        result.modules.push(m);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use secappliance_auth::{CmdOutput, SshError};

    struct Fake;
    #[async_trait::async_trait]
    impl SshRunner for Fake {
        async fn run(&self, _h: &str, cmd: &str) -> Result<CmdOutput, SshError> {
            let ok = |s: &str| {
                Ok(CmdOutput {
                    exit_code: 0,
                    stdout: s.into(),
                    stderr: String::new(),
                    truncated: false,
                })
            };
            if cmd.starts_with("where.exe") {
                return ok("C:\\PS\\pwsh.exe\r\n");
            }
            // EncodedCommand: we cannot decode here; return per-call shaping by order is
            // fragile, so return JSON containing every section the collectors read.
            let _ = cmd;
            ok(
                r#"{"hostname":"WIN-TEST","data":{"defender":{"RealTimeProtectionEnabled":false}},"errors":{}}"#,
            )
        }
    }

    #[tokio::test]
    async fn requires_authorization_and_assesses() {
        let runner: Arc<dyn SshRunner> = Arc::new(Fake);
        assert!(
            assess_windows(runner.clone(), "h", false, &AssessOptions::default())
                .await
                .is_err()
        );
        let r = assess_windows(
            runner,
            "10.0.0.9",
            true,
            &AssessOptions {
                collect: vec!["security".into()],
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(r.hostname.as_deref(), Some("WIN-TEST"));
        assert!(r.modules.iter().any(|m| m.module == "security"));
        assert!(
            r.modules.iter().all(|m| m.status.ok()),
            "fake returns valid JSON for all"
        );
        assert_eq!(r.findings.len(), 1); // defender realtime off
        assert!(r.complete());
    }

    struct AuthFail;
    #[async_trait::async_trait]
    impl SshRunner for AuthFail {
        async fn run(&self, _h: &str, _c: &str) -> Result<CmdOutput, SshError> {
            Err(SshError {
                kind: secappliance_auth::SshErrorKind::AuthFailure,
                detail: "Permission denied (publickey)".into(),
            })
        }
    }

    struct Malformed;
    #[async_trait::async_trait]
    impl SshRunner for Malformed {
        async fn run(&self, _h: &str, cmd: &str) -> Result<CmdOutput, SshError> {
            let out = if cmd.starts_with("where.exe") {
                "C:\\PS\\pwsh.exe\r\n"
            } else {
                "not json at all {{{"
            };
            Ok(CmdOutput {
                exit_code: 0,
                stdout: out.into(),
                stderr: String::new(),
                truncated: false,
            })
        }
    }

    #[tokio::test]
    async fn auth_failure_is_never_a_clean_assessment() {
        let r = assess_windows(
            Arc::new(AuthFail),
            "10.0.0.9",
            true,
            &AssessOptions::default(),
        )
        .await
        .unwrap();
        assert!(!r.complete(), "auth failure must not look complete");
        assert!(r.findings.is_empty());
        assert!(
            r.modules.iter().all(|m| !m.status.ok()),
            "every module must show failure: {:?}",
            r.modules.iter().map(|m| &m.module).collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn malformed_powershell_output_is_never_complete() {
        let r = assess_windows(
            Arc::new(Malformed),
            "10.0.0.9",
            true,
            &AssessOptions {
                collect: vec!["security".into()],
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(!r.complete());
        assert!(r.modules.iter().any(|m| !m.status.ok()));
    }
}
