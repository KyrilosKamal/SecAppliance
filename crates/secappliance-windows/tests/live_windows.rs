//! Live Windows integration tests (OpenSSH Server + PowerShell).
//!
//! These require a REAL Windows target and are `#[ignore]`d by default.
//! Enable with:
//!   cargo test -p secappliance-windows --test live_windows -- --ignored --nocapture
//! Environment:
//!   SECA_WIN_HOST          target hostname/IP (required to run)
//!   SECA_WIN_PORT          SSH port (default 22)
//!   SECA_WIN_USERNAME      test account (dedicated, lockout-safe)
//!   SECA_WIN_KEY           private key path (key auth, preferred), or
//!   SECA_WIN_PASSWORD      password (Unix operator only; askpass helper, never argv)
//!   SECA_WIN_KNOWN_HOSTS   known_hosts file containing the host key
//!                          (unknown/changed keys must FAIL — see test below)
//!
//! Never run against production accounts: invalid-credential and
//! low-privilege cases use dedicated test accounts.

use secappliance_auth::{SshConfig, SystemSshRunner};
use secappliance_windows::powershell::PowerShellExecutor;
use secappliance_windows::{assess_windows, AssessOptions, WindowsAuth, WindowsAuthMethod};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

fn env_required(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} must be set for live Windows tests"))
}

fn live_auth() -> WindowsAuth {
    let username = env_required("SECA_WIN_USERNAME");
    if let Ok(key) = std::env::var("SECA_WIN_KEY") {
        WindowsAuth {
            username,
            method: WindowsAuthMethod::Key,
            key_file: Some(PathBuf::from(key)),
            password: None,
            passphrase: std::env::var("SECA_WIN_KEY_PASSPHRASE").ok(),
        }
    } else {
        WindowsAuth {
            username,
            method: WindowsAuthMethod::Password,
            key_file: None,
            password: Some(env_required("SECA_WIN_PASSWORD")),
            passphrase: None,
        }
    }
}

fn host_and_port() -> (String, u16) {
    (
        env_required("SECA_WIN_HOST"),
        std::env::var("SECA_WIN_PORT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(22),
    )
}

fn runner_for(auth: &WindowsAuth, known_hosts: Option<PathBuf>) -> Arc<SystemSshRunner> {
    let (host, port) = host_and_port();
    let _ = host;
    let mut cfg: SshConfig = auth
        .to_ssh(port, known_hosts)
        .expect("valid test auth config");
    cfg.command_timeout = Duration::from_secs(60);
    Arc::new(SystemSshRunner::new(cfg, 2))
}

fn opts() -> AssessOptions {
    AssessOptions {
        collect: vec![
            "inventory".into(),
            "network".into(),
            "security".into(),
            "events".into(),
        ],
        allow_scripts: false,
        event_options: secappliance_windows::EventLogOptions {
            hours: 1,
            max_events: 50,
            ..Default::default()
        },
        max_connections: 2,
    }
}

#[tokio::test]
#[ignore = "requires a real Windows host with OpenSSH Server (see docs/WINDOWS_VALIDATION.md)"]
async fn live_assessment_distinguishes_module_statuses() {
    let (host, _) = host_and_port();
    let auth = live_auth();
    let known_hosts = std::env::var("SECA_WIN_KNOWN_HOSTS")
        .ok()
        .map(PathBuf::from);
    let runner = runner_for(&auth, known_hosts);
    let result = assess_windows(runner, &host, true, &opts())
        .await
        .expect("assessment completes");

    // PowerShell must have been detected (pwsh or Windows PowerShell).
    let exe = result
        .powershell_executable
        .as_ref()
        .expect("PowerShell executable detected on live host");
    assert!(
        exe.to_ascii_lowercase().contains("powershell")
            || exe.to_ascii_lowercase().contains("pwsh"),
        "unexpected PowerShell path: {exe}"
    );
    // Every requested module reports its own status; a permission hit in
    // one module must not be reported as success or as "feature disabled".
    for module in ["inventory", "network", "security", "events"] {
        let m = result
            .modules
            .iter()
            .find(|m| m.module == module)
            .unwrap_or_else(|| panic!("module {module} missing from result"));
        assert!(
            matches!(
                m.status,
                secappliance_windows::CollectionStatus::Success
                    | secappliance_windows::CollectionStatus::SuccessEmpty
                    | secappliance_windows::CollectionStatus::PermissionRestricted
                    | secappliance_windows::CollectionStatus::Unsupported
            ),
            "module {module} has unexpected status {:?} — {}",
            m.status,
            m.detail
        );
        if m.status.ok() {
            assert!(
                m.data.is_some(),
                "successful module {module} must carry data"
            );
        }
    }
    let inventory = result
        .modules
        .iter()
        .find(|m| m.module == "inventory")
        .unwrap();
    assert!(
        inventory.status.ok(),
        "inventory collection must succeed on the live target; got {:?}: {}",
        inventory.status,
        inventory.detail
    );
    let inventory_data = inventory
        .data
        .as_ref()
        .expect("successful inventory must include data");
    assert!(
        inventory_data.is_object(),
        "inventory data must be a structured JSON object"
    );
    // Discovery: hostname should be present when discovery succeeded.
    if let Some(d) = result.modules.iter().find(|m| m.module == "discovery") {
        if d.status.ok() {
            assert!(
                result.hostname.is_some(),
                "hostname collected but not surfaced"
            );
        }
    }
    eprintln!(
        "live result: complete={} summary={}",
        result.complete(),
        result.status_summary()
    );
    eprintln!("findings: {}", result.findings.len());
}

#[tokio::test]
#[ignore = "requires a real Windows host with OpenSSH Server (see docs/WINDOWS_VALIDATION.md)"]
async fn live_unknown_host_key_is_rejected() {
    let (host, _) = host_and_port();
    let auth = live_auth();
    // Empty known_hosts: the host key must NOT be auto-trusted.
    let empty = std::env::temp_dir().join("secappliance-empty-known-hosts");
    let _ = std::fs::write(&empty, "");
    let runner = runner_for(&auth, Some(empty));
    let ex = PowerShellExecutor::new(runner, &host, false);
    let m = ex.run_module("discovery", "$env:COMPUTERNAME").await;
    assert_eq!(
        m.status,
        secappliance_windows::CollectionStatus::HostKeyFailure,
        "unknown host key must fail closed, got {:?}: {}",
        m.status,
        m.detail
    );
}

#[tokio::test]
#[ignore = "requires a real Windows host; uses a dedicated wrong-password attempt (lockout-safe account only)"]
async fn live_invalid_credentials_are_auth_failure() {
    let (host, _) = host_and_port();
    let auth = WindowsAuth {
        username: env_required("SECA_WIN_USERNAME"),
        method: WindowsAuthMethod::Password,
        key_file: None,
        password: Some("definitely-not-the-correct-password-1".into()),
        passphrase: None,
    };
    let known_hosts = std::env::var("SECA_WIN_KNOWN_HOSTS")
        .ok()
        .map(PathBuf::from);
    let runner = runner_for(&auth, known_hosts);
    let ex = PowerShellExecutor::new(runner, &host, false);
    let m = ex.run_module("discovery", "$env:COMPUTERNAME").await;
    assert_eq!(
        m.status,
        secappliance_windows::CollectionStatus::AuthFailure,
        "wrong password must be auth_failure, got {:?}: {}",
        m.status,
        m.detail
    );
}

#[tokio::test]
#[ignore = "requires a real Windows host with OpenSSH Server (see docs/WINDOWS_VALIDATION.md)"]
async fn live_powershell_json_and_exit_codes() {
    let (host, _) = host_and_port();
    let auth = live_auth();
    let known_hosts = std::env::var("SECA_WIN_KNOWN_HOSTS")
        .ok()
        .map(PathBuf::from);
    let runner = runner_for(&auth, known_hosts);
    let ex = PowerShellExecutor::new(runner, &host, false);
    assert!(
        ex.detect().await.is_some(),
        "pwsh or powershell must be detectable"
    );
    // Structured JSON round-trip incl. unicode.
    let v = ex
        .run_json("@{ name = 'héllo-wörld'; n = 42 } | ConvertTo-Json -Compress")
        .await
        .expect("JSON round-trip");
    assert_eq!(v["n"], 42);
    assert_eq!(v["name"], "héllo-wörld");
    // Failing command: non-zero exit must surface, not empty success.
    let m = ex
        .run_module("security", "throw 'intentional test failure'")
        .await;
    assert!(!m.status.ok(), "throw must not be collected as success");
}
