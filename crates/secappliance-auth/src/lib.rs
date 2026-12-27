//! SSH transport (system OpenSSH client) + Linux remote assessment.
//!
//! Security invariants: StrictHostKeyChecking=yes always (never
//! auto-trust), passwords never in argv/logs (0600 askpass helper fed
//! from the child environment only), bounded output/timeouts/concurrency.

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::Semaphore;

pub const MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub enum SshAuth {
    Key { key_file: PathBuf, passphrase: Option<String> },
    Password(String), // never Debug-printed by callers; treat as secret
}

#[derive(Debug, Clone)]
pub struct SshConfig {
    pub username: String,
    pub port: u16,
    pub auth: SshAuth,
    pub known_hosts: Option<PathBuf>,
    pub connect_timeout: Duration,
    pub command_timeout: Duration,
    pub max_output_bytes: usize,
}

impl Default for SshConfig {
    fn default() -> Self {
        Self { username: String::new(), port: 22,
               auth: SshAuth::Password(String::new()), known_hosts: None,
               connect_timeout: Duration::from_secs(10),
               command_timeout: Duration::from_secs(30),
               max_output_bytes: MAX_OUTPUT_BYTES }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshErrorKind { AuthFailure, HostKeyFailure, Timeout, ConnectionFailure, OversizedOutput }

#[derive(Debug, thiserror::Error)]
#[error("{kind:?}: {detail}")]
pub struct SshError { pub kind: SshErrorKind, pub detail: String }

impl SshError {
    fn new(kind: SshErrorKind, detail: impl Into<String>) -> Self { Self { kind, detail: detail.into() } }
}

#[derive(Debug, Clone)]
pub struct CmdOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
}

#[async_trait::async_trait]
pub trait SshRunner: Send + Sync {
    async fn run(&self, host: &str, command: &str) -> Result<CmdOutput, SshError>;
    fn secrets(&self) -> Vec<String> { vec![] }
}

/// Build the ssh argv (passwords/passphrases never appear here).
pub fn build_ssh_args(cfg: &SshConfig, host: &str, command: &str, askpass: Option<&Path>) -> Vec<String> {
    let mut a: Vec<String> = vec![
        "-p".into(), cfg.port.to_string(),
        "-o".into(), "StrictHostKeyChecking=yes".into(),
        "-o".into(), "UserKnownHostsFile=".to_string()
            + &cfg.known_hosts.as_ref().map(|p| p.display().to_string())
                .unwrap_or_else(|| "~/.ssh/known_hosts".into()),
        "-o".into(), format!("ConnectTimeout={}", cfg.connect_timeout.as_secs()),
        "-o".into(), "IdentitiesOnly=yes".into(),
        "-o".into(), "LogLevel=ERROR".into(),
    ];
    if let SshAuth::Key { key_file, .. } = &cfg.auth {
        a.push("-o".into()); a.push("BatchMode=yes".into());
        a.push("-i".into()); a.push(key_file.display().to_string());
    } else if askpass.is_some() {
        a.push("-o".into()); a.push("NumberOfPasswordPrompts=1".into());
    }
    a.push(format!("{}@{}", cfg.username, host));
    a.push(command.to_string());
    a
}

pub fn classify_ssh_failure(stderr: &str, timed_out: bool) -> SshErrorKind {
    let t = stderr.to_ascii_lowercase();
    if timed_out { return SshErrorKind::Timeout; }
    if t.contains("host key verification failed")
        || t.contains("remote host identification has changed")
        || t.contains("no matching host key") || t.contains("host key") && t.contains("failed") {
        return SshErrorKind::HostKeyFailure;
    }
    if t.contains("permission denied") { return SshErrorKind::AuthFailure; }
    SshErrorKind::ConnectionFailure
}

struct AskpassGuard { path: PathBuf }
impl AskpassGuard {
    fn create() -> Option<Self> {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("secappliance-askpass-{}", std::process::id()));
        let script = "#!/bin/sh\nprintf %s \"$SECAPPLIANCE_SSH_PASSWORD\"\n";
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::write(&path, script).ok()?;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        #[cfg(not(unix))]
        { std::fs::write(&path, script).ok()?; }
        Some(Self { path })
    }
}
impl Drop for AskpassGuard {
    fn drop(&mut self) { let _ = std::fs::remove_file(&self.path); }
}

pub struct SystemSshRunner { cfg: SshConfig, semaphore: Arc<Semaphore> }

impl SystemSshRunner {
    pub fn new(cfg: SshConfig, max_concurrent: usize) -> Self {
        Self { cfg, semaphore: Arc::new(Semaphore::new(max_concurrent.max(1))) }
    }
    pub fn config(&self) -> &SshConfig { &self.cfg }
}

#[async_trait::async_trait]
impl SshRunner for SystemSshRunner {
    async fn run(&self, host: &str, command: &str) -> Result<CmdOutput, SshError> {
        let _permit = self.semaphore.acquire().await
            .map_err(|_| SshError::new(SshErrorKind::ConnectionFailure, "semaphore closed"))?;
        let askpass = if matches!(self.cfg.auth, SshAuth::Password(_)) { AskpassGuard::create() } else { None };
        let args = build_ssh_args(&self.cfg, host, command, askpass.as_ref().map(|g| g.path.as_path()));
        let mut cmd = Command::new("ssh");
        cmd.args(&args)
           .stdin(std::process::Stdio::null())
           .stdout(std::process::Stdio::piped())
           .stderr(std::process::Stdio::piped())
           .kill_on_drop(true);
        if let (Some(_), SshAuth::Password(pw)) = (&askpass, &self.cfg.auth) {
            cmd.env("SECAPPLIANCE_SSH_PASSWORD", pw);
            cmd.env("SSH_ASKPASS", askpass.as_ref().unwrap().path.as_os_str());
            cmd.env("SSH_ASKPASS_REQUIRE", "force");
            cmd.env("DISPLAY", ":0");
        }
        let mut child = cmd.spawn().map_err(|e| SshError::new(
            SshErrorKind::ConnectionFailure, format!("failed to spawn ssh: {e}")))?;
        let cap = self.cfg.max_output_bytes;
        let mut out_pipe = child.stdout.take().unwrap();
        let mut err_pipe = child.stderr.take().unwrap();
        let (mut out_buf, mut err_buf): (Vec<u8>, Vec<u8>) = (Vec::new(), Vec::new());
        let (mut out_done, mut err_done) = (false, false);
        let mut chunk = [0u8; 16384]; let mut chunk2 = [0u8; 16384];
        let drain = async {
            let mut exit_code: Option<i32> = None;
            loop {
                if out_done && err_done {
                    if let Ok(st) = child.wait().await { exit_code = st.code(); }
                    break;
                }
                tokio::select! {
                    r = out_pipe.read(&mut chunk), if !out_done => {
                        match r { Ok(0) | Err(_) => out_done = true,
                                  Ok(n) => out_buf.extend_from_slice(&chunk[..n]) }
                    }
                    r = err_pipe.read(&mut chunk2), if !err_done => {
                        match r { Ok(0) | Err(_) => err_done = true,
                                  Ok(n) => err_buf.extend_from_slice(&chunk2[..n]) }
                    }
                    st = child.wait(), if out_done && err_done => {
                        exit_code = st.ok().and_then(|s| s.code()); break;
                    }
                }
                if out_buf.len() > cap || err_buf.len() > cap { break; }
            }
            exit_code
        };
        let exit_code = match tokio::time::timeout(self.cfg.command_timeout, drain).await {
            Ok(code) => code.unwrap_or(-1),
            Err(_) => {
                let _ = child.kill().await;
                return Err(SshError::new(SshErrorKind::Timeout,
                    format!("remote command exceeded {}s", self.cfg.command_timeout.as_secs())));
            }
        };
        let truncated = out_buf.len() > cap || err_buf.len() > cap;
        if truncated {
            return Err(SshError::new(SshErrorKind::OversizedOutput,
                "remote command output exceeded size cap; not assessed from partial output"));
        }
        let stdout = String::from_utf8_lossy(&out_buf).into_owned();
        let stderr = String::from_utf8_lossy(&err_buf).into_owned();
        if exit_code != 0 && exit_code != -1 {
            let kind = classify_ssh_failure(&stderr, false);
            // Transport-level failures (auth/host-key) surface as Err so callers
            // stop; remote command failures (nonzero with usable stderr) return Ok.
            if matches!(kind, SshErrorKind::AuthFailure | SshErrorKind::HostKeyFailure) {
                return Err(SshError::new(kind, scrub_secrets(stderr.trim(), &self.secrets())));
            }
        }
        Ok(CmdOutput { exit_code, stdout, stderr, truncated })
    }
    fn secrets(&self) -> Vec<String> {
        match &self.cfg.auth {
            SshAuth::Password(p) => vec![p.clone()],
            SshAuth::Key { passphrase: Some(p), .. } => vec![p.clone()],
            _ => vec![],
        }
    }
}

pub fn scrub_secrets(text: &str, secrets: &[String]) -> String {
    secappliance_core::scrub(text, &secrets.iter().map(|s| s.as_str()).collect::<Vec<_>>())
}

// ---------- Linux assessment ----------
pub async fn collect_linux<R: SshRunner>(runner: &R, host: &str) -> Result<Value, SshError> {
    let mut sections = serde_json::Map::new();
    for (name, cmd) in [
        ("hostname", "hostname"),
        ("kernel", "uname -a"),
        ("architecture", "uname -m"),
        ("os_release", "cat /etc/os-release 2>/dev/null"),
        ("listening", "ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null"),
        ("services", "systemctl list-units --type=service --state=running --no-legend --no-pager 2>/dev/null | head -200"),
        ("interfaces", "ip -brief address 2>/dev/null || ifconfig -a"),
    ] {
        match runner.run(host, cmd).await {
            Ok(out) if out.exit_code == 0 => { sections.insert(name.into(), json!(out.stdout.trim())); }
            Ok(out) => { sections.insert(format!("{name}_error"), json!(out.stderr.trim())); }
            Err(e) => return Err(e),
        }
    }
    Ok(Value::Object(sections))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_hostkey_argv_and_no_secrets() {
        let cfg = SshConfig { username: "admin".into(), port: 2222,
            auth: SshAuth::Key { key_file: PathBuf::from("/k/id"), passphrase: Some("s3cret".into()) },
            ..Default::default() };
        let args = build_ssh_args(&cfg, "10.0.0.5", "id", None);
        assert!(args.iter().any(|a| a == "StrictHostKeyChecking=yes"));
        assert!(args.iter().any(|a| a == "BatchMode=yes"));
        assert!(!args.iter().any(|a| a.contains("s3cret")), "passphrase must never be argv");
    }
    #[test]
    fn classifies_host_key_and_auth() {
        assert_eq!(classify_ssh_failure("Host key verification failed.", false), SshErrorKind::HostKeyFailure);
        assert_eq!(classify_ssh_failure("Permission denied (publickey).", false), SshErrorKind::AuthFailure);
        assert_eq!(classify_ssh_failure("", true), SshErrorKind::Timeout);
    }
}
