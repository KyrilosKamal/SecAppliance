//! SSH transport (system OpenSSH client) + Linux remote assessment.
//!
//! Security invariants: StrictHostKeyChecking=yes always (never auto-trust),
//! authentication secrets are redacted from Debug output and never placed in
//! argv; Unix password auth uses an atomic private askpass directory. Output,
//! timeouts, and concurrency are bounded.

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::Semaphore;

pub const MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone)]
pub enum SshAuth {
    Key {
        key_file: PathBuf,
        passphrase: Option<String>,
    },
    Password(String),
}

impl std::fmt::Debug for SshAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Key {
                key_file,
                passphrase,
            } => f
                .debug_struct("Key")
                .field("key_file", key_file)
                .field("passphrase", &passphrase.as_ref().map(|_| "[REDACTED]"))
                .finish(),
            Self::Password(_) => f.debug_tuple("Password").field(&"[REDACTED]").finish(),
        }
    }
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
    /// Explicit OpenSSH client path (validated by detect_ssh_client);
    /// None = platform PATH search.
    pub ssh_executable: Option<PathBuf>,
}

impl Default for SshConfig {
    fn default() -> Self {
        Self {
            username: String::new(),
            port: 22,
            auth: SshAuth::Password(String::new()),
            known_hosts: None,
            connect_timeout: Duration::from_secs(10),
            command_timeout: Duration::from_secs(30),
            max_output_bytes: MAX_OUTPUT_BYTES,
            ssh_executable: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshErrorKind {
    AuthFailure,
    HostKeyFailure,
    Timeout,
    ConnectionFailure,
    OversizedOutput,
}

#[derive(Debug, thiserror::Error)]
#[error("{kind:?}: {detail}")]
pub struct SshError {
    pub kind: SshErrorKind,
    pub detail: String,
}

impl SshError {
    fn new(kind: SshErrorKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }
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
    fn secrets(&self) -> Vec<String> {
        vec![]
    }
}
/// Minimum OpenSSH version required for SSH_ASKPASS_REQUIRE=force.
/// The environment variable was introduced in OpenSSH 8.4.
pub const MIN_SSH_VERSION: (u32, u32) = (8, 4);

#[derive(Debug, Clone)]
pub struct SshClientInfo {
    pub path: PathBuf,
    pub version_raw: String,
    pub version: Option<(u32, u32)>,
}

/// Parse "OpenSSH_10.6p2 ..." / "OpenSSH_for_Windows_9.5p1 ..." -> (10, 6).
pub fn parse_ssh_version(text: &str) -> Option<(u32, u32)> {
    let start = text.find("OpenSSH")? + "OpenSSH".len();
    let rest = &text[start..];
    // First dotted number after "OpenSSH" (handles _for_Windows_ infix).
    let mut digits_start = None;
    for (i, c) in rest.char_indices() {
        if c.is_ascii_digit() {
            digits_start = Some(i);
            break;
        }
        if i > 32 {
            return None;
        }
    }
    let s = digits_start?;
    let num: String = rest[s..]
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let mut it = num.split('.');
    let major: u32 = it.next()?.parse().ok()?;
    let minor: u32 = it.next().and_then(|x| x.parse().ok()).unwrap_or(0);
    Some((major, minor))
}

/// Platform-aware executable search: explicit path wins, then PATH
/// (PATHEXT extensions on Windows). Never shells out to `which`.
pub fn find_ssh_executable(explicit: Option<&Path>) -> Result<PathBuf, SshError> {
    let missing = |what: String| {
        SshError::new(SshErrorKind::ConnectionFailure, format!(
            "OpenSSH client executable not found ({what}). Install it: Linux: `sudo apt install openssh-client` (or your distro equivalent); Windows: Settings > Apps > Optional features > 'OpenSSH Client', or `Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0`. Or pass --ssh-executable <path>."))
    };
    if let Some(p) = explicit {
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
        return Err(missing(format!(
            "explicit path {} does not exist",
            p.display()
        )));
    }
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    #[cfg(windows)]
    let exts: Vec<String> = std::env::var("PATHEXT")
        .unwrap_or_else(|_| ".EXE;.CMD;.BAT".into())
        .split(';')
        .map(|s| s.to_ascii_lowercase())
        .collect();
    #[cfg(not(windows))]
    let exts: Vec<String> = vec![String::new()];
    for dir in std::env::split_paths(&path_var) {
        for ext in &exts {
            let cand = dir.join(format!("ssh{ext}"));
            if cand.is_file() {
                return Ok(cand);
            }
        }
        let cand = dir.join("ssh");
        if cand.is_file() {
            return Ok(cand);
        }
    }
    Err(missing("not on PATH".into()))
}

/// Execute `<ssh> -V`, verify it runs, parse and floor-check the version.
pub async fn detect_ssh_client(explicit: Option<&Path>) -> Result<SshClientInfo, SshError> {
    let path = find_ssh_executable(explicit)?;
    let out = tokio::time::timeout(
        Duration::from_secs(5),
        Command::new(&path).arg("-V").output(),
    )
    .await
    .map_err(|_| {
        SshError::new(
            SshErrorKind::Timeout,
            format!("{} -V timed out", path.display()),
        )
    })?
    .map_err(|e| {
        SshError::new(
            SshErrorKind::ConnectionFailure,
            format!("failed to execute SSH client {}: {e}", path.display()),
        )
    })?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let version = parse_ssh_version(&text);
    match version {
        Some(v) if v >= MIN_SSH_VERSION => Ok(SshClientInfo { path, version_raw: text.trim().to_string(), version }),
        Some(v) => Err(SshError::new(SshErrorKind::ConnectionFailure, format!(
            "SSH client {} is OpenSSH {}.{} but >= {}.{} is required; upgrade OpenSSH or pass --ssh-executable.",
            path.display(), v.0, v.1, MIN_SSH_VERSION.0, MIN_SSH_VERSION.1))),
        None => Err(SshError::new(SshErrorKind::ConnectionFailure, format!(
            "SSH client {} did not report an OpenSSH version (`-V` output: {}); refusing to use it.",
            path.display(), text.trim().chars().take(80).collect::<String>()))),
    }
}

/// Reject option-injection shaped hosts/usernames before they reach argv.
/// The destination is always passed as a single `user@host` argv entry
/// built from a validated username + host.
pub fn validate_host(host: &str) -> Result<(), SshError> {
    let bad = |why: &str| {
        SshError::new(
            SshErrorKind::ConnectionFailure,
            format!("invalid SSH host {host:?}: {why}"),
        )
    };
    if host.is_empty() || host.len() > 253 {
        return Err(bad("empty or >253 chars"));
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Ok(());
    }
    if host.starts_with('-') || host.starts_with('.') || host.ends_with('-') || host.ends_with('.')
    {
        return Err(bad("must not start/end with '-' or '.' (option injection)"));
    }
    if host.contains("..") {
        return Err(bad("empty label"));
    }
    if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(bad(
            "hostname may only contain letters, digits, '.', '-', '_'",
        ));
    }
    Ok(())
}

pub fn validate_username(user: &str) -> Result<(), SshError> {
    let bad = |why: &str| {
        SshError::new(
            SshErrorKind::ConnectionFailure,
            format!("invalid SSH username {user:?}: {why}"),
        )
    };
    if user.is_empty() || user.len() > 128 {
        return Err(bad("empty or too long"));
    }
    if user.starts_with('-') {
        return Err(bad("must not start with '-' (option injection)"));
    }
    if user
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '@')
    {
        return Err(bad("must not contain whitespace, control chars or '@'"));
    }
    Ok(())
}

impl SshConfig {
    pub fn validate_for(&self, host: &str) -> Result<(), SshError> {
        validate_host(host)?;
        validate_username(&self.username)?;
        if !(1..=65535).contains(&self.port) {
            return Err(SshError::new(
                SshErrorKind::ConnectionFailure,
                "ssh port must be 1..=65535",
            ));
        }
        if let SshAuth::Key { key_file, .. } = &self.auth {
            if !key_file.is_file() {
                return Err(SshError::new(
                    SshErrorKind::ConnectionFailure,
                    format!("SSH key file not found: {}", key_file.display()),
                ));
            }
        }
        Ok(())
    }
}

/// Build the ssh argv (passwords/passphrases never appear here).
pub fn build_ssh_args(
    cfg: &SshConfig,
    host: &str,
    command: &str,
    askpass: Option<&Path>,
) -> Vec<String> {
    let mut args = vec![
        "-p".into(),
        cfg.port.to_string(),
        "-o".into(),
        "StrictHostKeyChecking=yes".into(),
        "-o".into(),
        "UserKnownHostsFile=".to_string()
            + &cfg
                .known_hosts
                .as_ref()
                .map(|path| path.display().to_string())
                .unwrap_or_else(|| "~/.ssh/known_hosts".into()),
        "-o".into(),
        format!("ConnectTimeout={}", cfg.connect_timeout.as_secs()),
        "-o".into(),
        "IdentitiesOnly=yes".into(),
        "-o".into(),
        "LogLevel=ERROR".into(),
    ];

    match &cfg.auth {
        SshAuth::Key {
            key_file,
            passphrase,
        } => {
            args.extend(["-o".into(), "PreferredAuthentications=publickey".into()]);
            args.push("-o".into());
            if passphrase.is_some() && askpass.is_some() {
                args.push("NumberOfPasswordPrompts=1".into());
            } else {
                args.push("BatchMode=yes".into());
            }
            args.push("-i".into());
            args.push(key_file.display().to_string());
        }
        SshAuth::Password(_) => {
            args.extend(["-o".into(), "PreferredAuthentications=password".into()]);
            if askpass.is_some() {
                args.extend(["-o".into(), "NumberOfPasswordPrompts=1".into()]);
            }
        }
    }

    args.push(format!("{}@{}", cfg.username, host));
    args.push(command.to_string());
    args
}

pub fn classify_ssh_failure(stderr: &str, timed_out: bool) -> SshErrorKind {
    let t = stderr.to_ascii_lowercase();
    if timed_out {
        return SshErrorKind::Timeout;
    }
    if t.contains("host key verification failed")
        || t.contains("remote host identification has changed")
        || t.contains("no matching host key")
        || t.contains("host key") && t.contains("failed")
    {
        return SshErrorKind::HostKeyFailure;
    }
    if t.contains("permission denied") {
        return SshErrorKind::AuthFailure;
    }
    SshErrorKind::ConnectionFailure
}

struct AskpassGuard {
    path: PathBuf,
    pw_file: PathBuf,
    dir: PathBuf,
}

impl AskpassGuard {
    #[cfg(unix)]
    fn create(password: &str) -> Option<Self> {
        use std::io::{Read, Write};
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

        // Use OS randomness for an unpredictable directory name, then rely on
        // atomic create_dir + mode 0700 to prevent pre-created path/symlink
        // attacks in a shared temporary directory.
        let mut nonce = [0u8; 16];
        std::fs::File::open("/dev/urandom")
            .ok()?
            .read_exact(&mut nonce)
            .ok()?;
        let suffix: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!(
            "secappliance-askpass-{}-{suffix}",
            std::process::id()
        ));
        let mut dir_builder = std::fs::DirBuilder::new();
        dir_builder.mode(0o700);
        dir_builder.create(&dir).ok()?;

        let pw_file = dir.join("password");
        let path = dir.join("askpass");
        let create_private_file = |file_path: &Path, mode: u32| {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .open(file_path)
        };

        let mut password_file = match create_private_file(&pw_file, 0o600) {
            Ok(file) => file,
            Err(_) => {
                let _ = std::fs::remove_dir(&dir);
                return None;
            }
        };
        if password_file.write_all(password.as_bytes()).is_err() {
            let _ = std::fs::remove_file(&pw_file);
            let _ = std::fs::remove_dir(&dir);
            return None;
        }
        drop(password_file);

        let script = r#"#!/bin/sh
cat "$SECAPPLIANCE_ASKPASS_FILE"
printf '\n'
"#;
        let mut helper = match create_private_file(&path, 0o700) {
            Ok(file) => file,
            Err(_) => {
                let _ = std::fs::remove_file(&pw_file);
                let _ = std::fs::remove_dir(&dir);
                return None;
            }
        };
        if helper.write_all(script.as_bytes()).is_err() {
            let _ = std::fs::remove_file(&path);
            let _ = std::fs::remove_file(&pw_file);
            let _ = std::fs::remove_dir(&dir);
            return None;
        }
        drop(helper);

        Some(Self { path, pw_file, dir })
    }

    // Askpass for passwords and encrypted-key passphrases is unsupported on non-Unix
    // operator hosts until a helper with an explicit restrictive Windows ACL
    // can be created. Callers fail closed and must use SSH key authentication (unlocked via ssh-agent where needed).
    #[cfg(not(unix))]
    fn create(_password: &str) -> Option<Self> {
        None
    }
}

impl Drop for AskpassGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_file(&self.pw_file);
        let _ = std::fs::remove_dir(&self.dir);
    }
}

pub struct SystemSshRunner {
    cfg: SshConfig,
    semaphore: Arc<Semaphore>,
}

impl SystemSshRunner {
    pub fn new(cfg: SshConfig, max_concurrent: usize) -> Self {
        Self {
            cfg,
            semaphore: Arc::new(Semaphore::new(max_concurrent.max(1))),
        }
    }

    pub fn config(&self) -> &SshConfig {
        &self.cfg
    }
}

#[async_trait::async_trait]
impl SshRunner for SystemSshRunner {
    async fn run(&self, host: &str, command: &str) -> Result<CmdOutput, SshError> {
        let _permit = self
            .semaphore
            .acquire()
            .await
            .map_err(|_| SshError::new(SshErrorKind::ConnectionFailure, "semaphore closed"))?;
        self.cfg.validate_for(host)?;

        let askpass_secret = match &self.cfg.auth {
            SshAuth::Password(password) => Some(password.as_str()),
            SshAuth::Key {
                passphrase: Some(passphrase),
                ..
            } => Some(passphrase.as_str()),
            SshAuth::Key {
                passphrase: None, ..
            } => None,
        };

        #[cfg(not(unix))]
        if askpass_secret.is_some() {
            return Err(SshError::new(
                SshErrorKind::AuthFailure,
                "password and encrypted-key askpass authentication are disabled on this operator platform; use an SSH key without a passphrase or unlock it with ssh-agent",
            ));
        }

        let askpass = if let Some(secret) = askpass_secret {
            Some(AskpassGuard::create(secret).ok_or_else(|| {
                SshError::new(
                    SshErrorKind::ConnectionFailure,
                    "could not create a private SSH askpass directory; authentication was not attempted",
                )
            })?)
        } else {
            None
        };
        let args = build_ssh_args(
            &self.cfg,
            host,
            command,
            askpass.as_ref().map(|guard| guard.path.as_path()),
        );
        let ssh_path = self
            .cfg
            .ssh_executable
            .clone()
            .or_else(|| find_ssh_executable(None).ok())
            .unwrap_or_else(|| PathBuf::from("ssh"));
        let mut cmd = Command::new(&ssh_path);
        cmd.args(&args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        // Do not forward the application's credential input variable to ssh.
        cmd.env_remove("SECAPPLIANCE_PASSWORD");
        if let Some(guard) = &askpass {
            // The child receives only a path to a 0600 secret file; neither
            // the password nor key passphrase is placed in argv or env.
            cmd.env("SECAPPLIANCE_ASKPASS_FILE", guard.pw_file.as_os_str());
            cmd.env("SSH_ASKPASS", guard.path.as_os_str());
            cmd.env("SSH_ASKPASS_REQUIRE", "force");
            cmd.env("DISPLAY", ":0");
        }
        let mut child = cmd.spawn().map_err(|e| {
            SshError::new(
                SshErrorKind::ConnectionFailure,
                format!("failed to spawn ssh: {e}"),
            )
        })?;
        let cap = self.cfg.max_output_bytes;
        let mut out_pipe = child.stdout.take().unwrap();
        let mut err_pipe = child.stderr.take().unwrap();
        let (mut out_buf, mut err_buf): (Vec<u8>, Vec<u8>) = (Vec::new(), Vec::new());
        let (mut out_done, mut err_done) = (false, false);
        let mut chunk = [0u8; 16384];
        let mut chunk2 = [0u8; 16384];
        let drain = async {
            let mut exit_code: Option<i32> = None;
            loop {
                if out_done && err_done {
                    if let Ok(st) = child.wait().await {
                        exit_code = st.code();
                    }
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
                if out_buf.len() > cap || err_buf.len() > cap {
                    break;
                }
            }
            exit_code
        };
        let exit_code = match tokio::time::timeout(self.cfg.command_timeout, drain).await {
            Ok(code) => code.unwrap_or(-1),
            Err(_) => {
                let _ = child.kill().await;
                return Err(SshError::new(
                    SshErrorKind::Timeout,
                    format!(
                        "remote command exceeded {}s",
                        self.cfg.command_timeout.as_secs()
                    ),
                ));
            }
        };
        let truncated = out_buf.len() > cap || err_buf.len() > cap;
        if truncated {
            return Err(SshError::new(
                SshErrorKind::OversizedOutput,
                "remote command output exceeded size cap; not assessed from partial output",
            ));
        }
        let stdout = String::from_utf8_lossy(&out_buf).into_owned();
        let stderr = String::from_utf8_lossy(&err_buf).into_owned();
        if exit_code != 0 && exit_code != -1 {
            let kind = classify_ssh_failure(&stderr, false);
            // Transport-level failures (auth/host-key) surface as Err so callers
            // stop; remote command failures (nonzero with usable stderr) return Ok.
            if matches!(
                kind,
                SshErrorKind::AuthFailure | SshErrorKind::HostKeyFailure
            ) {
                return Err(SshError::new(
                    kind,
                    scrub_secrets(stderr.trim(), &self.secrets()),
                ));
            }
        }
        Ok(CmdOutput {
            exit_code,
            stdout,
            stderr,
            truncated,
        })
    }
    fn secrets(&self) -> Vec<String> {
        match &self.cfg.auth {
            SshAuth::Password(p) => vec![p.clone()],
            SshAuth::Key {
                passphrase: Some(p),
                ..
            } => vec![p.clone()],
            _ => vec![],
        }
    }
}

pub fn scrub_secrets(text: &str, secrets: &[String]) -> String {
    secappliance_core::scrub(
        text,
        &secrets.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
    )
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
    fn auth_debug_output_redacts_passwords_and_passphrases() {
        let password = SshAuth::Password("do-not-log-this-password".into());
        let password_debug = format!("{password:?}");
        assert!(!password_debug.contains("do-not-log-this-password"));
        assert!(password_debug.contains("REDACTED"));

        let key = SshAuth::Key {
            key_file: PathBuf::from("/tmp/id_test"),
            passphrase: Some("do-not-log-this-passphrase".into()),
        };
        let key_debug = format!("{key:?}");
        assert!(!key_debug.contains("do-not-log-this-passphrase"));
        assert!(key_debug.contains("REDACTED"));

        let cfg = SshConfig {
            auth: SshAuth::Password("do-not-log-this-password".into()),
            ..Default::default()
        };
        assert!(!format!("{cfg:?}").contains("do-not-log-this-password"));
    }

    #[test]
    fn ssh_auth_modes_are_explicit_and_do_not_leak_secrets() {
        let key_cfg = SshConfig {
            username: "scanner".into(),
            auth: SshAuth::Key {
                key_file: PathBuf::from("/tmp/id_test"),
                passphrase: Some("key-secret".into()),
            },
            ..Default::default()
        };
        let key_args = build_ssh_args(
            &key_cfg,
            "192.0.2.10",
            "whoami",
            Some(Path::new("/tmp/askpass")),
        );
        assert!(key_args
            .iter()
            .any(|arg| arg == "PreferredAuthentications=publickey"));
        assert!(key_args
            .iter()
            .any(|arg| arg == "NumberOfPasswordPrompts=1"));
        assert!(!key_args.iter().any(|arg| arg == "BatchMode=yes"));
        assert!(!key_args.iter().any(|arg| arg.contains("key-secret")));

        let password_cfg = SshConfig {
            username: "scanner".into(),
            auth: SshAuth::Password("login-secret".into()),
            ..Default::default()
        };
        let password_args = build_ssh_args(
            &password_cfg,
            "192.0.2.10",
            "whoami",
            Some(Path::new("/tmp/askpass")),
        );
        assert!(password_args
            .iter()
            .any(|arg| arg == "PreferredAuthentications=password"));
        assert!(password_args
            .iter()
            .any(|arg| arg == "NumberOfPasswordPrompts=1"));
        assert!(!password_args.iter().any(|arg| arg.contains("login-secret")));
    }

    #[cfg(not(unix))]
    #[tokio::test]
    async fn password_auth_fails_closed_on_non_unix_operator_hosts() {
        let cfg = SshConfig {
            username: "scanner".into(),
            auth: SshAuth::Password("must-not-enter-environment".into()),
            ..Default::default()
        };
        let runner = SystemSshRunner::new(cfg, 1);
        let err = runner.run("127.0.0.1", "whoami").await.unwrap_err();
        assert_eq!(err.kind, SshErrorKind::AuthFailure);
        assert!(err.detail.contains("SSH key"));
        assert!(err.detail.contains("ssh-agent"));
        assert!(!err.detail.contains("must-not-enter-environment"));
    }
    #[test]
    fn strict_hostkey_argv_and_no_secrets() {
        let cfg = SshConfig {
            username: "admin".into(),
            port: 2222,
            auth: SshAuth::Key {
                key_file: PathBuf::from("/k/id"),
                passphrase: Some("s3cret".into()),
            },
            ..Default::default()
        };
        let args = build_ssh_args(&cfg, "10.0.0.5", "id", None);
        assert!(args.iter().any(|a| a == "StrictHostKeyChecking=yes"));
        assert!(args.iter().any(|a| a == "BatchMode=yes"));
        assert!(
            !args.iter().any(|a| a.contains("s3cret")),
            "passphrase must never be argv"
        );
    }

    #[cfg(unix)]
    #[test]
    fn askpass_uses_private_atomic_files_and_cleans_up() {
        use std::os::unix::fs::PermissionsExt;
        let guard = AskpassGuard::create("test-password").expect("private askpass created");
        let dir_mode = std::fs::metadata(&guard.dir).unwrap().permissions().mode() & 0o777;
        let password_mode = std::fs::metadata(&guard.pw_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let helper_mode = std::fs::metadata(&guard.path).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(password_mode, 0o600);
        assert_eq!(helper_mode, 0o700);
        assert_eq!(
            std::fs::read_to_string(&guard.pw_file).unwrap(),
            "test-password"
        );
        let dir = guard.dir.clone();
        drop(guard);
        assert!(!dir.exists(), "askpass directory must be removed on drop");
    }

    #[test]
    fn ssh_version_parsing_and_floor() {
        assert_eq!(parse_ssh_version("OpenSSH_10.6p2 Debian"), Some((10, 6)));
        assert_eq!(parse_ssh_version("OpenSSH_for_Windows_9.5p1"), Some((9, 5)));
        assert!(parse_ssh_version("something else").is_none());
        assert!((8, 4) >= MIN_SSH_VERSION && (8, 3) < MIN_SSH_VERSION);
    }
    #[test]
    fn host_and_user_injection_rejected() {
        for bad in [
            "-oProxyCommand=evil",
            "host name",
            "a..b",
            "-leading",
            "trailing-",
            "host@evil",
            "ho/st",
        ] {
            assert!(validate_host(bad).is_err(), "{bad}");
        }
        for good in [
            "10.0.0.5",
            "2001:db8::1",
            "win-host.example.lan",
            "localhost",
        ] {
            assert!(validate_host(good).is_ok(), "{good}");
        }
        for bad in ["-oProxyCommand=x", "user name", "user@host", ""] {
            assert!(validate_username(bad).is_err(), "{bad}");
        }
        assert!(validate_username("DOMAIN\\admin").is_ok());
        assert!(validate_username("administrator").is_ok());
    }
    #[tokio::test]
    async fn detects_installed_ssh_client() {
        // The dev/CI machine has OpenSSH; on a machine without it this
        // asserts the error is actionable (mentions install).
        match detect_ssh_client(None).await {
            Ok(info) => {
                assert!(info.path.to_string_lossy().contains("ssh"));
                assert!(info.version.unwrap() >= MIN_SSH_VERSION);
            }
            Err(e) => assert!(e.detail.contains("install"), "{}", e.detail),
        }
        assert!(
            detect_ssh_client(Some(std::path::Path::new("/nonexistent/ssh")))
                .await
                .is_err()
        );
    }
    #[test]
    fn classifies_host_key_and_auth() {
        assert_eq!(
            classify_ssh_failure("Host key verification failed.", false),
            SshErrorKind::HostKeyFailure
        );
        assert_eq!(
            classify_ssh_failure("Permission denied (publickey).", false),
            SshErrorKind::AuthFailure
        );
        assert_eq!(classify_ssh_failure("", true), SshErrorKind::Timeout);
    }
}
