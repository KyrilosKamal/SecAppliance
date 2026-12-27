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
    Key {
        key_file: PathBuf,
        passphrase: Option<String>,
    },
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

/// Minimum OpenSSH client version (2017): StrictHostKeyChecking=yes,
/// IdentitiesOnly and SSH_ASKPASS_REQUIRE=force are all available.
pub const MIN_SSH_VERSION: (u32, u32) = (7, 4);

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
    let mut a: Vec<String> = vec![
        "-p".into(),
        cfg.port.to_string(),
        "-o".into(),
        "StrictHostKeyChecking=yes".into(),
        "-o".into(),
        "UserKnownHostsFile=".to_string()
            + &cfg
                .known_hosts
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "~/.ssh/known_hosts".into()),
        "-o".into(),
        format!("ConnectTimeout={}", cfg.connect_timeout.as_secs()),
        "-o".into(),
        "IdentitiesOnly=yes".into(),
        "-o".into(),
        "LogLevel=ERROR".into(),
    ];
    if let SshAuth::Key { key_file, .. } = &cfg.auth {
        a.push("-o".into());
        a.push("BatchMode=yes".into());
        a.push("-i".into());
        a.push(key_file.display().to_string());
    } else if askpass.is_some() {
        a.push("-o".into());
        a.push("NumberOfPasswordPrompts=1".into());
    }
    a.push(format!("{}@{}", cfg.username, host));
    a.push(command.to_string());
    a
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
    pw_file: Option<PathBuf>,
}
impl AskpassGuard {
    fn create(password: &str) -> Option<Self> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let uniq = format!("{}-{n}", std::process::id());
        Self::create_impl(password, &uniq)
    }

    #[cfg(unix)]
    fn create_impl(password: &str, uniq: &str) -> Option<Self> {
        use std::os::unix::fs::PermissionsExt;
        // Password lives ONLY in a 0600 file read by the helper;
        // the child environment carries just the file's path.
        let dir = std::env::temp_dir();
        let pw_file = dir.join(format!("secappliance-askpass-pw-{uniq}"));
        let path = dir.join(format!("secappliance-askpass-{uniq}"));
        std::fs::write(&pw_file, password).ok()?;
        let _ = std::fs::set_permissions(&pw_file, std::fs::Permissions::from_mode(0o600));
        let script = "#!/bin/sh\nf=\"$SECAPPLIANCE_ASKPASS_FILE\"\ncat \"$f\"\nrm -f \"$f\"\n";
        std::fs::write(&path, script).ok()?;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700));
        Some(Self {
            path,
            pw_file: Some(pw_file),
        })
    }

    #[cfg(not(unix))]
    fn create_impl(password: &str, uniq: &str) -> Option<Self> {
        // Windows operator hosts: OpenSSH's askpass runs a program, not a
        // shell script, so the env-var helper is the fallback; Windows
        // process environments are not world-readable like /proc.
        // Key auth is recommended on Windows (see docs/SSH_DEPENDENCY.md).
        let _ = password;
        let dir = std::env::temp_dir();
        let path = dir.join(format!("secappliance-askpass-{uniq}.bat"));
        let script = "@echo off\r\necho %SECAPPLIANCE_SSH_PASSWORD%\r\n";
        std::fs::write(&path, script).ok()?;
        Some(Self {
            path,
            pw_file: None,
        })
    }
}
impl Drop for AskpassGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        if let Some(f) = &self.pw_file {
            let _ = std::fs::remove_file(f);
        }
    }
}

fn pw_or_empty(auth: &SshAuth) -> &str {
    match auth {
        SshAuth::Password(p) => p.as_str(),
        _ => "",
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
        let askpass = if matches!(self.cfg.auth, SshAuth::Password(_)) {
            AskpassGuard::create(pw_or_empty(&self.cfg.auth))
        } else {
            None
        };
        let args = build_ssh_args(
            &self.cfg,
            host,
            command,
            askpass.as_ref().map(|g| g.path.as_path()),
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
        if let (Some(guard), SshAuth::Password(pw)) = (&askpass, &self.cfg.auth) {
            // Password is never placed in this process's argv or (on unix)
            // environment. The child inherits only the 0600 file's path so
            // /proc/<pid>/environ cannot reveal the secret.
            match &guard.pw_file {
                Some(f) => {
                    cmd.env("SECAPPLIANCE_ASKPASS_FILE", f.as_os_str());
                }
                None => {
                    cmd.env("SECAPPLIANCE_SSH_PASSWORD", pw);
                }
            }
            cmd.env("SSH_ASKPASS", askpass.as_ref().unwrap().path.as_os_str());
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

    #[test]
    fn ssh_version_parsing_and_floor() {
        assert_eq!(parse_ssh_version("OpenSSH_10.6p2 Debian"), Some((10, 6)));
        assert_eq!(parse_ssh_version("OpenSSH_for_Windows_9.5p1"), Some((9, 5)));
        assert!(parse_ssh_version("something else").is_none());
        assert!((7, 4) >= MIN_SSH_VERSION && (6, 9) < MIN_SSH_VERSION);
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
