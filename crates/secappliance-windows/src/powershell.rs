//! PowerShell execution over SSH: pwsh → powershell detection,
//! -EncodedCommand transport (UTF-16LE/base64), JSON output parsing,
//! stdout/stderr separation via CmdOutput, exit-code handling.
//! No -ExecutionPolicy bypass is ever sent.
use crate::models::{CollectionStatus, ModuleResult};
use base64::Engine;
use secappliance_auth::SshRunner;
use serde_json::Value;
use std::sync::{Arc, Mutex};

pub struct PowerShellExecutor {
    runner: Arc<dyn SshRunner>,
    host: String,
    exe: Mutex<Option<String>>,
    allow_scripts: bool,
}

pub fn parse_json_output(text: &str) -> Result<Value, String> {
    let t = text.trim();
    if t.is_empty() {
        return Ok(Value::Null);
    }
    if let Ok(v) = serde_json::from_str::<Value>(t) {
        return Ok(v);
    }
    let start = t
        .find(['{', '['])
        .ok_or("no JSON object/array in PowerShell output")?;
    let end = t
        .rfind(['}', ']'])
        .ok_or("unterminated JSON in PowerShell output")?;
    serde_json::from_str(&t[start..=end]).map_err(|e| e.to_string())
}

pub fn classify_stderr(stderr: &str) -> CollectionStatus {
    let t = stderr.to_ascii_lowercase();
    if t.contains("not recognized") || t.contains("command not found") || t.contains("no such file")
    {
        CollectionStatus::Unsupported
    } else if t.contains("access is denied")
        || t.contains("permission")
        || t.contains("unauthorized")
        || t.contains("0x80070005")
    {
        CollectionStatus::PermissionRestricted
    } else {
        CollectionStatus::Failed
    }
}

impl PowerShellExecutor {
    pub fn new(runner: Arc<dyn SshRunner>, host: &str, allow_scripts: bool) -> Self {
        Self {
            runner,
            host: host.into(),
            exe: Mutex::new(None),
            allow_scripts,
        }
    }

    pub async fn detect(&self) -> Option<String> {
        if let Some(e) = self.exe.lock().unwrap().clone() {
            return Some(e);
        }
        for cand in ["pwsh", "powershell"] {
            if let Ok(out) = self
                .runner
                .run(&self.host, &format!("where.exe {cand}"))
                .await
            {
                if out.exit_code == 0 && !out.stdout.trim().is_empty() {
                    let path = out.stdout.lines().next().unwrap_or(cand).trim().to_string();
                    *self.exe.lock().unwrap() = Some(path.clone());
                    return Some(path);
                }
            }
        }
        None
    }

    pub fn executable(&self) -> Option<String> {
        self.exe.lock().unwrap().clone()
    }

    fn invocation(&self, exe: &str, script: &str) -> String {
        let encoded = base64::engine::general_purpose::STANDARD.encode(
            script
                .encode_utf16()
                .flat_map(|u| u.to_le_bytes())
                .collect::<Vec<u8>>(),
        );
        format!("\"{exe}\" -NoProfile -NonInteractive -NoLogo -EncodedCommand {encoded}")
    }

    /// Run a single PowerShell command/script body and parse JSON output.
    pub async fn run_json(&self, script: &str) -> Result<Value, ModuleResult> {
        self.run_json_inner(script, "command").await
    }

    async fn run_json_inner(&self, script: &str, module: &str) -> Result<Value, ModuleResult> {
        let Some(exe) = self.detect().await else {
            return Err(ModuleResult::failed(
                module,
                CollectionStatus::Unsupported,
                "no PowerShell executable (pwsh or powershell) found on target",
            ));
        };
        let wrapped = format!("$ErrorActionPreference='Stop'; {script}");
        let cmd = self.invocation(&exe, &wrapped);
        match self.runner.run(&self.host, &cmd).await {
            Ok(out) => {
                if out.exit_code != 0 {
                    return Err(ModuleResult::failed(
                        module,
                        classify_stderr(&out.stderr),
                        format!("powershell exited {}: {}", out.exit_code, out.stderr.trim()),
                    ));
                }
                match parse_json_output(&out.stdout) {
                    Ok(v) => Ok(v),
                    Err(e) => Err(ModuleResult::failed(
                        module,
                        CollectionStatus::ParseError,
                        format!("malformed JSON from PowerShell: {e}"),
                    )),
                }
            }
            Err(e) => Err(ModuleResult::failed(
                module,
                crate::connection::status_for_error(&e.kind),
                e.detail.clone(),
            )),
        }
    }

    /// Multi-line script execution — only with explicit authorization.
    pub async fn run_script_json(&self, script: &str, module: &str) -> Result<Value, ModuleResult> {
        if !self.allow_scripts {
            return Err(ModuleResult::failed(
                module,
                CollectionStatus::PermissionRestricted,
                "script execution requires explicit authorization (allow_scripts)",
            ));
        }
        self.run_json_inner(script, module).await
    }

    pub async fn run_module(&self, module: &str, script: &str) -> ModuleResult {
        match self.run_json(script).await {
            Ok(v) => ModuleResult::ok(module, v),
            Err(mut m) => {
                m.module = module.into();
                m
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secappliance_auth::{CmdOutput, SshError, SshErrorKind};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct FakeRunner {
        calls: AtomicUsize,
        mode: u8,
    }
    #[async_trait::async_trait]
    impl SshRunner for FakeRunner {
        async fn run(&self, _h: &str, cmd: &str) -> Result<CmdOutput, secappliance_auth::SshError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if cmd.starts_with("where.exe") {
                return Ok(CmdOutput {
                    exit_code: if self.mode == 9 { 1 } else { 0 },
                    stdout: if self.mode == 9 {
                        String::new()
                    } else {
                        "C:\\PS\\pwsh.exe\r\n".into()
                    },
                    stderr: String::new(),
                    truncated: false,
                });
            }
            match self.mode {
                1 => Ok(CmdOutput {
                    exit_code: 0,
                    stdout: "{\"a\":1}".into(),
                    stderr: String::new(),
                    truncated: false,
                }),
                2 => Ok(CmdOutput {
                    exit_code: 1,
                    stdout: String::new(),
                    stderr: "Access is denied".into(),
                    truncated: false,
                }),
                3 => Ok(CmdOutput {
                    exit_code: 0,
                    stdout: "not json".into(),
                    stderr: String::new(),
                    truncated: false,
                }),
                4 => Err(SshError {
                    kind: SshErrorKind::Timeout,
                    detail: "timed out".into(),
                }),
                5 => Err(SshError {
                    kind: SshErrorKind::OversizedOutput,
                    detail: "too big".into(),
                }),
                _ => Ok(CmdOutput {
                    exit_code: 0,
                    stdout: "null".into(),
                    stderr: String::new(),
                    truncated: false,
                }),
            }
        }
    }

    #[tokio::test]
    async fn detection_json_and_status_mapping() {
        let ex = PowerShellExecutor::new(
            Arc::new(FakeRunner {
                calls: AtomicUsize::new(0),
                mode: 1,
            }),
            "h",
            false,
        );
        assert_eq!(ex.detect().await.as_deref(), Some("C:\\PS\\pwsh.exe"));
        assert_eq!(ex.run_json("[1,2]").await.unwrap()["a"], 1); // fake returns {"a":1}
                                                                 // mode 1 returns {"a":1} regardless of script; run_module wraps it
        let m = ex.run_module("inventory", "x").await;
        assert_eq!(m.status, CollectionStatus::Success);
        assert_eq!(m.data.unwrap()["a"], 1);
    }
    #[tokio::test]
    async fn failure_modes() {
        for (mode, want) in [
            (2, CollectionStatus::PermissionRestricted),
            (3, CollectionStatus::ParseError),
            (4, CollectionStatus::Timeout),
            (5, CollectionStatus::OversizedOutput),
        ] {
            let ex = PowerShellExecutor::new(
                Arc::new(FakeRunner {
                    calls: AtomicUsize::new(0),
                    mode,
                }),
                "h",
                false,
            );
            let m = ex.run_module("security", "x").await;
            assert_eq!(m.status, want, "mode {mode}");
        }
        let ex = PowerShellExecutor::new(
            Arc::new(FakeRunner {
                calls: AtomicUsize::new(0),
                mode: 9,
            }),
            "h",
            false,
        );
        assert_eq!(ex.detect().await, None);
    }
    #[test]
    fn json_tolerant_parse_and_classify() {
        assert_eq!(parse_json_output("progress...\n{\"a\":1}").unwrap()["a"], 1);
        assert!(parse_json_output("garbage").is_err());
        assert_eq!(
            classify_stderr("foo is not recognized"),
            CollectionStatus::Unsupported
        );
    }
}
