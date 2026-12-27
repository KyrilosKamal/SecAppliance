use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectionStatus {
    Success,
    SuccessEmpty,
    PermissionRestricted,
    Failed,
    Unsupported,
    Timeout,
    AuthFailure,
    HostKeyFailure,
    ParseError,
    OversizedOutput,
}

impl CollectionStatus {
    pub fn ok(&self) -> bool {
        matches!(self, Self::Success | Self::SuccessEmpty)
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::SuccessEmpty => "success_empty",
            Self::PermissionRestricted => "permission_restricted",
            Self::Failed => "failed",
            Self::Unsupported => "unsupported",
            Self::Timeout => "timeout",
            Self::AuthFailure => "auth_failure",
            Self::HostKeyFailure => "host_key_failure",
            Self::ParseError => "parse_error",
            Self::OversizedOutput => "oversized_output",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ModuleResult {
    pub module: String,
    pub status: CollectionStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

impl ModuleResult {
    pub fn ok(module: &str, data: Value) -> Self {
        let empty = data.is_null() || data.as_array().map(|a| a.is_empty()).unwrap_or(false);
        Self {
            module: module.into(),
            status: if empty {
                CollectionStatus::SuccessEmpty
            } else {
                CollectionStatus::Success
            },
            data: Some(data),
            detail: String::new(),
        }
    }
    pub fn failed(module: &str, status: CollectionStatus, detail: impl Into<String>) -> Self {
        Self {
            module: module.into(),
            status,
            data: None,
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AssessmentResult {
    pub host: String,
    pub hostname: Option<String>,
    pub powershell_executable: Option<String>,
    pub modules: Vec<ModuleResult>,
    pub findings: Vec<secappliance_core::Finding>,
}

impl AssessmentResult {
    /// Complete only when every requested module collected successfully.
    pub fn complete(&self) -> bool {
        !self.modules.is_empty() && self.modules.iter().all(|m| m.status.ok())
    }
    pub fn status_summary(&self) -> Value {
        let names = |pred: &dyn Fn(&CollectionStatus) -> bool| -> Vec<String> {
            self.modules
                .iter()
                .filter(|m| pred(&m.status))
                .map(|m| m.module.clone())
                .collect()
        };
        serde_json::json!({
            "collected": names(&|s| s.ok()),
            "permission_restricted": names(&|s| *s == CollectionStatus::PermissionRestricted),
            "unsupported": names(&|s| *s == CollectionStatus::Unsupported),
            "failed": self.modules.iter()
                .filter(|m| !m.status.ok() && !matches!(m.status,
                    CollectionStatus::PermissionRestricted | CollectionStatus::Unsupported))
                .map(|m| format!("{}:{}", m.module, m.status.as_str())).collect::<Vec<_>>(),
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum WindowsError {
    #[error("windows assessment requires explicit authorization (--i-have-authorization)")]
    Unauthorized,
    #[error("invalid windows collect module {0:?}")]
    InvalidModule(String),
    #[error("invalid windows auth: {0}")]
    InvalidAuth(String),
}

pub const ALL_MODULES: [&str; 4] = ["inventory", "network", "security", "events"];

pub fn parse_collect(value: &str) -> Result<Vec<String>, WindowsError> {
    let mut out = Vec::new();
    for part in value.split(',') {
        let p = part.trim().to_ascii_lowercase();
        if p.is_empty() {
            continue;
        }
        if !ALL_MODULES.contains(&p.as_str()) {
            return Err(WindowsError::InvalidModule(p));
        }
        if !out.contains(&p) {
            out.push(p);
        }
    }
    if out.is_empty() {
        return Err(WindowsError::InvalidModule(value.into()));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn collect_parsing_and_completeness() {
        assert_eq!(
            parse_collect("inventory,network").unwrap(),
            vec!["inventory", "network"]
        );
        assert!(parse_collect("bogus").is_err());
        let mut r = AssessmentResult {
            host: "h".into(),
            hostname: None,
            powershell_executable: None,
            modules: vec![ModuleResult::ok("inventory", serde_json::json!({"a":1}))],
            findings: vec![],
        };
        assert!(r.complete());
        r.modules.push(ModuleResult::failed(
            "events",
            CollectionStatus::PermissionRestricted,
            "denied",
        ));
        assert!(!r.complete());
        assert_eq!(
            r.status_summary()["permission_restricted"],
            serde_json::json!(["events"])
        );
    }
}
