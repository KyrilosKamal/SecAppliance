//! Bounded, filtered event-log collection + normalization. Never dumps
//! whole logs: window (hours) and record cap are mandatory parameters.
use crate::models::ModuleResult;
use crate::powershell::PowerShellExecutor;
use serde_json::{json, Value};

#[derive(Debug, Clone)]
pub struct EventLogOptions {
    pub hours: u32,
    pub max_events: u32,
    pub logs: Vec<String>,
}

impl Default for EventLogOptions {
    fn default() -> Self {
        Self {
            hours: 24,
            max_events: 200,
            logs: vec![
                "Security".into(),
                "System".into(),
                "Microsoft-Windows-PowerShell/Operational".into(),
            ],
        }
    }
}

pub fn normalize_events(raw: &Value, log_name: &str) -> Vec<Value> {
    let events = match raw {
        Value::Array(a) => a.clone(),
        Value::Object(_) => vec![raw.clone()],
        _ => vec![],
    };
    events
        .iter()
        .map(|e| {
            let msg = e.get("Message").and_then(|v| v.as_str()).unwrap_or("");
            json!({
                "log": log_name,
                "timestamp": e.get("TimeCreated").and_then(|v| v.as_str()),
                "event_id": e.get("Id"),
                "level": e.get("LevelDisplayName").and_then(|v| v.as_str()),
                "provider": e.get("ProviderName").and_then(|v| v.as_str()),
                "message": msg.chars().take(500).collect::<String>(),
            })
        })
        .collect()
}

fn script_for(log: &str, hours: u32, max_events: u32) -> String {
    // Log names come from our own constant list / validated CLI input, quoted single.
    let log_esc = log.replace('\'', "''");
    format!(
        r#"
try {{
  $start = (Get-Date).AddHours(-{hours})
  $evts = @(Get-WinEvent -FilterHashtable @{{ LogName = '{log_esc}'; StartTime = $start }} -MaxEvents {max_events} -ErrorAction Stop |
    Select-Object TimeCreated, Id, LevelDisplayName, ProviderName, Message)
  @{{ status = 'ok'; events = $evts }} | ConvertTo-Json -Compress -Depth 4
}} catch {{
  @{{ status = 'error'; error = $_.Exception.Message }} | ConvertTo-Json -Compress -Depth 2
}}
"#
    )
}

pub async fn collect_event_logs(ex: &PowerShellExecutor, opts: &EventLogOptions) -> ModuleResult {
    let mut logs_obj = serde_json::Map::new();
    let mut errors_obj = serde_json::Map::new();
    let mut any_ok = false;
    let mut all_denied = true;
    for log in &opts.logs {
        let script = script_for(log, opts.hours.max(1), opts.max_events.max(1));
        match ex.run_module("events", &script).await {
            m if m.status.ok() => {
                any_ok = true;
                all_denied = false;
                if let Some(d) = m.data {
                    if d.get("status").and_then(|v| v.as_str()) == Some("ok") {
                        let evts = d.get("events").cloned().unwrap_or(Value::Null);
                        logs_obj.insert(log.clone(), Value::Array(normalize_events(&evts, log)));
                    } else {
                        all_denied = false;
                        errors_obj
                            .insert(log.clone(), d.get("error").cloned().unwrap_or(Value::Null));
                    }
                }
            }
            m => {
                errors_obj.insert(log.clone(), json!(m.detail));
                if m.status != crate::models::CollectionStatus::PermissionRestricted {
                    all_denied = false;
                }
                if m.status == crate::models::CollectionStatus::Unsupported {
                    all_denied = false;
                }
            }
        }
    }
    let data = json!({"window_hours": opts.hours, "max_events_per_log": opts.max_events,
                     "logs": logs_obj, "errors": errors_obj});
    if any_ok {
        ModuleResult::ok("events", data)
    } else if all_denied && !opts.logs.is_empty() {
        ModuleResult::failed(
            "events",
            crate::models::CollectionStatus::PermissionRestricted,
            "event log access denied (requires elevated/appropriate rights)",
        )
    } else {
        ModuleResult {
            module: "events".into(),
            status: crate::models::CollectionStatus::Failed,
            data: Some(data),
            detail: "all event log collections failed".into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn normalizes_and_truncates() {
        let raw = json!([{"TimeCreated":"2026-01-01T00:00:00Z","Id":4625,
            "LevelDisplayName":"Failure","ProviderName":"SecSvc","Message":"x".repeat(900)}]);
        let out = normalize_events(&raw, "Security");
        assert_eq!(out[0]["event_id"], 4625);
        assert_eq!(out[0]["log"], "Security");
        assert_eq!(out[0]["message"].as_str().unwrap().chars().count(), 500);
        assert!(normalize_events(&Value::Null, "System").is_empty());
    }
}
