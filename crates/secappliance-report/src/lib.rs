//! HTML / JSON / SARIF reporting from one scan-data value.
//! All untrusted values are HTML-escaped; no credentials exist in the data.

use secappliance_core::{html_escape, Severity};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, thiserror::Error)]
pub enum ReportError {
    #[error("io {0}: {1}")]
    Io(String, String),
    #[error("invalid report data: {0}")]
    Invalid(String),
}

pub fn severity_counts(data: &Value) -> BTreeMap<String, usize> {
    let mut m: BTreeMap<String, usize> = BTreeMap::new();
    if let Some(arr) = data["findings"].as_array() {
        for f in arr {
            let s = f["severity"].as_str().unwrap_or("INFO").to_string();
            *m.entry(s).or_default() += 1;
        }
    }
    m
}

pub fn gate_count_at_or_above(counts: &BTreeMap<String, usize>, threshold: Severity) -> usize {
    counts
        .iter()
        .filter(|(sev, _)| {
            Severity::parse(sev)
                .map(|s| s >= threshold)
                .unwrap_or(false)
        })
        .map(|(_, n)| *n)
        .sum()
}

fn write(path: &Path, content: &str) -> Result<(), ReportError> {
    if let Some(p) = path.parent() {
        let _ = std::fs::create_dir_all(p);
    }
    std::fs::write(path, content)
        .map_err(|e| ReportError::Io(path.display().to_string(), e.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub fn generate_reports(
    data: &Value,
    out_dir: &Path,
    formats: &[String],
    tool_version: &str,
    scan_id: i64,
) -> Result<Vec<(String, String)>, ReportError> {
    let mut paths = Vec::new();
    for fmt in formats {
        let name = format!("secappliance-{scan_id}.{fmt}");
        let path = out_dir.join(&name);
        let content = match fmt.as_str() {
            "html" => render_html(data, tool_version),
            "json" => serde_json::to_string_pretty(data)
                .map_err(|e| ReportError::Invalid(e.to_string()))?,
            "sarif" => render_sarif(data, tool_version),
            other => return Err(ReportError::Invalid(format!("unknown format {other}"))),
        };
        write(&path, &content)?;
        paths.push((fmt.clone(), path.display().to_string()));
    }
    Ok(paths)
}

pub fn render_html(data: &Value, version: &str) -> String {
    let e = |v: &Value| html_escape(&v.to_string());
    let s = |v: &Value| html_escape(v.as_str().unwrap_or(""));
    let counts = severity_counts(data);
    let total: usize = counts.values().sum();
    let status = s(&data["status"]);
    let target = s(&data["target"]);
    let operator = s(&data["operator"]);
    let notes: Vec<String> = data["notes"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|n| html_escape(n.as_str().unwrap_or("")))
                .collect()
        })
        .unwrap_or_default();
    let mut findings_html = String::new();
    if let Some(arr) = data["findings"].as_array() {
        for f in arr {
            findings_html.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}:{}</td><td>{}</td><td>{}</td></tr>",
                e(&f["severity"]),
                s(&f["title"]),
                e(&f["host_ip"]),
                f["port"]
                    .as_u64()
                    .map(|p| p.to_string())
                    .unwrap_or_default(),
                s(&f["description"]),
                s(&f["remediation"])
            ));
        }
    }
    if findings_html.is_empty() {
        findings_html = "<tr><td colspan=\"5\">No findings recorded. (Checks that could not run are listed under Scan Limitations.)</td></tr>".into();
    }
    let notes_html = if notes.is_empty() {
        "<li>None recorded.</li>".to_string()
    } else {
        notes
            .iter()
            .map(|n| format!("<li>{n}</li>"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let counts_html: Vec<String> = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
        .iter()
        .map(|sev| format!("<li>{sev}: {}</li>", counts.get(*sev).copied().unwrap_or(0)))
        .collect();
    format!(
        r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>SecAppliance Report — {target}</title>
<style>body{{font-family:system-ui,sans-serif;margin:2em}}table{{border-collapse:collapse}}td,th{{border:1px solid #999;padding:.3em .6em}}</style>
</head><body>
<h1>SecAppliance {version_xml} — Security Assessment Report</h1>
<p><strong>Target:</strong> {target} &nbsp; <strong>Status:</strong> {status} &nbsp;
<strong>Operator:</strong> {operator} &nbsp; <strong>Findings:</strong> {total}</p>
<h2>Severity Summary</h2><ul>{counts}</ul>
<h2>Findings</h2>
<table><thead><tr><th>Severity</th><th>Title</th><th>Target</th><th>Description</th><th>Remediation</th></tr></thead>
<tbody>{findings}</tbody></table>
<h2>Scan Limitations</h2><ul>{notes}</ul>
<p>Generated by SecAppliance {version_xml}. Failed or skipped checks are listed above and never imply a passing result.</p>
</body></html>"#,
        version_xml = html_escape(version),
        counts = counts_html.join("\n"),
        findings = findings_html,
        notes = notes_html
    )
}

pub fn render_sarif(data: &Value, version: &str) -> String {
    let mut results = Vec::new();
    if let Some(arr) = data["findings"].as_array() {
        for f in arr {
            let sev =
                Severity::parse(f["severity"].as_str().unwrap_or("INFO")).unwrap_or(Severity::Info);
            let mut loc =
                json!({"physicalLocation": {"address": {"absoluteAddress": f["host_ip"]}}});
            if let Some(port) = f["port"].as_u64() {
                loc["physicalLocation"]["address"]["relativeAddress"] = json!(port);
            }
            results.push(json!({
                "ruleId": f["title"],
                "level": sev.sarif_level(),
                "message": {"text": f["description"]},
                "locations": [loc],
                "fixes": [{"description": {"text": f["remediation"]}}],
            }));
        }
    }
    serde_json::to_string_pretty(&json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "SecAppliance", "version": version,
                "informationUri": "https://github.com/KyrilosKamal/SecAppliance",
                "rules": []}},
            "results": results,
            "properties": {"status": data["status"], "target": data["target"]},
        }]
    }))
    .unwrap_or_else(|_| "{}".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn html_is_escaped_and_sarif_valid() {
        let data = json!({"status":"partial","target":"<script>x</script>","operator":"op",
            "notes":["limitation <b>"],
            "findings":[{"title":"<img onerror=alert(1)>","severity":"HIGH",
                "description":"d","remediation":"r","host_ip":"10.0.0.1","port":443}]});
        let html = render_html(&data, "4.0.0");
        assert!(!html.contains("<script>x</script>"));
        assert!(!html.contains("<img onerror"));
        assert!(html.contains("&lt;script&gt;"));
        let sarif: Value = serde_json::from_str(&render_sarif(&data, "4.0.0")).unwrap();
        assert_eq!(sarif["version"], "2.1.0");
        assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 1);
        assert_eq!(sarif["runs"][0]["results"][0]["level"], "error");
    }
    #[test]
    fn gate_counts() {
        let data =
            json!({"findings":[{"severity":"HIGH"},{"severity":"LOW"},{"severity":"CRITICAL"}]});
        let c = severity_counts(&data);
        assert_eq!(gate_count_at_or_above(&c, Severity::High), 2);
    }
}
