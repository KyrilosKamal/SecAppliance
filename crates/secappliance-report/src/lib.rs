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
        if !p.as_os_str().is_empty() {
            std::fs::create_dir_all(p)
                .map_err(|e| ReportError::Io(p.display().to_string(), e.to_string()))?;
        }
    }
    if std::fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(ReportError::Io(
            path.display().to_string(),
            "refusing to write report through a symlink".into(),
        ));
    }
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(path)
            .map_err(|e| ReportError::Io(path.display().to_string(), e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| ReportError::Io(path.display().to_string(), e.to_string()))?;
        }
        f.write_all(content.as_bytes())
            .map_err(|e| ReportError::Io(path.display().to_string(), e.to_string()))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| ReportError::Io(path.display().to_string(), e.to_string()))?;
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

const REPORT_CSS: &str = include_str!("report.css");

fn risk_index(counts: &BTreeMap<String, usize>) -> u32 {
    let weighted: f64 = counts
        .iter()
        .map(|(sev, n)| {
            let w = match sev.as_str() {
                "CRITICAL" => 15.0,
                "HIGH" => 8.0,
                "MEDIUM" => 4.0,
                "LOW" => 1.0,
                _ => 0.5,
            };
            w * *n as f64
        })
        .sum();
    (1.5 * weighted).min(100.0) as u32
}

fn risk_grade(index: u32) -> (&'static str, &'static str) {
    match index {
        0 => ("A", "info"),
        1..=19 => ("B", "low"),
        20..=39 => ("C", "medium"),
        40..=69 => ("D", "high"),
        _ => ("F", "critical"),
    }
}

pub fn render_html(data: &Value, version: &str) -> String {
    let s = |v: &Value| html_escape(v.as_str().unwrap_or(""));
    let counts = severity_counts(data);
    let total: usize = counts.values().sum();
    let index = risk_index(&counts);
    let (grade, grade_class) = risk_grade(index);
    let hosts = data["hosts"].as_array().cloned().unwrap_or_default();
    let alive = hosts
        .iter()
        .filter(|h| h["alive"].as_bool().unwrap_or(false))
        .count();
    let open_ports: usize = hosts
        .iter()
        .map(|h| h["ports"].as_array().map(|p| p.len()).unwrap_or(0))
        .sum();
    let online_cves: usize = hosts
        .iter()
        .map(|h| h["online_cves"].as_array().map(|p| p.len()).unwrap_or(0))
        .sum();
    let date = s(&data["start_time"]);
    let date = date.get(..10).unwrap_or(&date).to_string();

    // Scope table from the recorded scope JSON.
    let scope = &data["scope"];
    let scope_row = |label: &str, value: String| {
        format!("<tr><th>{label}</th><td>{}</td></tr>", html_escape(&value))
    };
    let yes_no = |v: &Value| {
        if v.as_bool().unwrap_or(false) {
            "Yes"
        } else {
            "No"
        }
        .to_string()
    };
    let join = |v: &Value| {
        v.as_array()
            .map(|a| {
                a.iter()
                    .map(|x| match x {
                        Value::String(t) => t.clone(),
                        other => other.to_string(),
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| "none".into())
    };
    let scope_html = [
        scope_row("Target", data["target"].as_str().unwrap_or("").into()),
        scope_row("Excluded", join(&scope["exclude"])),
        scope_row("Status", data["status"].as_str().unwrap_or("").into()),
        scope_row("Offline mode", yes_no(&scope["offline"])),
        scope_row("Credentialed requested", yes_no(&scope["credentialed"])),
        scope_row("Authorization attested", yes_no(&scope["authorized"])),
        scope_row("Windows assessment", yes_no(&scope["windows_assessment"])),
        scope_row(
            "Windows modules requested",
            scope["windows_collect"].as_str().unwrap_or("").into(),
        ),
        scope_row("Network ports", join(&scope["ports"])),
        scope_row("Web ports", join(&scope["web_ports"])),
        scope_row(
            "Resolved addresses (pinned)",
            join(&scope["resolved_addresses"]),
        ),
    ]
    .join(
        "
",
    );

    // Open ports & services.
    let mut ports_html = String::new();
    for h in &hosts {
        if let Some(ports) = h["ports"].as_array() {
            for p in ports {
                ports_html.push_str(&format!(
                    "<tr><td>{}</td><td>{}/{}</td><td>{}</td><td>{}</td></tr>",
                    s(&h["ip"]),
                    p["port"]
                        .as_u64()
                        .map(|n| n.to_string())
                        .unwrap_or_default(),
                    s(&p["protocol"]),
                    s(&p["service_name"]),
                    s(&p["banner"])
                ));
            }
        }
    }
    if ports_html.is_empty() {
        ports_html = "<tr><td colspan=\"4\">No open ports observed.</td></tr>".into();
    }

    // Finding cards, highest severity first.
    let sev_rank = |sev: &str| match sev {
        "CRITICAL" => 0,
        "HIGH" => 1,
        "MEDIUM" => 2,
        "LOW" => 3,
        _ => 4,
    };
    let mut findings: Vec<&Value> = data["findings"]
        .as_array()
        .map(|a| a.iter().collect())
        .unwrap_or_default();
    findings.sort_by_key(|f| sev_rank(f["severity"].as_str().unwrap_or("INFO")));
    let mut findings_html = String::new();
    for f in &findings {
        let sev = f["severity"].as_str().unwrap_or("INFO");
        let port = f["port"]
            .as_u64()
            .map(|p| format!(":{p}"))
            .unwrap_or_default();
        findings_html.push_str(&format!(
            r#"<div class="finding-card"><div class="finding-header">
<span class="severity-tag {sev_class}">{sev}</span>
<span class="finding-title">{title}</span></div>
<div class="finding-body"><div class="finding-meta">Target: {host}{port}</div>
<p>{description}</p>
<div class="remediation-callout"><div class="callout-title">Remediation</div>
<div class="callout-text">{remediation}</div></div></div></div>"#,
            sev_class = match sev.to_ascii_lowercase().as_str() {
                "critical" => "critical",
                "high" => "high",
                "medium" => "medium",
                "low" => "low",
                "info" => "info",
                _ => "unknown",
            },
            sev = html_escape(sev),
            title = s(&f["title"]),
            host = s(&f["host_ip"]),
            description = s(&f["description"]),
            remediation = s(&f["remediation"])
        ));
    }
    if findings_html.is_empty() {
        findings_html = "<p>No findings recorded. (Checks that could not run are listed under Scan limitations.)</p>".into();
    }

    // Online CVE findings.
    let mut cve_html = String::new();
    for h in &hosts {
        if let Some(cves) = h["online_cves"].as_array() {
            for c in cves {
                cve_html.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    s(&h["ip"]),
                    s(&c["cve_id"]),
                    c["cvss"]
                        .as_f64()
                        .map(|n| format!("{n:.1}"))
                        .unwrap_or_default(),
                    if c["kev"].as_i64().unwrap_or(0) != 0 {
                        "Yes"
                    } else {
                        "No"
                    },
                    s(&c["summary"])
                ));
            }
        }
    }
    let cve_section = if cve_html.is_empty() {
        String::new()
    } else {
        format!(
            r#"<section class="vulnerability-details"><h2 class="section-title">Online CVE Findings (CIRCL)</h2>
<table class="traffic-table"><thead><tr><th>Host</th><th>CVE</th><th>CVSS</th><th>KEV</th><th>Summary</th></tr></thead>
<tbody>{cve_html}</tbody></table></section>"#
        )
    };

    let notes: Vec<String> = data["notes"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|n| html_escape(n.as_str().unwrap_or("")))
                .collect()
        })
        .unwrap_or_default();
    let notes_html = if notes.is_empty() {
        "<li>None recorded.</li>".to_string()
    } else {
        notes
            .iter()
            .map(|n| format!("<li>{n}</li>"))
            .collect::<Vec<_>>()
            .join(
                "
",
            )
    };
    let unknown: usize = counts
        .iter()
        .filter(|(k, _)| !["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].contains(&k.as_str()))
        .map(|(_, n)| *n)
        .sum();
    let sev_kpis: Vec<String> = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"]
        .iter()
        .map(|sev| {
            let n = if *sev == "UNKNOWN" {
                unknown
            } else {
                counts.get(*sev).copied().unwrap_or(0)
            };
            format!(
                r#"<div class="kpi-item"><div class="kpi-value">{n}</div><div class="kpi-label">{sev}</div></div>"#
            )
        })
        .collect();

    let windows_section = {
        let mut rows = String::new();
        if let Some(list) = data["windows_assessments"].as_array() {
            for w in list {
                let mods = w["modules"]
                    .as_array()
                    .map(|ms| {
                        ms.iter()
                            .map(|m| {
                                format!(
                                    "{}: {}",
                                    html_escape(m["module"].as_str().unwrap_or("")),
                                    html_escape(m["status"].as_str().unwrap_or(""))
                                )
                            })
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .unwrap_or_default();
                rows.push_str(&format!(
                    "<p>Host {} — complete: {} — modules: {} — Windows findings: {}</p>",
                    html_escape(w["host"].as_str().unwrap_or("")),
                    w["complete"].as_bool().unwrap_or(false),
                    mods,
                    w["findings"].as_array().map(|f| f.len()).unwrap_or(0)
                ));
            }
        }
        if rows.is_empty() {
            String::new()
        } else {
            format!("<section><h2 class=\"section-title\">Windows Assessment</h2>{rows}<p>Detailed evidence: windows_assessment JSON sidecar beside this report.</p></section>")
        }
    };
    format!(
        r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SecAppliance Report — {target}</title>
<style>{REPORT_CSS}</style>
</head><body>
<div class="report">
<header class="report-header"><div class="header-content">
<div class="logo"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg></div>
<div class="header-text"><h1 class="report-title">Security Assessment Report</h1>
<div class="header-meta">
<div class="meta-item"><span class="meta-label">Target:</span> <span class="meta-value">{target}</span></div>
<div class="meta-item"><span class="meta-label">Date:</span> <span class="meta-value">{date}</span></div>
<div class="meta-item"><span class="meta-label">Scan ID:</span> <span class="meta-value">{scan_id}</span></div>
<div class="meta-item"><span class="meta-label">Status:</span> <span class="meta-value">{status}</span></div>
<div class="meta-item"><span class="meta-label">Operator:</span> <span class="meta-value">{operator}</span></div>
</div></div></div></header>

<section class="ports-details"><h2 class="section-title">Scope</h2>
<table class="traffic-table"><tbody>{scope_html}</tbody></table></section>

<section class="executive-summary">
<div class="risk-assessment"><div class="risk-badge-container">
<div class="risk-badge {grade_class}">{grade}</div>
<div><div class="risk-level">Risk Level</div>
<div class="risk-gauge"><div class="gauge-track"><div class="gauge-fill" style="width: {index}%;"></div></div></div>
<div class="gauge-label">Risk Index (heuristic): {index}/100</div></div></div>
<p class="gauge-label">min(100, int(1.5 x weighted findings)), weights CRITICAL 15, HIGH 8, MEDIUM 4, LOW 1, INFO 0.5. A triage heuristic over the findings that ran, not a measured probability.</p>
</div>
<div><div class="kpi-strip">
<div class="kpi-item"><div class="kpi-value">{alive}</div><div class="kpi-label">Hosts alive</div></div>
<div class="kpi-item"><div class="kpi-value">{open_ports}</div><div class="kpi-label">Open ports</div></div>
<div class="kpi-item"><div class="kpi-value">{total}</div><div class="kpi-label">Findings</div></div>
<div class="kpi-item"><div class="kpi-value">{online_cves}</div><div class="kpi-label">Online CVEs</div></div>
</div><div class="kpi-strip">{sev_kpis}</div></div>
</section>

<section class="ports-details"><h2 class="section-title">Open Ports &amp; Target Services</h2>
<table class="traffic-table"><thead><tr><th>Host</th><th>Port</th><th>Service</th><th>Banner</th></tr></thead>
<tbody>{ports_html}</tbody></table></section>

{windows_section}
<section class="vulnerability-details"><h2 class="section-title">Technical Findings</h2>
<div class="findings-container">{findings_html}</div></section>

{cve_section}

<section class="scan-limitations"><h2 class="section-title">Scan limitations</h2>
<ul>{notes_html}</ul>
<p>Failed or skipped checks are listed above and never imply a passing result.</p></section>

<footer><p>Generated by SecAppliance {version} · Authorized use only: scan only systems you own or have explicit written permission to test.</p></footer>
</div></body></html>"#,
        target = s(&data["target"]),
        scan_id = data["id"]
            .as_i64()
            .map(|n| n.to_string())
            .unwrap_or_default(),
        status = s(&data["status"]),
        operator = s(&data["operator"]),
        sev_kpis = sev_kpis.join(
            "
"
        ),
        version = html_escape(version),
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
            "findings":[{"title":"<img onerror=alert(1)>","severity":"\"><img src=x onerror=alert(1)>",
                "description":"d","remediation":"r","host_ip":"10.0.0.1","port":443}]});
        let html = render_html(&data, "4.0.0");
        assert!(!html.contains("<script>x</script>"));
        assert!(!html.contains("<img onerror"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(
            !html.contains("onerror=alert(1)>"),
            "hostile severity must not inject markup"
        );
        assert!(html.contains("severity-tag unknown"));
        let sarif: Value = serde_json::from_str(&render_sarif(&data, "4.0.0")).unwrap();
        assert_eq!(sarif["version"], "2.1.0");
        assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 1);
        assert_eq!(sarif["runs"][0]["results"][0]["level"], "note");
    }
    #[test]
    fn gate_counts() {
        let data =
            json!({"findings":[{"severity":"HIGH"},{"severity":"LOW"},{"severity":"CRITICAL"}]});
        let c = severity_counts(&data);
        assert_eq!(gate_count_at_or_above(&c, Severity::High), 2);
    }
}
