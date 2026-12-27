//! Offline signatures (config/signatures.json + cve_signatures.json) and
//! opt-in online enrichment (CIRCL / CISA KEV / FIRST EPSS).

use secappliance_core::versioning::{cmp_version, extract_version_after};
use secappliance_core::{Finding, Severity};
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;
#[allow(unused_imports)]
use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum VulnError {
    #[error("signature file {0}: {1}")]
    Io(String, String),
    #[error("online enrichment failed: {0}")]
    Online(String),
}

// ---------- signatures.json ----------
#[derive(Debug, Deserialize, Clone)]
pub struct HeaderRule {
    pub name: String,
    #[serde(default)]
    pub r#type: String,
    #[serde(default)]
    pub https_only: bool,
    pub severity: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub remediation: String,
}

#[derive(Debug, Deserialize, Clone)]
pub struct PortRule {
    pub port: u16,
    #[serde(default)]
    pub protocol: String,
    pub title: String,
    pub severity: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub remediation: String,
}

#[derive(Debug, Deserialize, Default)]
pub struct Signatures {
    #[serde(default)]
    pub headers: Vec<HeaderRule>,
    #[serde(default)]
    pub ports: Vec<PortRule>,
    #[serde(default)]
    pub ssl_errors: Vec<Value>,
}

/// Signature databases embedded in the binary so `cargo install` works
/// without a config/ directory beside the executable. An on-disk file at
/// the resolved path still takes precedence.
const EMBEDDED_SIGNATURES: &str = include_str!("../../../config/signatures.json");
const EMBEDDED_CVE_DB: &str = include_str!("../../../config/cve_signatures.json");

pub fn load_signatures(path: &str) -> Result<(Signatures, Vec<String>), VulnError> {
    let text = std::fs::read_to_string(path).unwrap_or_else(|_| EMBEDDED_SIGNATURES.to_string());
    let v: Value =
        serde_json::from_str(&text).map_err(|e| VulnError::Io(path.into(), e.to_string()))?;
    let mut errors = Vec::new();
    let sigs: Signatures = serde_json::from_value(v).unwrap_or_else(|e| {
        errors.push(format!("signatures structure: {e}"));
        Signatures::default()
    });
    for (i, r) in sigs.headers.iter().enumerate() {
        if r.name.is_empty() || Severity::parse(&r.severity).is_none() {
            errors.push(format!("headers[{i}] invalid (missing name/severity)"));
        }
    }
    Ok((sigs, errors))
}

pub fn port_rule_findings(sigs: &Signatures, host: &str, port: u16) -> Vec<Finding> {
    sigs.ports
        .iter()
        .filter(|r| r.port == port)
        .map(|r| {
            let mut f = Finding::new(
                &r.title,
                Severity::parse(&r.severity).unwrap_or(Severity::Info),
            );
            f.description = r.description.clone();
            f.remediation = r.remediation.clone();
            f.host_ip = Some(host.into());
            f.port = Some(port);
            f.protocol = Some("tcp".into());
            f.evidence = serde_json::json!({"port": port, "rule": "signatures.ports"});
            f.source = "offline-signature".into();
            f
        })
        .collect()
}

pub fn header_rule_findings(
    sigs: &Signatures,
    headers: &HashMap<String, String>,
    is_https: bool,
    host: &str,
    port: Option<u16>,
) -> Vec<Finding> {
    let mut out = Vec::new();
    for r in &sigs.headers {
        if r.r#type != "absent" {
            continue;
        }
        if r.https_only && !is_https {
            continue;
        }
        if headers.contains_key(&r.name.to_ascii_lowercase()) {
            continue;
        }
        let mut f = Finding::new(
            format!("Missing {} header", r.name),
            Severity::parse(&r.severity).unwrap_or(Severity::Info),
        );
        f.description = r.description.clone();
        f.remediation = r.remediation.clone();
        f.host_ip = Some(host.into());
        f.port = port;
        f.source = "offline-signature".into();
        f.evidence = serde_json::json!({"header": r.name, "observed": "absent"});
        out.push(f);
    }
    out
}

// ---------- cve_signatures.json (banner DB) ----------
#[derive(Debug, Deserialize, Clone)]
pub struct Affected {
    #[serde(default)]
    pub introduced: Option<String>,
    #[serde(default)]
    pub last_affected: Option<String>,
    #[serde(default)]
    pub fixed: Option<String>,
}
#[derive(Debug, Deserialize, Clone)]
pub struct CveSig {
    pub cve: String,
    pub product: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    pub severity: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub remediation: String,
    #[serde(default)]
    pub affected: Option<Affected>,
}
#[derive(Debug, Deserialize, Default)]
pub struct CveDb {
    #[serde(default)]
    pub signatures: Vec<CveSig>,
}

pub fn load_cve_db(path: &str) -> Result<CveDb, VulnError> {
    let text = std::fs::read_to_string(path).unwrap_or_else(|_| EMBEDDED_CVE_DB.to_string());
    serde_json::from_str(&text).map_err(|e| VulnError::Io(path.into(), e.to_string()))
}

fn in_range(version: &str, a: &Affected) -> bool {
    if let (Some(lo), Some(v)) = (&a.introduced, cmp_version(version, "")) {
        let _ = v;
        let _ = lo;
    }
    if let Some(lo) = &a.introduced {
        if cmp_version(version, lo) == Some(std::cmp::Ordering::Less) {
            return false;
        }
    }
    if let Some(hi) = &a.last_affected {
        if cmp_version(version, hi) == Some(std::cmp::Ordering::Greater) {
            return false;
        }
    }
    if let Some(fx) = &a.fixed {
        if cmp_version(version, fx) != Some(std::cmp::Ordering::Less) {
            return false;
        }
    }
    true
}

/// Match a banner against the offline DB. No version evidence ⇒ no finding.
pub fn match_banner(db: &CveDb, banner: &str, host: &str, port: Option<u16>) -> Vec<Finding> {
    let hay = banner.to_ascii_lowercase();
    let mut out = Vec::new();
    for s in &db.signatures {
        let mut aliases = vec![s.product.clone()];
        aliases.extend(s.aliases.iter().cloned());
        for alias in &aliases {
            if !hay.contains(&alias.to_ascii_lowercase()) {
                continue;
            }
            let Some(version) = extract_version_after(alias, banner) else {
                continue;
            };
            let affected_ok = s
                .affected
                .as_ref()
                .map(|a| in_range(&version, a))
                .unwrap_or(true);
            if !affected_ok {
                continue;
            }
            let mut f = Finding::new(
                format!("{} ({})", s.title, s.cve),
                Severity::parse(&s.severity).unwrap_or(Severity::Info),
            );
            f.description = s.description.clone();
            f.remediation = s.remediation.clone();
            f.host_ip = Some(host.into());
            f.port = port;
            f.protocol = Some("tcp".into());
            f.evidence = serde_json::json!({"banner": banner, "product": s.product,
                "version": version, "cve": s.cve});
            f.source = "banner-cve".into();
            out.push(f);
            break;
        }
    }
    out
}

// ---------- online enrichment (explicit opt-in only) ----------
#[derive(Debug, Clone, serde::Serialize)]
pub struct OnlineCve {
    pub cve_id: String,
    pub summary: String,
    pub cvss: Option<f64>,
    pub kev: bool,
    pub epss: Option<f64>,
}

pub struct OnlineEnricher {
    client: reqwest::Client,
    kev_ids: Option<std::collections::HashSet<String>>,
}

impl OnlineEnricher {
    pub fn new(timeout: std::time::Duration) -> Self {
        Self {
            client: reqwest::Client::builder()
                .timeout(timeout)
                .build()
                .unwrap_or_else(|_| reqwest::Client::new()),
            kev_ids: None,
        }
    }
    async fn load_kev(&mut self) -> Result<(), VulnError> {
        if self.kev_ids.is_some() {
            return Ok(());
        }
        let url =
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
        let resp = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|e| VulnError::Online(e.to_string()))?;
        let v: Value = resp
            .json()
            .await
            .map_err(|e| VulnError::Online(e.to_string()))?;
        let mut set = std::collections::HashSet::new();
        if let Some(arr) = v.get("vulnerabilities").and_then(|x| x.as_array()) {
            for e in arr {
                if let Some(id) = e.get("cveID").and_then(|x| x.as_str()) {
                    set.insert(id.to_string());
                }
            }
        }
        self.kev_ids = Some(set);
        Ok(())
    }
    /// CIRCL search for product/version, enriched with KEV + EPSS.
    pub async fn enrich(
        &mut self,
        product: &str,
        version: &str,
    ) -> Result<Vec<OnlineCve>, VulnError> {
        let url = format!("https://cve.circl.lu/api/search/{}/{}", product, version);
        let resp = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|e| VulnError::Online(e.to_string()))?;
        if !resp.status().is_success() {
            return Ok(vec![]);
        }
        let v: Value = resp
            .json()
            .await
            .map_err(|e| VulnError::Online(e.to_string()))?;
        let arr = v.as_array().cloned().unwrap_or_default();
        self.load_kev().await.ok();
        let mut out = Vec::new();
        for e in arr.iter().take(50) {
            let id = e
                .get("id")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            if id.is_empty() {
                continue;
            }
            let summary = e
                .get("summary")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let cvss = e
                .pointer("/cvss")
                .and_then(|x| x.as_f64())
                .or_else(|| e.get("cvss").and_then(|x| x.as_f64()));
            let kev = self
                .kev_ids
                .as_ref()
                .map(|s| s.contains(&id))
                .unwrap_or(false);
            let epss = self.epss_for(&id).await;
            out.push(OnlineCve {
                cve_id: id,
                summary,
                cvss,
                kev,
                epss,
            });
        }
        Ok(out)
    }
    async fn epss_for(&self, cve: &str) -> Option<f64> {
        let url = format!("https://api.first.org/data/v1/epss?cve={cve}");
        let resp = self.client.get(url).send().await.ok()?;
        let v: Value = resp.json().await.ok()?;
        v.pointer("/data/0/epss")
            .and_then(|x| x.as_str())
            .and_then(|s| s.parse().ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn banner_matching_requires_version_in_range() {
        let db = CveDb {
            signatures: vec![CveSig {
                cve: "CVE-2021-41773".into(),
                product: "apache".into(),
                aliases: vec!["apache".into()],
                severity: "CRITICAL".into(),
                title: "Apache Path Traversal".into(),
                description: "x".into(),
                remediation: "upgrade".into(),
                affected: Some(Affected {
                    introduced: Some("2.4.49".into()),
                    last_affected: Some("2.4.49".into()),
                    fixed: None,
                }),
            }],
        };
        assert_eq!(
            match_banner(&db, "Apache/2.4.49 (Unix)", "10.0.0.1", Some(80)).len(),
            1
        );
        assert!(match_banner(&db, "Apache/2.4.51", "10.0.0.1", Some(80)).is_empty());
        assert!(match_banner(&db, "Apache (no version)", "10.0.0.1", Some(80)).is_empty());
    }
    #[test]
    fn loads_bundled_signatures() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let (sigs, errs) =
            load_signatures(&root.join("config/signatures.json").display().to_string()).unwrap();
        assert!(
            !sigs.headers.is_empty() && !sigs.ports.is_empty(),
            "errors: {errs:?}"
        );
        let db = load_cve_db(
            &root
                .join("config/cve_signatures.json")
                .display()
                .to_string(),
        )
        .unwrap();
        assert!(!db.signatures.is_empty());
    }
}
