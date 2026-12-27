//! HTTP/HTTPS assessment: manual, scope-checked redirects (max 5),
//! header value validation. Detection rules live in secappliance-vuln.

use secappliance_core::{Finding, Severity};
use std::collections::HashMap;
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum WebError {
    #[error("request failed: {0}")]
    Request(String),
    #[error("redirect target out of scope: {0}")]
    OutOfScope(String),
    #[error("too many redirects")]
    TooManyRedirects,
}

pub struct WebResponse {
    pub url: String,
    pub status: u16,
    pub headers: HashMap<String, String>, // lower-cased names
    pub server: Option<String>,
}

pub struct WebClient {
    client: reqwest::Client,
    max_redirects: usize,
}

impl WebClient {
    pub fn new(timeout: Duration, accept_invalid_certs: bool) -> Self {
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .danger_accept_invalid_certs(accept_invalid_certs)
            .user_agent("SecAppliance/4.0.0")
            .build()
            .expect("reqwest client");
        Self {
            client,
            max_redirects: 5,
        }
    }

    /// Fetch, following redirects only into URLs where `is_allowed` holds.
    pub async fn fetch_scoped(
        &self,
        start: &str,
        is_allowed: &(dyn Fn(&str) -> bool + Sync),
    ) -> Result<WebResponse, WebError> {
        let mut url = start.to_string();
        for hop in 0..=self.max_redirects {
            let resp = self
                .client
                .get(&url)
                .send()
                .await
                .map_err(|e| WebError::Request(e.to_string()))?;
            let status = resp.status().as_u16();
            let mut headers: HashMap<String, String> = HashMap::new();
            for (k, v) in resp.headers() {
                headers.insert(
                    k.as_str().to_ascii_lowercase(),
                    v.to_str().unwrap_or("").to_string(),
                );
            }
            let server = headers.get("server").cloned();
            if (300..400).contains(&status) {
                let Some(loc) = headers.get("location").cloned() else {
                    return Ok(WebResponse {
                        url,
                        status,
                        headers,
                        server,
                    });
                };
                if hop == self.max_redirects {
                    return Err(WebError::TooManyRedirects);
                }
                let next = resolve_redirect(&url, &loc);
                if !is_allowed(&next) {
                    return Err(WebError::OutOfScope(next));
                }
                url = next;
                continue;
            }
            return Ok(WebResponse {
                url,
                status,
                headers,
                server,
            });
        }
        Err(WebError::TooManyRedirects)
    }
}

pub fn resolve_redirect(base: &str, location: &str) -> String {
    match url::Url::parse(base) {
        Ok(b) => b
            .join(location)
            .map(|u| u.to_string())
            .unwrap_or_else(|_| location.into()),
        Err(_) => location.into(),
    }
}

/// Value validation for security headers (presence alone never passes).
pub fn validate_header_values(
    headers: &HashMap<String, String>,
    is_https: bool,
    host: &str,
    port: Option<u16>,
) -> Vec<Finding> {
    let mut out = Vec::new();
    let get = |n: &str| headers.get(n).map(|s| s.as_str());
    let mut finding = |title: &str, sev: Severity, desc: String, rem: &str| {
        let mut f = Finding::new(title, sev);
        f.description = desc;
        f.remediation = rem.into();
        f.host_ip = Some(host.into());
        f.port = port;
        f.source = "web".into();
        out.push(f);
    };
    if is_https {
        match get("strict-transport-security") {
            None => finding(
                "Missing Strict-Transport-Security header",
                Severity::Medium,
                "HSTS header is absent on an HTTPS response.".into(),
                "Send Strict-Transport-Security with max-age >= 31536000.",
            ),
            Some(v) => {
                let ok = parse_max_age(v).map(|n| n >= 31_536_000).unwrap_or(false);
                if !ok {
                    finding(
                        "Ineffective Strict-Transport-Security header",
                        Severity::Medium,
                        format!("HSTS present but max-age is missing or < 31536000: {v}"),
                        "Set max-age to at least 31536000 (1 year).",
                    );
                }
            }
        }
    }
    if let Some(v) = get("x-frame-options") {
        let u = v.trim().to_ascii_uppercase();
        if u != "DENY" && u != "SAMEORIGIN" {
            finding(
                "Ineffective X-Frame-Options header",
                Severity::Medium,
                format!("X-Frame-Options value is neither DENY nor SAMEORIGIN: {v}"),
                "Use DENY or SAMEORIGIN.",
            );
        }
    } else {
        let csp_ok = get("content-security-policy")
            .map(|c| c.to_ascii_lowercase().contains("frame-ancestors"))
            .unwrap_or(false);
        if !csp_ok {
            finding(
                "Missing clickjacking protection",
                Severity::Medium,
                "Neither X-Frame-Options nor CSP frame-ancestors is set.".into(),
                "Send X-Frame-Options: DENY/SAMEORIGIN or CSP frame-ancestors.",
            );
        }
    }
    if let Some(v) = get("x-content-type-options") {
        if !v.trim().eq_ignore_ascii_case("nosniff") {
            finding(
                "Ineffective X-Content-Type-Options header",
                Severity::Low,
                format!("Value is not 'nosniff': {v}"),
                "Send X-Content-Type-Options: nosniff.",
            );
        }
    } else {
        finding(
            "Missing X-Content-Type-Options header",
            Severity::Low,
            "Header absent; browsers may MIME-sniff responses.".into(),
            "Send X-Content-Type-Options: nosniff.",
        );
    }
    if get("content-security-policy").is_none() {
        finding("Missing Content-Security-Policy header", Severity::Medium,
            "No CSP header (defense-in-depth against XSS; absence alone is not proof of exploitable XSS).".into(),
            "Deploy a Content-Security-Policy appropriate to the application.");
    }
    out
}

pub fn parse_max_age(v: &str) -> Option<u64> {
    for part in v.split(';') {
        let p = part.trim();
        if let Some(rest) = p.to_ascii_lowercase().strip_prefix("max-age=") {
            return rest.trim().parse().ok();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    fn h(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }
    #[test]
    fn header_values() {
        let good = h(&[
            (
                "strict-transport-security",
                "max-age=63072000; includeSubDomains",
            ),
            ("x-frame-options", "SAMEORIGIN"),
            ("x-content-type-options", "nosniff"),
            ("content-security-policy", "default-src 'self'"),
        ]);
        assert!(validate_header_values(&good, true, "10.0.0.1", Some(443)).is_empty());
        let bad = h(&[("strict-transport-security", "max-age=0")]);
        let f = validate_header_values(&bad, true, "10.0.0.1", Some(443));
        assert!(f.iter().any(|x| x.title.contains("Ineffective Strict")));
        assert!(f.iter().any(|x| x.title.contains("Missing clickjacking")));
        assert_eq!(parse_max_age("max-age=123; x"), Some(123));
    }
    #[test]
    fn redirect_resolution() {
        assert_eq!(
            resolve_redirect("https://a.example/x/y", "/z"),
            "https://a.example/z"
        );
        assert_eq!(
            resolve_redirect("https://a.example/x", "https://b.example/"),
            "https://b.example/"
        );
    }
}
