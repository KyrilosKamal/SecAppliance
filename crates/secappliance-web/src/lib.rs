//! HTTP/HTTPS assessment: manual redirects (max 5), each hop resolved,
//! validated against authorized IPs/exclusions, and pinned to a validated
//! address (Host/SNI preserved). Detection rules live in secappliance-vuln.

use ipnet::IpNet;
use secappliance_core::{is_excluded, normalize_ip, Finding, Severity};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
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
    pub headers: HashMap<String, String>,
    pub server: Option<String>,
}

/// Authorized scope for every hop: connection IPs must be in `authorized`
/// and not excluded. Hostname string equality is never authorization.
#[derive(Debug, Clone, Default)]
pub struct RedirectScope {
    pub authorized: Vec<IpAddr>,
    pub excludes: Vec<IpNet>,
}

impl RedirectScope {
    pub fn ip_authorized(&self, ip: IpAddr) -> bool {
        let ip = normalize_ip(ip);
        self.authorized.iter().any(|a| normalize_ip(*a) == ip) && !is_excluded(ip, &self.excludes)
    }
}

/// Validate one hop from its resolved addresses. Rejects unsupported
/// schemes and if ANY resolved address is unauthorized (rebinding-safe:
/// caller pins the returned address, so DNS cannot change afterwards).
pub fn validate_hop(
    url: &url::Url,
    resolved: &[IpAddr],
    scope: &RedirectScope,
) -> Result<IpAddr, WebError> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(WebError::OutOfScope(url.to_string()));
    }
    if resolved.is_empty() || !resolved.iter().all(|ip| scope.ip_authorized(*ip)) {
        return Err(WebError::OutOfScope(url.to_string()));
    }
    Ok(normalize_ip(resolved[0]))
}

pub struct WebClient {
    timeout: Duration,
    accept_invalid_certs: bool,
    max_redirects: usize,
}

impl WebClient {
    pub fn new(timeout: Duration, accept_invalid_certs: bool) -> Self {
        Self {
            timeout,
            accept_invalid_certs,
            max_redirects: 5,
        }
    }

    async fn resolve_host(host: &str, port: u16) -> Vec<IpAddr> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return vec![ip];
        }
        tokio::net::lookup_host((host, port))
            .await
            .map(|it| it.map(|a| a.ip()).collect())
            .unwrap_or_default()
    }

    /// Fetch following redirects only into validated, pinned addresses.
    pub async fn fetch_scoped(
        &self,
        start: &str,
        scope: &RedirectScope,
    ) -> Result<WebResponse, WebError> {
        let mut url = start.to_string();
        for hop in 0..=self.max_redirects {
            let parsed = url::Url::parse(&url).map_err(|e| WebError::Request(e.to_string()))?;
            let host = parsed.host_str().unwrap_or("").to_string();
            let port = parsed.port_or_known_default().unwrap_or(80);
            let resolved = Self::resolve_host(&host, port).await;
            let pinned = validate_hop(&parsed, &resolved, scope)?;
            let mut builder = reqwest::Client::builder()
                .timeout(self.timeout)
                .redirect(reqwest::redirect::Policy::none())
                .danger_accept_invalid_certs(self.accept_invalid_certs)
                .user_agent("SecAppliance/4.0.1");
            if host.parse::<IpAddr>().is_err() {
                builder = builder.resolve(&host, SocketAddr::new(pinned, port));
            }
            let client = builder
                .build()
                .map_err(|e| WebError::Request(e.to_string()))?;
            let resp = client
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
                url = resolve_redirect(&url, &loc);
                continue; // next hop re-resolves and re-validates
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
    fn redirect_scope_validation() {
        let scope = RedirectScope {
            authorized: vec!["10.0.0.5".parse().unwrap(), "2001:db8::5".parse().unwrap()],
            excludes: secappliance_core::parse_excludes(&["10.0.0.9".into()]).unwrap(),
        };
        let u = |s: &str| url::Url::parse(s).unwrap();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(validate_hop(&u("http://a.example/"), &[ip("10.0.0.5")], &scope).is_ok());
        assert!(validate_hop(&u("http://a.example/"), &[ip("10.0.0.6")], &scope).is_err()); // rebinding
        assert!(validate_hop(&u("http://a.example/"), &[ip("127.0.0.1")], &scope).is_err());
        assert!(validate_hop(&u("http://a.example/"), &[ip("::1")], &scope).is_err());
        assert!(validate_hop(&u("http://a.example/"), &[ip("169.254.1.1")], &scope).is_err());
        assert!(validate_hop(&u("http://a.example/"), &[ip("10.0.0.9")], &scope).is_err()); // excluded
        assert!(validate_hop(
            &u("http://a.example/"),
            &[ip("10.0.0.5"), ip("8.8.8.8")],
            &scope
        )
        .is_err()); // mixed
        assert!(validate_hop(&u("ftp://a.example/"), &[ip("10.0.0.5")], &scope).is_err());
        assert!(validate_hop(&u("http://a.example/"), &[], &scope).is_err());
        // mapped form of authorized v4
        assert!(validate_hop(&u("http://a.example/"), &[ip("::ffff:10.0.0.5")], &scope).is_ok());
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
