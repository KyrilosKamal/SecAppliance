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

type Resolver = std::sync::Arc<dyn Fn(&str, u16) -> Vec<IpAddr> + Send + Sync>;

pub struct WebClient {
    timeout: Duration,
    accept_invalid_certs: bool,
    max_redirects: usize,
    /// Test seam: replaces DNS resolution (host, port) -> addresses.
    resolver: Option<Resolver>,
}

impl WebClient {
    pub fn new(timeout: Duration, accept_invalid_certs: bool) -> Self {
        Self {
            timeout,
            accept_invalid_certs,
            max_redirects: 5,
            resolver: None,
        }
    }

    pub fn with_resolver(
        mut self,
        resolver: impl Fn(&str, u16) -> Vec<IpAddr> + Send + Sync + 'static,
    ) -> Self {
        self.resolver = Some(std::sync::Arc::new(resolver));
        self
    }

    async fn resolve_host(&self, host: &str, port: u16) -> Vec<IpAddr> {
        if let Some(r) = &self.resolver {
            return r(host, port);
        }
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
            let resolved = self.resolve_host(&host, port).await;
            let pinned = validate_hop(&parsed, &resolved, scope)?;
            // no_proxy: an env proxy would bypass the validated/pinned
            // destination entirely (SEC-01).
            let mut builder = reqwest::Client::builder()
                .no_proxy()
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
    // --- Live integration tests: real sockets, pinned destinations ---
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    /// Serve canned responses by path; returns (port, hits, host headers).
    fn serve(
        bind: &str,
        routes: Vec<(&'static str, u16, Option<String>)>,
    ) -> (u16, Arc<AtomicUsize>, Arc<Mutex<Vec<String>>>) {
        let listener = std::net::TcpListener::bind((bind, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let hosts = Arc::new(Mutex::new(Vec::new()));
        let (h, hh) = (hits.clone(), hosts.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                h.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                if let Some(line) = req
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("host:"))
                {
                    hh.lock().unwrap().push(line.trim().to_string());
                }
                let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                let (status, loc) = routes
                    .iter()
                    .find(|(p, _, _)| *p == path)
                    .map(|(_, s, l)| (*s, l.clone()))
                    .unwrap_or((404, None));
                let mut resp =
                    format!("HTTP/1.1 {status} X\r\ncontent-length: 2\r\nconnection: close\r\n");
                if let Some(loc) = loc {
                    resp += &format!("location: {loc}\r\n");
                }
                resp += "\r\nok";
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        (port, hits, hosts)
    }
    fn scope(ips: &[&str], excludes: &[&str]) -> RedirectScope {
        RedirectScope {
            authorized: ips.iter().map(|i| i.parse().unwrap()).collect(),
            excludes: secappliance_core::parse_excludes(
                &excludes.iter().map(|e| e.to_string()).collect::<Vec<_>>(),
            )
            .unwrap(),
        }
    }
    fn client() -> WebClient {
        WebClient::new(Duration::from_secs(5), false)
    }

    #[tokio::test]
    async fn live_in_scope_and_multihop_redirects() {
        let (port, hits, _) = serve(
            "127.0.0.1",
            vec![
                ("/a", 302, Some("/b".into())),
                ("/b", 302, Some("/c".into())),
                ("/c", 200, None),
            ],
        );
        let r = client()
            .fetch_scoped(
                &format!("http://127.0.0.1:{port}/a"),
                &scope(&["127.0.0.1"], &[]),
            )
            .await
            .map_err(|e| e.to_string())
            .unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(hits.load(Ordering::SeqCst), 3);
    }
    #[tokio::test]
    async fn live_out_of_scope_excluded_loopback_scheme_rejected() {
        // Target server on 127.0.0.2 must never be contacted.
        // macOS has no 127.0.0.2 loopback alias by default; there the
        // rejection assertions still run against an unbound port.
        let (tport, thits) = match std::net::TcpListener::bind(("127.0.0.2", 0)) {
            Ok(l) => {
                let port = l.local_addr().unwrap().port();
                drop(l);
                let (p, h, _) = serve("127.0.0.2", vec![("/", 200, None)]);
                let _ = port;
                (p, h)
            }
            Err(_) => (9, Arc::new(AtomicUsize::new(0))),
        };
        for (loc, sc) in [
            // out of scope IP
            (
                format!("http://127.0.0.2:{tport}/"),
                scope(&["127.0.0.1"], &[]),
            ),
            // authorized but excluded
            (
                format!("http://127.0.0.2:{tport}/"),
                scope(&["127.0.0.1", "127.0.0.2"], &["127.0.0.2"]),
            ),
            // unsupported scheme
            ("ftp://127.0.0.1/".into(), scope(&["127.0.0.1"], &[])),
        ] {
            let (port, _, _) = serve("127.0.0.1", vec![("/", 302, Some(loc))]);
            let r = client()
                .fetch_scoped(&format!("http://127.0.0.1:{port}/"), &sc)
                .await;
            assert!(matches!(r, Err(WebError::OutOfScope(_))));
        }
        assert_eq!(
            thits.load(Ordering::SeqCst),
            0,
            "pinned validation must precede any connection"
        );
    }
    #[tokio::test]
    async fn live_redirect_loop_hits_max() {
        let (port, hits, _) = serve("127.0.0.1", vec![("/loop", 302, Some("/loop".into()))]);
        let r = client()
            .fetch_scoped(
                &format!("http://127.0.0.1:{port}/loop"),
                &scope(&["127.0.0.1"], &[]),
            )
            .await;
        assert!(matches!(r, Err(WebError::TooManyRedirects)));
        assert_eq!(hits.load(Ordering::SeqCst), 6); // initial + 5 follows
    }
    #[tokio::test]
    async fn live_pinned_hostname_and_rebinding() {
        let (port, hits, hosts) = serve(
            "127.0.0.1",
            vec![("/a", 302, Some("/b".into())), ("/b", 200, None)],
        );
        // Pinned: unresolvable name maps to authorized IP; Host preserved.
        let c = client().with_resolver(|_, _| vec!["127.0.0.1".parse().unwrap()]);
        let r = c
            .fetch_scoped(
                &format!("http://pinned.example:{port}/a"),
                &scope(&["127.0.0.1"], &[]),
            )
            .await
            .map_err(|e| e.to_string())
            .unwrap();
        assert_eq!(r.status, 200);
        assert!(hosts
            .lock()
            .unwrap()
            .iter()
            .all(|h| h.contains("pinned.example")));
        // Rebinding: answer changes on redirect hop to unauthorized IP.
        let calls = Arc::new(AtomicUsize::new(0));
        let cc = calls.clone();
        let c = client().with_resolver(move |_, _| {
            if cc.fetch_add(1, Ordering::SeqCst) == 0 {
                vec!["127.0.0.1".parse().unwrap()]
            } else {
                vec!["127.0.0.2".parse().unwrap()]
            }
        });
        let before = hits.load(Ordering::SeqCst);
        let r = c
            .fetch_scoped(
                &format!("http://pinned.example:{port}/a"),
                &scope(&["127.0.0.1"], &[]),
            )
            .await;
        assert!(matches!(r, Err(WebError::OutOfScope(_))));
        assert_eq!(
            hits.load(Ordering::SeqCst),
            before + 1,
            "only first hop connected"
        );
        // Mixed multi-address answer rejected before connecting.
        let c = client()
            .with_resolver(|_, _| vec!["127.0.0.1".parse().unwrap(), "8.8.8.8".parse().unwrap()]);
        let r = c
            .fetch_scoped(
                &format!("http://pinned.example:{port}/b"),
                &scope(&["127.0.0.1"], &[]),
            )
            .await;
        assert!(matches!(r, Err(WebError::OutOfScope(_))));
    }
}
