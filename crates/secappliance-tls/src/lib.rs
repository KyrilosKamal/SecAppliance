//! TLS assessment. Certificate facts come from a rustls handshake with a
//! capturing verifier; legacy protocol/cipher probes use `openssl s_client`
//! when available and are otherwise reported *not testable* — never passed.

use secappliance_core::{Finding, Severity};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug, Clone, Serialize)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub expired: bool,
    pub not_yet_valid: bool,
    pub self_signed: bool,
    pub key_bits: u32,
    pub signature_algorithm: String,
    pub san: Vec<String>,
    /// SAN extension present (even if it holds no DNS/IP entries).
    pub san_present: bool,
    pub hostname_match: bool,
    /// Chain validation vs Mozilla roots; None = could not verify.
    pub chain_trusted: Option<bool>,
    pub revocation_checked: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct TlsAssessment {
    pub host: String,
    pub port: u16,
    /// "accepted" | "rejected" | "not_testable" (handshake outcome)
    pub handshake: String,
    pub cert: Option<CertInfo>,
    /// protocol -> "accepted" | "rejected" | "not_testable"
    pub protocols: HashMap<String, String>,
    pub weak_ciphers: Vec<String>,
    pub certificate_valid: Option<bool>,
    pub notes: Vec<String>,
}

type CapturedChain = Arc<Mutex<Option<(Vec<u8>, Vec<Vec<u8>>)>>>;
struct CaptureVerifier(CapturedChain);
impl std::fmt::Debug for CaptureVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CaptureVerifier")
    }
}
impl rustls::client::danger::ServerCertVerifier for CaptureVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls_pki_types::CertificateDer,
        intermediates: &[rustls_pki_types::CertificateDer],
        _server_name: &rustls_pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        *self.0.lock().unwrap() = Some((
            end_entity.as_ref().to_vec(),
            intermediates.iter().map(|c| c.as_ref().to_vec()).collect(),
        ));
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer,
        _schemes: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer,
        _schemes: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        // ring's deprecated default_provider() replaced by installing the
        // provider explicitly at config build time; schemes list is stable.
        use rustls::SignatureScheme::*;
        vec![
            ECDSA_NISTP256_SHA256,
            ECDSA_NISTP384_SHA384,
            ECDSA_NISTP521_SHA512,
            ED25519,
            RSA_PSS_SHA256,
            RSA_PSS_SHA384,
            RSA_PSS_SHA512,
            RSA_PKCS1_SHA256,
            RSA_PKCS1_SHA384,
            RSA_PKCS1_SHA512,
        ]
    }
}

fn parse_cert(der: &[u8], server_name: &str, now_unix: i64) -> Option<CertInfo> {
    let cert = x509_parser::parse_x509_certificate(der).ok()?.1;
    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();
    let (nb, na) = (
        cert.validity().not_before.timestamp(),
        cert.validity().not_after.timestamp(),
    );
    let mut san = Vec::new();
    // SAN presence is tracked separately: a present-but-unusable (or
    // malformed) SAN extension must never trigger CN fallback.
    let (san_present, san_malformed) = match cert.subject_alternative_name() {
        Ok(Some(_)) => (true, false),
        Ok(None) => (false, false),
        Err(_) => (true, true),
    };
    if let Ok(Some(ext)) = cert.subject_alternative_name() {
        for name in &ext.value.general_names {
            use x509_parser::extensions::GeneralName;
            match name {
                GeneralName::DNSName(d) => san.push(d.to_string()),
                GeneralName::IPAddress(ip) => san.push(match ip.len() {
                    4 => std::net::Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]).to_string(),
                    16 => {
                        let mut a = [0u8; 16];
                        a.copy_from_slice(ip);
                        std::net::Ipv6Addr::from(a).to_string()
                    }
                    _ => String::new(),
                }),
                _ => {}
            }
        }
    }
    let key_bits = cert
        .public_key()
        .parsed()
        .ok()
        .and_then(|k| match k {
            x509_parser::public_key::PublicKey::RSA(r) => Some(r.key_size() as u32 * 8),
            _ => None,
        })
        .unwrap_or(0);
    let alg = format!("{:?}", cert.signature_algorithm.oid());
    let cn = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|a| a.as_str().ok())
        .map(|v| v.to_string());
    let hostname_match =
        !san_malformed && hostname_matches(san_present, &san, cn.as_deref(), server_name);
    Some(CertInfo {
        self_signed: subject == issuer,
        subject,
        issuer,
        not_before_unix: nb,
        not_after_unix: na,
        expired: now_unix > na,
        not_yet_valid: now_unix < nb,
        key_bits,
        signature_algorithm: alg,
        san,
        san_present,
        hostname_match,
        chain_trusted: None,
        revocation_checked: false,
    })
}

/// Standards-compliant identity check: SAN primary, single-label wildcard,
/// case-insensitive, trailing dot ignored, IP SAN exact. CN fallback only
/// when the SAN extension is absent (`san_present == false`), never when it
/// exists but holds no DNS/IP entries.
pub fn hostname_matches(
    san_present: bool,
    san: &[String],
    cn: Option<&str>,
    server_name: &str,
) -> bool {
    let name = server_name
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if name.is_empty() {
        return false;
    }
    let candidates: Vec<&str> = if san_present {
        san.iter().map(|s| s.as_str()).collect()
    } else {
        cn.into_iter().collect()
    };
    candidates.iter().any(|raw| {
        let pat = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if pat.is_empty() || pat.contains(char::is_whitespace) {
            return false;
        }
        if let Ok(ip) = name.parse::<std::net::IpAddr>() {
            return pat.parse::<std::net::IpAddr>().map(|p| {
                secappliance_core::normalize_ip(p) == secappliance_core::normalize_ip(ip)
            }) == Ok(true);
        }
        if let Some(suffix) = pat.strip_prefix("*.") {
            if suffix.is_empty() || suffix.contains('*') {
                return false;
            }
            return match name.split_once('.') {
                Some((label, rest)) => !label.is_empty() && rest == suffix,
                None => false,
            };
        }
        !pat.contains('*') && pat == name
    })
}

/// Validate chain against Mozilla roots via rustls WebPKI verifier.
/// None = verifier unavailable; Some(false) = untrusted/invalid chain.
fn validate_chain(end: &[u8], intermediates: &[Vec<u8>], server_name: &str) -> Option<bool> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    validate_chain_with_roots(end, intermediates, server_name, roots)
}

fn validate_chain_with_roots(
    end: &[u8],
    intermediates: &[Vec<u8>],
    server_name: &str,
    roots: rustls::RootCertStore,
) -> Option<bool> {
    use rustls::client::danger::ServerCertVerifier;
    #[allow(deprecated)]
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .build()
    .ok()?;
    let end_der = rustls_pki_types::CertificateDer::from(end.to_vec());
    let inters: Vec<rustls_pki_types::CertificateDer> = intermediates
        .iter()
        .map(|c| rustls_pki_types::CertificateDer::from(c.clone()))
        .collect();
    let name: rustls_pki_types::ServerName<'_> = match server_name.parse::<std::net::IpAddr>() {
        Ok(ip) => rustls_pki_types::ServerName::IpAddress(ip.into()),
        Err(_) => rustls_pki_types::ServerName::DnsName(
            rustls_pki_types::DnsName::try_from(server_name.to_string()).ok()?,
        ),
    };
    Some(
        verifier
            .verify_server_cert(
                &end_der,
                &inters,
                &name,
                &[],
                rustls_pki_types::UnixTime::now(),
            )
            .is_ok(),
    )
}

async fn openssl_probe(
    host: &str,
    port: u16,
    server_name: &str,
    extra: &[&str],
    timeout: Duration,
) -> bool {
    let mut cmd = tokio::process::Command::new("openssl");
    cmd.args([
        "s_client",
        "-connect",
        &format!("{host}:{port}"),
        "-servername",
        server_name,
    ])
    .args(extra.iter().copied())
    .stdin(std::process::Stdio::null())
    .stdout(std::process::Stdio::piped())
    .stderr(std::process::Stdio::piped());
    let Ok(child) = cmd.spawn() else { return false };
    match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(Ok(out)) => {
            let text = String::from_utf8_lossy(&out.stdout);
            text.contains("Protocol  :")
                || text.contains("Cipher    :")
                || text.contains("Server Temp Key")
                || text.contains("Verify return code")
                    && !text
                        .contains("alert")
                        .to_string()
                        .contains("handshake failure")
        }
        _ => false,
    }
}

fn openssl_available() -> bool {
    std::process::Command::new("openssl")
        .arg("version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// True only when in validity period, hostname matches, and chain trusted.
/// Handshake success alone never implies validity.
pub fn cert_is_valid(c: &CertInfo) -> bool {
    !c.expired && !c.not_yet_valid && c.hostname_match && c.chain_trusted == Some(true)
}

pub async fn probe_tls(
    host: &str,
    port: u16,
    server_name: &str,
    timeout_dur: Duration,
) -> TlsAssessment {
    let mut notes = Vec::new();
    let captured = Arc::new(Mutex::new(None));
    let verifier = Arc::new(CaptureVerifier(captured.clone()));
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[allow(deprecated)] // ring::default_provider: explicit provider for TLS1.2/1.3 capture probe
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .ok()
    .map(|b| {
        b.dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    });
    let server_name_owned = server_name.to_string();
    let handshake = match config {
        Some(cfg) => {
            let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
            let dns: rustls_pki_types::ServerName<'static> =
                match server_name_owned.parse::<std::net::IpAddr>() {
                    Ok(ip) => rustls_pki_types::ServerName::IpAddress(ip.into()),
                    Err(_) => rustls_pki_types::ServerName::DnsName(
                        rustls_pki_types::DnsName::try_from(server_name_owned.clone()).unwrap(),
                    ),
                };
            let tcp =
                tokio::time::timeout(timeout_dur, tokio::net::TcpStream::connect((host, port)))
                    .await;
            match tcp {
                Ok(Ok(stream)) => {
                    match tokio::time::timeout(timeout_dur, connector.connect(dns, stream)).await {
                        Ok(Ok(_)) => "accepted",
                        _ => "rejected",
                    }
                }
                _ => "rejected",
            }
        }
        None => {
            notes.push("rustls config failed".into());
            "not_testable"
        }
    }
    .to_string();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let captured_chain = captured.lock().unwrap().clone();
    let mut cert = captured_chain
        .as_ref()
        .and_then(|(der, _)| parse_cert(der, &server_name_owned, now));
    if let (Some(c), Some((der, inters))) = (&mut cert, &captured_chain) {
        c.chain_trusted = validate_chain(der, inters, &server_name_owned);
    }
    if cert.is_some() {
        notes.push("Certificate revocation not checked (unsupported).".into());
    }
    let certificate_valid = cert.as_ref().map(cert_is_valid);

    // Protocol / cipher probing (openssl when present).
    let mut protocols: HashMap<String, String> = HashMap::new();
    let mut weak_ciphers = Vec::new();
    if openssl_available() {
        for (label, flag) in [
            ("TLS1.0", "-tls1"),
            ("TLS1.1", "-tls1_1"),
            ("TLS1.2", "-tls1_2"),
            ("TLS1.3", "-tls1_3"),
        ] {
            let ok = openssl_probe(host, port, server_name, &[flag], timeout_dur).await;
            protocols.insert(
                label.into(),
                if ok { "accepted" } else { "rejected" }.into(),
            );
        }
        for (label, cipher) in [
            ("NULL", "eNULL"),
            ("EXPORT", "EXPORT"),
            ("RC4", "RC4"),
            ("DES", "DES"),
            ("3DES", "3DES"),
            ("aNULL", "aNULL"),
        ] {
            if openssl_probe(
                host,
                port,
                server_name,
                &["-cipher", cipher, "-tls1_2"],
                timeout_dur,
            )
            .await
            {
                weak_ciphers.push(label.to_string());
            }
        }
    } else {
        for label in ["TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3"] {
            protocols.insert(label.into(), "not_testable".into());
        }
        notes.push("openssl binary not found on PATH; protocol/cipher probes not testable".into());
    }

    TlsAssessment {
        host: host.into(),
        port,
        handshake,
        cert,
        protocols,
        weak_ciphers,
        certificate_valid,
        notes,
    }
}

/// Findings strictly from TLS evidence (mirrors Python ssl_errors rules).
pub fn tls_findings(a: &TlsAssessment) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut mk = |title: &str, sev: Severity, desc: String, rem: &str, evidence: Value| {
        let mut f = Finding::new(title, sev);
        f.description = desc;
        f.remediation = rem.into();
        f.host_ip = Some(a.host.clone());
        f.port = Some(a.port);
        f.protocol = Some("tcp".into());
        f.evidence = evidence;
        f.source = "tls".into();
        out.push(f);
    };
    if let Some(c) = &a.cert {
        let ev = json!({"subject": c.subject, "issuer": c.issuer,
                        "not_after_unix": c.not_after_unix, "san": c.san});
        if c.expired {
            mk(
                "SSL Certificate Expired",
                Severity::High,
                "Certificate expiry time is in the past.".into(),
                "Renew the certificate immediately.",
                ev.clone(),
            );
        }
        if c.not_yet_valid {
            mk(
                "SSL Certificate Not Yet Valid",
                Severity::High,
                "Certificate validity start is in the future.".into(),
                "Check the server clock and certificate issuance date.",
                ev.clone(),
            );
        }
        if !c.hostname_match {
            mk(
                "SSL Certificate Hostname Mismatch",
                Severity::High,
                "Certificate SAN does not cover the requested hostname.".into(),
                "Issue a certificate covering this hostname/IP.",
                ev.clone(),
            );
        }
        if c.self_signed {
            mk(
                "Self-Signed SSL Certificate",
                Severity::High,
                "Certificate is self-signed and does not chain to a trusted root.".into(),
                "Use a certificate issued by a trusted CA.",
                ev.clone(),
            );
        } else if c.chain_trusted != Some(true) {
            mk("Untrusted SSL Certificate Chain", Severity::High,
               "Certificate chain does not validate against Mozilla trust roots (or could not be verified).".into(),
               "Install a complete chain issued by a trusted CA.", ev.clone());
        }
        if c.key_bits > 0 && c.key_bits < 2048 {
            mk(
                "Weak SSL Certificate Key Size",
                Severity::Medium,
                format!("RSA key is {} bits (< 2048).", c.key_bits),
                "Use at least a 2048-bit RSA (or ECDSA P-256+) key.",
                ev,
            );
        }
    }
    for proto in ["TLS1.0", "TLS1.1"] {
        if a.protocols.get(proto).map(|s| s.as_str()) == Some("accepted") {
            mk(
                "Obsolete TLS Protocol Enabled",
                Severity::Medium,
                format!("{proto} handshake was accepted by the server."),
                "Disable TLS 1.0/1.1; require TLS 1.2+.",
                json!({"protocol": proto, "probe_result": "accepted"}),
            );
        }
    }
    if !a.weak_ciphers.is_empty() {
        mk(
            "Weak Cipher Suites Enabled",
            Severity::High,
            format!(
                "Weak cipher groups negotiated: {}.",
                a.weak_ciphers.join(",")
            ),
            "Disable NULL/EXPORT/RC4/DES/3DES/aNULL cipher suites.",
            json!({"weak_ciphers": a.weak_ciphers}),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn unreachable_is_rejected_not_testable_mix() {
        let a = probe_tls("127.0.0.1", 1, "127.0.0.1", Duration::from_millis(300)).await;
        assert_eq!(a.handshake, "rejected");
        assert!(a.cert.is_none());
        let f = tls_findings(&a);
        assert!(f.is_empty(), "no cert evidence => no cert findings");
    }
    #[test]
    fn hostname_matching_rules() {
        let san = vec![
            "example.com".into(),
            "*.example.com".into(),
            "10.0.0.1".into(),
        ];
        assert!(hostname_matches(true, &san, None, "example.com"));
        assert!(hostname_matches(true, &san, None, "EXAMPLE.COM."));
        assert!(hostname_matches(true, &san, None, "a.example.com"));
        assert!(!hostname_matches(true, &san, None, "a.b.example.com"));
        assert!(!hostname_matches(true, &san, None, "badexample.com"));
        assert!(!hostname_matches(true, &san, None, "example.com.evil.com"));
        assert!(hostname_matches(true, &san, None, "10.0.0.1"));
        assert!(!hostname_matches(true, &san, None, "10.0.0.2"));
        assert!(!hostname_matches(false, &[], None, "example.com"));
        assert!(hostname_matches(
            false,
            &[],
            Some("example.com"),
            "example.com"
        ));
        assert!(!hostname_matches(
            true,
            &san,
            Some("other.com"),
            "other.com"
        )); // SAN present: no CN
        assert!(!hostname_matches(
            true,
            &["".into(), "exa mple.com".into()],
            None,
            "example.com"
        ));
        assert!(hostname_matches(
            true,
            &["xn--nxasmq6b.example".into()],
            None,
            "xn--nxasmq6b.example"
        ));
    }
    #[test]
    fn untrusted_chain_never_valid() {
        // Garbage cert bytes: chain must not validate as trusted.
        assert_ne!(
            validate_chain(b"not a cert", &[], "example.com"),
            Some(true)
        );
    }
    #[test]
    fn obsolete_proto_finding_requires_accepted_evidence() {
        let mut a = TlsAssessment {
            host: "h".into(),
            port: 443,
            handshake: "accepted".into(),
            cert: None,
            protocols: HashMap::new(),
            weak_ciphers: vec![],
            certificate_valid: None,
            notes: vec![],
        };
        a.protocols.insert("TLS1.0".into(), "not_testable".into());
        assert!(tls_findings(&a).is_empty());
        a.protocols.insert("TLS1.0".into(), "accepted".into());
        assert_eq!(tls_findings(&a).len(), 1);
    }
    // --- Generated-certificate fixtures (tests/fixtures, test CA only) ---
    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(format!(
            "{}/tests/fixtures/{name}.der",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }
    fn now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }
    fn test_roots() -> rustls::RootCertStore {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls_pki_types::CertificateDer::from(fixture("root")))
            .unwrap();
        roots
    }
    fn assess(leaf: &str, inters: &[&str], name: &str) -> CertInfo {
        let der = fixture(leaf);
        let mut c = parse_cert(&der, name, now()).expect("fixture parses");
        let inters: Vec<Vec<u8>> = inters.iter().map(|i| fixture(i)).collect();
        c.chain_trusted = validate_chain_with_roots(&der, &inters, name, test_roots());
        c
    }
    #[test]
    fn san_presence_blocks_cn_fallback() {
        // URI/email-only SAN + matching CN must reject (SEC-03).
        for leaf in ["leaf_uri", "leaf_email", "leaf_mismatch"] {
            let c = assess(leaf, &["int"], "example.com");
            assert!(c.san_present, "{leaf}");
            assert!(!c.hostname_match, "{leaf} must not CN-fallback");
            assert!(!cert_is_valid(&c));
        }
        // SAN absent: CN fallback allowed.
        let c = assess("leaf_nosan", &["int"], "example.com");
        assert!(!c.san_present && c.hostname_match);
        let c = assess("leaf_nosan", &["int"], "other.example");
        assert!(!c.hostname_match);
        // Matcher-level malformed/empty SAN present: no CN fallback.
        assert!(!hostname_matches(
            true,
            &[],
            Some("example.com"),
            "example.com"
        ));
    }
    #[test]
    fn generated_chain_validation() {
        let c = assess("leaf_valid", &["int"], "example.com");
        assert_eq!(c.chain_trusted, Some(true));
        assert!(c.hostname_match && cert_is_valid(&c));
        // Missing intermediate: untrusted.
        let c = assess("leaf_valid", &[], "example.com");
        assert_eq!(c.chain_trusted, Some(false));
        assert!(!cert_is_valid(&c));
        // Self-signed: untrusted + finding.
        let c = assess("self", &[], "example.com");
        assert!(c.self_signed);
        assert_eq!(c.chain_trusted, Some(false));
        assert!(!cert_is_valid(&c));
        // Untrusted CA.
        let c = assess("leaf_untrusted", &["untrusted"], "example.com");
        assert_eq!(c.chain_trusted, Some(false));
        // Valid chain, hostname mismatch.
        let c = assess("leaf_valid", &["int"], "wrong.example");
        assert!(!c.hostname_match && !cert_is_valid(&c));
        // IP SAN.
        let c = assess("leaf_ip", &["int"], "127.0.0.1");
        assert!(c.hostname_match);
        assert_eq!(c.chain_trusted, Some(true));
        assert!(cert_is_valid(&c));
        let c = assess("leaf_ip", &["int"], "127.0.0.2");
        assert!(!c.hostname_match && !cert_is_valid(&c));
        // Expired / not-yet-valid: dates flagged, never valid.
        let c = assess("leaf_expired", &["int"], "example.com");
        assert!(c.expired && !cert_is_valid(&c));
        let c = assess("leaf_future", &["int"], "example.com");
        assert!(c.not_yet_valid && !cert_is_valid(&c));
        // Malformed cert bytes: no parse, no trust.
        assert!(parse_cert(b"garbage", "example.com", now()).is_none());
        assert_ne!(
            validate_chain_with_roots(b"garbage", &[], "example.com", test_roots()),
            Some(true)
        );
        // Findings for self-signed / untrusted.
        let mk = |c: CertInfo| TlsAssessment {
            host: "h".into(),
            port: 443,
            handshake: "accepted".into(),
            cert: Some(c),
            protocols: HashMap::new(),
            weak_ciphers: vec![],
            certificate_valid: Some(false),
            notes: vec![],
        };
        let f = tls_findings(&mk(assess("self", &[], "example.com")));
        assert!(f.iter().any(|x| x.title.contains("Self-Signed")), "{f:?}");
        let f = tls_findings(&mk(assess("leaf_untrusted", &["untrusted"], "example.com")));
        assert!(f.iter().any(|x| x.title.contains("Untrusted")), "{f:?}");
        let f = tls_findings(&mk(assess("leaf_expired", &["int"], "example.com")));
        assert!(f.iter().any(|x| x.title.contains("Expired")), "{f:?}");
    }
}
