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
    pub hostname_match: bool,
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

struct CaptureVerifier(Arc<Mutex<Option<Vec<u8>>>>);
impl std::fmt::Debug for CaptureVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CaptureVerifier")
    }
}
impl rustls::client::danger::ServerCertVerifier for CaptureVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls_pki_types::CertificateDer,
        _intermediates: &[rustls_pki_types::CertificateDer],
        _server_name: &rustls_pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        *self.0.lock().unwrap() = Some(end_entity.as_ref().to_vec());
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
    let hostname_match = san.iter().any(|s| {
        s.eq_ignore_ascii_case(server_name)
            || (s.starts_with("*.")
                && server_name.len() > s.len() - 1
                && server_name
                    .to_ascii_lowercase()
                    .ends_with(&s[1..].to_ascii_lowercase()))
    }) || cert.subject().to_string().contains(server_name);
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
        hostname_match,
    })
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
    let cert = captured
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|der| parse_cert(der, &server_name_owned, now));
    let certificate_valid = cert
        .as_ref()
        .map(|c| !c.expired && !c.not_yet_valid && c.hostname_match);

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
}
