//! DNS resolution, host discovery, bounded TCP scanning, banner grabs.

use secappliance_core::{HostResult, PortResult};
use secappliance_scanner::RateLimiter;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;

#[derive(Debug, thiserror::Error)]
pub enum NetError {
    #[error("DNS resolution failed for {0}: {1}")]
    Dns(String, String),
}

pub async fn resolve_host(
    host: &str,
    port: u16,
    timeout_dur: Duration,
) -> Result<Vec<IpAddr>, NetError> {
    let fut = lookup_host((host, port));
    let addrs = timeout(timeout_dur, fut)
        .await
        .map_err(|_| NetError::Dns(host.into(), format!("timed out after {timeout_dur:?}")))?
        .map_err(|e| NetError::Dns(host.into(), e.to_string()))?;
    let mut out: Vec<IpAddr> = addrs.map(|a| a.ip()).collect();
    out.dedup();
    Ok(out)
}

/// Well-known service names for common ports (banner-independent hints;
/// a banner, when present, takes precedence in classification).
pub fn service_name(port: u16) -> Option<&'static str> {
    Some(match port {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "dns",
        80 => "http",
        110 => "pop3",
        111 => "rpcbind",
        143 => "imap",
        443 => "https",
        445 => "microsoft-ds",
        993 => "imaps",
        995 => "pop3s",
        1723 => "pptp",
        3306 => "mysql",
        3389 => "ms-wbt-server",
        5432 => "postgresql",
        5900 => "vnc",
        6379 => "redis",
        8080 => "http-alt",
        8443 => "https-alt",
        27017 => "mongodb",
        _ => return None,
    })
}

/// Fingerprint a banner into (service, product/version text).
pub fn fingerprint_banner(banner: &str) -> Option<(String, String)> {
    let b = banner.trim();
    if b.is_empty() {
        return None;
    }
    let lower = b.to_ascii_lowercase();
    let svc = if lower.starts_with("ssh-") {
        "ssh"
    } else if lower.starts_with("http/") {
        "http"
    } else if lower.contains("220") && lower.contains("smtp") {
        "smtp"
    } else if lower.starts_with("220") {
        "ftp/smtp"
    } else if lower.contains("mysql") {
        "mysql"
    } else if lower.contains("redis") {
        "redis"
    } else {
        return None;
    };
    Some((svc.to_string(), b.to_string()))
}

async fn grab_banner(stream: &mut TcpStream, wait: Duration) -> Option<String> {
    let mut buf = vec![0u8; 1024];
    match timeout(wait, stream.read(&mut buf)).await {
        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {
            // Many HTTP services stay silent until spoken to; send a
            // minimal HTTP/1.0 probe only after a silent peek.
            let _ = stream
                .write_all(b"HEAD / HTTP/1.0\r\nHost: probe\r\n\r\n")
                .await;
            match timeout(wait, stream.read(&mut buf)).await {
                Ok(Ok(n)) if n > 0 => {
                    buf.truncate(n);
                    Some(String::from_utf8_lossy(&buf).trim().to_string())
                }
                _ => None,
            }
        }
        Ok(Ok(n)) => {
            buf.truncate(n);
            Some(String::from_utf8_lossy(&buf).trim().to_string())
        }
    }
}

pub struct ScanOptions {
    pub connect_timeout: Duration,
    pub banner_wait: Duration,
    pub concurrency: usize,
    pub grab_banners: bool,
}

/// TCP-connect scan of one host. Bounded by `semaphore` + the shared
/// rate limiter (one acquire per connection attempt).
pub async fn scan_host(
    ip: IpAddr,
    ports: &[u16],
    opts: &ScanOptions,
    semaphore: &Arc<Semaphore>,
    limiter: &RateLimiter,
) -> HostResult {
    let mut handles = Vec::with_capacity(ports.len());
    for &port in ports {
        let (sem, lim) = (semaphore.clone(), limiter.clone());
        let (ct, bw, grab) = (opts.connect_timeout, opts.banner_wait, opts.grab_banners);
        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire().await.ok()?;
            lim.acquire().await;
            let addr = SocketAddr::new(ip, port);
            let mut stream = timeout(ct, TcpStream::connect(addr)).await.ok()?.ok()?;
            let banner = if grab {
                grab_banner(&mut stream, bw).await
            } else {
                None
            };
            let fp = banner.as_deref().and_then(fingerprint_banner);
            Some(PortResult {
                port,
                protocol: "tcp".into(),
                service_name: fp
                    .as_ref()
                    .map(|f| f.0.clone())
                    .or_else(|| service_name(port).map(str::to_string)),
                banner: banner.clone(),
                service_info: serde_json::json!({
                    "product": fp.map(|f| f.1).or_else(|| banner.clone()),
                }),
            })
        }));
    }
    let mut open = Vec::new();
    for h in handles {
        if let Ok(Some(p)) = h.await {
            open.push(p);
        }
    }
    open.sort_by_key(|p| p.port);
    HostResult {
        ip: ip.to_string(),
        hostname: None,
        alive: !open.is_empty(),
        ports: open,
    }
}

/// Discovery probe: any discovery port answering means alive.
pub async fn is_alive(
    ip: IpAddr,
    probe_ports: &[u16],
    timeout_dur: Duration,
    semaphore: &Arc<Semaphore>,
    limiter: &RateLimiter,
) -> bool {
    let mut handles = Vec::new();
    for &port in probe_ports {
        let (sem, lim) = (semaphore.clone(), limiter.clone());
        handles.push(tokio::spawn(async move {
            let _permit = match sem.acquire().await {
                Ok(p) => p,
                Err(_) => return false,
            };
            lim.acquire().await;
            timeout(timeout_dur, TcpStream::connect(SocketAddr::new(ip, port)))
                .await
                .map(|r| r.is_ok())
                .unwrap_or(false)
        }));
    }
    for h in handles {
        if let Ok(true) = h.await {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fingerprints() {
        assert_eq!(fingerprint_banner("SSH-2.0-OpenSSH_8.9").unwrap().0, "ssh");
        assert_eq!(fingerprint_banner("HTTP/1.1 200 OK").unwrap().0, "http");
        assert_eq!(fingerprint_banner("random noise"), None);
        assert_eq!(service_name(445), Some("microsoft-ds"));
    }
    #[tokio::test]
    async fn scans_loopback_listener() {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let opts = ScanOptions {
            connect_timeout: Duration::from_secs(2),
            banner_wait: Duration::from_millis(300),
            concurrency: 10,
            grab_banners: false,
        };
        let host = scan_host(
            ip,
            &[port, 1],
            &opts,
            &Arc::new(Semaphore::new(10)),
            &RateLimiter::new(0.0),
        )
        .await;
        assert!(host.ports.iter().any(|p| p.port == port));
        assert!(host.alive);
    }
}
