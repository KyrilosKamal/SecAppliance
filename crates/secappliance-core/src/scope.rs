use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::net::IpAddr;

#[derive(Debug, thiserror::Error)]
pub enum ScopeError {
    #[error("invalid target {0:?}: {1}")]
    InvalidTarget(String, String),
    #[error("invalid --exclude value {0:?}: {1}")]
    InvalidExclude(String, String),
    #[error("target expands to {0} hosts, above --max-hosts {1}")]
    TooManyHosts(u128, u128),
    #[error("target is outside internal ranges; pass --i-have-authorization")]
    NeedsAuthorization,
}

/// Internal ranges not requiring attestation (mirrors Python utils/scope.py,
/// incl. CGNAT 100.64/10 deliberately excluded).
fn internal_nets() -> Vec<IpNet> {
    [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "fc00::/7",
        "::1/128",
        "fe80::/10",
    ]
    .iter()
    .map(|s| s.parse().unwrap())
    .collect()
}

pub fn parse_excludes(values: &[String]) -> Result<Vec<IpNet>, ScopeError> {
    values
        .iter()
        .map(|v| {
            v.parse::<IpnetOrIp>()
                .map(|x| normalize_net(x.net))
                .map_err(|_| ScopeError::InvalidExclude(v.clone(), "not an IP or CIDR".into()))
        })
        .collect()
}

struct IpnetOrIp {
    net: IpNet,
}
impl std::str::FromStr for IpnetOrIp {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        if let Ok(n) = s.parse::<IpNet>() {
            return Ok(Self { net: n });
        }
        let ip: IpAddr = s.parse().map_err(|_| ())?;
        Ok(Self {
            net: IpNet::from(ip),
        })
    }
}

/// Normalize IPv4-mapped IPv6 (::ffff:a.b.c.d) to IPv4; ordinary IPv6 unchanged.
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

fn normalize_net(net: IpNet) -> IpNet {
    if let IpNet::V6(n) = net {
        if let Some(v4) = n.network().to_ipv4_mapped() {
            if n.prefix_len() >= 96 {
                if let Ok(m) = Ipv4Net::new(v4, n.prefix_len() - 96) {
                    return IpNet::V4(m);
                }
            }
        }
    }
    net
}

pub fn is_excluded(ip: IpAddr, excludes: &[IpNet]) -> bool {
    let ip = normalize_ip(ip);
    excludes.iter().any(|n| normalize_net(*n).contains(&ip))
}

pub fn is_internal_target(target: &str) -> bool {
    if target.trim().eq_ignore_ascii_case("localhost") {
        return true;
    }
    let Ok(net) = target.parse::<IpNet>().map(normalize_net).or_else(|_| {
        target
            .parse::<IpAddr>()
            .map(|ip| IpNet::from(normalize_ip(ip)))
    }) else {
        return false; // any other hostname is external
    };
    internal_nets().iter().any(|n| {
        n.network().is_ipv4() == net.network().is_ipv4()
            && n.contains(&net.network())
            && net.prefix_len() >= n.prefix_len()
    })
}

/// Host count of a target (CIDR hosts() semantics; hostname counts as 1),
/// minus excluded addresses. `limit` caps the count at limit+1.
pub fn count_hosts(target: &str, excludes: &[IpNet], limit: u128) -> u128 {
    let Ok(net) = target
        .parse::<IpNet>()
        .or_else(|_| target.parse::<IpAddr>().map(IpNet::from))
    else {
        return 1;
    };
    let total: u128 = match net {
        IpNet::V4(n) => {
            let c = n.hosts().count() as u128;
            if n.prefix_len() <= 30 {
                c
            } else {
                1 << (32 - n.prefix_len()) as u128
            }
        }
        IpNet::V6(n) => {
            let span = 1u128 << (128 - n.prefix_len().min(127)) as u128;
            if n.prefix_len() <= 126 {
                span.saturating_sub(1)
            } else {
                span
            }
        }
    };
    if excludes.is_empty() {
        return if limit > 0 {
            total.min(limit + 1)
        } else {
            total
        };
    }
    expand_hosts(target, excludes, 0, limit)
        .map(|v| v.len() as u128)
        .unwrap_or(total)
}

/// Expand a target to host IPs (CIDR hosts() semantics), dropping excluded
/// addresses. `cap` > 0 stops at cap hosts (returns cap+1 signal via Err-ish
/// length). Hostnames yield an empty vec: resolution happens in the network
/// layer, which pins the approved addresses.
pub fn expand_hosts(
    target: &str,
    excludes: &[IpNet],
    cap: usize,
    _limit: u128,
) -> Result<Vec<IpAddr>, ScopeError> {
    if let Ok(ip) = target.parse::<IpAddr>().map(normalize_ip) {
        return Ok(if is_excluded(ip, excludes) {
            vec![]
        } else {
            vec![ip]
        });
    }
    let net: IpNet = target
        .parse::<IpNet>()
        .map_err(|e| ScopeError::InvalidTarget(target.into(), e.to_string()))?;
    let mut out = Vec::new();
    let push = |ip: IpAddr, out: &mut Vec<IpAddr>| {
        if !is_excluded(ip, excludes) {
            out.push(ip);
        }
    };
    match net {
        IpNet::V4(n) => {
            for ip in n.hosts() {
                push(IpAddr::V4(ip), &mut out);
                if cap > 0 && out.len() > cap {
                    break;
                }
            }
        }
        IpNet::V6(n) => {
            for ip in n.hosts() {
                push(IpAddr::V6(ip), &mut out);
                if cap > 0 && out.len() > cap {
                    break;
                }
            }
        }
    }
    Ok(out)
}

/// True when the target string denotes more than one potential host
/// (a CIDR with >1 host, or any non-/32-/128 network).
pub fn is_multi_host(target: &str) -> bool {
    if let Ok(n) = target.parse::<Ipv4Net>() {
        return n.prefix_len() < 32;
    }
    if let Ok(n) = target.parse::<Ipv6Net>() {
        return n.prefix_len() < 128;
    }
    false
}

pub fn validate_authorization(target: &str, authorized: bool) -> Result<(), ScopeError> {
    if authorized || is_internal_target(target) {
        Ok(())
    } else {
        Err(ScopeError::NeedsAuthorization)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn internal_and_auth() {
        assert!(is_internal_target("10.0.0.5"));
        assert!(is_internal_target("192.168.1.0/24"));
        assert!(!is_internal_target("100.64.0.1")); // CGNAT: needs attestation
        assert!(!is_internal_target("0.0.0.0/0"));
        assert!(!is_internal_target("example.com"));
        assert!(validate_authorization("8.8.8.8", true).is_ok());
        assert!(validate_authorization("8.8.8.8", false).is_err());
    }
    #[test]
    fn ipv4_mapped_ipv6_exclusions() {
        let mapped: IpAddr = "::ffff:10.0.0.9".parse().unwrap();
        for ex in [
            "10.0.0.9",
            "10.0.0.0/24",
            "::ffff:10.0.0.9",
            "::ffff:10.0.0.0/120",
        ] {
            let e = parse_excludes(&[ex.into()]).unwrap();
            assert!(is_excluded(mapped, &e), "{ex}");
            assert!(is_excluded("10.0.0.9".parse().unwrap(), &e), "{ex}");
        }
        // boundary + ordinary v6 + mixed
        let e = parse_excludes(&["10.0.0.0/30".into(), "2001:db8::/32".into()]).unwrap();
        assert!(is_excluded("::ffff:10.0.0.3".parse().unwrap(), &e));
        assert!(!is_excluded("::ffff:10.0.0.4".parse().unwrap(), &e));
        assert!(is_excluded("2001:db8::1".parse().unwrap(), &e));
        assert!(!is_excluded("2001:db9::1".parse().unwrap(), &e));
        assert_eq!(
            normalize_ip("2001:db8::1".parse().unwrap()).to_string(),
            "2001:db8::1"
        );
        assert!(expand_hosts(
            "::ffff:10.0.0.9",
            &parse_excludes(&["10.0.0.9".into()]).unwrap(),
            0,
            0
        )
        .unwrap()
        .is_empty());
    }
    #[test]
    fn excludes_and_counts() {
        let ex = parse_excludes(&["10.0.0.9".into()]).unwrap();
        let hosts = expand_hosts("10.0.0.8/30", &ex, 0, 0).unwrap();
        assert_eq!(hosts.len(), 1); // .9 excluded, .8 network + .11 broadcast skipped
        assert!(is_excluded("10.0.0.9".parse().unwrap(), &ex));
        assert_eq!(count_hosts("10.0.0.0/30", &[], 0), 2);
        assert!(parse_excludes(&["bogus".into()]).is_err());
        assert!(is_multi_host("10.0.0.0/24") && !is_multi_host("10.0.0.1"));
    }
}
