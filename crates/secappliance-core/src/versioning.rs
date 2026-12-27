/// Dotted-numeric version comparison: returns Some(Ordering) when both
/// versions parse as dotted numbers, else None (uncomparable).
pub fn parse_version(s: &str) -> Option<Vec<u64>> {
    let t = s.trim().trim_start_matches('v');
    if t.is_empty() {
        return None;
    }
    t.split('.')
        .map(|p| {
            let digits: String = p.chars().take_while(|c| c.is_ascii_digit()).collect();
            if digits.is_empty() {
                None
            } else {
                digits.parse().ok()
            }
        })
        .collect()
}

pub fn cmp_version(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    let (mut va, mut vb) = (parse_version(a)?, parse_version(b)?);
    let len = va.len().max(vb.len());
    va.resize(len, 0);
    vb.resize(len, 0);
    Some(va.cmp(&vb))
}

/// Extract the first dotted version occurring after `alias` in `text`
/// (case-insensitive), e.g. "Apache/2.4.49 (Unix)" after "apache".
pub fn extract_version_after(alias: &str, text: &str) -> Option<String> {
    let hay = text.to_ascii_lowercase();
    let needle = alias.to_ascii_lowercase();
    let pos = hay.find(&needle)? + needle.len();
    let rest = &text[pos..];
    let mut start: Option<usize> = None;
    for (i, c) in rest.char_indices() {
        if c.is_ascii_digit() {
            start = Some(i);
            break;
        }
        if i > 24 {
            break;
        } // version must follow the product token closely
    }
    let s = start?;
    let vlen = rest[s..]
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .map(|c| c.len_utf8())
        .sum::<usize>();
    let v = rest[s..s + vlen].trim_end_matches('.');
    if v.is_empty() {
        None
    } else {
        Some(v.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn versions() {
        assert_eq!(
            cmp_version("2.4.49", "2.4.51"),
            Some(std::cmp::Ordering::Less)
        );
        assert_eq!(cmp_version("7.2p2", "7.3"), Some(std::cmp::Ordering::Less));
        assert_eq!(
            extract_version_after("apache", "Apache/2.4.49 (Unix)"),
            Some("2.4.49".into())
        );
        assert_eq!(
            extract_version_after("openssh", "SSH-2.0-OpenSSH_7.4"),
            Some("7.4".into())
        );
    }
}
