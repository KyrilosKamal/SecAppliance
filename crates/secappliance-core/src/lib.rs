//! Shared models, scope validation, coverage accounting. No network I/O.

pub mod coverage;
pub mod models;
pub mod scope;
pub mod versioning;

pub use coverage::{Coverage, ScanStatus};
pub use models::{Finding, HostResult, PortResult, Severity};
pub use scope::{
    count_hosts, expand_hosts, is_excluded, is_internal_target, normalize_ip, parse_excludes,
    ScopeError,
};

/// Escape a value for safe interpolation into HTML text/attributes.
pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

/// Remove secrets from a rendered message before logging/reporting.
pub fn scrub(text: &str, secrets: &[&str]) -> String {
    let mut out = text.to_string();
    for s in secrets {
        if !s.is_empty() {
            out = out.replace(s, "[redacted]");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn escapes_html() {
        assert_eq!(
            html_escape(r#"<a href="x">&'""#),
            "&lt;a href=&quot;x&quot;&gt;&amp;&#x27;&quot;"
        );
    }
    #[test]
    fn scrubs_secrets() {
        assert_eq!(scrub("pw=hunter2 ok", &["hunter2"]), "pw=[redacted] ok");
        assert_eq!(scrub("unchanged", &[""]), "unchanged");
    }
}
