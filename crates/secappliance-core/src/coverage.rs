use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Section {
    pub attempted: u64,
    pub succeeded: u64,
    pub failed: u64,
    pub skipped: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Coverage {
    pub sections: BTreeMap<String, Section>,
    #[serde(default)]
    pub failures: BTreeMap<String, Vec<String>>,
}

impl Coverage {
    pub fn record(&mut self, kind: &str, target: &str, outcome: &str, detail: &str) {
        let s = self.sections.entry(kind.into()).or_default();
        s.attempted += 1;
        match outcome {
            "success" => s.succeeded += 1,
            "skipped" => s.skipped += 1,
            _ => {
                s.failed += 1;
                self.failures
                    .entry(kind.into())
                    .or_default()
                    .push(format!("{target}: {detail}"));
            }
        }
    }
    pub fn failure_count(&self) -> u64 {
        self.sections.values().map(|s| s.failed).sum()
    }
    pub fn status(&self) -> ScanStatus {
        if self.failure_count() > 0 {
            ScanStatus::Partial
        } else {
            ScanStatus::Completed
        }
    }
    pub fn failure_notes(&self) -> Vec<String> {
        self.failures.values().flatten().cloned().collect()
    }
    pub fn completeness(&self) -> String {
        let (mut a, mut ok, mut f, mut sk) = (0u64, 0u64, 0u64, 0u64);
        for s in self.sections.values() {
            a += s.attempted;
            ok += s.succeeded;
            f += s.failed;
            sk += s.skipped;
        }
        format!("attempted {a} / succeeded {ok} / failed {f} / skipped {sk}")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScanStatus {
    Completed,
    Partial,
    Failed,
    Cancelled,
    Running,
}
impl ScanStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Partial => "partial",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Running => "running",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn any_failure_is_partial() {
        let mut c = Coverage::default();
        c.record("web", "10.0.0.1", "success", "");
        assert_eq!(c.status(), ScanStatus::Completed);
        c.record("collection", "10.0.0.1", "auth_failure", "bad password");
        assert_eq!(c.status(), ScanStatus::Partial);
        assert_eq!(c.failure_count(), 1);
    }
}
