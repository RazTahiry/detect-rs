//! Types shared by all crates of the detect-rs project.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn score(&self) -> f32 {
        match self {
            Severity::Info => 0.1,
            Severity::Low => 0.3,
            Severity::Medium => 0.5,
            Severity::High => 0.8,
            Severity::Critical => 1.0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Process,
    Network,
    WebRequest,
    File,
    Auth,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub source: Source,
    pub kind: String,
    pub severity: Severity,
    pub host: String,
    pub payload: serde_json::Value,
}

impl Event {
    pub fn new(source: Source, kind: impl Into<String>, severity: Severity, payload: serde_json::Value) -> Self {
        Self {
            id: Uuid::new_v4(),
            timestamp: Utc::now(),
            source,
            kind: kind.into(),
            severity,
            host: hostname(),
            payload,
        }
    }
}

fn hostname() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::fs::read_to_string("/etc/hostname").map(|s| s.trim().to_string()))
        .unwrap_or_else(|_| "unknown".to_string())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub exe: Option<String>,
    pub cmdline: String,
    pub cpu_usage: f32,
    pub memory_bytes: u64,
    pub user: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    pub id: Uuid,
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub score: f32,
    pub source: Source,
    pub summary: String,
    pub host: String,
    pub created_at: DateTime<Utc>,
    pub event_ids: Vec<Uuid>,
    pub details: BTreeMap<String, serde_json::Value>,
}

impl Alert {
    /// Maximum serialized size of `details` kept on an alert.
    pub const MAX_DETAILS_BYTES: usize = 32 * 1024;

    pub fn new(rule_id: impl Into<String>, title: impl Into<String>, severity: Severity, source: Source, summary: impl Into<String>) -> Self {
        Self {
            id: Uuid::new_v4(),
            rule_id: rule_id.into(),
            title: title.into(),
            severity,
            score: severity.score(),
            source,
            summary: summary.into(),
            host: hostname(),
            created_at: Utc::now(),
            event_ids: Vec::new(),
            details: BTreeMap::new(),
        }
    }

    /// Keeps `details` under [`Alert::MAX_DETAILS_BYTES`], dropping entries that
    /// do not fit and marking the result with `"truncated": true`.
    pub fn cap_details(&mut self) {
        let mut used = 0usize;
        let mut truncated = false;
        self.details.retain(|_, value| {
            let size = value.to_string().len();
            if used + size > Self::MAX_DETAILS_BYTES {
                truncated = true;
                false
            } else {
                used += size;
                true
            }
        });
        if truncated {
            self.details
                .insert("truncated".into(), serde_json::Value::Bool(true));
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum DetectionError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("rule error: {0}")]
    Rule(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("config error: {0}")]
    Config(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alert_details_are_capped() {
        let mut alert = Alert::new("r1", "t", Severity::Low, Source::Process, "s");
        alert.details.insert(
            "big".into(),
            serde_json::json!("x".repeat(Alert::MAX_DETAILS_BYTES + 100)),
        );
        alert.details.insert("small".into(), serde_json::json!({"a": 1}));

        alert.cap_details();

        let size = serde_json::to_string(&alert.details).unwrap().len();
        assert!(size <= Alert::MAX_DETAILS_BYTES + 64, "details must stay bounded");
        assert_eq!(alert.details.get("truncated"), Some(&serde_json::Value::Bool(true)));
        assert!(alert.details.contains_key("small"));
        assert!(!alert.details.contains_key("big"));
    }
}