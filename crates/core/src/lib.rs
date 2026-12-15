//! Types shared by all crates of the detect-rs project.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;
use uuid::Uuid;

/// Error returned when a string cannot be parsed into a domain enum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseEnumError(pub String);

impl fmt::Display for ParseEnumError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown value: {:?}", self.0)
    }
}

impl std::error::Error for ParseEnumError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    #[default]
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

/// Stable wire form (`"Critical"`, ...), identical to the names historically
/// written to SQLite via `Debug`.
impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Info => "Info",
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Critical => "Critical",
        };
        f.write_str(name)
    }
}

impl FromStr for Severity {
    type Err = ParseEnumError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "info" => Ok(Self::Info),
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "critical" => Ok(Self::Critical),
            _ => Err(ParseEnumError(s.to_string())),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    #[default]
    Process,
    Network,
    WebRequest,
    File,
    Auth,
}

/// Stable wire form (`"WebRequest"`, ...), identical to the names historically
/// written to SQLite via `Debug`.
impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Process => "Process",
            Self::Network => "Network",
            Self::WebRequest => "WebRequest",
            Self::File => "File",
            Self::Auth => "Auth",
        };
        f.write_str(name)
    }
}

impl FromStr for Source {
    type Err = ParseEnumError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "process" => Ok(Self::Process),
            "network" => Ok(Self::Network),
            "webrequest" | "web_request" | "web" => Ok(Self::WebRequest),
            "file" => Ok(Self::File),
            "auth" => Ok(Self::Auth),
            _ => Err(ParseEnumError(s.to_string())),
        }
    }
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
    pub fn new(
        source: Source,
        kind: impl Into<String>,
        severity: Severity,
        payload: serde_json::Value,
    ) -> Self {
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

    pub fn new(
        rule_id: impl Into<String>,
        title: impl Into<String>,
        severity: Severity,
        source: Source,
        summary: impl Into<String>,
    ) -> Self {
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
    fn severity_display_from_str_roundtrip() {
        for severity in [
            Severity::Info,
            Severity::Low,
            Severity::Medium,
            Severity::High,
            Severity::Critical,
        ] {
            assert_eq!(severity.to_string().parse::<Severity>().unwrap(), severity);
            assert_eq!(
                severity
                    .to_string()
                    .to_lowercase()
                    .parse::<Severity>()
                    .unwrap(),
                severity,
                "parsing is case-insensitive"
            );
        }
        assert_eq!(Severity::Critical.to_string(), "Critical");
        assert_eq!(Severity::default(), Severity::Medium);
        assert!("bogus".parse::<Severity>().is_err());
    }

    #[test]
    fn source_display_from_str_roundtrip() {
        for source in [
            Source::Process,
            Source::Network,
            Source::WebRequest,
            Source::File,
            Source::Auth,
        ] {
            assert_eq!(source.to_string().parse::<Source>().unwrap(), source);
            assert_eq!(
                source.to_string().to_lowercase().parse::<Source>().unwrap(),
                source,
                "parsing is case-insensitive"
            );
        }
        assert_eq!(Source::WebRequest.to_string(), "WebRequest");
        assert_eq!("web_request".parse::<Source>().unwrap(), Source::WebRequest);
        assert_eq!(Source::default(), Source::Process);
        assert!("bogus".parse::<Source>().is_err());
    }

    #[test]
    fn alert_details_are_capped() {
        let mut alert = Alert::new("r1", "t", Severity::Low, Source::Process, "s");
        alert.details.insert(
            "big".into(),
            serde_json::json!("x".repeat(Alert::MAX_DETAILS_BYTES + 100)),
        );
        alert
            .details
            .insert("small".into(), serde_json::json!({"a": 1}));

        alert.cap_details();

        let size = serde_json::to_string(&alert.details).unwrap().len();
        assert!(
            size <= Alert::MAX_DETAILS_BYTES + 64,
            "details must stay bounded"
        );
        assert_eq!(
            alert.details.get("truncated"),
            Some(&serde_json::Value::Bool(true))
        );
        assert!(alert.details.contains_key("small"));
        assert!(!alert.details.contains_key("big"));
    }
}
