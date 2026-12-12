//! Declarative rule engine (simplified Sigma-style).

use detect_core::{Alert, DetectionError, Event, Severity, Source};
use regex::Regex;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;
use tracing::{debug, warn};

#[derive(Debug, Clone, Deserialize)]
pub struct Rule {
    pub id: String,
    pub title: String,
    #[serde(default = "default_level")]
    pub level: String,
    #[serde(default)]
    pub source: Option<String>,
    pub detection: Detection,
    #[serde(default)]
    pub tags: Vec<String>,
}

fn default_level() -> String {
    "medium".into()
}

#[derive(Debug, Clone, Deserialize)]
pub struct Detection {
    pub selection: BTreeMap<String, serde_yaml::Value>,
    #[serde(default = "default_condition")]
    pub condition: String,
}

fn default_condition() -> String {
    "selection".into()
}

impl Rule {
    pub fn severity(&self) -> Severity {
        match self.level.to_lowercase().as_str() {
            "info" => Severity::Info,
            "low" => Severity::Low,
            "medium" => Severity::Medium,
            "high" => Severity::High,
            "critical" => Severity::Critical,
            _ => Severity::Medium,
        }
    }

    pub fn source(&self) -> Option<Source> {
        self.source.as_ref().and_then(|s| match s.to_lowercase().as_str() {
            "process" => Some(Source::Process),
            "network" => Some(Source::Network),
            "web_request" | "web" => Some(Source::WebRequest),
            "file" => Some(Source::File),
            "auth" => Some(Source::Auth),
            _ => None,
        })
    }

    /// Evaluates whether the event matches the rule.
    pub fn matches(&self, event: &Event) -> bool {
        // Filter by source if specified
        if let Some(src) = self.source() {
            if src != event.source {
                return false;
            }
        }
        if self.detection.condition != "selection" {
            // Compound conditions not supported in this MVP
            warn!("unsupported condition: {}", self.detection.condition);
            return false;
        }
        self.detection
            .selection
            .iter()
            .all(|(key, val)| field_matches(event, key, val))
    }
}

fn field_matches(event: &Event, key: &str, val: &serde_yaml::Value) -> bool {
    // Splits the key and the modifier (e.g. "payload.exe|contains")
    let (field, modifier) = match key.split_once('|') {
        Some((f, m)) => (f, m),
        None => (key, "equals"),
    };

    let actual = resolve_field(event, field);
    let actual_str = match actual {
        Some(v) => v,
        None => return false,
    };

    // val can be a string or a list (OR)
    let candidates: Vec<String> = match val {
        serde_yaml::Value::Sequence(seq) => seq.iter().map(yaml_to_string).collect(),
        other => vec![yaml_to_string(other)],
    };

    match modifier {
        "equals" => candidates.iter().any(|c| c == &actual_str),
        "contains" => candidates
            .iter()
            .any(|c| actual_str.to_lowercase().contains(&c.to_lowercase())),
        "startswith" => candidates
            .iter()
            .any(|c| actual_str.to_lowercase().starts_with(&c.to_lowercase())),
        "endswith" => candidates
            .iter()
            .any(|c| actual_str.to_lowercase().ends_with(&c.to_lowercase())),
        "regex" => candidates.iter().any(|c| {
            Regex::new(c).map(|r| r.is_match(&actual_str)).unwrap_or(false)
        }),
        _ => candidates.iter().any(|c| c == &actual_str),
    }
}

fn yaml_to_string(v: &serde_yaml::Value) -> String {
    match v {
        serde_yaml::Value::String(s) => s.clone(),
        serde_yaml::Value::Number(n) => n.to_string(),
        serde_yaml::Value::Bool(b) => b.to_string(),
        _ => format!("{:?}", v),
    }
}

fn resolve_field(event: &Event, field: &str) -> Option<String> {
    match field {
        "kind" => Some(event.kind.clone()),
        "source" => Some(format!("{:?}", event.source).to_lowercase()),
        "severity" => Some(format!("{:?}", event.severity).to_lowercase()),
        "host" => Some(event.host.clone()),
        _ => {
            // payload.x.y
            if let Some(rest) = field.strip_prefix("payload.") {
                let mut cur = &event.payload;
                for part in rest.split('.') {
                    cur = cur.get(part)?;
                }
                match cur {
                    serde_json::Value::String(s) => Some(s.clone()),
                    serde_json::Value::Number(n) => Some(n.to_string()),
                    serde_json::Value::Bool(b) => Some(b.to_string()),
                    other => Some(other.to_string()),
                }
            } else {
                None
            }
        }
    }
}

/// Loads rules from a YAML file (list of rules).
pub fn load_rules_from_file(path: &Path) -> Result<Vec<Rule>, DetectionError> {
    let content = std::fs::read_to_string(path)?;
    let rules: Vec<Rule> = serde_yaml::from_str(&content)
        .map_err(|e| DetectionError::Rule(e.to_string()))?;
    Ok(rules)
}

/// Loads all rules from a directory (*.yml, *.yaml).
pub fn load_rules_from_dir(dir: &Path) -> Result<Vec<Rule>, DetectionError> {
    let mut all = Vec::new();
    if !dir.exists() {
        return Ok(all);
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_file() {
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
            if ext == "yml" || ext == "yaml" {
                match load_rules_from_file(&path) {
                    Ok(rs) => {
                        debug!("loaded {} rules from {}", rs.len(), path.display());
                        all.extend(rs);
                    }
                    Err(e) => warn!("skip {}: {}", path.display(), e),
                }
            }
        }
    }
    Ok(all)
}

/// Evaluates an event against all rules and produces alerts.
pub fn evaluate(rules: &[Rule], event: &Event) -> Vec<Alert> {
    let mut alerts = Vec::new();
    for rule in rules {
        if rule.matches(event) {
            let mut alert = Alert::new(
                rule.id.clone(),
                rule.title.clone(),
                rule.severity(),
                event.source,
                format!("Rule '{}' triggered on {}", rule.id, event.kind),
            );
            alert.event_ids.push(event.id);
            alert.details.insert(
                "event".into(),
                serde_json::to_value(event).unwrap_or_default(),
            );
            alerts.push(alert);
        }
    }
    alerts
}

#[cfg(test)]
mod tests {
    use super::*;
    use detect_core::Event;

    #[test]
    fn matches_kind() {
        let yaml = r#"
- id: t1
  title: test
  level: high
  source: process
  detection:
    selection:
      kind: process_exec_from_suspicious_path
"#;
        let rules: Vec<Rule> = serde_yaml::from_str(yaml).unwrap();
        let ev = Event::new(
            detect_core::Source::Process,
            "process_exec_from_suspicious_path",
            detect_core::Severity::High,
            serde_json::json!({"exe": "/tmp/x"}),
        );
        let alerts = evaluate(&rules, &ev);
        assert_eq!(alerts.len(), 1);
    }

    #[test]
    fn payload_contains() {
        let yaml = r#"
- id: t2
  title: tmp exe
  level: critical
  source: process
  detection:
    selection:
      kind: process_exec_from_suspicious_path
      payload.exe|contains: "/tmp"
"#;
        let rules: Vec<Rule> = serde_yaml::from_str(yaml).unwrap();
        let ev = Event::new(
            detect_core::Source::Process,
            "process_exec_from_suspicious_path",
            detect_core::Severity::High,
            serde_json::json!({"exe": "/tmp/evil"}),
        );
        assert_eq!(evaluate(&rules, &ev).len(), 1);
    }
}
pub mod correlation;
pub mod ml;
