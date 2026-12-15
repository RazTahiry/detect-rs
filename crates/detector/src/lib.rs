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
        self.source
            .as_ref()
            .and_then(|s| match s.to_lowercase().as_str() {
                "process" => Some(Source::Process),
                "network" => Some(Source::Network),
                "web_request" | "web" => Some(Source::WebRequest),
                "file" => Some(Source::File),
                "auth" => Some(Source::Auth),
                _ => None,
            })
    }

    /// Parses selectors and precompiles regexes once, at load time.
    pub fn compile(&self) -> CompiledRule {
        let supported = self.detection.condition == "selection";
        if !supported {
            warn!(
                "rule '{}': unsupported condition '{}' (only 'selection' is implemented)",
                self.id, self.detection.condition
            );
        }
        let matchers = self
            .detection
            .selection
            .iter()
            .filter_map(|(key, value)| FieldMatcher::compile(key, value))
            .collect();
        CompiledRule {
            id: self.id.clone(),
            title: self.title.clone(),
            severity: self.severity(),
            source: self.source(),
            supported,
            matchers,
        }
    }
}

/// Compiles a list of parsed rules for evaluation.
pub fn compile_rules(rules: &[Rule]) -> Vec<CompiledRule> {
    rules.iter().map(Rule::compile).collect()
}

/// A rule whose selectors are parsed and whose regexes are precompiled.
#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub id: String,
    pub title: String,
    severity: Severity,
    source: Option<Source>,
    /// False when the rule uses an unsupported condition and can never match.
    supported: bool,
    matchers: Vec<FieldMatcher>,
}

impl CompiledRule {
    pub fn severity(&self) -> Severity {
        self.severity
    }

    /// Evaluates whether the event matches the compiled rule.
    pub fn matches(&self, event: &Event) -> bool {
        if !self.supported {
            return false;
        }
        if let Some(src) = self.source {
            if src != event.source {
                return false;
            }
        }
        self.matchers.iter().all(|m| m.matches(event))
    }
}

#[derive(Debug, Clone)]
struct FieldMatcher {
    field: Field,
    modifier: Modifier,
    /// Candidates; lowercased for case-insensitive modifiers.
    values: Vec<String>,
    /// Precompiled patterns for the `regex` modifier.
    regexes: Vec<Regex>,
}

#[derive(Debug, Clone)]
enum Field {
    Kind,
    Source,
    Severity,
    Host,
    Payload(Vec<String>),
    /// Unknown field name: this matcher can never match.
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Modifier {
    Equals,
    Contains,
    StartsWith,
    EndsWith,
    Regex,
}

impl FieldMatcher {
    fn compile(key: &str, value: &serde_yaml::Value) -> Option<Self> {
        // Splits the key and the modifier (e.g. "payload.exe|contains").
        let (field, modifier) = match key.split_once('|') {
            Some((field, modifier)) => (field, Modifier::parse(modifier)),
            None => (key, Modifier::Equals),
        };

        // val can be a string or a list (OR).
        let values: Vec<String> = match value {
            serde_yaml::Value::Sequence(seq) => seq.iter().map(yaml_to_string).collect(),
            other => vec![yaml_to_string(other)],
        };
        let values: Vec<String> = if modifier.is_case_insensitive() {
            values.iter().map(|v| v.to_lowercase()).collect()
        } else {
            values
        };
        let regexes = if modifier == Modifier::Regex {
            // An invalid regex never matches, as before.
            values.iter().filter_map(|v| Regex::new(v).ok()).collect()
        } else {
            Vec::new()
        };

        Some(Self {
            field: Field::parse(field),
            modifier,
            values,
            regexes,
        })
    }

    fn matches(&self, event: &Event) -> bool {
        let Some(actual) = self.field.resolve(event) else {
            return false;
        };
        match self.modifier {
            Modifier::Equals => self.values.iter().any(|v| v == &actual),
            Modifier::Contains => {
                let actual = actual.to_lowercase();
                self.values.iter().any(|v| actual.contains(v))
            }
            Modifier::StartsWith => {
                let actual = actual.to_lowercase();
                self.values.iter().any(|v| actual.starts_with(v))
            }
            Modifier::EndsWith => {
                let actual = actual.to_lowercase();
                self.values.iter().any(|v| actual.ends_with(v))
            }
            Modifier::Regex => self.regexes.iter().any(|r| r.is_match(&actual)),
        }
    }
}

impl Modifier {
    fn parse(value: &str) -> Self {
        match value {
            "contains" => Self::Contains,
            "startswith" => Self::StartsWith,
            "endswith" => Self::EndsWith,
            "regex" => Self::Regex,
            // "equals" and unknown modifiers keep the equals fallback.
            _ => Self::Equals,
        }
    }

    fn is_case_insensitive(&self) -> bool {
        matches!(self, Self::Contains | Self::StartsWith | Self::EndsWith)
    }
}

impl Field {
    fn parse(field: &str) -> Self {
        match field {
            "kind" => Self::Kind,
            "source" => Self::Source,
            "severity" => Self::Severity,
            "host" => Self::Host,
            _ => match field.strip_prefix("payload.") {
                Some(rest) => Self::Payload(rest.split('.').map(str::to_string).collect()),
                None => Self::Unknown,
            },
        }
    }

    fn resolve(&self, event: &Event) -> Option<String> {
        match self {
            Self::Kind => Some(event.kind.clone()),
            Self::Source => Some(event.source.to_string().to_lowercase()),
            Self::Severity => Some(event.severity.to_string().to_lowercase()),
            Self::Host => Some(event.host.clone()),
            Self::Payload(parts) => {
                let mut current = &event.payload;
                for part in parts {
                    current = current.get(part)?;
                }
                Some(match current {
                    serde_json::Value::String(s) => s.clone(),
                    serde_json::Value::Number(n) => n.to_string(),
                    serde_json::Value::Bool(b) => b.to_string(),
                    other => other.to_string(),
                })
            }
            Self::Unknown => None,
        }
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

/// Loads rules from a YAML file (list of rules).
pub fn load_rules_from_file(path: &Path) -> Result<Vec<Rule>, DetectionError> {
    let content = std::fs::read_to_string(path)?;
    let rules: Vec<Rule> =
        serde_yaml::from_str(&content).map_err(|e| DetectionError::Rule(e.to_string()))?;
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

/// Evaluates an event against all compiled rules and produces alerts.
pub fn evaluate(rules: &[CompiledRule], event: &Event) -> Vec<Alert> {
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
    use detect_core::{Event, Severity, Source};

    fn event(kind: &str, payload: serde_json::Value) -> Event {
        Event::new(Source::Process, kind, Severity::High, payload)
    }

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
        let ev = event(
            "process_exec_from_suspicious_path",
            serde_json::json!({"exe": "/tmp/x"}),
        );
        let alerts = evaluate(&compile_rules(&rules), &ev);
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
        let ev = event(
            "process_exec_from_suspicious_path",
            serde_json::json!({"exe": "/TMP/evil"}),
        );
        assert_eq!(evaluate(&compile_rules(&rules), &ev).len(), 1);
    }

    #[test]
    fn regex_is_precompiled_and_matches() {
        let yaml = r#"
- id: t3
  title: regex
  level: low
  detection:
    selection:
      payload.exe|regex: "^/tmp/.*"
"#;
        let rules: Vec<Rule> = serde_yaml::from_str(yaml).unwrap();
        let compiled = compile_rules(&rules);
        assert_eq!(
            compiled[0].matchers[0].regexes.len(),
            1,
            "regex must be compiled once"
        );
        assert_eq!(
            evaluate(
                &compiled,
                &event("x", serde_json::json!({"exe": "/tmp/evil"}))
            )
            .len(),
            1
        );
    }

    #[test]
    fn invalid_regex_never_matches() {
        let yaml = r#"
- id: t4
  title: bad regex
  level: low
  detection:
    selection:
      payload.exe|regex: "["
"#;
        let rules: Vec<Rule> = serde_yaml::from_str(yaml).unwrap();
        let compiled = compile_rules(&rules);
        assert!(compiled[0].matchers[0].regexes.is_empty());
        assert!(evaluate(
            &compiled,
            &event("x", serde_json::json!({"exe": "/tmp/evil"}))
        )
        .is_empty());
    }

    #[test]
    fn unsupported_condition_never_matches() {
        let yaml = r#"
- id: t5
  title: compound
  level: low
  detection:
    condition: selection and not filter
    selection:
      kind: x
"#;
        let rules: Vec<Rule> = serde_yaml::from_str(yaml).unwrap();
        let compiled = compile_rules(&rules);
        assert!(!compiled[0].matches(&event("x", serde_json::json!({}))));
    }

    /// Malformed YAML must produce errors, never panics.
    #[test]
    fn malformed_yaml_is_an_error_not_a_panic() {
        for bad in [
            "",
            "- just a string",
            "- id: [unclosed",
            "id: 42\ntitle: true\ndetection: nope",
            "- id: x\n  title: y\n  detection:\n    selection: [1, 2]",
        ] {
            let parsed: Result<Vec<Rule>, _> = serde_yaml::from_str(bad);
            if let Ok(rules) = parsed {
                // Structurally valid but semantically odd input must still
                // compile and evaluate without panicking.
                let compiled = compile_rules(&rules);
                let _ = evaluate(&compiled, &event("x", serde_json::json!({})));
            }
        }
    }

    #[test]
    #[ignore = "benchmark: run with cargo test -- --ignored bench_rule_evaluation"]
    fn bench_rule_evaluation() {
        let yaml = r#"
- id: w1
  title: sqli
  level: critical
  detection:
    selection:
      kind: http_request
      payload.query|contains: ["union select", "' or 1=1"]
- id: w2
  title: exe
  level: high
  detection:
    selection:
      payload.exe|regex: "^/tmp/.*"
"#;
        let rules: Vec<Rule> = serde_yaml::from_str(yaml).unwrap();
        let compiled = compile_rules(&rules);
        let ev = event(
            "http_request",
            serde_json::json!({"query": "id=1 union select password", "exe": "/tmp/evil"}),
        );
        let start = std::time::Instant::now();
        let mut alerts = 0usize;
        for _ in 0..20_000 {
            alerts += evaluate(&compiled, &ev).len();
        }
        eprintln!(
            "evaluate: 20k events x {} rules in {:?} ({} alerts)",
            compiled.len(),
            start.elapsed(),
            alerts
        );
    }
}
pub mod correlation;
pub mod ml;
