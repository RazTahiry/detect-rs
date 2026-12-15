//! Multi-event correlation (kill chain) over a sliding time window.

use detect_core::{Alert, Event, Severity, Source};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::time::Duration;

#[derive(Debug, Clone, Deserialize)]
pub struct CorrelationRule {
    pub id: String,
    pub title: String,
    #[serde(default = "default_level")]
    pub level: String,
    #[serde(default = "default_window")]
    pub window_seconds: i64,
    /// List of required event kinds (all must be present).
    #[serde(default)]
    pub all_of: Vec<String>,
    /// Minimum number of events (if all_of is empty, uses any).
    #[serde(default)]
    pub min_events: usize,
}

fn default_level() -> String {
    "high".into()
}
fn default_window() -> i64 {
    300
}

impl CorrelationRule {
    pub fn severity(&self) -> Severity {
        match self.level.to_lowercase().as_str() {
            "info" => Severity::Info,
            "low" => Severity::Low,
            "medium" => Severity::Medium,
            "high" => Severity::High,
            "critical" => Severity::Critical,
            _ => Severity::High,
        }
    }
}

pub struct Correlator {
    rules: Vec<CorrelationRule>,
    buffer: Vec<Event>,
    window: Duration,
    /// Last emission per rule (cooldown).
    last_emit: BTreeMap<String, chrono::DateTime<chrono::Utc>>,
    /// Keys already emitted (rule_id + sorted ids), with emission time for pruning.
    emitted: BTreeMap<String, chrono::DateTime<chrono::Utc>>,
}

impl Correlator {
    pub fn new(rules: Vec<CorrelationRule>, window: Duration) -> Self {
        Self {
            rules,
            buffer: Vec::new(),
            window,
            last_emit: BTreeMap::new(),
            emitted: BTreeMap::new(),
        }
    }

    pub fn load_rules_from_file(path: &std::path::Path) -> Result<Vec<CorrelationRule>, String> {
        let content = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        serde_yaml::from_str(&content).map_err(|e| e.to_string())
    }

    pub fn load_rules_from_dir(dir: &std::path::Path) -> Vec<CorrelationRule> {
        let mut all = Vec::new();
        if !dir.exists() {
            return all;
        }
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
                if ext == "yml" || ext == "yaml" {
                    if let Ok(rules) = Self::load_rules_from_file(&path) {
                        all.extend(rules);
                    }
                }
            }
        }
        all
    }

    /// Ingests an event and returns the composite alerts triggered.
    pub fn ingest(&mut self, event: &Event) -> Vec<Alert> {
        let now = chrono::Utc::now();
        self.buffer.push(event.clone());
        // Prune events outside the window
        let cutoff =
            now - chrono::Duration::from_std(self.window).unwrap_or(chrono::Duration::seconds(300));
        self.buffer.retain(|e| e.timestamp >= cutoff);
        self.emitted.retain(|_, at| *at >= cutoff);

        let mut alerts = Vec::new();
        for rule in &self.rules {
            // Cooldown
            if let Some(last) = self.last_emit.get(&rule.id) {
                if (now - *last).num_seconds() < rule.window_seconds {
                    continue;
                }
            }

            if rule.all_of.is_empty() {
                continue;
            }

            // Checks that each required kind is present in the window
            let mut matched: Vec<Event> = Vec::new();
            let mut ok = true;
            for kind in &rule.all_of {
                // takes the most recent event of this kind
                let found = self.buffer.iter().rev().find(|e| e.kind == *kind).cloned();
                match found {
                    Some(e) => matched.push(e),
                    None => {
                        ok = false;
                        break;
                    }
                }
            }
            if !ok || matched.len() < rule.min_events.max(rule.all_of.len()) {
                continue;
            }

            // Dedup by set of ids
            let mut ids: Vec<String> = matched.iter().map(|e| e.id.to_string()).collect();
            ids.sort();
            let key = format!("{}:{}", rule.id, ids.join(","));
            if self.emitted.contains_key(&key) {
                continue;
            }

            let mut alert = Alert::new(
                rule.id.clone(),
                rule.title.clone(),
                rule.severity(),
                Source::Process, // generic
                format!("Correlation '{}': {} linked events", rule.id, matched.len()),
            );
            alert.score = (rule.severity().score() * 1.2).min(1.0);
            alert.event_ids = matched.iter().map(|e| e.id).collect();
            for e in &matched {
                alert.details.insert(
                    e.id.to_string(),
                    serde_json::to_value(e).unwrap_or_default(),
                );
            }
            alert.source = matched.first().map(|e| e.source).unwrap_or(Source::Process);

            self.emitted.insert(key, now);
            self.last_emit.insert(rule.id.clone(), now);
            alerts.push(alert);
        }
        alerts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use detect_core::{Event, Severity, Source};

    #[test]
    fn correlates_two_events() {
        let rules = vec![CorrelationRule {
            id: "c1".into(),
            title: "test corr".into(),
            level: "critical".into(),
            window_seconds: 300,
            all_of: vec![
                "process_exec_from_suspicious_path".into(),
                "network_outbound_connection".into(),
            ],
            min_events: 2,
        }];
        let mut corr = Correlator::new(rules, Duration::from_secs(300));
        let e1 = Event::new(
            Source::Process,
            "process_exec_from_suspicious_path",
            Severity::High,
            serde_json::json!({}),
        );
        let e2 = Event::new(
            Source::Network,
            "network_outbound_connection",
            Severity::Low,
            serde_json::json!({}),
        );
        assert!(corr.ingest(&e1).is_empty());
        let alerts = corr.ingest(&e2);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].rule_id, "c1");
    }

    #[test]
    fn no_correlation_missing_event() {
        let rules = vec![CorrelationRule {
            id: "c2".into(),
            title: "test".into(),
            level: "high".into(),
            window_seconds: 300,
            all_of: vec!["a".into(), "b".into()],
            min_events: 2,
        }];
        let mut corr = Correlator::new(rules, Duration::from_secs(300));
        let e1 = Event::new(Source::Process, "a", Severity::Low, serde_json::json!({}));
        assert!(corr.ingest(&e1).is_empty());
    }

    #[test]
    fn emitted_entries_are_pruned_outside_window() {
        let mut corr = Correlator::new(vec![], Duration::from_secs(1));
        corr.emitted.insert(
            "old".into(),
            chrono::Utc::now() - chrono::Duration::seconds(10),
        );
        corr.ingest(&Event::new(
            Source::Process,
            "x",
            Severity::Low,
            serde_json::json!({}),
        ));
        assert!(
            corr.emitted.is_empty(),
            "stale dedup entries must be pruned"
        );
    }

    #[test]
    fn events_outside_window_do_not_correlate() {
        let rules = vec![CorrelationRule {
            id: "c3".into(),
            title: "stale".into(),
            level: "high".into(),
            window_seconds: 60,
            all_of: vec!["a".into(), "b".into()],
            min_events: 2,
        }];
        let mut corr = Correlator::new(rules, Duration::from_secs(60));

        let mut stale = Event::new(Source::Process, "a", Severity::Low, serde_json::json!({}));
        stale.timestamp = chrono::Utc::now() - chrono::Duration::seconds(3600);
        assert!(corr.ingest(&stale).is_empty());

        let fresh = Event::new(Source::Process, "b", Severity::Low, serde_json::json!({}));
        assert!(
            corr.ingest(&fresh).is_empty(),
            "a stale first event must not complete the chain"
        );
    }

    #[test]
    fn cooldown_suppresses_repeat_alert() {
        let rules = vec![CorrelationRule {
            id: "c4".into(),
            title: "cooldown".into(),
            level: "high".into(),
            window_seconds: 300,
            all_of: vec!["a".into(), "b".into()],
            min_events: 2,
        }];
        let mut corr = Correlator::new(rules, Duration::from_secs(300));
        let ev =
            |kind: &str| Event::new(Source::Process, kind, Severity::Low, serde_json::json!({}));

        assert!(corr.ingest(&ev("a")).is_empty());
        assert_eq!(corr.ingest(&ev("b")).len(), 1);

        // A fresh pair inside the cooldown window must not re-alert.
        assert!(corr.ingest(&ev("a")).is_empty());
        assert!(
            corr.ingest(&ev("b")).is_empty(),
            "cooldown should suppress the second alert"
        );
    }
}
