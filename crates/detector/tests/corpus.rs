//! Guards the shipped rule corpus in `rules/`: it must load, compile, have
//! unique ids, and every rule must match the canonical event implied by its
//! own selection.

use detect_core::{Event, Severity, Source};
use detect_detector::{compile_rules, load_rules_from_dir};
use std::collections::HashSet;
use std::path::PathBuf;

fn rules_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules")
}

fn first_candidate(value: &serde_yaml::Value) -> Option<String> {
    match value {
        serde_yaml::Value::Sequence(seq) => seq.first().and_then(first_candidate),
        serde_yaml::Value::String(s) => Some(s.clone()),
        serde_yaml::Value::Number(n) => Some(n.to_string()),
        serde_yaml::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn set_nested(map: &mut serde_json::Map<String, serde_json::Value>, parts: &[&str], value: String) {
    if parts.len() == 1 {
        map.insert(parts[0].to_string(), serde_json::Value::String(value));
        return;
    }
    let entry = map
        .entry(parts[0].to_string())
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
    if let serde_json::Value::Object(inner) = entry {
        set_nested(inner, &parts[1..], value);
    }
}

/// Builds the event a rule is written for: kind from its `kind` selection and
/// every `payload.*` field set to the first candidate value.
fn canonical_event(rule: &detect_detector::Rule) -> Option<Event> {
    let mut kind = "unknown".to_string();
    let mut severity = Severity::Medium;
    let mut host = "test-host".to_string();
    let mut payload = serde_json::Map::new();

    for (key, value) in &rule.detection.selection {
        let (field, modifier) = match key.split_once('|') {
            Some((f, m)) => (f, m),
            None => (key.as_str(), "equals"),
        };
        if modifier == "regex" {
            return None; // patterns cannot be inverted into a canonical value
        }
        let candidate = first_candidate(value)?;
        match field {
            "kind" => kind = candidate,
            "severity" => severity = candidate.parse().ok()?,
            "host" => host = candidate,
            "source" => {}
            _ => {
                let rest = field.strip_prefix("payload.")?;
                let parts: Vec<&str> = rest.split('.').collect();
                set_nested(&mut payload, &parts, candidate);
            }
        }
    }

    let source = rule.source().unwrap_or(Source::Process);
    let mut event = Event::new(source, kind, severity, serde_json::Value::Object(payload));
    event.host = host;
    Some(event)
}

#[test]
fn corpus_loads_with_unique_ids() {
    let rules = load_rules_from_dir(&rules_dir()).unwrap();
    assert_eq!(rules.len(), 16, "5 process + 3 network + 8 web rules");

    let mut seen = HashSet::new();
    for rule in &rules {
        assert!(
            seen.insert(rule.id.clone()),
            "duplicate rule id {}",
            rule.id
        );
        assert!(!rule.title.is_empty(), "rule {} needs a title", rule.id);
    }
}

#[test]
fn every_rule_matches_its_canonical_event() {
    let rules = load_rules_from_dir(&rules_dir()).unwrap();
    let compiled = compile_rules(&rules);
    for (rule, compiled_rule) in rules.iter().zip(&compiled) {
        let Some(event) = canonical_event(rule) else {
            continue;
        };
        assert!(
            compiled_rule.matches(&event),
            "rule {} should match its canonical event",
            rule.id
        );
    }
}

#[test]
fn correlation_corpus_loads() {
    let rules = detect_detector::correlation::Correlator::load_rules_from_file(
        &rules_dir().join("correlation.yml"),
    )
    .unwrap();
    assert_eq!(rules.len(), 5);
    for rule in &rules {
        assert!(
            !rule.all_of.is_empty(),
            "correlation {} needs all_of",
            rule.id
        );
    }
}
