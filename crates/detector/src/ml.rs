//! Lightweight anomaly detection (rolling z-score, simplified Isolation Forest style).
//! Optionally extensible to ONNX Runtime via the `onnx` feature.

use detect_core::{Alert, Event, Severity};
use serde::Deserialize;
use std::collections::HashMap;

#[derive(Debug, Clone, Deserialize)]
pub struct MlConfig {
    #[serde(default = "default_threshold")]
    pub z_threshold: f64,
    #[serde(default = "default_min_samples")]
    pub min_samples: usize,
}

fn default_threshold() -> f64 {
    3.0
}
fn default_min_samples() -> usize {
    20
}

impl Default for MlConfig {
    fn default() -> Self {
        Self {
            z_threshold: default_threshold(),
            min_samples: default_min_samples(),
        }
    }
}

#[derive(Debug, Clone, Default)]
struct Welford {
    count: u64,
    mean: f64,
    m2: f64,
}

impl Welford {
    fn update(&mut self, x: f64) {
        self.count += 1;
        let delta = x - self.mean;
        self.mean += delta / self.count as f64;
        let delta2 = x - self.mean;
        self.m2 += delta * delta2;
    }
    fn std_dev(&self) -> f64 {
        if self.count < 2 {
            return 0.0;
        }
        (self.m2 / (self.count as f64 - 1.0)).sqrt()
    }
    fn ready(&self, min: usize) -> bool {
        self.count as usize >= min
    }
}

pub struct AnomalyDetector {
    config: MlConfig,
    stats: HashMap<String, Welford>,
    /// Score history for normalization.
    total_observed: u64,
}

impl AnomalyDetector {
    pub fn new(config: MlConfig) -> Self {
        Self {
            config,
            stats: HashMap::new(),
            total_observed: 0,
        }
    }

    pub fn with_default() -> Self {
        Self::new(MlConfig::default())
    }

    /// Extracts the numeric features of an event (flattens the payload).
    pub fn extract_features(event: &Event) -> Vec<(String, f64)> {
        let mut out = Vec::new();
        flatten_numeric("", &event.payload, &mut out);
        // Adds severity as a feature
        out.push(("severity_score".into(), event.severity.score() as f64));
        out
    }

    /// Scores the event (0..1). Returns (score, is_anomaly).
    /// Updates the stats AFTER scoring (so the anomaly does not pollute them).
    pub fn score(&mut self, event: &Event) -> (f64, bool) {
        let features = Self::extract_features(event);
        let mut max_z: f64 = 0.0;
        let mut considered = 0;
        for (name, val) in &features {
            if let Some(w) = self.stats.get(name) {
                if w.ready(self.config.min_samples) {
                    let sd = w.std_dev();
                    if sd > 1e-9 {
                        let z = (val - w.mean).abs() / sd;
                        if z > max_z {
                            max_z = z;
                        }
                        considered += 1;
                    }
                }
            }
        }
        let is_anomaly = considered > 0 && max_z > self.config.z_threshold;
        let score = if considered == 0 {
            0.0
        } else {
            (max_z / self.config.z_threshold).clamp(0.0, 1.0)
        };

        // Update the stats
        for (name, val) in &features {
            self.stats.entry(name.clone()).or_default().update(*val);
        }
        self.total_observed += 1;

        (score, is_anomaly)
    }

    /// Creates an ML alert if an anomaly is detected.
    pub fn check_event(&mut self, event: &Event) -> Option<Alert> {
        let (score, is_anomaly) = self.score(event);
        if !is_anomaly {
            return None;
        }
        let mut alert = Alert::new(
            "ml-anomaly",
            "Anomaly detected by ML (z-score)",
            if score > 0.8 {
                Severity::High
            } else {
                Severity::Medium
            },
            event.source,
            format!(
                "Anomaly score {:.2} (threshold {:.1}σ)",
                score, self.config.z_threshold
            ),
        );
        alert.score = score as f32;
        alert.event_ids.push(event.id);
        alert.details.insert(
            "event".into(),
            serde_json::to_value(event).unwrap_or_default(),
        );
        alert
            .details
            .insert("anomaly_score".into(), serde_json::json!(score));
        Some(alert)
    }

    pub fn total_observed(&self) -> u64 {
        self.total_observed
    }
}

fn flatten_numeric(prefix: &str, value: &serde_json::Value, out: &mut Vec<(String, f64)>) {
    match value {
        serde_json::Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                let key = if prefix.is_empty() {
                    "value".to_string()
                } else {
                    prefix.to_string()
                };
                out.push((key, f));
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let new_key = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{}.{}", prefix, k)
                };
                flatten_numeric(&new_key, v, out);
            }
        }
        serde_json::Value::Array(arr) => {
            for (i, v) in arr.iter().enumerate() {
                let new_key = format!("{}[{}]", prefix, i);
                flatten_numeric(&new_key, v, out);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use detect_core::{Event, Source};

    #[test]
    fn detects_outlier() {
        let mut det = AnomalyDetector::new(MlConfig {
            z_threshold: 2.0,
            min_samples: 5,
        });
        // Normal data
        for i in 0..30 {
            let ev = Event::new(
                Source::Process,
                "process_high_cpu",
                Severity::Low,
                serde_json::json!({"cpu_usage": 10.0 + (i as f64 % 3.0)}),
            );
            let _ = det.check_event(&ev);
        }
        // Outlier
        let outlier = Event::new(
            Source::Process,
            "process_high_cpu",
            Severity::Low,
            serde_json::json!({"cpu_usage": 1000.0}),
        );
        let alert = det.check_event(&outlier);
        assert!(alert.is_some(), "the outlier must be detected");
    }

    #[test]
    fn no_anomaly_normal() {
        let mut det = AnomalyDetector::new(MlConfig {
            z_threshold: 3.0,
            min_samples: 5,
        });
        for i in 0..20 {
            let ev = Event::new(
                Source::Process,
                "x",
                Severity::Low,
                serde_json::json!({"v": 5.0 + (i as f64 % 2.0)}),
            );
            let _ = det.check_event(&ev);
        }
        let normal = Event::new(
            Source::Process,
            "x",
            Severity::Low,
            serde_json::json!({"v": 5.5}),
        );
        assert!(det.check_event(&normal).is_none());
    }
}
