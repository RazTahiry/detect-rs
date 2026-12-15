//! Event pipeline: fans an event out to every detection sink.
//!
//! Callers (the scan loop, the web proxy) only need [`Pipeline::ingest`]; the
//! ordering of storage, rule evaluation, correlation, ML and broadcast lives here.

use detect_core::Event;
use detect_detector::{correlation::Correlator, evaluate, ml::AnomalyDetector, CompiledRule};
use detect_storage::Store;
use std::sync::Arc;
use tokio::sync::{broadcast, Mutex};
use tracing::warn;

pub struct Pipeline {
    store: Arc<Mutex<Store>>,
    rules: Arc<Vec<CompiledRule>>,
    correlator: Arc<Mutex<Correlator>>,
    ml: Arc<Mutex<AnomalyDetector>>,
    broadcast: broadcast::Sender<String>,
}

impl Pipeline {
    pub fn new(
        store: Arc<Mutex<Store>>,
        rules: Arc<Vec<CompiledRule>>,
        correlator: Arc<Mutex<Correlator>>,
        ml: Arc<Mutex<AnomalyDetector>>,
        broadcast: broadcast::Sender<String>,
    ) -> Self {
        Self {
            store,
            rules,
            correlator,
            ml,
            broadcast,
        }
    }

    /// Stores an event, runs every detector on it and broadcasts resulting alerts.
    pub async fn ingest(&self, events: &[Event]) {
        for ev in events {
            {
                let s = self.store.lock().await;
                if let Err(e) = s.insert_event(ev) {
                    warn!("insert event: {}", e);
                }
            }

            for mut alert in evaluate(&self.rules, ev) {
                alert.cap_details();
                self.emit(alert, "[ALERT]").await;
            }

            {
                let mut correlator = self.correlator.lock().await;
                for mut alert in correlator.ingest(ev) {
                    alert.cap_details();
                    self.emit(alert, "[CORRELATION]").await;
                }
            }

            {
                let mut ml = self.ml.lock().await;
                if let Some(mut alert) = ml.check_event(ev) {
                    alert.cap_details();
                    self.emit(alert, "[ML]").await;
                }
            }
        }
    }

    /// Prints, stores and broadcasts a single alert.
    async fn emit(&self, alert: detect_core::Alert, label: &str) {
        println!(
            "{}[{:?}] {} — {} (score {:.2})",
            label, alert.severity, alert.rule_id, alert.summary, alert.score
        );
        {
            let s = self.store.lock().await;
            if let Err(e) = s.insert_alert(&alert) {
                warn!("insert alert: {}", e);
            }
        }
        if let Ok(json) = serde_json::to_string(&alert) {
            let _ = self.broadcast.send(json);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use detect_core::{Severity, Source};
    use detect_detector::{compile_rules, Rule};
    use std::time::Duration;

    #[tokio::test]
    async fn ingest_runs_every_sink() {
        let rules: Vec<Rule> = serde_yaml::from_str(
            r#"
- id: test-rule
  title: test
  level: high
  detection:
    selection:
      kind: test_event
"#,
        )
        .unwrap();

        let store = Arc::new(Mutex::new(Store::open_in_memory().unwrap()));
        let (broadcast, mut receiver) = broadcast::channel(8);
        let pipeline = Pipeline::new(
            store.clone(),
            Arc::new(compile_rules(&rules)),
            Arc::new(Mutex::new(Correlator::new(vec![], Duration::from_secs(60)))),
            Arc::new(Mutex::new(AnomalyDetector::with_default())),
            broadcast,
        );

        let event = Event::new(
            Source::Process,
            "test_event",
            Severity::Low,
            serde_json::json!({"pid": 1}),
        );
        pipeline.ingest(&[event]).await;

        assert_eq!(store.lock().await.count_events().unwrap(), 1);
        assert_eq!(store.lock().await.count_alerts().unwrap(), 1);
        assert!(receiver.try_recv().is_ok(), "alert must be broadcast");
    }

    /// Fake source used to drive the pipeline without touching the host.
    struct FakeSource(Vec<Event>);

    impl crate::sources::ScanSource for FakeSource {
        fn name(&self) -> &str {
            "fake"
        }

        fn scan(&mut self) -> Result<Vec<Event>, detect_core::DetectionError> {
            Ok(std::mem::take(&mut self.0))
        }
    }

    #[tokio::test]
    async fn fake_source_feeds_pipeline_end_to_end() {
        use crate::sources::ScanSource;

        let rules: Vec<Rule> = serde_yaml::from_str(
            r#"
- id: proc-rule
  title: proc
  level: medium
  detection:
    selection:
      kind: process_test
"#,
        )
        .unwrap();

        let store = Arc::new(Mutex::new(Store::open_in_memory().unwrap()));
        let (broadcast, mut receiver) = broadcast::channel(8);
        let pipeline = Pipeline::new(
            store.clone(),
            Arc::new(compile_rules(&rules)),
            Arc::new(Mutex::new(Correlator::new(vec![], Duration::from_secs(60)))),
            Arc::new(Mutex::new(AnomalyDetector::with_default())),
            broadcast,
        );

        // Drive it exactly like the scan loop in main.rs does.
        let mut sources: Vec<Box<dyn ScanSource>> = vec![Box::new(FakeSource(vec![Event::new(
            Source::Process,
            "process_test",
            Severity::Low,
            serde_json::json!({"pid": 7}),
        )]))];
        for source in &mut sources {
            let events = source.scan().unwrap();
            pipeline.ingest(&events).await;
        }

        assert_eq!(store.lock().await.count_events().unwrap(), 1);
        assert_eq!(store.lock().await.count_alerts().unwrap(), 1);
        assert!(receiver.try_recv().is_ok(), "alert must be broadcast");
    }
}
