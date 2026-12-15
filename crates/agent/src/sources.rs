//! Periodic scan sources: anything the scan loop polls for events.
//!
//! The request-driven web inspector is deliberately not a `ScanSource`: it is
//! fed by individual HTTP requests through the proxy, not by polling.

use collector_process::ProcessCollector;
use detect_core::{DetectionError, Event};

/// A source of events that the scan loop polls on an interval.
pub(crate) trait ScanSource {
    /// Short label used in log messages.
    fn name(&self) -> &str;

    /// Collects the events currently visible to this source.
    fn scan(&mut self) -> Result<Vec<Event>, DetectionError>;
}

/// Adapts [`ProcessCollector`] (snapshot + analyze) to [`ScanSource`].
pub(crate) struct ProcessSource {
    collector: ProcessCollector,
}

impl ProcessSource {
    pub(crate) fn new(cpu_threshold: f32) -> Self {
        Self {
            collector: ProcessCollector::new(cpu_threshold),
        }
    }
}

impl ScanSource for ProcessSource {
    fn name(&self) -> &str {
        "process"
    }

    fn scan(&mut self) -> Result<Vec<Event>, DetectionError> {
        let infos = self.collector.snapshot();
        self.collector.analyze(&infos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use detect_core::{Severity, Source};

    /// Minimal fake proving the loop only depends on the trait.
    struct FixedSource(Vec<Event>);

    impl ScanSource for FixedSource {
        fn name(&self) -> &str {
            "fixed"
        }

        fn scan(&mut self) -> Result<Vec<Event>, DetectionError> {
            Ok(std::mem::take(&mut self.0))
        }
    }

    #[test]
    fn sources_are_polymorphic() {
        let event = Event::new(Source::Process, "x", Severity::Low, serde_json::json!({}));
        let mut sources: Vec<Box<dyn ScanSource>> = vec![Box::new(FixedSource(vec![event]))];
        let events = sources[0].scan().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(sources[0].name(), "fixed");
        assert!(sources[0].scan().unwrap().is_empty());
    }
}
