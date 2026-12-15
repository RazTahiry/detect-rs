//! SQLite storage for events and alerts.

use detect_core::{Alert, DetectionError, Event};
use rusqlite::{params, Connection};
use std::path::Path;

pub struct Store {
    conn: Connection,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self, DetectionError> {
        let conn = Connection::open(path).map_err(|e| DetectionError::Storage(e.to_string()))?;
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self, DetectionError> {
        let conn =
            Connection::open_in_memory().map_err(|e| DetectionError::Storage(e.to_string()))?;
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<(), DetectionError> {
        self.conn
            .execute_batch(
                r#"
                CREATE TABLE IF NOT EXISTS events (
                    id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    source TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    host TEXT NOT NULL,
                    payload TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS alerts (
                    id TEXT PRIMARY KEY,
                    rule_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    score REAL NOT NULL,
                    source TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    host TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    event_ids TEXT NOT NULL,
                    details TEXT NOT NULL
                );
                "#,
            )
            .map_err(|e| DetectionError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn insert_event(&self, e: &Event) -> Result<(), DetectionError> {
        let payload = serde_json::to_string(&e.payload).map_err(DetectionError::Serde)?;
        self.conn
            .execute(
                "INSERT OR REPLACE INTO events (id, timestamp, source, kind, severity, host, payload) VALUES (?1,?2,?3,?4,?5,?6,?7)",
                params![
                    e.id.to_string(),
                    e.timestamp.to_rfc3339(),
                    e.source.to_string(),
                    e.kind,
                    e.severity.to_string(),
                    e.host,
                    payload,
                ],
            )
            .map_err(|e| DetectionError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn insert_alert(&self, a: &Alert) -> Result<(), DetectionError> {
        let event_ids = serde_json::to_string(&a.event_ids).map_err(DetectionError::Serde)?;
        let details = serde_json::to_string(&a.details).map_err(DetectionError::Serde)?;
        self.conn
            .execute(
                "INSERT OR REPLACE INTO alerts (id, rule_id, title, severity, score, source, summary, host, created_at, event_ids, details) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
                params![
                    a.id.to_string(),
                    a.rule_id,
                    a.title,
                    a.severity.to_string(),
                    a.score,
                    a.source.to_string(),
                    a.summary,
                    a.host,
                    a.created_at.to_rfc3339(),
                    event_ids,
                    details,
                ],
            )
            .map_err(|e| DetectionError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn count_alerts(&self) -> Result<i64, DetectionError> {
        self.conn
            .query_row("SELECT COUNT(*) FROM alerts", [], |r| r.get(0))
            .map_err(|e| DetectionError::Storage(e.to_string()))
    }

    pub fn count_events(&self) -> Result<i64, DetectionError> {
        self.conn
            .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))
            .map_err(|e| DetectionError::Storage(e.to_string()))
    }

    pub fn list_alerts(&self, limit: i64) -> Result<Vec<Alert>, DetectionError> {
        use detect_core::Alert;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, rule_id, title, severity, score, source, summary, host, created_at, event_ids, details \
                 FROM alerts ORDER BY created_at DESC LIMIT ?1",
            )
            .map_err(|e| DetectionError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![limit], |row| {
                let id: String = row.get(0)?;
                let rule_id: String = row.get(1)?;
                let title: String = row.get(2)?;
                let sev_str: String = row.get(3)?;
                let score: f64 = row.get(4)?;
                let src_str: String = row.get(5)?;
                let summary: String = row.get(6)?;
                let host: String = row.get(7)?;
                let created: String = row.get(8)?;
                let event_ids_json: String = row.get(9)?;
                let details_json: String = row.get(10)?;
                Ok((
                    id,
                    rule_id,
                    title,
                    sev_str,
                    score,
                    src_str,
                    summary,
                    host,
                    created,
                    event_ids_json,
                    details_json,
                ))
            })
            .map_err(|e| DetectionError::Storage(e.to_string()))?;

        let mut out = Vec::new();
        for r in rows {
            let (
                id,
                rule_id,
                title,
                sev_str,
                score,
                src_str,
                summary,
                host,
                created,
                eids_json,
                details_json,
            ) = r.map_err(|e| DetectionError::Storage(e.to_string()))?;
            let severity = sev_str.parse().unwrap_or_default();
            let source = src_str.parse().unwrap_or_default();
            let created_at = chrono::DateTime::parse_from_rfc3339(&created)
                .map(|d| d.with_timezone(&chrono::Utc))
                .unwrap_or_else(|_| chrono::Utc::now());
            let event_ids: Vec<uuid::Uuid> = serde_json::from_str(&eids_json).unwrap_or_default();
            let details: std::collections::BTreeMap<String, serde_json::Value> =
                serde_json::from_str(&details_json).unwrap_or_default();
            out.push(Alert {
                id: uuid::Uuid::parse_str(&id).unwrap_or_else(|_| uuid::Uuid::new_v4()),
                rule_id,
                title,
                severity,
                score: score as f32,
                source,
                summary,
                host,
                created_at,
                event_ids,
                details,
            });
        }
        Ok(out)
    }

    pub fn list_events(&self, limit: i64) -> Result<Vec<Event>, DetectionError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, timestamp, source, kind, severity, host, payload FROM events ORDER BY timestamp DESC LIMIT ?1",
            )
            .map_err(|e| DetectionError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![limit], |row| {
                let id: String = row.get(0)?;
                let ts: String = row.get(1)?;
                let src: String = row.get(2)?;
                let kind: String = row.get(3)?;
                let sev: String = row.get(4)?;
                let host: String = row.get(5)?;
                let payload: String = row.get(6)?;
                Ok((id, ts, src, kind, sev, host, payload))
            })
            .map_err(|e| DetectionError::Storage(e.to_string()))?;

        let mut out = Vec::new();
        for r in rows {
            let (id, ts, src, kind, sev, host, payload) =
                r.map_err(|e| DetectionError::Storage(e.to_string()))?;
            let source = src.parse().unwrap_or_default();
            let severity = sev.parse().unwrap_or_default();
            let timestamp = chrono::DateTime::parse_from_rfc3339(&ts)
                .map(|d| d.with_timezone(&chrono::Utc))
                .unwrap_or_else(|_| chrono::Utc::now());
            let payload_val: serde_json::Value =
                serde_json::from_str(&payload).unwrap_or(serde_json::Value::Null);
            out.push(Event {
                id: uuid::Uuid::parse_str(&id).unwrap_or_else(|_| uuid::Uuid::new_v4()),
                timestamp,
                source,
                kind,
                severity,
                host,
                payload: payload_val,
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use detect_core::{Event, Severity, Source};

    #[test]
    fn store_roundtrip() {
        let store = Store::open_in_memory().unwrap();
        let ev = Event::new(
            Source::WebRequest,
            "test_kind",
            Severity::High,
            serde_json::json!({}),
        );
        store.insert_event(&ev).unwrap();
        assert_eq!(store.count_events().unwrap(), 1);

        let events = store.list_events(10).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].source, Source::WebRequest);
        assert_eq!(events[0].severity, Severity::High);
    }

    #[test]
    fn unknown_stored_enums_fall_back_to_default() {
        let store = Store::open_in_memory().unwrap();
        let ev = Event::new(
            Source::Process,
            "test_kind",
            Severity::Low,
            serde_json::json!({}),
        );
        store.insert_event(&ev).unwrap();
        // Simulate a row written by a newer/older build with different names.
        store
            .conn
            .execute("UPDATE events SET source = 'Bogus', severity = 'Bogus'", [])
            .unwrap();

        let events = store.list_events(10).unwrap();
        assert_eq!(events[0].source, Source::Process);
        assert_eq!(events[0].severity, Severity::Medium);
    }
}
