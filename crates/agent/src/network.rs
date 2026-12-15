//! Network collector: parses established TCP connections from /proc and
//! emits events for suspicious or blocklisted remote endpoints.

use crate::sources::ScanSource;
use crate::threat_intel::ThreatIntel;
use detect_core::{DetectionError, Event, Severity, Source};
use std::sync::Arc;
use std::time::Duration;

/// Periodic source over `/proc/net/tcp{,6}` with a TTL suppression cache.
pub(crate) struct NetworkSource {
    threat_intel: Arc<ThreatIntel>,
    suppressor: Suppressor,
}

impl NetworkSource {
    pub(crate) fn new(threat_intel: Arc<ThreatIntel>, suppressor_ttl: Duration) -> Self {
        Self {
            threat_intel,
            suppressor: Suppressor::new(suppressor_ttl),
        }
    }
}

impl ScanSource for NetworkSource {
    fn name(&self) -> &str {
        "network"
    }

    fn scan(&mut self) -> Result<Vec<Event>, DetectionError> {
        Ok(scan_network(&self.threat_intel, &mut self.suppressor))
    }
}

/// Time-based suppression cache: avoids re-emitting the same event key
/// (e.g. the same remote endpoint) on every scan.
struct Suppressor {
    ttl: Duration,
    seen: std::collections::HashMap<String, std::time::Instant>,
}

impl Suppressor {
    fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            seen: std::collections::HashMap::new(),
        }
    }

    /// Returns true if `key` was not seen within the TTL, and records it.
    fn allow(&mut self, key: &str) -> bool {
        let now = std::time::Instant::now();
        // Bound memory: drop expired entries once the cache grows.
        if self.seen.len() > 4096 {
            self.seen.retain(|_, t| now.duration_since(*t) < self.ttl);
        }
        if matches!(self.seen.get(key), Some(t) if now.duration_since(*t) < self.ttl) {
            return false;
        }
        self.seen.insert(key.to_string(), now);
        true
    }
}

const SUSPICIOUS_PORTS: &[u16] = &[4444, 1337, 31337, 8080, 9001, 1080, 4443];
const LOCAL_PREFIXES: &[&str] = &[
    "127.", "10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.", "172.20.", "172.21.",
    "172.22.", "172.23.", "172.24.", "172.25.", "172.26.", "172.27.", "172.28.", "172.29.",
    "172.30.", "172.31.", "::1", "fe80:",
];

fn parse_hex_ip(s: &str) -> Option<std::net::IpAddr> {
    if s.len() == 8 {
        let v = u32::from_str_radix(s, 16).ok()?;
        return Some(std::net::IpAddr::from([
            (v & 0xFF) as u8,
            ((v >> 8) & 0xFF) as u8,
            ((v >> 16) & 0xFF) as u8,
            ((v >> 24) & 0xFF) as u8,
        ]));
    }
    if s.len() == 32 {
        let mut bytes = [0u8; 16];
        for (i, chunk) in s.as_bytes().chunks(8).enumerate() {
            let word = u32::from_str_radix(std::str::from_utf8(chunk).ok()?, 16).ok()?;
            let off = i * 4;
            bytes[off] = (word & 0xFF) as u8;
            bytes[off + 1] = ((word >> 8) & 0xFF) as u8;
            bytes[off + 2] = ((word >> 16) & 0xFF) as u8;
            bytes[off + 3] = ((word >> 24) & 0xFF) as u8;
        }
        return Some(std::net::IpAddr::from(bytes));
    }
    None
}

fn is_local(ip: &std::net::IpAddr) -> bool {
    let s = ip.to_string();
    LOCAL_PREFIXES.iter().any(|p| s.starts_with(p))
}

fn scan_network(threat_intel: &ThreatIntel, suppressor: &mut Suppressor) -> Vec<Event> {
    let mut events = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();

    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let content = match std::fs::read_to_string(path) {
            Ok(c) => c,
            Err(_) => continue,
        };
        for line in content.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 4 {
                continue;
            }
            if cols[3] != "01" {
                continue;
            }
            let (rip_hex, rport_hex) = match cols[2].split_once(':') {
                Some(x) => x,
                None => continue,
            };
            let rip = match parse_hex_ip(rip_hex) {
                Some(ip) => ip,
                None => continue,
            };
            let rport = u16::from_str_radix(rport_hex, 16).unwrap_or(0);
            if is_local(&rip) {
                continue;
            }
            let key = format!("{}:{}", rip, rport);
            if !seen.insert(key.clone()) || !suppressor.allow(&key) {
                continue;
            }
            let suspicious = SUSPICIOUS_PORTS.contains(&rport);
            let ti_hit = threat_intel.contains(&rip.to_string());
            let severity = if ti_hit {
                Severity::Critical
            } else if suspicious {
                Severity::High
            } else {
                Severity::Low
            };
            events.push(Event::new(
                Source::Network,
                "network_outbound_connection",
                severity,
                serde_json::json!({
                    "remote_ip": rip.to_string(),
                    "remote_port": rport,
                    "suspicious_port": suspicious,
                    "threat_intel_hit": ti_hit,
                }),
            ));
            if suspicious {
                events.push(Event::new(
                    Source::Network,
                    "network_suspicious_port",
                    Severity::High,
                    serde_json::json!({
                        "remote_ip": rip.to_string(),
                        "remote_port": rport,
                    }),
                ));
            }
            if ti_hit {
                events.push(Event::new(
                    Source::Network,
                    "network_threat_intel_hit",
                    Severity::Critical,
                    serde_json::json!({
                        "remote_ip": rip.to_string(),
                        "remote_port": rport,
                    }),
                ));
            }
        }
    }
    events
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suppressor_dedups_within_ttl() {
        let mut s = Suppressor::new(Duration::from_secs(300));
        assert!(s.allow("1.2.3.4:4444"));
        assert!(
            !s.allow("1.2.3.4:4444"),
            "same key is suppressed within the TTL"
        );
        assert!(s.allow("1.2.3.4:4445"), "different key is not suppressed");
    }

    #[test]
    fn parse_hex_ip_edge_cases() {
        use std::net::IpAddr;
        // /proc/net/tcp stores IPv4 little-endian.
        assert_eq!(
            parse_hex_ip("0100007F"),
            Some(IpAddr::from([127, 0, 0, 1])),
            "loopback in /proc form"
        );
        assert_eq!(parse_hex_ip("0100007f"), parse_hex_ip("0100007F"));
        assert_eq!(parse_hex_ip(""), None);
        assert_eq!(parse_hex_ip("0100007"), None, "odd length rejected");
        assert_eq!(parse_hex_ip("ZZZZZZZZ"), None, "non-hex rejected");
        assert_eq!(parse_hex_ip("0000000000000000000000000000000G"), None);
        // IPv6 form: 32 hex chars.
        let v6 = parse_hex_ip("00000000000000000000000001000000");
        assert_eq!(
            v6,
            Some(IpAddr::from([
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
            ]))
        );
    }

    #[test]
    #[ignore = "benchmark: run with cargo test -- --ignored bench_parse_hex_ip"]
    fn bench_parse_hex_ip() {
        let samples = ["0100007F", "1E1B0A0A", "00000000000000000000000001000000"];
        let start = std::time::Instant::now();
        let mut hits = 0usize;
        for _ in 0..100_000 {
            for sample in samples {
                if parse_hex_ip(sample).is_some() {
                    hits += 1;
                }
            }
        }
        eprintln!(
            "parse_hex_ip: 300k parses in {:?} ({hits} hits)",
            start.elapsed()
        );
    }
}
