//! Threat-intel enrichment: local blocklists (+ optional fetch).

use std::collections::HashSet;
use std::path::Path;

pub struct ThreatIntel {
    blocklist: HashSet<String>,
}

impl ThreatIntel {
    pub fn new() -> Self {
        Self {
            blocklist: HashSet::new(),
        }
    }

    /// Loads blocklists from a directory (*.txt / *.list files).
    pub fn load_from_dir(&mut self, dir: &Path) {
        if !dir.exists() {
            return;
        }
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
                if ext != "txt" && ext != "list" {
                    continue;
                }
                if let Ok(content) = std::fs::read_to_string(&path) {
                    for line in content.lines() {
                        let v = line.trim();
                        if v.is_empty() || v.starts_with('#') {
                            continue;
                        }
                        self.blocklist.insert(v.to_lowercase());
                    }
                }
            }
        }
    }

    /// Adds entries from text content (one per line).
    pub fn load_from_text(&mut self, text: &str) {
        for line in text.lines() {
            let v = line.trim();
            if v.is_empty() || v.starts_with('#') {
                continue;
            }
            self.blocklist.insert(v.to_lowercase());
        }
    }

    pub fn contains(&self, value: &str) -> bool {
        self.blocklist.contains(&value.to_lowercase())
    }

    pub fn len(&self) -> usize {
        self.blocklist.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_and_check() {
        let mut ti = ThreatIntel::new();
        ti.load_from_text("1.2.3.4\nbad.example.com\n");
        assert!(ti.contains("1.2.3.4"));
        assert!(ti.contains("BAD.EXAMPLE.COM"));
        assert!(!ti.contains("8.8.8.8"));
        assert_eq!(ti.len(), 2);
    }
}
