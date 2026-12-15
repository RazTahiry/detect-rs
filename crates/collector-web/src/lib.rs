//! Web collector: turns an HTTP request into an event inspectable
//! by the rule engine (SQLi, XSS, path traversal, SSRF, ...).

use detect_core::{Event, Severity, Source};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

/// Maximum body size kept in the event.
const MAX_BODY_BYTES: usize = 4096;

/// Simple percent-decoding (%XX, + as space in queries).
/// Decodes into bytes first, then interprets them as UTF-8, so multi-byte
/// sequences (e.g. `%C3%A9` -> `é`) are handled correctly.
pub fn url_decode(input: &str, plus_as_space: bool) -> String {
    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push(hi << 4 | lo);
                i += 3;
                continue;
            }
        }
        if plus_as_space && b == b'+' {
            out.push(b' ');
        } else {
            out.push(b);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Builds an `http_request` event from the components of a request.
pub fn inspect_request(
    method: &str,
    path: &str,
    query: Option<&str>,
    headers: &BTreeMap<String, String>,
    body: &[u8],
    client_ip: Option<&str>,
    status: Option<u16>,
) -> Event {
    let query_raw = query.unwrap_or("").to_string();
    let query_str = url_decode(&query_raw, true);
    let path_decoded = url_decode(path, false);
    let body_str = String::from_utf8_lossy(&body[..body.len().min(MAX_BODY_BYTES)]).to_string();
    let body_decoded = url_decode(&body_str, false);

    // Selected headers (user-agent, referer, content-type, x-forwarded-for).
    // Credentials are never persisted: only the presence of the header is kept.
    let mut hdr = Map::new();
    for (k, v) in headers {
        let lk = k.to_lowercase();
        if lk == "authorization" {
            hdr.insert(k.clone(), Value::String("[redacted]".into()));
        } else if lk == "user-agent"
            || lk == "referer"
            || lk == "content-type"
            || lk == "x-forwarded-for"
        {
            hdr.insert(k.clone(), Value::String(v.clone()));
        }
    }

    let user_agent = headers
        .get("user-agent")
        .or_else(|| headers.get("User-Agent"))
        .cloned()
        .unwrap_or_default();

    let payload = json!({
        "method": method.to_uppercase(),
        "path": path_decoded,
        "path_raw": path,
        "query": query_str,
        "query_raw": query_raw,
        "full_url": if query_str.is_empty() { path_decoded.clone() } else { format!("{}?{}", path_decoded, query_str) },
        "headers": hdr,
        "user_agent": user_agent,
        "body": body_str,
        "body_decoded": body_decoded,
        "body_size": body.len(),
        "client_ip": client_ip.unwrap_or("unknown"),
        "status": status,
    });

    // Initial severity is low: rules can raise it through their alerts.
    Event::new(Source::WebRequest, "http_request", Severity::Low, payload)
}

/// Extracts the path and query from a raw URI.
pub fn split_uri(uri: &str) -> (String, Option<String>) {
    match uri.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (uri.to_string(), None),
    }
}

/// Normalizes axum/http headers into a BTreeMap (last value wins).
pub fn headers_to_map(headers: &http::HeaderMap) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    for (k, v) in headers.iter() {
        if let Ok(val) = v.to_str() {
            m.insert(k.to_string(), val.to_string());
        }
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_uri_works() {
        let (p, q) = split_uri("/api/users?id=1&x=2");
        assert_eq!(p, "/api/users");
        assert_eq!(q.as_deref(), Some("id=1&x=2"));
    }

    #[test]
    fn inspect_contains_fields() {
        let mut h = BTreeMap::new();
        h.insert("User-Agent".into(), "curl/8.0".into());
        let ev = inspect_request(
            "GET",
            "/search",
            Some("q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"),
            &h,
            b"",
            Some("10.0.0.5"),
            None,
        );
        assert_eq!(ev.kind, "http_request");
        assert_eq!(ev.payload["method"], "GET");
        assert_eq!(ev.payload["client_ip"], "10.0.0.5");
        assert!(ev.payload["query"].as_str().unwrap().contains("<script"));
    }

    #[test]
    fn url_decode_works() {
        assert_eq!(url_decode("a%20b+c", true), "a b c");
        assert_eq!(url_decode("a%2fb", false), "a/b");
    }

    #[test]
    fn url_decode_multibyte_utf8() {
        // %C3%A9 is the UTF-8 encoding of 'é'; it must not become mojibake.
        assert_eq!(url_decode("caf%C3%A9", false), "café");
        assert_eq!(url_decode("%3Cscript%3E", false), "<script>");
        // Invalid UTF-8 is replaced instead of panicking.
        assert_eq!(url_decode("%FF", false), "\u{FFFD}");
    }

    #[test]
    fn authorization_header_is_redacted() {
        let mut h = BTreeMap::new();
        h.insert("authorization".into(), "Bearer super-secret".into());
        let ev = inspect_request("GET", "/", None, &h, b"", None, None);
        assert_eq!(ev.payload["headers"]["authorization"], "[redacted]");
        assert!(!ev.payload.to_string().contains("super-secret"));
    }

    /// Deterministic fuzz-style sweep: arbitrary %-laden inputs must never
    /// panic and always yield valid UTF-8 (a `String` by construction).
    #[test]
    fn url_decode_never_panics_on_random_inputs() {
        let alphabet: &[u8] = b"ab%2fFG+%\x00\xff\xc3\xa9zz%&=";
        let mut state: u64 = 0x9e3779b97f4a7c15;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..2000 {
            let len = (next() % 64) as usize;
            let bytes: Vec<u8> = (0..len)
                .map(|_| alphabet[(next() as usize) % alphabet.len()])
                .collect();
            let input = String::from_utf8_lossy(&bytes).into_owned();
            let decoded = url_decode(&input, next() % 2 == 0);
            // Round-trip through bytes: output must always be valid UTF-8.
            assert!(std::str::from_utf8(decoded.as_bytes()).is_ok());
        }
    }

    #[test]
    #[ignore = "benchmark: run with cargo test -- --ignored bench_url_decode"]
    fn bench_url_decode() {
        let input = "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E&x=%27%20OR%201%3D1--";
        let start = std::time::Instant::now();
        let mut total = 0usize;
        for _ in 0..100_000 {
            total += url_decode(input, true).len();
        }
        eprintln!(
            "url_decode: 100k iterations in {:?} ({} bytes)",
            start.elapsed(),
            total
        );
    }
}
