//! End-to-end HTTP tests: the agent runs as a real subprocess with a stub
//! backend and a seeded database.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn wait_for_port(port: u16) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("port {port} never opened");
}

fn raw_request(port: u16, request: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut response = String::new();
    let _ = stream.read_to_string(&mut response);
    response
}

fn status_of(response: &str) -> u16 {
    response
        .split_whitespace()
        .nth(1)
        .unwrap_or("0")
        .parse()
        .unwrap_or(0)
}

fn temp_db(name: &str) -> PathBuf {
    let mut path = std::env::temp_dir();
    path.push(format!("detect-agent-http-{}-{}", std::process::id(), name));
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{}", path.display(), suffix));
    }
    path
}

fn rules_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules")
}

fn spawn(args: &[String]) -> ChildGuard {
    let child = Command::new(env!("CARGO_BIN_EXE_detect-agent"))
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("failed to spawn detect-agent");
    ChildGuard(child)
}

/// Stub HTTP backend: captures one request, then replies with a fixed body.
fn spawn_backend() -> (u16, Arc<Mutex<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured = Arc::new(Mutex::new(String::new()));
    let slot = captured.clone();
    std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&chunk[..n]);
                        let text = String::from_utf8_lossy(&buf);
                        if let Some(pos) = text.find("\r\n\r\n") {
                            let declared = text[pos + 4..]
                                .lines()
                                .find_map(|l| l.split(':').nth(1))
                                .and_then(|v| v.trim().parse::<usize>().ok())
                                .unwrap_or(0);
                            if text.len() >= pos + 4 + declared {
                                break;
                            }
                        }
                    }
                }
            }
            *slot.lock().unwrap() = String::from_utf8_lossy(&buf).into_owned();
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\nConnection: close\r\n\r\nbackend-ok",
            );
        }
    });
    (port, captured)
}

#[test]
fn proxy_forwards_without_hop_by_hop_headers_and_detects_sqli() {
    let (backend_port, captured) = spawn_backend();
    let proxy_port = free_port();
    let db = temp_db("proxy.db");
    let _agent = spawn(&[
        "--rules".into(),
        rules_dir().to_str().unwrap().into(),
        "--db".into(),
        db.to_str().unwrap().into(),
        "--web-listen".into(),
        format!("127.0.0.1:{proxy_port}"),
        "--web-backend".into(),
        format!("http://127.0.0.1:{backend_port}"),
        "--iterations".into(),
        "0".into(),
    ]);
    wait_for_port(proxy_port);

    let body = "q=test";
    let response = raw_request(
        proxy_port,
        &format!(
            "POST /search?q=%27%20OR%201%3D1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close, X-Custom-Hop\r\nX-Custom-Hop: secret-value\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        ),
    );
    assert_eq!(status_of(&response), 200, "response: {response}");
    assert!(
        response.contains("backend-ok"),
        "backend body forwarded: {response}"
    );

    let forwarded = captured.lock().unwrap().clone();
    assert!(
        forwarded.contains("POST /search"),
        "backend saw the request: {forwarded}"
    );
    assert!(
        !forwarded.to_lowercase().contains("x-custom-hop"),
        "hop-by-hop header named by Connection must be stripped: {forwarded}"
    );

    // The SQLi attempt should have been stored as a critical web alert.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut found = false;
    while Instant::now() < deadline && !found {
        if let Ok(conn) = rusqlite::Connection::open(&db) {
            if let Ok(count) = conn.query_row(
                "SELECT COUNT(*) FROM alerts WHERE rule_id = 'web-sqli-classic'",
                [],
                |r| r.get::<_, i64>(0),
            ) {
                found = count > 0;
            }
        }
        if !found {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    assert!(found, "web SQLi alert should be stored");
}

#[test]
fn api_requires_token_and_serves_metrics_and_alerts() {
    let db = temp_db("api.db");
    // Create the schema (and settle WAL files) with a one-shot scan.
    let status = Command::new(env!("CARGO_BIN_EXE_detect-agent"))
        .args([
            "--rules",
            rules_dir().to_str().unwrap(),
            "--db",
            db.to_str().unwrap(),
            "--iterations",
            "1",
        ])
        .status()
        .unwrap();
    assert!(status.success());

    // Seed one alert deterministically.
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute(
            "INSERT INTO alerts (id, rule_id, title, severity, score, source, summary, host, created_at, event_ids, details) \
             VALUES ('11111111-1111-1111-1111-111111111111', 'seeded-e2e', 'Seeded', 'High', 0.8, 'Process', 'seeded alert', 'test-host', '2026-01-01T00:00:00Z', '[]', '{}')",
            [],
        )
        .unwrap();
    }

    let port = free_port();
    let _agent = spawn(&[
        "--rules".into(),
        rules_dir().to_str().unwrap().into(),
        "--db".into(),
        db.to_str().unwrap().into(),
        "--api-listen".into(),
        format!("127.0.0.1:{port}"),
        "--api-token".into(),
        "test-token".into(),
        "--iterations".into(),
        "0".into(),
    ]);
    wait_for_port(port);

    let health = raw_request(
        port,
        "GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status_of(&health), 200);

    let unauthorized = raw_request(
        port,
        "GET /stats HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status_of(&unauthorized), 401);

    let stats = raw_request(
        port,
        "GET /stats HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer test-token\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status_of(&stats), 200);
    let body = stats.split("\r\n\r\n").nth(1).unwrap_or("");
    let json: serde_json::Value = serde_json::from_str(body).unwrap();
    assert!(json.get("alerts").unwrap().as_i64().unwrap() >= 1);

    let metrics = raw_request(
        port,
        "GET /metrics?token=test-token HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status_of(&metrics), 200);
    assert!(
        metrics.contains("detect_alerts_total"),
        "metrics: {metrics}"
    );
    assert!(
        metrics.contains("detect_uptime_seconds"),
        "metrics: {metrics}"
    );

    let alerts = raw_request(
        port,
        "GET /alerts?token=test-token HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status_of(&alerts), 200);
    assert!(
        alerts.contains("seeded-e2e"),
        "seeded alert listed: {alerts}"
    );
}
