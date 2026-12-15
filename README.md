# detect-rs

Lightweight detector (EDR + WAF style) written in Rust, covering:
- **processes** (masquerading, deleted binary, suspicious paths, LOLBins, high CPU),
- **network** (outbound connections, suspicious ports),
- **web requests** (SQLi, XSS, path traversal, SSRF) via declarative rules.

## Structure

```
crates/
  core/               shared types (Event, Alert, Severity, ...)
  collector-process/  process scanning (sysinfo)
  detector/           YAML rule engine (Sigma-style)
  storage/            SQLite (events + alerts)
  agent/              orchestrator binary
rules/                YAML rules
config/               default configuration
```

## Build

```bash
cargo build --release
```

## Running

```bash
# Single scan (3 iterations) with console output
./target/release/detect-agent --rules rules --db /tmp/detect.db --iterations 3 --interval 5

# Daemon mode
./target/release/detect-agent --rules rules --db /var/lib/detect/detect.db
```

## Tests

```bash
cargo test --workspace
```

## Advanced usage

```bash
# Web proxy + REST API + threat-intel
./target/release/detect-agent --rules rules --db detect.db \
  --web-listen 0.0.0.0:8088 --web-backend http://127.0.0.1:8090 \
  --api-listen 127.0.0.1:9090 \
  --threat-intel-dir ./threat-intel
```

Settings can also come from a TOML config file (`--config <path>`, defaulting
to `config/default.toml` when present). Precedence: CLI flags > config file >
built-in defaults.

## Roadmap

- [x] Step 1: process + network collector, rule engine, SQLite storage, console alerts
- [x] Step 2: web request inspector (axum proxy) + web rules (SQLi, XSS, traversal, SSRF, cmd injection) + REST API
- [x] Step 3: multi-event correlation (kill chain) + boosted scoring + threat-intel (local lists + URL fetch)
- [x] Step 4: ML (z-score anomalies) + web dashboard + real-time WebSocket

## License

MIT
