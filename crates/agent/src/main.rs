use anyhow::{Context, Result};
use axum::{
    body::Body,
    extract::State,
    http::{header, HeaderMap, Request, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use clap::Parser;
use collector_process::ProcessCollector;
use collector_web;
use detect_core::{Event, Severity, Source};
use detect_detector::{evaluate, load_rules_from_dir, Rule};
use detect_storage::Store;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, Mutex};
use tracing::{info, warn};

mod threat_intel;
use threat_intel::ThreatIntel;

#[derive(Parser, Debug)]
#[command(name = "detect-agent", version, about = "Lightweight process/network/web detector")]
struct Args {
    #[arg(long, default_value = "rules")]
    rules: std::path::PathBuf,

    #[arg(long, default_value = "detect.db")]
    db: std::path::PathBuf,

    #[arg(long, default_value_t = 10)]
    interval: u64,

    #[arg(long, default_value_t = 80.0)]
    cpu_threshold: f32,

    #[arg(long, default_value_t = 0)]
    iterations: u64,

    /// Listen address for the web proxy (e.g. 0.0.0.0:8088). Disabled if absent.
    #[arg(long)]
    web_listen: Option<String>,

    /// Backend URL the proxy forwards to.
    #[arg(long, default_value = "http://127.0.0.1:80")]
    web_backend: String,

    /// Listen address for the REST API (e.g. 127.0.0.1:9090). Disabled if absent.
    #[arg(long)]
    api_listen: Option<String>,

    /// Bearer token required by the API, dashboard and WebSocket.
    /// Authentication is disabled when absent. Pass it as
    /// `Authorization: Bearer <token>` or `?token=<token>`.
    #[arg(long)]
    api_token: Option<String>,

    /// Directory of threat-intel blocklists (*.txt, *.list).
    #[arg(long)]
    threat_intel_dir: Option<std::path::PathBuf>,

    /// Threat-intel feed URL (text, one entry per line) to load at startup.
    #[arg(long)]
    threat_intel_url: Option<String>,

    /// Correlation rules file.
    #[arg(long, default_value = "rules/correlation.yml")]
    correlation_rules: std::path::PathBuf,
}

#[derive(Clone)]
struct WebState {
    store: Arc<Mutex<Store>>,
    rules: Arc<Vec<Rule>>,
    correlator: Arc<Mutex<detect_detector::correlation::Correlator>>,
    ml: Arc<Mutex<detect_detector::ml::AnomalyDetector>>,
    broadcast: broadcast::Sender<String>,
    backend: String,
    client: reqwest::Client,
}

#[derive(Clone)]
struct ApiState {
    store: Arc<Mutex<Store>>,
    broadcast: broadcast::Sender<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let args = Args::parse();
    info!("detect-agent started");

    let rules = load_rules_from_dir(&args.rules).context("loading rules")?;
    info!("{} rules loaded from {}", rules.len(), args.rules.display());
    let rules = Arc::new(rules);

    // Correlation
    let corr_rules = if args.correlation_rules.exists() {
        detect_detector::correlation::Correlator::load_rules_from_file(&args.correlation_rules)
            .unwrap_or_default()
    } else {
        detect_detector::correlation::Correlator::load_rules_from_dir(&args.rules)
    };
    info!("{} correlation rules loaded", corr_rules.len());
    let correlator = Arc::new(Mutex::new(
        detect_detector::correlation::Correlator::new(corr_rules, Duration::from_secs(300)),
    ));

    // Threat intel
    let mut ti = ThreatIntel::new();
    if let Some(dir) = &args.threat_intel_dir {
        ti.load_from_dir(dir);
    }
    if let Some(url) = &args.threat_intel_url {
        // fetch best-effort
        if let Ok(resp) = reqwest::get(url).await {
            if let Ok(text) = resp.text().await {
                ti.load_from_text(&text);
            }
        }
    }
    // Also load rules/threat-intel if present
    ti.load_from_dir(&std::path::PathBuf::from("threat-intel"));
    info!("threat-intel: {} entries", ti.len());
    let threat_intel = Arc::new(ti);

    let store = Store::open(&args.db).context("opening the database")?;
    info!("SQLite database: {}", args.db.display());
    let store = Arc::new(Mutex::new(store));

    let ml = Arc::new(Mutex::new(detect_detector::ml::AnomalyDetector::with_default()));
    let (broadcast_tx, _) = broadcast::channel::<String>(1024);

    let mut proc_collector = ProcessCollector::new(args.cpu_threshold);
    let mut network_suppressor = Suppressor::new(Duration::from_secs(300));

    // --- Web proxy task ---
    if let Some(listen) = args.web_listen.clone() {
        let state = WebState {
            store: store.clone(),
            rules: rules.clone(),
            correlator: correlator.clone(),
            ml: ml.clone(),
            broadcast: broadcast_tx.clone(),
            backend: args.web_backend.clone(),
            client: reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(5))
                .timeout(Duration::from_secs(30))
                .build()
                .context("building web proxy HTTP client")?,
        };
        let app = Router::new()
            .fallback(proxy_handler)
            .with_state(state);
        let addr: SocketAddr = listen.parse().context("invalid web-listen address")?;
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding web proxy to {}", addr))?;
        info!("web proxy listening on {}", addr);
        tokio::spawn(async move {
            if let Err(e) = axum::serve(listener, app).await {
                warn!("web proxy error: {}", e);
            }
        });
    }

    // --- REST API task ---
    if let Some(listen) = args.api_listen.clone() {
        let state = ApiState {
            store: store.clone(),
            broadcast: broadcast_tx.clone(),
        };
        let app = Router::new()
            .route("/", get(dashboard_handler))
            .route("/health", get(api_health))
            .route("/alerts", get(api_alerts))
            .route("/events", get(api_events))
            .route("/stats", get(api_stats))
            .route("/ws", get(ws_handler))
            .with_state(state);
        let app = match args.api_token.clone() {
            Some(token) => app.layer(axum::middleware::from_fn_with_state(token, require_token)),
            None => app,
        };
        let addr: SocketAddr = listen.parse().context("invalid api-listen address")?;
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding REST API to {}", addr))?;
        info!("REST API listening on {}", addr);
        tokio::spawn(async move {
            if let Err(e) = axum::serve(listener, app).await {
                warn!("API error: {}", e);
            }
        });
    }

    // --- Scan loop ---
    let mut iter: u64 = 0;
    loop {
        if args.iterations > 0 && iter >= args.iterations {
            break;
        }
        iter += 1;

        // Collection and /proc parsing are blocking; keep them off the async workers.
        let process_events = tokio::task::block_in_place(|| {
            let infos = proc_collector.snapshot();
            proc_collector.analyze(&infos)
        });
        match process_events {
            Ok(events) => handle_events(&events, &rules, &store, &correlator, &ml, &broadcast_tx).await,
            Err(e) => warn!("process analysis error: {}", e),
        }

        let network_events = tokio::task::block_in_place(|| {
            network_scan(&threat_intel, &mut network_suppressor)
        });
        match network_events {
            Ok(events) => handle_events(&events, &rules, &store, &correlator, &ml, &broadcast_tx).await,
            Err(e) => warn!("network scan error: {}", e),
        }

        if args.iterations == 0 {
            tokio::time::sleep(Duration::from_secs(args.interval)).await;
        }
    }

    info!("detect-agent stopped");
    Ok(())
}

async fn handle_events(
    events: &[Event],
    rules: &Arc<Vec<Rule>>,
    store: &Arc<Mutex<Store>>,
    correlator: &Arc<Mutex<detect_detector::correlation::Correlator>>,
    ml: &Arc<Mutex<detect_detector::ml::AnomalyDetector>>,
    broadcast: &broadcast::Sender<String>,
) {
    for ev in events {
        {
            let s = store.lock().await;
            if let Err(e) = s.insert_event(ev) {
                warn!("insert event: {}", e);
            }
        }
        let alerts = evaluate(rules, ev);
        for mut a in alerts {
            a.cap_details();
            println!(
                "[ALERT][{:?}] {} — {} (score {:.2})",
                a.severity, a.rule_id, a.summary, a.score
            );
            {
                let s = store.lock().await;
                if let Err(e) = s.insert_alert(&a) {
                    warn!("insert alert: {}", e);
                }
            }
            if let Ok(json) = serde_json::to_string(&a) {
                let _ = broadcast.send(json);
            }
        }
        // Correlation
        {
            let mut c = correlator.lock().await;
            let corr_alerts = c.ingest(ev);
            for mut a in corr_alerts {
                a.cap_details();
                println!(
                    "[CORRELATION][{:?}] {} — {} (score {:.2})",
                    a.severity, a.rule_id, a.summary, a.score
                );
                {
                    let s = store.lock().await;
                    if let Err(e) = s.insert_alert(&a) {
                        warn!("insert alert: {}", e);
                    }
                }
                if let Ok(json) = serde_json::to_string(&a) {
                    let _ = broadcast.send(json);
                }
            }
        }
        // ML
        {
            let mut m = ml.lock().await;
            if let Some(mut a) = m.check_event(ev) {
                a.cap_details();
                println!(
                    "[ML][{:?}] {} — {} (score {:.2})",
                    a.severity, a.rule_id, a.summary, a.score
                );
                {
                    let s = store.lock().await;
                    if let Err(e) = s.insert_alert(&a) {
                        warn!("insert alert: {}", e);
                    }
                }
                if let Ok(json) = serde_json::to_string(&a) {
                    let _ = broadcast.send(json);
                }
            }
        }
    }
}

// ---------- Web proxy ----------

/// Extracts the additional hop-by-hop header names listed in `Connection`.
fn connection_tokens(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

/// RFC 7230 hop-by-hop headers, plus any named by `Connection`.
fn is_hop_by_hop(name: &str, connection: &[String]) -> bool {
    const HOP_BY_HOP: &[&str] = &[
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ];
    let lower = name.to_ascii_lowercase();
    HOP_BY_HOP.contains(&lower.as_str()) || connection.iter().any(|t| t == &lower)
}

/// Request headers safe to forward: no hop-by-hop headers, no `Host`
/// (reqwest derives it from the URL) and no `Content-Length` (derived from the body).
fn forward_request_header(name: &str, connection: &[String]) -> bool {
    !is_hop_by_hop(name, connection)
        && !name.eq_ignore_ascii_case("host")
        && !name.eq_ignore_ascii_case("content-length")
}

/// Response headers safe to forward; the body length is recomputed by hyper.
fn forward_response_header(name: &str, connection: &[String]) -> bool {
    !is_hop_by_hop(name, connection) && !name.eq_ignore_ascii_case("content-length")
}

async fn proxy_handler(State(state): State<WebState>, req: Request<Body>) -> Response {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let headers = req.headers().clone();
    let header_map = collector_web::headers_to_map(&headers);

    let path_and_query = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
    let (path, query) = collector_web::split_uri(path_and_query);

    let body_bytes = axum::body::to_bytes(req.into_body(), 1024 * 1024)
        .await
        .unwrap_or_default();

    let ev = collector_web::inspect_request(
        method.as_str(),
        &path,
        query.as_deref(),
        &header_map,
        &body_bytes,
        None,
        None,
    );
    handle_events(std::slice::from_ref(&ev), &state.rules, &state.store, &state.correlator, &state.ml, &state.broadcast).await;

    // Forward
    let url = format!(
        "{}{}",
        state.backend.trim_end_matches('/'),
        path_and_query
    );
    let mut rb = state.client.request(method.clone(), &url);
    let req_connection = connection_tokens(&headers);
    for (k, v) in headers.iter() {
        if forward_request_header(k.as_str(), &req_connection) {
            rb = rb.header(k, v);
        }
    }
    rb = rb.body(body_bytes.to_vec());

    match rb.send().await {
        Ok(resp) => {
            let status = resp.status();
            let resp_headers = resp.headers().clone();
            let bytes = resp.bytes().await.unwrap_or_default();
            let mut response = Response::builder().status(status);
            let resp_connection = connection_tokens(&resp_headers);
            for (k, v) in resp_headers.iter() {
                if forward_response_header(k.as_str(), &resp_connection) {
                    response = response.header(k, v);
                }
            }
            response.body(Body::from(bytes)).unwrap_or_else(|_| {
                (StatusCode::INTERNAL_SERVER_ERROR, "body error").into_response()
            })
        }
        Err(e) => (StatusCode::BAD_GATEWAY, format!("proxy error: {}", e)).into_response(),
    }
}

// ---------- API REST ----------

async fn api_health() -> &'static str {
    "ok"
}

#[derive(serde::Deserialize, Default)]
struct AlertFilter {
    severity: Option<String>,
    source: Option<String>,
    rule: Option<String>,
    limit: Option<i64>,
}

async fn api_alerts(
    State(state): State<ApiState>,
    axum::extract::Query(f): axum::extract::Query<AlertFilter>,
) -> Json<serde_json::Value> {
    let s = state.store.lock().await;
    let mut alerts = s.list_alerts(f.limit.unwrap_or(500)).unwrap_or_default();
    alerts.retain(|a| {
        if let Some(sev) = &f.severity {
            if format!("{:?}", a.severity).to_lowercase() != sev.to_lowercase() {
                return false;
            }
        }
        if let Some(src) = &f.source {
            if format!("{:?}", a.source).to_lowercase() != src.to_lowercase() {
                return false;
            }
        }
        if let Some(r) = &f.rule {
            if !a.rule_id.to_lowercase().contains(&r.to_lowercase()) {
                return false;
            }
        }
        true
    });
    Json(serde_json::to_value(alerts).unwrap_or(serde_json::json!([])))
}

async fn api_events(State(state): State<ApiState>) -> Json<serde_json::Value> {
    let s = state.store.lock().await;
    let events = s.list_events(500).unwrap_or_default();
    Json(serde_json::to_value(events).unwrap_or(serde_json::json!([])))
}

async fn api_stats(State(state): State<ApiState>) -> Json<serde_json::Value> {
    let s = state.store.lock().await;
    let na = s.count_alerts().unwrap_or(0);
    let ne = s.count_events().unwrap_or(0);
    Json(serde_json::json!({"alerts": na, "events": ne}))
}

// ---------- API authentication ----------

/// Compares two strings without short-circuiting on the first differing byte.
fn constant_time_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Reads a token from `Authorization: Bearer <token>` or `?token=<token>`.
fn request_token(req: &Request<Body>) -> Option<String> {
    if let Some(token) = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    {
        return Some(token.to_string());
    }
    req.uri().query().and_then(|query| {
        query.split('&').find_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            (key == "token").then(|| collector_web::url_decode(value, true))
        })
    })
}

/// Middleware enforcing `--api-token` on every route except `/health`.
async fn require_token(
    State(expected): State<String>,
    req: Request<Body>,
    next: axum::middleware::Next,
) -> Response {
    let authorized = req.uri().path() == "/health"
        || request_token(&req).is_some_and(|token| constant_time_eq(&token, &expected));
    if authorized {
        next.run(req).await
    } else {
        (StatusCode::UNAUTHORIZED, "unauthorized").into_response()
    }
}

// ---------- WebSocket + Dashboard ----------

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::response::Html;

/// Allows WebSocket upgrades only from the dashboard's own origin.
/// Non-browser clients that send no `Origin` header are allowed.
fn origin_allowed(headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return true;
    };
    let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    origin
        .split_once("://")
        .map(|(_, authority)| authority.eq_ignore_ascii_case(host))
        .unwrap_or(false)
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Response {
    if !origin_allowed(&headers) {
        return (StatusCode::FORBIDDEN, "forbidden origin").into_response();
    }
    ws.on_upgrade(move |socket| ws_loop(socket, state.broadcast))
        .into_response()
}

async fn ws_loop(mut socket: WebSocket, broadcast: broadcast::Sender<String>) {
    let mut rx = broadcast.subscribe();
    while let Ok(msg) = rx.recv().await {
        if socket.send(Message::Text(msg)).await.is_err() {
            break;
        }
    }
}

async fn dashboard_handler() -> Html<&'static str> {
    Html(DASHBOARD_HTML)
}

const DASHBOARD_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>detect-rs — Dashboard</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>
<style>
:root{--bg:#0d1117;--panel:#161b22;--border:#30363d;--text:#c9d1d9;--muted:#8b949e;--accent:#58a6ff}
*{box-sizing:border-box}
body{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;background:var(--bg);color:var(--text);margin:0;padding:16px}
h1{color:var(--accent);margin:0 0 12px 0;font-size:1.4rem}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:16px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:12px}
.card .label{color:var(--muted);font-size:0.75rem;text-transform:uppercase}
.card .value{font-size:1.8rem;font-weight:bold;margin-top:4px}
.charts{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-bottom:16px}
.chart-card{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:12px;height:260px}
.filters{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px;align-items:center}
.filters select,.filters input{background:var(--panel);color:var(--text);border:1px solid var(--border);padding:6px 8px;border-radius:4px}
.filters button{background:var(--accent);color:#0d1117;border:none;padding:6px 12px;border-radius:4px;cursor:pointer;font-weight:bold}
#status{color:var(--muted);font-size:0.85rem;margin-bottom:8px}
#alerts{border:1px solid var(--border);border-radius:8px;max-height:420px;overflow:auto;background:var(--panel)}
.alert{padding:10px 12px;border-left:4px solid var(--border);border-bottom:1px solid var(--border)}
.alert:last-child{border-bottom:none}
.severity-Critical{border-left-color:#f85149}.severity-High{border-left-color:#db6d28}.severity-Medium{border-left-color:#d29922}.severity-Low{border-left-color:#8b949e}.severity-Info{border-left-color:#58a6ff}
.alert .title{font-weight:bold}.alert .meta{color:var(--muted);font-size:0.8rem;margin-top:4px}
.alert .details{display:none;margin-top:8px;font-size:0.8rem;color:var(--muted);white-space:pre-wrap;word-break:break-all}
.alert.expanded .details{display:block}
@media(max-width:900px){.grid{grid-template-columns:repeat(2,1fr)}.charts{grid-template-columns:1fr}}
</style>
</head>
<body>
<h1>detect-rs — Security Dashboard</h1>
<div id="status">WebSocket connection...</div>
<div class="grid">
  <div class="card"><div class="label">Total alerts</div><div class="value" id="stat-alerts">-</div></div>
  <div class="card"><div class="label">Events</div><div class="value" id="stat-events">-</div></div>
  <div class="card"><div class="label">Critical</div><div class="value" id="stat-crit" style="color:#f85149">-</div></div>
  <div class="card"><div class="label">High</div><div class="value" id="stat-high" style="color:#db6d28">-</div></div>
</div>
<div class="charts">
  <div class="chart-card"><canvas id="chartTimeline"></canvas></div>
  <div class="chart-card"><canvas id="chartSev"></canvas></div>
</div>
<div class="filters" style="margin-top:16px">
  <select id="f-sev"><option value="">All severities</option><option>Critical</option><option>High</option><option>Medium</option><option>Low</option><option>Info</option></select>
  <select id="f-src"><option value="">All sources</option><option>Process</option><option>Network</option><option>WebRequest</option></select>
  <input id="f-rule" placeholder="filter rule_id..." style="flex:1;min-width:120px">
  <button onclick="loadAlerts()">Filter</button>
  <button onclick="clearFilters()" style="background:#21262d;color:var(--text)">Reset</button>
</div>
<div id="alerts"></div>
<script>
const alertsBox = document.getElementById('alerts');
let timelineChart, sevChart;
const TOKEN = new URLSearchParams(location.search).get('token') || sessionStorage.getItem('detect_token') || '';
if(TOKEN){ sessionStorage.setItem('detect_token', TOKEN); }
function api(path){
  const u = new URL(path, location.origin);
  if(TOKEN){ u.searchParams.set('token', TOKEN); }
  return u.toString();
}
const sevColors = {Critical:'#f85149',High:'#db6d28',Medium:'#d29922',Low:'#8b949e',Info:'#58a6ff'};
function initCharts(){
  timelineChart = new Chart(document.getElementById('chartTimeline'), {
    type:'line',
    data:{labels:[],datasets:[{label:'Alerts',data:[],borderColor:'#58a6ff',backgroundColor:'rgba(88,166,255,0.15)',fill:true,tension:0.3}]},
    options:{responsive:true,maintainAspectRatio:false,plugins:{legend:{display:false}},scales:{x:{ticks:{color:'#8b949e'}},y:{ticks:{color:'#8b949e'},beginAtZero:true}}}
  });
  sevChart = new Chart(document.getElementById('chartSev'), {
    type:'doughnut',
    data:{labels:[],datasets:[{data:[],backgroundColor:[]}]},
    options:{responsive:true,maintainAspectRatio:false,plugins:{legend:{position:'right',labels:{color:'#c9d1d9'}}}}
  });
}
async function loadStats(){
  const r = await fetch(api('/stats')); const d = await r.json();
  document.getElementById('stat-alerts').textContent = d.alerts;
  document.getElementById('stat-events').textContent = d.events;
}
async function loadAlerts(){
  const sev = document.getElementById('f-sev').value;
  const src = document.getElementById('f-src').value;
  const rule = document.getElementById('f-rule').value;
  const params = new URLSearchParams();
  if(sev) params.set('severity', sev);
  if(src) params.set('source', src);
  if(rule) params.set('rule', rule);
  params.set('limit','200');
  const r = await fetch(api('/alerts?' + params.toString()));
  const data = await r.json();
  alertsBox.innerHTML='';
  const crit = data.filter(a=>a.severity==='Critical').length;
  const high = data.filter(a=>a.severity==='High').length;
  document.getElementById('stat-crit').textContent = crit;
  document.getElementById('stat-high').textContent = high;
  data.slice().reverse().forEach(a => prependAlert(a));
  updateCharts(data);
}
function clearFilters(){
  document.getElementById('f-sev').value='';
  document.getElementById('f-src').value='';
  document.getElementById('f-rule').value='';
  loadAlerts();
}
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const SEVERITIES = ['Critical','High','Medium','Low','Info'];
function prependAlert(a){
  const div = document.createElement('div');
  const sev = SEVERITIES.includes(a.severity) ? a.severity : 'Info';
  div.className = 'alert severity-' + sev;
  div.innerHTML = '<div class="title">[' + sev + '] ' + esc(a.rule_id) + '</div>' +
    '<div>' + esc(a.summary) + '</div>' +
    '<div class="meta">' + esc(a.created_at) + ' · score ' + Number(a.score||0).toFixed(2) + ' · ' + esc(a.host) + ' · ' + esc(a.source) + '</div>' +
    '<div class="details">' + esc(JSON.stringify(a.details||{}, null, 2)) + '</div>';
  div.onclick = () => div.classList.toggle('expanded');
  alertsBox.prepend(div);
  if(alertsBox.children.length > 300){ alertsBox.removeChild(alertsBox.lastChild); }
}
function updateCharts(list){
  const counts = {};
  list.forEach(a => { counts[a.severity] = (counts[a.severity]||0)+1; });
  sevChart.data.labels = Object.keys(counts);
  sevChart.data.datasets[0].data = Object.values(counts);
  sevChart.data.datasets[0].backgroundColor = Object.keys(counts).map(k=>sevColors[k]||'#888');
  sevChart.update();
  const buckets = {};
  list.forEach(a => {
    const t = (a.created_at||'').slice(0,16);
    buckets[t] = (buckets[t]||0)+1;
  });
  const keys = Object.keys(buckets).sort();
  timelineChart.data.labels = keys.map(k=>k.slice(11));
  timelineChart.data.datasets[0].data = keys.map(k=>buckets[k]);
  timelineChart.update();
}
const ws = new WebSocket((location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host + '/ws' + (TOKEN ? '?token=' + encodeURIComponent(TOKEN) : ''));
const status = document.getElementById('status');
ws.onopen = () => { status.textContent = '● Connected (real time)'; status.style.color='#3fb950'; };
ws.onmessage = (e) => {
  try {
    const a = JSON.parse(e.data);
    prependAlert(a);
    loadStats();
  } catch(err){}
};
ws.onclose = () => { status.textContent = '● Disconnected'; status.style.color='#f85149'; };
initCharts();
loadStats();
loadAlerts();
setInterval(loadStats, 5000);
</script>
</body>
</html>"#;

// ---------- Network collector ----------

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
    "127.", "10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.", "172.20.",
    "172.21.", "172.22.", "172.23.", "172.24.", "172.25.", "172.26.", "172.27.", "172.28.",
    "172.29.", "172.30.", "172.31.", "::1", "fe80:",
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

fn network_scan(threat_intel: &ThreatIntel, suppressor: &mut Suppressor) -> Result<Vec<Event>> {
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
    Ok(events)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suppressor_dedups_within_ttl() {
        let mut s = Suppressor::new(Duration::from_secs(300));
        assert!(s.allow("1.2.3.4:4444"));
        assert!(!s.allow("1.2.3.4:4444"), "same key is suppressed within the TTL");
        assert!(s.allow("1.2.3.4:4445"), "different key is not suppressed");
    }

    #[test]
    fn ws_origin_must_match_host() {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, "127.0.0.1:9090".parse().unwrap());
        headers.insert(header::ORIGIN, "http://127.0.0.1:9090".parse().unwrap());
        assert!(origin_allowed(&headers));

        headers.insert(header::ORIGIN, "http://evil.example".parse().unwrap());
        assert!(!origin_allowed(&headers), "foreign origin must be rejected");

        headers.remove(header::ORIGIN);
        assert!(origin_allowed(&headers), "non-browser clients send no Origin");
    }

    #[test]
    fn token_is_read_from_header_or_query() {
        let token = "s3cret";
        let from_header = Request::builder()
            .uri("/alerts")
            .header(header::AUTHORIZATION, "Bearer s3cret")
            .body(Body::empty())
            .unwrap();
        assert!(request_token(&from_header).is_some_and(|t| constant_time_eq(&t, token)));

        let from_query = Request::builder()
            .uri("/ws?foo=1&token=s3cret")
            .body(Body::empty())
            .unwrap();
        assert!(request_token(&from_query).is_some_and(|t| constant_time_eq(&t, token)));

        let wrong = Request::builder()
            .uri("/alerts?token=nope")
            .body(Body::empty())
            .unwrap();
        assert!(!request_token(&wrong).is_some_and(|t| constant_time_eq(&t, token)));

        let missing = Request::builder().uri("/alerts").body(Body::empty()).unwrap();
        assert_eq!(request_token(&missing), None);
    }

    #[test]
    fn hop_by_hop_headers_are_not_forwarded() {
        let connection = vec!["x-custom-hop".to_string()];

        assert!(!forward_request_header("Connection", &connection));
        assert!(!forward_request_header("Transfer-Encoding", &connection));
        assert!(!forward_request_header("x-custom-hop", &connection));
        assert!(!forward_request_header("Host", &connection));
        assert!(!forward_request_header("Content-Length", &connection));
        assert!(forward_request_header("Content-Type", &connection));
        assert!(forward_request_header("Authorization", &connection));

        assert!(!forward_response_header("Transfer-Encoding", &connection));
        assert!(!forward_response_header("Content-Length", &connection));
        assert!(forward_response_header("Content-Type", &connection));
    }
}