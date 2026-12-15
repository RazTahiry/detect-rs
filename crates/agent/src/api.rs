//! REST API, token authentication, WebSocket broadcast and dashboard route.

use axum::{
    body::Body,
    extract::ws::{Message, WebSocket, WebSocketUpgrade},
    extract::State,
    http::{header, HeaderMap, Request, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::get,
    Json, Router,
};
use collector_web::url_decode;
use detect_storage::Store;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::{broadcast, Mutex};

#[derive(Clone)]
pub(crate) struct ApiState {
    store: Arc<Mutex<Store>>,
    broadcast: broadcast::Sender<String>,
    started_at: Instant,
}

impl ApiState {
    pub(crate) fn new(store: Arc<Mutex<Store>>, broadcast: broadcast::Sender<String>) -> Self {
        Self {
            store,
            broadcast,
            started_at: Instant::now(),
        }
    }
}

/// Builds the API router; when `token` is set, every route except `/health`
/// requires it (see [`require_token`]).
pub(crate) fn router(state: ApiState, token: Option<String>) -> Router {
    let app = Router::new()
        .route("/", get(dashboard_handler))
        .route("/health", get(api_health))
        .route("/alerts", get(api_alerts))
        .route("/events", get(api_events))
        .route("/stats", get(api_stats))
        .route("/metrics", get(api_metrics))
        .route("/ws", get(ws_handler))
        .with_state(state);
    match token {
        Some(token) => app.layer(axum::middleware::from_fn_with_state(token, require_token)),
        None => app,
    }
}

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
            if a.severity.to_string().to_lowercase() != sev.to_lowercase() {
                return false;
            }
        }
        if let Some(src) = &f.source {
            if a.source.to_string().to_lowercase() != src.to_lowercase() {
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

/// Minimal Prometheus exposition: totals from the store plus process uptime.
async fn api_metrics(State(state): State<ApiState>) -> Response {
    let (na, ne) = {
        let s = state.store.lock().await;
        (s.count_alerts().unwrap_or(0), s.count_events().unwrap_or(0))
    };
    let uptime = state.started_at.elapsed().as_secs();
    let body = format!(
        "# HELP detect_alerts_total Total alerts stored\n\
         # TYPE detect_alerts_total gauge\n\
         detect_alerts_total {na}\n\
         # HELP detect_events_total Total events stored\n\
         # TYPE detect_events_total gauge\n\
         detect_events_total {ne}\n\
         # HELP detect_uptime_seconds Seconds since the API started\n\
         # TYPE detect_uptime_seconds gauge\n\
         detect_uptime_seconds {uptime}\n"
    );
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        "text/plain; version=0.0.4".parse().unwrap(),
    );
    (headers, body).into_response()
}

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
            (key == "token").then(|| url_decode(value, true))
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
    Html(crate::dashboard::DASHBOARD_HTML)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ws_origin_must_match_host() {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, "127.0.0.1:9090".parse().unwrap());
        headers.insert(header::ORIGIN, "http://127.0.0.1:9090".parse().unwrap());
        assert!(origin_allowed(&headers));

        headers.insert(header::ORIGIN, "http://evil.example".parse().unwrap());
        assert!(!origin_allowed(&headers), "foreign origin must be rejected");

        headers.remove(header::ORIGIN);
        assert!(
            origin_allowed(&headers),
            "non-browser clients send no Origin"
        );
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

        let missing = Request::builder()
            .uri("/alerts")
            .body(Body::empty())
            .unwrap();
        assert_eq!(request_token(&missing), None);
    }
}
