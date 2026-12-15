//! Web proxy: inspects each request, ingests it into the pipeline, then forwards it.

use crate::pipeline::Pipeline;
use axum::{
    body::Body,
    extract::State,
    http::{header, HeaderMap, Request, StatusCode},
    response::{IntoResponse, Response},
    Router,
};
use std::sync::Arc;

#[derive(Clone)]
pub(crate) struct ProxyState {
    pipeline: Arc<Pipeline>,
    backend: String,
    client: reqwest::Client,
}

impl ProxyState {
    pub(crate) fn new(pipeline: Arc<Pipeline>, backend: String, client: reqwest::Client) -> Self {
        Self {
            pipeline,
            backend,
            client,
        }
    }
}

pub(crate) fn router(state: ProxyState) -> Router {
    Router::new().fallback(proxy_handler).with_state(state)
}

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

pub(crate) async fn proxy_handler(State(state): State<ProxyState>, req: Request<Body>) -> Response {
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
    state.pipeline.ingest(std::slice::from_ref(&ev)).await;

    // Forward
    let url = format!("{}{}", state.backend.trim_end_matches('/'), path_and_query);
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

#[cfg(test)]
mod tests {
    use super::*;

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
