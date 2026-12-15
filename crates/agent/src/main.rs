use anyhow::{Context, Result};
use clap::Parser;
use detect_detector::{compile_rules, load_rules_from_dir};
use detect_storage::Store;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, Mutex};
use tracing::{info, warn};

mod api;
mod dashboard;
mod network;
mod pipeline;
mod proxy;
mod sources;
mod threat_intel;

use network::NetworkSource;
use pipeline::Pipeline;
use proxy::ProxyState;
use sources::{ProcessSource, ScanSource};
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

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let args = Args::parse();
    info!("detect-agent started");

    let rules = load_rules_from_dir(&args.rules).context("loading rules")?;
    info!("{} rules loaded from {}", rules.len(), args.rules.display());
    let rules = Arc::new(compile_rules(&rules));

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

    let pipeline = Arc::new(Pipeline::new(
        store.clone(),
        rules.clone(),
        correlator.clone(),
        ml.clone(),
        broadcast_tx.clone(),
    ));

    let mut sources: Vec<Box<dyn ScanSource>> = vec![
        Box::new(ProcessSource::new(args.cpu_threshold)),
        Box::new(NetworkSource::new(threat_intel.clone(), Duration::from_secs(300))),
    ];

    // --- Web proxy task ---
    if let Some(listen) = args.web_listen.clone() {
        let state = ProxyState::new(
            pipeline.clone(),
            args.web_backend.clone(),
            reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(5))
                .timeout(Duration::from_secs(30))
                .build()
                .context("building web proxy HTTP client")?,
        );
        let app = proxy::router(state);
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
        let state = api::ApiState::new(store.clone(), broadcast_tx.clone());
        let app = api::router(state, args.api_token.clone());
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
        for source in &mut sources {
            let name = source.name().to_string();
            match tokio::task::block_in_place(|| source.scan()) {
                Ok(events) => pipeline.ingest(&events).await,
                Err(e) => warn!("{} scan error: {}", name, e),
            }
        }

        if args.iterations == 0 {
            tokio::time::sleep(Duration::from_secs(args.interval)).await;
        }
    }

    info!("detect-agent stopped");
    Ok(())
}
