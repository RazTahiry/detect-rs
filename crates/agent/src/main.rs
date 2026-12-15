use anyhow::{Context, Result};
use clap::Parser;
use detect_detector::{compile_rules, load_rules_from_dir};
use detect_storage::Store;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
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
#[command(
    name = "detect-agent",
    version,
    about = "Lightweight process/network/web detector"
)]
struct Args {
    /// Config file (TOML). Defaults to `config/default.toml` when it exists.
    #[arg(long)]
    config: Option<std::path::PathBuf>,

    #[arg(long)]
    rules: Option<std::path::PathBuf>,

    #[arg(long)]
    db: Option<std::path::PathBuf>,

    #[arg(long)]
    interval: Option<u64>,

    #[arg(long)]
    cpu_threshold: Option<f32>,

    #[arg(long)]
    iterations: Option<u64>,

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

    /// Log output format.
    #[arg(long, value_parser = ["text", "json"], default_value = "text")]
    log_format: String,

    /// Delete events and alerts older than this many days at startup. 0 disables.
    #[arg(long)]
    retention_days: Option<u64>,
}

/// Config file used when `--config` is not given, if it exists.
const DEFAULT_CONFIG_PATH: &str = "config/default.toml";

/// Values that may be set in the TOML config file (all optional).
#[derive(Debug, Default, serde::Deserialize)]
struct FileConfig {
    #[serde(default)]
    rules_dir: Option<String>,
    #[serde(default)]
    db_path: Option<String>,
    #[serde(default)]
    scan_interval_seconds: Option<u64>,
    #[serde(default)]
    cpu_threshold_percent: Option<f32>,
    #[serde(default)]
    iterations: Option<u64>,
    #[serde(default)]
    retention_days: Option<u64>,
}

/// Effective settings after applying CLI > config file > built-in defaults.
#[derive(Debug, PartialEq)]
struct ResolvedConfig {
    rules: std::path::PathBuf,
    db: std::path::PathBuf,
    interval: u64,
    cpu_threshold: f32,
    iterations: u64,
    retention_days: u64,
}

fn pick<T: Clone>(cli: Option<T>, file: Option<T>, fallback: T) -> T {
    cli.or(file).unwrap_or(fallback)
}

fn resolve(args: &Args, file: &FileConfig) -> ResolvedConfig {
    ResolvedConfig {
        rules: pick(
            args.rules.clone(),
            file.rules_dir.clone().map(std::path::PathBuf::from),
            std::path::PathBuf::from("rules"),
        ),
        db: pick(
            args.db.clone(),
            file.db_path.clone().map(std::path::PathBuf::from),
            std::path::PathBuf::from("detect.db"),
        ),
        interval: pick(args.interval, file.scan_interval_seconds, 10),
        cpu_threshold: pick(args.cpu_threshold, file.cpu_threshold_percent, 80.0),
        iterations: pick(args.iterations, file.iterations, 0),
        retention_days: pick(args.retention_days, file.retention_days, 0),
    }
}

fn load_file_config_str(content: &str) -> Result<FileConfig> {
    config::Config::builder()
        .add_source(config::File::from_str(content, config::FileFormat::Toml))
        .build()
        .context("invalid configuration")?
        .try_deserialize()
        .context("invalid configuration values")
}

fn load_file_config(path: &std::path::Path) -> Result<FileConfig> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("reading config file {}", path.display()))?;
    load_file_config_str(&content)
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env());
    if args.log_format == "json" {
        subscriber.json().init();
    } else {
        subscriber.init();
    }
    info!("detect-agent started");

    let file_config = match &args.config {
        Some(path) => load_file_config(path)?,
        None => {
            let default_path = std::path::Path::new(DEFAULT_CONFIG_PATH);
            if default_path.exists() {
                info!("loading configuration from {}", default_path.display());
                load_file_config(default_path)?
            } else {
                FileConfig::default()
            }
        }
    };
    let cfg = resolve(&args, &file_config);

    let rules = load_rules_from_dir(&cfg.rules).context("loading rules")?;
    info!("{} rules loaded from {}", rules.len(), cfg.rules.display());
    let rules = Arc::new(compile_rules(&rules));

    // Correlation
    let corr_rules = if args.correlation_rules.exists() {
        detect_detector::correlation::Correlator::load_rules_from_file(&args.correlation_rules)
            .unwrap_or_default()
    } else {
        detect_detector::correlation::Correlator::load_rules_from_dir(&cfg.rules)
    };
    info!("{} correlation rules loaded", corr_rules.len());
    let correlator = Arc::new(Mutex::new(detect_detector::correlation::Correlator::new(
        corr_rules,
        Duration::from_secs(300),
    )));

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

    let store = Store::open(&cfg.db).context("opening the database")?;
    info!("SQLite database: {}", cfg.db.display());
    if cfg.retention_days > 0 {
        let cutoff = chrono::Utc::now() - chrono::Duration::days(cfg.retention_days as i64);
        match store.prune_older_than(cutoff) {
            Ok(removed) => info!(
                "pruned {} rows older than {} days",
                removed, cfg.retention_days
            ),
            Err(e) => warn!("retention prune failed: {}", e),
        }
    }
    let store = Arc::new(Mutex::new(store));

    let ml = Arc::new(Mutex::new(
        detect_detector::ml::AnomalyDetector::with_default(),
    ));
    let (broadcast_tx, _) = broadcast::channel::<String>(1024);

    let pipeline = Arc::new(Pipeline::new(
        store.clone(),
        rules.clone(),
        correlator.clone(),
        ml.clone(),
        broadcast_tx.clone(),
    ));

    let mut sources: Vec<Box<dyn ScanSource>> = vec![
        Box::new(ProcessSource::new(cfg.cpu_threshold)),
        Box::new(NetworkSource::new(
            threat_intel.clone(),
            Duration::from_secs(300),
        )),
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

    // --- Graceful shutdown (SIGINT/SIGTERM) ---
    let shutdown = Arc::new(AtomicBool::new(false));
    {
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            #[cfg(unix)]
            {
                match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                    Ok(mut term) => {
                        tokio::select! {
                            _ = tokio::signal::ctrl_c() => {},
                            _ = term.recv() => {},
                        }
                    }
                    Err(_) => {
                        let _ = tokio::signal::ctrl_c().await;
                    }
                }
            }
            #[cfg(not(unix))]
            {
                let _ = tokio::signal::ctrl_c().await;
            }
            shutdown.store(true, Ordering::SeqCst);
        });
    }

    // --- Scan loop ---
    let mut iter: u64 = 0;
    loop {
        if shutdown.load(Ordering::SeqCst) {
            info!("shutdown signal received");
            break;
        }
        if cfg.iterations > 0 && iter >= cfg.iterations {
            break;
        }
        iter += 1;

        // Collection and /proc parsing are blocking; keep them off the async workers.
        for source in &mut sources {
            if shutdown.load(Ordering::SeqCst) {
                break;
            }
            let name = source.name().to_string();
            match tokio::task::block_in_place(|| source.scan()) {
                Ok(events) => pipeline.ingest(&events).await,
                Err(e) => warn!("{} scan error: {}", name, e),
            }
        }

        if cfg.iterations == 0 {
            // Sleep in small steps so shutdown stays responsive.
            for _ in 0..cfg.interval.saturating_mul(5) {
                if shutdown.load(Ordering::SeqCst) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }

    info!("detect-agent stopped");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(rules: Option<&str>, interval: Option<u64>) -> Args {
        Args {
            config: None,
            rules: rules.map(std::path::PathBuf::from),
            db: None,
            interval,
            cpu_threshold: None,
            iterations: None,
            web_listen: None,
            web_backend: "http://127.0.0.1:80".into(),
            api_listen: None,
            api_token: None,
            threat_intel_dir: None,
            threat_intel_url: None,
            correlation_rules: std::path::PathBuf::from("rules/correlation.yml"),
            log_format: "text".into(),
            retention_days: None,
        }
    }

    #[test]
    fn config_file_values_are_parsed() {
        let file = load_file_config_str(
            "rules_dir = \"myrules\"\ndb_path = \"x.db\"\nscan_interval_seconds = 3\ncpu_threshold_percent = 55.5\niterations = 2\n",
        )
        .unwrap();
        assert_eq!(file.rules_dir.as_deref(), Some("myrules"));
        assert_eq!(file.db_path.as_deref(), Some("x.db"));
        assert_eq!(file.scan_interval_seconds, Some(3));
        assert_eq!(file.cpu_threshold_percent, Some(55.5));
        assert_eq!(file.iterations, Some(2));
    }

    #[test]
    fn resolution_prefers_cli_then_file_then_defaults() {
        let file = FileConfig {
            rules_dir: Some("filerules".into()),
            scan_interval_seconds: Some(3),
            ..Default::default()
        };

        // CLI wins over the file.
        let resolved = resolve(&args(Some("clirules"), Some(9)), &file);
        assert_eq!(resolved.rules, std::path::PathBuf::from("clirules"));
        assert_eq!(resolved.interval, 9);

        // File wins over built-in defaults for unset CLI values.
        let resolved = resolve(&args(None, None), &file);
        assert_eq!(resolved.rules, std::path::PathBuf::from("filerules"));
        assert_eq!(resolved.interval, 3);
        assert_eq!(resolved.db, std::path::PathBuf::from("detect.db"));
        assert_eq!(resolved.cpu_threshold, 80.0);
        assert_eq!(resolved.iterations, 0);
    }
}
