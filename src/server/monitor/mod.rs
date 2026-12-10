mod auth;
mod dashboard;

use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Error, Result, bail};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use axum::Router;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, Uri, header};
use axum::middleware;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Json, Response};
use axum::routing::{get, post};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast, watch::Receiver};
use tokio::task::JoinHandle;
use tokio_stream::StreamExt as _;
use tokio_stream::wrappers::BroadcastStream;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::authenticate::tuic::SecretBytes;
use crate::metrics::{HistoryRange, ServerMetrics};

use super::{Server, ServerStatus, wait_for_shutdown};
use auth::{AuthRateState, auth_and_headers};
use dashboard::render_dashboard_html;

#[derive(Clone)]
struct MonitorState {
    metrics: Arc<ServerMetrics>,
    tx: broadcast::Sender<String>,
    auth_token: Arc<ArcSwap<Option<Arc<SecretBytes>>>>,
    auth_rate: Arc<DashMap<IpAddr, AuthRateState>>,
    sse_slots: Arc<Semaphore>,
    sse_revocation: Arc<ArcSwap<CancellationToken>>,
    default_theme: Arc<ArcSwap<String>>,
}

pub struct MonitorServer {
    name: &'static str,
    listen_addr: SocketAddr,
    auth_token: Arc<ArcSwap<Option<Arc<SecretBytes>>>>,
    default_theme: Arc<ArcSwap<String>>,
    refresh_interval: Duration,
    max_clients: usize,
    shutdown_grace_period: Duration,
    listener: Option<TcpListener>,
    status: ServerStatus,
    metrics: Arc<ServerMetrics>,
    shutdown_rx: Option<Receiver<()>>,
    shutdown: CancellationToken,
    sse_revocation: Arc<ArcSwap<CancellationToken>>,
    sampler_task: Option<JoinHandle<()>>,
    server_task: Option<JoinHandle<Result<(), Error>>>,
}

impl MonitorServer {
    pub fn new_with_config(
        config: Arc<crate::config::Config>,
        shutdown_rx: Option<Receiver<()>>,
        metrics: Arc<ServerMetrics>,
    ) -> Result<Self, Error> {
        let monitor = config.monitor();
        let listen_addr: SocketAddr = monitor
            .listen_addr()
            .parse()
            .with_context(|| "Failed to parse [monitor].listen_addr")?;

        let auth_token =
            Arc::new(ArcSwap::from_pointee(monitor.auth_token().map(|token| {
                Arc::new(SecretBytes::from_slice(token.as_bytes()))
            })));

        metrics.register_server("Monitor", &listen_addr.to_string(), "Initializing");

        let shutdown = CancellationToken::new();
        let sse_revocation = Arc::new(ArcSwap::from_pointee(shutdown.child_token()));

        Ok(Self {
            name: "Monitor",
            listen_addr,
            auth_token,
            default_theme: Arc::new(ArcSwap::from_pointee(monitor.theme().to_string())),
            refresh_interval: monitor.refresh_interval(),
            max_clients: monitor.max_clients(),
            shutdown_grace_period: config.runtime().shutdown_grace_period(),
            listener: None,
            status: ServerStatus::Initializing(Instant::now()),
            metrics,
            shutdown_rx,
            shutdown,
            sse_revocation,
            sampler_task: None,
            server_task: None,
        })
    }
}

#[async_trait]
impl Server for MonitorServer {
    fn name(&self) -> &'static str {
        self.name
    }

    async fn init(&mut self) -> Result<Instant, Error> {
        let instant = Instant::now();

        if !self.listen_addr.ip().is_loopback() && self.auth_token.load().is_none() {
            warn!(
                "[Monitor] Binding to non-loopback address {} without auth_token; consider setting [monitor].auth_token",
                self.listen_addr
            );
        }

        let listener = TcpListener::bind(self.listen_addr)
            .await
            .with_context(|| format!("Failed to bind monitor server to {}", self.listen_addr))?;

        let local_addr = listener.local_addr().unwrap_or(self.listen_addr);
        self.metrics
            .register_server(self.name, &local_addr.to_string(), "Initialized");
        info!("[Monitor] Bound HTTP monitor on http://{}", local_addr);

        self.listener = Some(listener);
        self.status = ServerStatus::Initialized(instant);
        Ok(instant)
    }

    async fn start(&mut self) -> Result<Instant, Error> {
        let instant = Instant::now();

        match self.status() {
            ServerStatus::Initialized(_) => {}
            ServerStatus::Initializing(_) => bail!("Server is still initializing"),
            ServerStatus::Running(_) => bail!("Server is already running"),
            ServerStatus::Stopped(stopped_at) => {
                bail!("Cannot start: server was stopped at {stopped_at:?}")
            }
        }

        let listener = self
            .listener
            .take()
            .context("Monitor listener not initialized; call init() first")?;

        let (tx, _rx) = broadcast::channel::<String>(32);
        let state = MonitorState {
            metrics: Arc::clone(&self.metrics),
            tx: tx.clone(),
            auth_token: Arc::clone(&self.auth_token),
            auth_rate: Arc::new(DashMap::new()),
            sse_slots: Arc::new(Semaphore::new(self.max_clients.max(1))),
            sse_revocation: Arc::clone(&self.sse_revocation),
            default_theme: Arc::clone(&self.default_theme),
        };

        // Prime the history buffer with an initial sample so the page renders populated immediately.
        self.metrics.record_history_sample();

        let sampler_metrics = Arc::clone(&self.metrics);
        let sampler_shutdown = self.shutdown.clone();
        let refresh_interval = self.refresh_interval;
        self.sampler_task = Some(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(refresh_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            ticker.tick().await;

            loop {
                tokio::select! {
                    biased;
                    _ = sampler_shutdown.cancelled() => break,
                    _ = ticker.tick() => {
                        if tx.receiver_count() > 0 {
                            let snapshot = sampler_metrics.sample();
                            if let Ok(json) = serde_json::to_string(&snapshot) {
                                let _ = tx.send(json);
                            }
                        } else {
                            // Zero-allocation atomic-only history update while no browser is connected.
                            sampler_metrics.record_history_sample();
                        }
                    }
                }
            }
        }));

        let app = build_router(state);
        let shutdown = self.shutdown.clone();
        let mut shutdown_rx = self.shutdown_rx.take();

        self.server_task = Some(tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => {}
                    _ = wait_for_shutdown(&mut shutdown_rx) => {
                        shutdown.cancel();
                    }
                }
            })
            .await
            .context("Monitor HTTP server error")
        }));

        self.status = ServerStatus::Running(instant);
        self.metrics.set_server_status(self.name, "Running");
        info!("[Monitor] Monitor dashboard started");
        Ok(instant)
    }

    async fn stop(&mut self) -> Result<Instant, Error> {
        let instant = Instant::now();

        info!("[Monitor] Stopping monitor server");
        self.shutdown.cancel();
        self.listener = None;
        self.status = ServerStatus::Stopped(instant);
        self.metrics.set_server_status(self.name, "Stopped");

        if let Some(sampler_task) = self.sampler_task.take() {
            let _ = sampler_task.await;
        }

        if let Some(mut server_task) = self.server_task.take() {
            tokio::select! {
                biased;
                join_res = &mut server_task => {
                    join_res.context("Monitor server task failed")??;
                }
                _ = tokio::time::sleep(self.shutdown_grace_period) => {
                    server_task.abort();
                    let _ = server_task.await;
                    debug!("[Monitor] Aborted monitor server after shutdown grace period");
                }
            }
        }

        info!("[Monitor] Monitor server stopped");
        Ok(instant)
    }

    fn status(&self) -> &ServerStatus {
        &self.status
    }

    async fn validate_reload(&self, config: &crate::config::Config) -> Result<(), Error> {
        if !config.monitor().enabled() {
            anyhow::bail!("Cannot disable running Monitor server via hot-reload; restart required");
        }
        if let Some(token) = config.monitor().raw_auth_token()
            && token.trim().is_empty()
        {
            anyhow::bail!("[monitor].auth_token must not be empty when set");
        }
        if !crate::config::VALID_MONITOR_THEMES.contains(&config.monitor().theme()) {
            anyhow::bail!(
                "Invalid [monitor].theme '{}'; expected one of: {}",
                config.monitor().theme(),
                crate::config::VALID_MONITOR_THEMES.join(", ")
            );
        }
        Ok(())
    }

    async fn reload_config(&mut self, config: &crate::config::Config) -> Result<(), Error> {
        self.validate_reload(config).await?;
        let monitor = config.monitor();
        let new_token = monitor
            .auth_token()
            .map(|token| Arc::new(SecretBytes::from_slice(token.as_bytes())));
        let prev_token = self.auth_token.swap(Arc::new(new_token));
        let curr_token = self.auth_token.load();
        let token_changed = match (
            prev_token.as_ref().as_deref(),
            curr_token.as_ref().as_deref(),
        ) {
            (Some(a), Some(b)) => a[..] != b[..],
            (None, None) => false,
            _ => true,
        };
        if token_changed {
            // Revoke all active SSE streams immediately so clients holding an old or
            // unauthenticated session must re-authenticate with the updated token.
            let old_revocation = self
                .sse_revocation
                .swap(Arc::new(self.shutdown.child_token()));
            old_revocation.cancel();
        }
        self.default_theme
            .store(Arc::new(monitor.theme().to_string()));
        info!(
            "[Monitor] Hot-reloaded auth token and theme ({})",
            monitor.theme()
        );
        Ok(())
    }
}

fn build_router(state: MonitorState) -> Router {
    Router::new()
        .route("/", get(dashboard_page))
        .route("/api/status", get(api_status))
        .route("/api/history", get(api_history))
        .route("/api/events", get(api_events))
        .route("/api/security/ban", post(api_security_ban))
        .route("/api/security/unban", post(api_security_unban))
        .route("/metrics", get(prometheus_metrics))
        .route("/healthz", get(healthz))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_and_headers,
        ))
        .with_state(state)
}

fn escape_prom_label(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
    out
}

pub(crate) fn render_prometheus_metrics(metrics: &ServerMetrics) -> String {
    let snap = metrics.prometheus_snapshot();
    let dns = crate::net::dns::cache_stats();
    let uring = crate::net::io_uring_engine::stats();
    let mut out = String::with_capacity(2048);

    let _ = writeln!(out, "# HELP iway_info iWay build metadata.");
    let _ = writeln!(out, "# TYPE iway_info gauge");
    let _ = writeln!(
        out,
        "iway_info{{version=\"{}\",commit=\"{}\"}} 1",
        escape_prom_label(snap.version),
        escape_prom_label(snap.git_commit)
    );
    let _ = writeln!(out, "# HELP iway_uptime_seconds Process uptime in seconds.");
    let _ = writeln!(out, "# TYPE iway_uptime_seconds gauge");
    let _ = writeln!(out, "iway_uptime_seconds {}", snap.uptime_secs);
    let _ = writeln!(
        out,
        "# HELP iway_worker_threads Configured Tokio worker threads."
    );
    let _ = writeln!(out, "# TYPE iway_worker_threads gauge");
    let _ = writeln!(out, "iway_worker_threads {}", snap.worker_threads);
    let _ = writeln!(
        out,
        "# HELP iway_banned_ips Currently active banned IP addresses."
    );
    let _ = writeln!(out, "# TYPE iway_banned_ips gauge");
    let _ = writeln!(out, "iway_banned_ips {}", snap.active_bans);

    let series: [(&str, &str, u64); 36] = [
        (
            "iway_security_banned_rejections_total",
            "counter",
            snap.banned_rejections,
        ),
        ("iway_security_acl_blocks_total", "counter", snap.acl_blocks),
        ("iway_dns_cache_hits_total", "counter", dns.hits),
        ("iway_dns_cache_stale_hits_total", "counter", dns.stale_hits),
        ("iway_dns_cache_misses_total", "counter", dns.misses),
        (
            "iway_dns_cache_negative_hits_total",
            "counter",
            dns.negative_hits,
        ),
        ("iway_dns_cache_entries", "gauge", dns.entries as u64),
        (
            "iway_dns_cache_negative_entries",
            "gauge",
            dns.negative_entries as u64,
        ),
        ("iway_io_uring_enabled", "gauge", u64::from(uring.enabled)),
        ("iway_io_uring_ops_total", "counter", uring.ops_submitted),
        (
            "iway_io_uring_splice_bytes_total",
            "counter",
            uring.splice_bytes,
        ),
        (
            "iway_tuic_active_connections",
            "gauge",
            snap.tuic.active_connections as u64,
        ),
        (
            "iway_tuic_connections_total",
            "counter",
            snap.tuic.total_connections,
        ),
        (
            "iway_tuic_handshake_failures_total",
            "counter",
            snap.tuic.handshake_failures,
        ),
        (
            "iway_tuic_auth_successes_total",
            "counter",
            snap.tuic.auth_successes,
        ),
        (
            "iway_tuic_auth_failures_total",
            "counter",
            snap.tuic.auth_failures,
        ),
        (
            "iway_tuic_active_tcp_relays",
            "gauge",
            snap.tuic.active_tcp_relays as u64,
        ),
        (
            "iway_tuic_tcp_relays_total",
            "counter",
            snap.tuic.total_tcp_relays,
        ),
        (
            "iway_tuic_tcp_dial_failures_total",
            "counter",
            snap.tuic.tcp_dial_failures,
        ),
        (
            "iway_tuic_active_udp_sessions",
            "gauge",
            snap.tuic.active_udp_sessions as u64,
        ),
        (
            "iway_tuic_udp_sessions_total",
            "counter",
            snap.tuic.total_udp_sessions,
        ),
        (
            "iway_tuic_udp_packets_tx_total",
            "counter",
            snap.tuic.udp_packets_tx,
        ),
        (
            "iway_tuic_udp_packets_rx_total",
            "counter",
            snap.tuic.udp_packets_rx,
        ),
        ("iway_tuic_bytes_tx_total", "counter", snap.tuic.bytes_tx),
        ("iway_tuic_bytes_rx_total", "counter", snap.tuic.bytes_rx),
        (
            "iway_trojan_active_connections",
            "gauge",
            snap.trojan.active_connections as u64,
        ),
        (
            "iway_trojan_connections_total",
            "counter",
            snap.trojan.total_connections,
        ),
        (
            "iway_trojan_tls_handshake_failures_total",
            "counter",
            snap.trojan.tls_handshake_failures,
        ),
        (
            "iway_trojan_auth_successes_total",
            "counter",
            snap.trojan.auth_successes,
        ),
        (
            "iway_trojan_plaintext_fallbacks_total",
            "counter",
            snap.trojan.plaintext_fallbacks,
        ),
        (
            "iway_trojan_tls_fallbacks_total",
            "counter",
            snap.trojan.tls_fallbacks,
        ),
        (
            "iway_trojan_active_tcp_relays",
            "gauge",
            snap.trojan.active_tcp_relays as u64,
        ),
        (
            "iway_trojan_tcp_relays_total",
            "counter",
            snap.trojan.total_tcp_relays,
        ),
        (
            "iway_trojan_tcp_dial_failures_total",
            "counter",
            snap.trojan.tcp_dial_failures,
        ),
        (
            "iway_trojan_active_udp_sessions",
            "gauge",
            snap.trojan.active_udp_sessions as u64,
        ),
        (
            "iway_trojan_udp_sessions_total",
            "counter",
            snap.trojan.total_udp_sessions,
        ),
    ];
    for (name, kind, val) in series {
        let _ = writeln!(out, "# TYPE {name} {kind}\n{name} {val}");
    }
    let _ = writeln!(
        out,
        "# TYPE iway_trojan_bytes_tx_total counter\niway_trojan_bytes_tx_total {}",
        snap.trojan.bytes_tx
    );
    let _ = writeln!(
        out,
        "# TYPE iway_trojan_bytes_rx_total counter\niway_trojan_bytes_rx_total {}",
        snap.trojan.bytes_rx
    );

    for (name, val) in [
        ("iway_process_rss_bytes", snap.process.rss_bytes),
        (
            "iway_process_open_fds",
            snap.process.open_fds.map(|v| v as u64),
        ),
        ("iway_process_fd_limit", snap.process.fd_limit),
    ] {
        if let Some(v) = val {
            let _ = writeln!(out, "# TYPE {name} gauge\n{name} {v}");
        }
    }

    // TLS certificate expiry metrics
    let certs_with_expiry: Vec<_> = snap
        .certificates
        .iter()
        .filter_map(|c| c.expires_at_secs.map(|ts| (&c.protocol, ts)))
        .collect();
    if !certs_with_expiry.is_empty() {
        let _ = writeln!(out, "# TYPE iway_tls_cert_expiry_timestamp_seconds gauge");
        for (protocol, ts) in certs_with_expiry {
            let _ = writeln!(
                out,
                "iway_tls_cert_expiry_timestamp_seconds{{protocol=\"{}\"}} {ts}",
                escape_prom_label(protocol)
            );
        }
    }

    out
}

async fn prometheus_metrics(State(state): State<MonitorState>) -> Response {
    let body = render_prometheus_metrics(&state.metrics);
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    resp
}

#[derive(Serialize)]
struct HealthPayload {
    status: &'static str,
    version: &'static str,
    git_commit: &'static str,
    uptime_secs: u64,
}

async fn healthz(State(state): State<MonitorState>) -> impl IntoResponse {
    let healthy = state.metrics.all_servers_running();
    let code = if healthy {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        code,
        Json(HealthPayload {
            status: if healthy { "ok" } else { "degraded" },
            version: crate::VERSION,
            git_commit: crate::GIT_COMMIT,
            uptime_secs: state.metrics.uptime_secs(),
        }),
    )
}

async fn api_status(State(state): State<MonitorState>) -> impl IntoResponse {
    Json(state.metrics.status_payload())
}

async fn api_history(State(state): State<MonitorState>, uri: Uri) -> impl IntoResponse {
    let range_str = uri
        .query()
        .and_then(|q| q.split('&').find_map(|pair| pair.strip_prefix("range=")));
    let range = HistoryRange::parse(range_str);
    Json(state.metrics.history_payload(range))
}

#[derive(Deserialize)]
struct BanRequest {
    ip: String,
    duration_secs: Option<u64>,
    reason: Option<String>,
}

#[derive(Deserialize)]
struct UnbanRequest {
    ip: String,
}

#[derive(Serialize)]
struct SecurityActionResponse {
    ok: bool,
    message: String,
}

async fn api_security_ban(
    State(state): State<MonitorState>,
    Json(payload): Json<BanRequest>,
) -> impl IntoResponse {
    let Ok(ip) = payload
        .ip
        .trim()
        .parse::<IpAddr>()
        .map(|ip| ip.to_canonical())
    else {
        return (
            StatusCode::BAD_REQUEST,
            Json(SecurityActionResponse {
                ok: false,
                message: "Invalid IP address".to_string(),
            }),
        );
    };
    let duration = payload.duration_secs.unwrap_or(900).clamp(60, 86_400 * 7);
    let reason = payload
        .reason
        .filter(|r| !r.trim().is_empty())
        .unwrap_or_else(|| "Manual ban from Monitor".to_string());
    state.metrics.ban_ip(ip, duration, reason, false);
    info!("[Monitor] Manually banned IP {} for {}s", ip, duration);
    (
        StatusCode::OK,
        Json(SecurityActionResponse {
            ok: true,
            message: format!("Banned {ip} for {duration}s"),
        }),
    )
}

async fn api_security_unban(
    State(state): State<MonitorState>,
    Json(payload): Json<UnbanRequest>,
) -> impl IntoResponse {
    let Ok(ip) = payload
        .ip
        .trim()
        .parse::<IpAddr>()
        .map(|ip| ip.to_canonical())
    else {
        return (
            StatusCode::BAD_REQUEST,
            Json(SecurityActionResponse {
                ok: false,
                message: "Invalid IP address".to_string(),
            }),
        );
    };
    let removed = state.metrics.unban_ip(ip);
    if removed {
        info!("[Monitor] Manually unbanned IP {}", ip);
    }
    (
        StatusCode::OK,
        Json(SecurityActionResponse {
            ok: true,
            message: if removed {
                format!("Unbanned {ip}")
            } else {
                format!("{ip} was not banned")
            },
        }),
    )
}

struct CancelOnToken<S> {
    inner: S,
    cancelled: std::pin::Pin<Box<tokio_util::sync::WaitForCancellationFutureOwned>>,
}

impl<S: tokio_stream::Stream + Unpin> tokio_stream::Stream for CancelOnToken<S> {
    type Item = S::Item;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        if self.cancelled.as_mut().poll(cx).is_ready() {
            return std::task::Poll::Ready(None);
        }
        std::pin::Pin::new(&mut self.inner).poll_next(cx)
    }
}

async fn api_events(State(state): State<MonitorState>) -> Response {
    let Ok(permit) = Arc::clone(&state.sse_slots).try_acquire_owned() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "Too many active monitor clients",
        )
            .into_response();
    };

    let cancel_token = state.sse_revocation.load_full().as_ref().clone();
    let initial_payload =
        serde_json::to_string(&state.metrics.status_payload()).unwrap_or_else(|_| "{}".to_string());
    let rx = state.tx.subscribe();

    let initial_stream = tokio_stream::once(Ok::<Event, Infallible>(
        Event::default().event("init").data(initial_payload),
    ));

    let live_stream = BroadcastStream::new(rx).filter_map(move |item| {
        let _keep_permit: &OwnedSemaphorePermit = &permit;
        match item {
            Ok(data) => Some(Ok::<Event, Infallible>(
                Event::default().event("tick").data(data),
            )),
            Err(_) => None,
        }
    });

    let stream = CancelOnToken {
        inner: initial_stream.chain(live_stream),
        cancelled: Box::pin(cancel_token.cancelled_owned()),
    };
    Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
        .into_response()
}

async fn dashboard_page(State(state): State<MonitorState>) -> Html<String> {
    let snapshot = state.metrics.snapshot();
    let theme = state.default_theme.load();
    Html(render_dashboard_html(&snapshot, theme.as_str()))
}

#[cfg(test)]
mod tests {
    use super::auth::{MONITOR_AUTH_MAX_FAILURES, verify_authorization_header};
    use super::*;
    use crate::metrics::ClientEventKind;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    #[test]
    fn verifies_bearer_and_basic_authorization() {
        let secret = b"top-secret";
        assert!(verify_authorization_header("Bearer top-secret", secret));
        assert!(!verify_authorization_header("Bearer wrong", secret));
        // base64("admin:top-secret") == "YWRtaW46dG9wLXNlY3JldA=="
        assert!(verify_authorization_header(
            "Basic YWRtaW46dG9wLXNlY3JldA==",
            secret
        ));
        assert!(!verify_authorization_header(
            "Basic YWRtaW46d3Jvbmc=",
            secret
        ));
    }

    #[test]
    fn dashboard_html_escapes_and_renders_metrics() {
        let metrics = ServerMetrics::new();
        metrics.register_server("TUIC <v5>", "[::]:443", "Running");
        metrics.record_client_event(
            "Trojan",
            ClientEventKind::AuthFailed,
            "203.0.113.42:54321".parse().unwrap(),
            "Invalid Trojan password hash",
        );
        let html = render_dashboard_html(&metrics.snapshot(), "nord");
        assert!(html.contains("iWay Runtime Monitor"));
        assert!(html.contains("TUIC &lt;v5&gt;"));
        assert!(html.contains("/api/events"));
        assert!(html.contains("data-theme=\"nord\""));
        assert!(html.contains("id=\"theme-select\""));
        assert!(html.contains("id=\"density-btn\""));
        assert!(html.contains("id=\"tab-clients\""));
        assert!(html.contains("id=\"tab-events\""));
        assert!(html.contains("id=\"failures-only-btn\""));
        assert!(html.contains("id=\"hold-pill\""));
        assert!(html.contains("id=\"conn-table\""));
        assert!(html.contains("id=\"bw-crosshair\""));
        assert!(html.contains("id=\"conn-crosshair\""));
        assert!(html.contains("id=\"bw-tip\""));
        assert!(html.contains("id=\"conn-tip\""));
        assert!(html.contains("data-range=\"24h\""));
        assert!(html.contains("data-range=\"7d\""));
        assert!(html.contains("id=\"export-csv-btn\""));
        assert!(html.contains("id=\"export-json-btn\""));
        assert!(html.contains("id=\"health-strip\""));
        assert!(html.contains("/api/history?range="));
    }

    #[tokio::test]
    async fn monitor_server_serves_dashboard_status_and_enforces_auth() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let metrics = Arc::new(ServerMetrics::new());
        metrics.register_server("TUIC v5", "[::]:443", "Running");
        let _incoming =
            metrics.track_incoming("TUIC v5", "192.0.2.55:50000".parse().unwrap(), "Active");
        let _outgoing = metrics.track_outgoing(
            "TUIC TCP",
            "192.0.2.55:50000",
            "example.com:443",
            "Relaying",
            Some(_incoming.entry()),
        );
        metrics.record_client_connection("198.51.100.99".parse().unwrap(), "TUIC v5");
        metrics.record_client_event(
            "TUIC v5",
            ClientEventKind::AuthFailed,
            "198.51.100.99:40001".parse().unwrap(),
            "Invalid authentication token",
        );
        metrics.record_client_event(
            "Trojan",
            ClientEventKind::HandshakeFailed,
            "198.51.100.99:40002".parse().unwrap(),
            "TLS handshake timed out",
        );
        let shutdown = CancellationToken::new();
        let (tx, _rx) = broadcast::channel(8);
        let state = MonitorState {
            metrics: Arc::clone(&metrics),
            tx,
            auth_token: Arc::new(ArcSwap::from_pointee(Some(Arc::new(
                SecretBytes::from_slice(b"secret123"),
            )))),
            auth_rate: Arc::new(DashMap::new()),
            sse_slots: Arc::new(Semaphore::new(4)),
            sse_revocation: Arc::new(ArcSwap::from_pointee(shutdown.child_token())),
            default_theme: Arc::new(ArcSwap::from_pointee("midnight".to_string())),
        };

        let server_shutdown = shutdown.clone();
        let server_task = tokio::spawn(async move {
            axum::serve(listener, build_router(state))
                .with_graceful_shutdown(async move {
                    server_shutdown.cancelled().await;
                })
                .await
                .unwrap();
        });

        // Unauthenticated request should receive 401
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /api/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut unauth_resp = String::new();
        tokio::time::timeout(
            Duration::from_secs(2),
            stream.read_to_string(&mut unauth_resp),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(unauth_resp.starts_with("HTTP/1.1 401"));
        assert!(
            unauth_resp
                .to_ascii_lowercase()
                .contains("www-authenticate: basic")
        );

        // Authenticated request to /healthz should return 200 OK
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(
                b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret123\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut health_resp = String::new();
        tokio::time::timeout(
            Duration::from_secs(2),
            stream.read_to_string(&mut health_resp),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(health_resp.starts_with("HTTP/1.1 200"));
        assert!(health_resp.contains("\"status\":\"ok\""));

        // Authenticated request to /api/status should return 200 JSON
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(
                b"GET /api/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret123\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut ok_resp = String::new();
        tokio::time::timeout(Duration::from_secs(2), stream.read_to_string(&mut ok_resp))
            .await
            .unwrap()
            .unwrap();
        assert!(ok_resp.starts_with("HTTP/1.1 200"));
        assert!(ok_resp.contains("\"TUIC v5\""));
        assert!(ok_resp.contains("192.0.2.55:50000"));
        assert!(ok_resp.contains("example.com:443"));
        assert!(ok_resp.contains("\"clients\""));
        assert!(ok_resp.contains("\"recent_client_events\""));
        assert!(ok_resp.contains("198.51.100.99"));
        assert!(ok_resp.contains("Invalid authentication token"));
        assert!(ok_resp.contains("TLS handshake timed out"));

        // Authenticated request to /api/history?range=24h should return 200 JSON
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(
                b"GET /api/history?range=24h HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret123\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut hist_resp = String::new();
        tokio::time::timeout(
            Duration::from_secs(2),
            stream.read_to_string(&mut hist_resp),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(hist_resp.starts_with("HTTP/1.1 200"));
        assert!(hist_resp.contains("\"range\":\"24h\""));
        assert!(hist_resp.contains("\"window_secs\":86400"));

        // Authenticated POST /api/security/ban and /unban should manage IP bans
        let ban_body = r#"{"ip":"198.51.100.99","duration_secs":600}"#;
        let ban_req = format!(
            "POST /api/security/ban HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret123\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            ban_body.len(),
            ban_body
        );
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(ban_req.as_bytes()).await.unwrap();
        let mut ban_resp = String::new();
        tokio::time::timeout(Duration::from_secs(2), stream.read_to_string(&mut ban_resp))
            .await
            .unwrap()
            .unwrap();
        assert!(ban_resp.starts_with("HTTP/1.1 200"));
        assert!(metrics.is_ip_banned("198.51.100.99".parse().unwrap()));

        let unban_body = r#"{"ip":"198.51.100.99"}"#;
        let unban_req = format!(
            "POST /api/security/unban HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret123\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            unban_body.len(),
            unban_body
        );
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(unban_req.as_bytes()).await.unwrap();
        let mut unban_resp = String::new();
        tokio::time::timeout(
            Duration::from_secs(2),
            stream.read_to_string(&mut unban_resp),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(unban_resp.starts_with("HTTP/1.1 200"));
        assert!(!metrics.is_ip_banned("198.51.100.99".parse().unwrap()));

        // Authenticated request to / should render HTML dashboard
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(
                b"GET / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret123\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut html_resp = String::new();
        tokio::time::timeout(
            Duration::from_secs(2),
            stream.read_to_string(&mut html_resp),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(html_resp.starts_with("HTTP/1.1 200"));
        assert!(html_resp.contains("iWay Runtime Monitor"));

        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn monitor_auth_rate_limits_repeated_failures() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let metrics = Arc::new(ServerMetrics::new());
        let shutdown = CancellationToken::new();
        let (tx, _rx) = broadcast::channel(4);
        let state = MonitorState {
            metrics,
            tx,
            auth_token: Arc::new(ArcSwap::from_pointee(Some(Arc::new(
                SecretBytes::from_slice(b"real-secret"),
            )))),
            auth_rate: Arc::new(DashMap::new()),
            sse_slots: Arc::new(Semaphore::new(4)),
            sse_revocation: Arc::new(ArcSwap::from_pointee(shutdown.child_token())),
            default_theme: Arc::new(ArcSwap::from_pointee("midnight".to_string())),
        };

        let server_shutdown = shutdown.clone();
        let server_task = tokio::spawn(async move {
            axum::serve(
                listener,
                build_router(state).into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                server_shutdown.cancelled().await;
            })
            .await
            .unwrap();
        });

        for _ in 0..MONITOR_AUTH_MAX_FAILURES {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            stream
                .write_all(
                    b"GET /api/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer wrong\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            let mut resp = String::new();
            tokio::time::timeout(Duration::from_secs(2), stream.read_to_string(&mut resp))
                .await
                .unwrap()
                .unwrap();
            assert!(resp.starts_with("HTTP/1.1 401"));
        }

        // Next attempt should be rate-limited with 429 Too Many Requests
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(
                b"GET /api/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer real-secret\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut resp = String::new();
        tokio::time::timeout(Duration::from_secs(2), stream.read_to_string(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert!(resp.starts_with("HTTP/1.1 429"));
        assert!(resp.to_ascii_lowercase().contains("retry-after:"));

        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .unwrap()
            .unwrap();
    }

    #[test]
    fn prometheus_metrics_includes_security_acl_and_dns_cache_series() {
        let metrics = ServerMetrics::new();
        let peer: SocketAddr = "198.51.100.12:12345".parse().unwrap();
        metrics.record_acl_block("Trojan", peer, "Blocked TCP target 10.0.0.1:80");

        let body = render_prometheus_metrics(&metrics);
        assert!(body.contains("iway_security_banned_rejections_total 0"));
        assert!(body.contains("iway_security_acl_blocks_total 1"));
        assert!(body.contains("iway_dns_cache_hits_total "));
        assert!(body.contains("iway_dns_cache_stale_hits_total "));
        assert!(body.contains("iway_dns_cache_misses_total "));
        assert!(body.contains("iway_dns_cache_negative_hits_total "));
        assert!(body.contains("iway_dns_cache_entries "));
        assert!(body.contains("iway_dns_cache_negative_entries "));
        assert!(body.contains("iway_io_uring_enabled "));
        assert!(body.contains("iway_io_uring_ops_total "));
        assert!(body.contains("iway_io_uring_splice_bytes_total "));
    }

    #[test]
    fn basic_auth_base64_rejects_mid_stream_padding_and_malformed_quanta() {
        // RFC 4648 §3.5 counterexample: padding `=` in a non-final 4-byte quantum must be rejected.
        // "QQ==" decodes to "A", so "QQ==OnNlY3JldA==" would wrongly decode to "A:secret" if not rejected.
        assert!(!auth::verify_authorization_header(
            "Basic QQ==OnNlY3JldA==",
            b"secret"
        ));
        assert!(!auth::verify_authorization_header("Basic ==AA", b""));
        assert!(!auth::verify_authorization_header("Basic Q=AA", b""));
        assert!(auth::verify_authorization_header(
            "Basic dXNlcjpzZWNyZXQ=",
            b"secret"
        ));
        // RFC 9110 case-insensitive auth schemes.
        assert!(auth::verify_authorization_header(
            "bearer secret",
            b"secret"
        ));
        assert!(auth::verify_authorization_header(
            "basic dXNlcjpzZWNyZXQ=",
            b"secret"
        ));
    }

    #[tokio::test]
    async fn monitor_allows_reverse_proxy_host_and_blocks_cross_origin_post() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let (tx, _rx) = broadcast::channel(4);
        let state = MonitorState {
            metrics: Arc::new(ServerMetrics::new()),
            tx,
            auth_token: Arc::new(ArcSwap::from_pointee(None)),
            auth_rate: Arc::new(DashMap::new()),
            sse_slots: Arc::new(Semaphore::new(4)),
            sse_revocation: Arc::new(ArcSwap::from_pointee(shutdown.child_token())),
            default_theme: Arc::new(ArcSwap::from_pointee("midnight".to_string())),
        };
        let server_shutdown = shutdown.clone();
        let server_task = tokio::spawn(async move {
            axum::serve(listener, build_router(state))
                .with_graceful_shutdown(async move {
                    server_shutdown.cancelled().await;
                })
                .await
                .unwrap();
        });

        // Reverse-proxied Host header (e.g., Nginx/Caddy forwarding a domain to 127.0.0.1) must succeed.
        let mut s1 = TcpStream::connect(addr).await.unwrap();
        s1.write_all(
            b"GET /api/status HTTP/1.1\r\nHost: monitor.example.com\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut r1 = String::new();
        tokio::time::timeout(Duration::from_secs(2), s1.read_to_string(&mut r1))
            .await
            .unwrap()
            .unwrap();
        assert!(r1.starts_with("HTTP/1.1 200"), "expected 200, got {r1}");

        // Same-origin POST behind default reverse proxy (Host rewritten, Sec-Fetch-Site: same-origin) succeeds.
        let body = r#"{"ip":"198.51.100.1","duration_secs":60}"#;
        let same_origin_req = format!(
            "POST /api/security/ban HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: https://monitor.example.com\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            addr.port(),
            body.len(),
            body
        );
        let mut s2 = TcpStream::connect(addr).await.unwrap();
        s2.write_all(same_origin_req.as_bytes()).await.unwrap();
        let mut r2 = String::new();
        tokio::time::timeout(Duration::from_secs(2), s2.read_to_string(&mut r2))
            .await
            .unwrap()
            .unwrap();
        assert!(r2.starts_with("HTTP/1.1 200"), "expected 200, got {r2}");

        // Cross-origin POST must be rejected.
        let cross_origin_req = format!(
            "POST /api/security/ban HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: https://evil.example\r\nSec-Fetch-Site: cross-site\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            addr.port(),
            body.len(),
            body
        );
        let mut s3 = TcpStream::connect(addr).await.unwrap();
        s3.write_all(cross_origin_req.as_bytes()).await.unwrap();
        let mut r3 = String::new();
        tokio::time::timeout(Duration::from_secs(2), s3.read_to_string(&mut r3))
            .await
            .unwrap()
            .unwrap();
        assert!(r3.starts_with("HTTP/1.1 403"), "expected 403, got {r3}");

        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .unwrap()
            .unwrap();
    }
}
