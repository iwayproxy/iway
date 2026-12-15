mod auth;
mod dashboard;
mod prometheus;
mod routes;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Error, Result, bail};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use tokio::net::TcpListener;
use tokio::sync::{
    Semaphore, broadcast,
    watch::{self, Receiver},
};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::authenticate::tuic::SecretBytes;
use crate::metrics::ServerMetrics;

use super::{Server, ServerStatus, wait_for_shutdown};
use auth::AuthRateLimiter;
use routes::build_router;

#[derive(Clone)]
struct MonitorState {
    metrics: Arc<ServerMetrics>,
    tx: broadcast::Sender<String>,
    auth_token: Arc<ArcSwap<Option<Arc<SecretBytes>>>>,
    auth_rate: Arc<AuthRateLimiter>,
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
    refresh_interval_tx: watch::Sender<Duration>,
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
        let refresh_interval = monitor.refresh_interval();
        let (refresh_interval_tx, _) = watch::channel(refresh_interval);

        Ok(Self {
            name: "Monitor",
            listen_addr,
            auth_token,
            default_theme: Arc::new(ArcSwap::from_pointee(monitor.theme().to_string())),
            refresh_interval,
            refresh_interval_tx,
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

fn make_skip_interval(period: Duration) -> tokio::time::Interval {
    let mut ticker = tokio::time::interval(period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    ticker
}

fn spawn_sampler_task(
    metrics: Arc<ServerMetrics>,
    tx: broadcast::Sender<String>,
    shutdown: CancellationToken,
    mut refresh_interval_rx: watch::Receiver<Duration>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut current_interval = *refresh_interval_rx.borrow();
        let mut ticker = make_skip_interval(current_interval);
        ticker.tick().await;

        loop {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => break,
                Ok(()) = refresh_interval_rx.changed() => {
                    let updated = *refresh_interval_rx.borrow();
                    if updated != current_interval {
                        current_interval = updated;
                        ticker = make_skip_interval(current_interval);
                        ticker.tick().await;
                    }
                }
                _ = ticker.tick() => {
                    if tx.receiver_count() > 0 {
                        let snapshot = metrics.sample();
                        if let Ok(json) = serde_json::to_string(&snapshot) {
                            let _ = tx.send(json);
                        }
                    } else {
                        // Zero-allocation atomic-only history update while no browser is connected.
                        metrics.record_history_sample();
                    }
                }
            }
        }
    })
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
        self.status().ensure_initialized()?;

        let listener = self
            .listener
            .take()
            .context("Monitor listener not initialized; call init() first")?;

        let (tx, _rx) = broadcast::channel::<String>(32);
        let state = MonitorState {
            metrics: Arc::clone(&self.metrics),
            tx: tx.clone(),
            auth_token: Arc::clone(&self.auth_token),
            auth_rate: Arc::new(AuthRateLimiter::new()),
            sse_slots: Arc::new(Semaphore::new(self.max_clients.max(1))),
            sse_revocation: Arc::clone(&self.sse_revocation),
            default_theme: Arc::clone(&self.default_theme),
        };

        // Prime the history buffer with an initial sample so the page renders populated immediately.
        self.metrics.record_history_sample();

        self.sampler_task = Some(spawn_sampler_task(
            Arc::clone(&self.metrics),
            tx,
            self.shutdown.clone(),
            self.refresh_interval_tx.subscribe(),
        ));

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
            bail!("Cannot disable running Monitor server via hot-reload; restart required");
        }
        if let Some(token) = config.monitor().raw_auth_token()
            && token.trim().is_empty()
        {
            bail!("[monitor].auth_token must not be empty when set");
        }
        if config.monitor().refresh_interval() < Duration::from_millis(100) {
            bail!("[monitor].refresh_interval_ms must be at least 100");
        }
        if !crate::config::VALID_MONITOR_THEMES.contains(&config.monitor().theme()) {
            bail!(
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
        let new_token = Arc::new(
            monitor
                .auth_token()
                .map(|token| Arc::new(SecretBytes::from_slice(token.as_bytes()))),
        );
        let prev_token = self.auth_token.swap(Arc::clone(&new_token));
        let token_changed = match (prev_token.as_deref(), new_token.as_deref()) {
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
        let next_interval = monitor.refresh_interval();
        if next_interval != self.refresh_interval {
            self.refresh_interval = next_interval;
            let _ = self.refresh_interval_tx.send(next_interval);
        }
        info!(
            "[Monitor] Hot-reloaded auth token, theme ({}), and refresh_interval ({:?})",
            monitor.theme(),
            self.refresh_interval
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::auth::{MONITOR_AUTH_MAX_FAILURES, verify_authorization_header};
    use super::dashboard::render_dashboard_html;
    use super::prometheus::render_prometheus_metrics;
    use super::*;
    use crate::metrics::ClientEventKind;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    async fn spawn_test_monitor(
        metrics: Arc<ServerMetrics>,
        auth_token: Option<&[u8]>,
        with_connect_info: bool,
    ) -> (SocketAddr, CancellationToken, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let (tx, _rx) = broadcast::channel(8);
        let state = MonitorState {
            metrics,
            tx,
            auth_token: Arc::new(ArcSwap::from_pointee(
                auth_token.map(|t| Arc::new(SecretBytes::from_slice(t))),
            )),
            auth_rate: Arc::new(AuthRateLimiter::new()),
            sse_slots: Arc::new(Semaphore::new(4)),
            sse_revocation: Arc::new(ArcSwap::from_pointee(shutdown.child_token())),
            default_theme: Arc::new(ArcSwap::from_pointee("midnight".to_string())),
        };
        let server_shutdown = shutdown.clone();
        let task = tokio::spawn(async move {
            let app = build_router(state);
            if with_connect_info {
                axum::serve(
                    listener,
                    app.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(async move {
                    server_shutdown.cancelled().await;
                })
                .await
                .unwrap();
            } else {
                axum::serve(listener, app)
                    .with_graceful_shutdown(async move {
                        server_shutdown.cancelled().await;
                    })
                    .await
                    .unwrap();
            }
        });
        (addr, shutdown, task)
    }

    async fn send_raw_http(addr: SocketAddr, request: &str) -> String {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut resp = String::new();
        tokio::time::timeout(Duration::from_secs(2), stream.read_to_string(&mut resp))
            .await
            .unwrap()
            .unwrap();
        resp
    }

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
        let (addr, shutdown, server_task) =
            spawn_test_monitor(Arc::clone(&metrics), Some(b"secret123"), false).await;

        let unauth_resp = send_raw_http(
            addr,
            "GET /api/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(unauth_resp.starts_with("HTTP/1.1 401"));
        assert!(
            unauth_resp
                .to_ascii_lowercase()
                .contains("www-authenticate: basic")
        );

        let health_resp = send_raw_http(
            addr,
            "GET /healthz HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret123\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(health_resp.starts_with("HTTP/1.1 200"));
        assert!(health_resp.contains("\"status\":\"ok\""));

        let ok_resp = send_raw_http(
            addr,
            "GET /api/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret123\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(ok_resp.starts_with("HTTP/1.1 200"));
        assert!(ok_resp.contains("\"TUIC v5\""));
        assert!(ok_resp.contains("192.0.2.55:50000"));
        assert!(ok_resp.contains("example.com:443"));
        assert!(ok_resp.contains("\"clients\""));
        assert!(ok_resp.contains("\"recent_client_events\""));
        assert!(ok_resp.contains("198.51.100.99"));
        assert!(ok_resp.contains("Invalid authentication token"));
        assert!(ok_resp.contains("TLS handshake timed out"));

        let hist_resp = send_raw_http(
            addr,
            "GET /api/history?range=24h HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret123\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(hist_resp.starts_with("HTTP/1.1 200"));
        assert!(hist_resp.contains("\"range\":\"24h\""));
        assert!(hist_resp.contains("\"window_secs\":86400"));

        let ban_body = r#"{"ip":"198.51.100.99","duration_secs":600}"#;
        let ban_resp = send_raw_http(
            addr,
            &format!(
                "POST /api/security/ban HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret123\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                ban_body.len(),
                ban_body
            ),
        )
        .await;
        assert!(ban_resp.starts_with("HTTP/1.1 200"));
        assert!(metrics.is_ip_banned("198.51.100.99".parse().unwrap()));

        let unban_body = r#"{"ip":"198.51.100.99"}"#;
        let unban_resp = send_raw_http(
            addr,
            &format!(
                "POST /api/security/unban HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret123\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                unban_body.len(),
                unban_body
            ),
        )
        .await;
        assert!(unban_resp.starts_with("HTTP/1.1 200"));
        assert!(!metrics.is_ip_banned("198.51.100.99".parse().unwrap()));

        let html_resp = send_raw_http(
            addr,
            "GET / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret123\r\nConnection: close\r\n\r\n",
        )
        .await;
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
        let (addr, shutdown, server_task) =
            spawn_test_monitor(Arc::new(ServerMetrics::new()), Some(b"real-secret"), true).await;

        for _ in 0..MONITOR_AUTH_MAX_FAILURES {
            let resp = send_raw_http(
                addr,
                "GET /api/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer wrong\r\nConnection: close\r\n\r\n",
            )
            .await;
            assert!(resp.starts_with("HTTP/1.1 401"));
        }

        let resp = send_raw_http(
            addr,
            "GET /api/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer real-secret\r\nConnection: close\r\n\r\n",
        )
        .await;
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
        let (addr, shutdown, server_task) =
            spawn_test_monitor(Arc::new(ServerMetrics::new()), None, false).await;

        let r1 = send_raw_http(
            addr,
            "GET /api/status HTTP/1.1\r\nHost: monitor.example.com\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r1.starts_with("HTTP/1.1 200"), "expected 200, got {r1}");

        let body = r#"{"ip":"198.51.100.1","duration_secs":60}"#;
        let r2 = send_raw_http(
            addr,
            &format!(
                "POST /api/security/ban HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: https://monitor.example.com\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                addr.port(),
                body.len(),
                body
            ),
        )
        .await;
        assert!(r2.starts_with("HTTP/1.1 200"), "expected 200, got {r2}");

        let r3 = send_raw_http(
            addr,
            &format!(
                "POST /api/security/ban HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: https://evil.example\r\nSec-Fetch-Site: cross-site\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                addr.port(),
                body.len(),
                body
            ),
        )
        .await;
        assert!(r3.starts_with("HTTP/1.1 403"), "expected 403, got {r3}");

        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn monitor_hot_reloads_refresh_interval_and_exports_full_prometheus_metrics() {
        let initial_cfg: crate::config::Config = toml::from_str(
            r#"
[monitor]
enabled = true
listen_addr = "127.0.0.1:0"
refresh_interval_ms = 2000
theme = "midnight"
"#,
        )
        .unwrap();
        let metrics = Arc::new(ServerMetrics::new());
        metrics.register_server("TUIC v5", "[::]:443", "Running");
        metrics.register_server("Trojan", "[::]:8443", "Stopped");
        metrics
            .trojan
            .udp_packets_tx
            .fetch_add(7, std::sync::atomic::Ordering::Relaxed);
        metrics
            .trojan
            .udp_packets_rx
            .fetch_add(11, std::sync::atomic::Ordering::Relaxed);
        metrics
            .tuic
            .max_connections
            .store(512, std::sync::atomic::Ordering::Relaxed);

        let mut server =
            MonitorServer::new_with_config(Arc::new(initial_cfg), None, Arc::clone(&metrics))
                .unwrap();
        let rx = server.refresh_interval_tx.subscribe();
        assert_eq!(*rx.borrow(), Duration::from_millis(2000));

        let updated_cfg: crate::config::Config = toml::from_str(
            r#"
[monitor]
enabled = true
listen_addr = "127.0.0.1:0"
refresh_interval_ms = 500
theme = "nord"
"#,
        )
        .unwrap();
        server.reload_config(&updated_cfg).await.unwrap();
        assert_eq!(server.refresh_interval, Duration::from_millis(500));
        assert_eq!(*rx.borrow(), Duration::from_millis(500));

        let prom = render_prometheus_metrics(&metrics);
        assert!(prom.contains("# HELP iway_tx_bytes_per_second "));
        assert!(prom.contains("iway_tuic_max_connections 512"));
        assert!(prom.contains("iway_trojan_udp_packets_tx_total 7"));
        assert!(prom.contains("iway_trojan_udp_packets_rx_total 11"));
        assert!(prom.contains("iway_server_up{server=\"TUIC v5\"} 1"));
        assert!(prom.contains("iway_server_up{server=\"Trojan\"} 0"));
    }
}
