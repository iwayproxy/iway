mod auth;
mod dashboard;
mod prometheus;
mod routes;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Error, Result, bail};
use arc_swap::{ArcSwap, ArcSwapOption};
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
    auth_token: Arc<ArcSwapOption<SecretBytes>>,
    auth_rate: Arc<AuthRateLimiter>,
    sse_slots: Arc<Semaphore>,
    sse_revocation: Arc<ArcSwap<CancellationToken>>,
    default_theme: Arc<ArcSwap<String>>,
}

pub struct MonitorServer {
    name: &'static str,
    listen_addr: SocketAddr,
    auth_token: Arc<ArcSwapOption<SecretBytes>>,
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
            Arc::new(ArcSwapOption::new(monitor.auth_token().map(|token| {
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
        config.monitor().validate_runtime_fields()
    }

    async fn reload_config(&mut self, config: &crate::config::Config) -> Result<(), Error> {
        self.validate_reload(config).await?;
        let monitor = config.monitor();
        let new_token = monitor
            .auth_token()
            .map(|token| Arc::new(SecretBytes::from_slice(token.as_bytes())));
        let prev_token = self.auth_token.swap(new_token.clone());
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
    use super::auth::MONITOR_AUTH_MAX_FAILURES;
    use super::prometheus::render_prometheus_metrics;
    use super::*;
    use crate::metrics::ClientEventKind;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    struct TestMonitor {
        addr: SocketAddr,
        shutdown: CancellationToken,
        task: JoinHandle<()>,
    }

    impl TestMonitor {
        async fn spawn(metrics: Arc<ServerMetrics>, auth_token: Option<&[u8]>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let shutdown = CancellationToken::new();
            let (tx, _rx) = broadcast::channel(8);
            let state = MonitorState {
                metrics,
                tx,
                auth_token: Arc::new(ArcSwapOption::new(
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
                axum::serve(
                    listener,
                    app.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(async move {
                    server_shutdown.cancelled().await;
                })
                .await
                .unwrap();
            });
            Self {
                addr,
                shutdown,
                task,
            }
        }

        async fn send(&self, request: &str) -> String {
            let mut stream = TcpStream::connect(self.addr).await.unwrap();
            stream.write_all(request.as_bytes()).await.unwrap();
            let mut resp = String::new();
            tokio::time::timeout(Duration::from_secs(2), stream.read_to_string(&mut resp))
                .await
                .unwrap()
                .unwrap();
            resp
        }

        async fn get(&self, path: &str, headers: &str) -> String {
            self.send(&format!(
                "GET {path} HTTP/1.1\r\n{headers}Connection: close\r\n\r\n"
            ))
            .await
        }

        async fn post_json(&self, path: &str, headers: &str, body: &str) -> String {
            self.send(&format!(
                "POST {path} HTTP/1.1\r\n{headers}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ))
            .await
        }

        async fn stop(self) {
            self.shutdown.cancel();
            tokio::time::timeout(Duration::from_secs(2), self.task)
                .await
                .unwrap()
                .unwrap();
        }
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
        let mon = TestMonitor::spawn(Arc::clone(&metrics), Some(b"secret123")).await;
        let auth = "Host: localhost\r\nAuthorization: Bearer secret123\r\n";

        let unauth_resp = mon.get("/api/status", "Host: localhost\r\n").await;
        assert!(unauth_resp.starts_with("HTTP/1.1 401"));
        assert!(
            unauth_resp
                .to_ascii_lowercase()
                .contains("www-authenticate: basic")
        );

        let health_resp = mon.get("/healthz", auth).await;
        assert!(health_resp.starts_with("HTTP/1.1 200"));
        assert!(health_resp.contains("\"status\":\"ok\""));

        let ok_resp = mon.get("/api/status", auth).await;
        assert!(ok_resp.starts_with("HTTP/1.1 200"));
        assert!(ok_resp.contains("\"TUIC v5\""));
        assert!(ok_resp.contains("192.0.2.55:50000"));
        assert!(ok_resp.contains("example.com:443"));
        assert!(ok_resp.contains("\"clients\""));
        assert!(ok_resp.contains("\"recent_client_events\""));
        assert!(ok_resp.contains("198.51.100.99"));
        assert!(ok_resp.contains("Invalid authentication token"));
        assert!(ok_resp.contains("TLS handshake timed out"));

        let hist_resp = mon.get("/api/history?range=24h", auth).await;
        assert!(hist_resp.starts_with("HTTP/1.1 200"));
        assert!(hist_resp.contains("\"range\":\"24h\""));
        assert!(hist_resp.contains("\"window_secs\":86400"));

        let ban_resp = mon
            .post_json(
                "/api/security/ban",
                auth,
                r#"{"ip":"198.51.100.99","duration_secs":600}"#,
            )
            .await;
        assert!(ban_resp.starts_with("HTTP/1.1 200"));
        assert!(metrics.is_ip_banned("198.51.100.99".parse().unwrap()));

        let unban_resp = mon
            .post_json("/api/security/unban", auth, r#"{"ip":"198.51.100.99"}"#)
            .await;
        assert!(unban_resp.starts_with("HTTP/1.1 200"));
        assert!(!metrics.is_ip_banned("198.51.100.99".parse().unwrap()));

        let html_resp = mon.get("/", auth).await;
        assert!(html_resp.starts_with("HTTP/1.1 200"));
        assert!(html_resp.contains("iWay Runtime Monitor"));

        mon.stop().await;
    }

    #[tokio::test]
    async fn monitor_auth_rate_limits_repeated_failures() {
        let mon = TestMonitor::spawn(Arc::new(ServerMetrics::new()), Some(b"real-secret")).await;

        for _ in 0..MONITOR_AUTH_MAX_FAILURES {
            let resp = mon
                .get(
                    "/api/status",
                    "Host: localhost\r\nAuthorization: Bearer wrong\r\n",
                )
                .await;
            assert!(resp.starts_with("HTTP/1.1 401"));
        }

        let resp = mon
            .get(
                "/api/status",
                "Host: localhost\r\nAuthorization: Bearer real-secret\r\n",
            )
            .await;
        assert!(resp.starts_with("HTTP/1.1 429"));
        assert!(resp.to_ascii_lowercase().contains("retry-after:"));

        mon.stop().await;
    }

    #[tokio::test]
    async fn monitor_allows_reverse_proxy_host_and_blocks_cross_origin_post() {
        let mon = TestMonitor::spawn(Arc::new(ServerMetrics::new()), None).await;

        let r1 = mon
            .get("/api/status", "Host: monitor.example.com\r\n")
            .await;
        assert!(r1.starts_with("HTTP/1.1 200"), "expected 200, got {r1}");

        let body = r#"{"ip":"198.51.100.1","duration_secs":60}"#;
        let r2 = mon
            .post_json(
                "/api/security/ban",
                &format!(
                    "Host: 127.0.0.1:{}\r\nOrigin: https://monitor.example.com\r\nSec-Fetch-Site: same-origin\r\n",
                    mon.addr.port()
                ),
                body,
            )
            .await;
        assert!(r2.starts_with("HTTP/1.1 200"), "expected 200, got {r2}");

        let r3 = mon
            .post_json(
                "/api/security/ban",
                &format!(
                    "Host: 127.0.0.1:{}\r\nOrigin: https://evil.example\r\nSec-Fetch-Site: cross-site\r\n",
                    mon.addr.port()
                ),
                body,
            )
            .await;
        assert!(r3.starts_with("HTTP/1.1 403"), "expected 403, got {r3}");

        mon.stop().await;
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
