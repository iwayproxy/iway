mod dashboard;
mod prometheus;
mod routes;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Error, Result, bail};
use arc_swap::ArcSwap;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, broadcast, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::common::run_dynamic_interval;
use crate::runtime::AppContext;
use crate::updater::UpdateManager;

use super::ServerStatus;
use routes::build_router;

#[derive(Clone)]
struct MonitorState {
    app: Arc<AppContext>,
    updater: Arc<UpdateManager>,
    tx: broadcast::Sender<Arc<str>>,
    sse_slots: Arc<Semaphore>,
    shutdown: CancellationToken,
    default_theme: Arc<ArcSwap<String>>,
    local_port: u16,
}

pub struct MonitorServer {
    name: &'static str,
    listen_addr: SocketAddr,
    allow_reuse_port: bool,
    updater: Arc<UpdateManager>,
    default_theme: Arc<ArcSwap<String>>,
    refresh_interval: Duration,
    refresh_interval_tx: watch::Sender<Duration>,
    max_clients: usize,
    shutdown_grace_period: Duration,
    listener: Option<TcpListener>,
    status: ServerStatus,
    app: Arc<AppContext>,
    shutdown: CancellationToken,
    sampler_task: Option<JoinHandle<()>>,
    server_task: Option<JoinHandle<Result<(), Error>>>,
}

impl MonitorServer {
    pub fn new_with_config(
        config: Arc<crate::config::Config>,
        shutdown: CancellationToken,
        app: Arc<AppContext>,
        allow_reuse_port: bool,
        updater: Option<Arc<UpdateManager>>,
    ) -> Result<Self, Error> {
        let monitor = config.monitor();
        let listen_addr: SocketAddr = monitor
            .listen_addr()
            .parse()
            .with_context(|| "Failed to parse [monitor].listen_addr")?;

        app.metrics()
            .register_server("Monitor", &listen_addr.to_string(), "Initializing");

        let refresh_interval = monitor.refresh_interval();
        let (refresh_interval_tx, _) = watch::channel(refresh_interval);
        let updater = updater.unwrap_or_else(|| Arc::new(UpdateManager::new(None, None)));

        Ok(Self {
            name: "Monitor",
            listen_addr,
            allow_reuse_port,
            updater,
            default_theme: Arc::new(ArcSwap::from_pointee(monitor.theme().to_string())),
            refresh_interval,
            refresh_interval_tx,
            max_clients: monitor.max_clients(),
            shutdown_grace_period: config.runtime().shutdown_grace_period(),
            listener: None,
            status: ServerStatus::Initializing(Instant::now()),
            app,
            shutdown,
            sampler_task: None,
            server_task: None,
        })
    }
}

fn spawn_sampler_task(
    app: Arc<AppContext>,
    tx: broadcast::Sender<Arc<str>>,
    shutdown: CancellationToken,
    refresh_interval_rx: watch::Receiver<Duration>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        run_dynamic_interval(refresh_interval_rx, shutdown, || {
            let app = Arc::clone(&app);
            let tx = tx.clone();
            async move {
                if tx.receiver_count() > 0 {
                    let snapshot = app.sample();
                    if let Ok(json) = serde_json::to_string(&snapshot) {
                        let _ = tx.send(Arc::from(json));
                    }
                } else {
                    // Zero-allocation atomic-only history update while no browser is connected.
                    app.record_history_sample();
                }
            }
        })
        .await;
    })
}

impl MonitorServer {
    pub(super) fn name(&self) -> &'static str {
        self.name
    }

    pub(super) async fn init(&mut self) -> Result<Instant, Error> {
        let instant = Instant::now();

        if !self.listen_addr.ip().is_loopback() {
            warn!(
                "[Monitor] Binding to non-loopback address {}; Monitor has no built-in auth — keep listen_addr on 127.0.0.1 and access via an admin user or SSH tunnel",
                self.listen_addr
            );
        }

        let listener = crate::net::tcp::bind_tcp_listener_with_reuse_port(
            self.listen_addr,
            crate::net::tcp::DEFAULT_TCP_LISTEN_BACKLOG,
            self.allow_reuse_port,
        )
        .with_context(|| format!("Failed to bind monitor server to {}", self.listen_addr))?;

        let local_addr = listener.local_addr().unwrap_or(self.listen_addr);
        self.app
            .metrics()
            .register_server(self.name, &local_addr.to_string(), "Initialized");
        info!("[Monitor] Bound HTTP monitor on http://{}", local_addr);

        self.listener = Some(listener);
        self.status = ServerStatus::Initialized(instant);
        Ok(instant)
    }

    pub(super) async fn start(&mut self) -> Result<Instant, Error> {
        let instant = Instant::now();
        self.status().ensure_initialized()?;

        let listener = self
            .listener
            .take()
            .context("Monitor listener not initialized; call init() first")?;

        let local_port = listener.local_addr().unwrap_or(self.listen_addr).port();
        let (tx, _rx) = broadcast::channel::<Arc<str>>(32);
        let state = MonitorState {
            app: Arc::clone(&self.app),
            updater: Arc::clone(&self.updater),
            tx: tx.clone(),
            sse_slots: Arc::new(Semaphore::new(self.max_clients.max(1))),
            shutdown: self.shutdown.clone(),
            default_theme: Arc::clone(&self.default_theme),
            local_port,
        };

        // Prime the history buffer with an initial sample so the page renders populated immediately.
        self.app.record_history_sample();

        self.sampler_task = Some(spawn_sampler_task(
            Arc::clone(&self.app),
            tx,
            self.shutdown.clone(),
            self.refresh_interval_tx.subscribe(),
        ));

        let app = build_router(state);
        let shutdown = self.shutdown.clone();
        let max_http_conns = self.max_clients.saturating_mul(4).clamp(32, 256);
        let bounded_listener = BoundedMonitorListener {
            inner: listener,
            slots: Arc::new(Semaphore::new(max_http_conns)),
        };

        self.server_task = Some(tokio::spawn(async move {
            axum::serve(bounded_listener, app.into_make_service())
                .with_graceful_shutdown(async move {
                    shutdown.cancelled().await;
                })
                .await
                .context("Monitor HTTP server error")
        }));

        self.status = ServerStatus::Running(instant);
        self.app.metrics().set_server_status(self.name, "Running");
        info!("[Monitor] Monitor dashboard started");
        Ok(instant)
    }

    pub(super) async fn stop(&mut self) -> Result<Instant, Error> {
        let instant = Instant::now();

        info!("[Monitor] Stopping monitor server");
        self.shutdown.cancel();
        self.listener = None;
        self.status = ServerStatus::Stopped(instant);
        self.app.metrics().set_server_status(self.name, "Stopped");
        self.updater
            .cancel_and_wait(self.shutdown_grace_period)
            .await;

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

    pub(super) fn status(&self) -> &ServerStatus {
        &self.status
    }

    pub(super) async fn prepare_reload(
        &self,
        config: &crate::config::Config,
    ) -> Result<StagedMonitorReload, Error> {
        if !config.monitor().enabled() {
            bail!("Cannot disable running Monitor server via hot-reload; restart required");
        }
        config.monitor().validate_runtime_fields()?;
        let monitor = config.monitor();
        Ok(StagedMonitorReload {
            theme: monitor.theme().to_string(),
            refresh_interval: monitor.refresh_interval(),
        })
    }

    pub(super) fn commit_reload(&mut self, staged: StagedMonitorReload) {
        self.default_theme.store(Arc::new(staged.theme.clone()));
        if staged.refresh_interval != self.refresh_interval {
            self.refresh_interval = staged.refresh_interval;
            let _ = self.refresh_interval_tx.send(staged.refresh_interval);
        }
        info!(
            "[Monitor] Hot-reloaded theme ({}) and refresh_interval ({:?})",
            staged.theme, self.refresh_interval
        );
    }
}

/// Bounded `TcpListener` wrapper for `axum::serve` that caps concurrent HTTP connections,
/// enforces an initial HTTP header read deadline (15s) to neutralize Slowloris probes, and
/// enforces an idle keep-alive timeout (30s, refreshed on read/write progress so 15s SSE
/// keep-alives remain open) so idle keep-alive sockets cannot exhaust permits.
const MONITOR_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
const MONITOR_KEEPALIVE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const MONITOR_WRITE_STALL_TIMEOUT: Duration = Duration::from_secs(30);

struct BoundedMonitorListener {
    inner: TcpListener,
    slots: Arc<Semaphore>,
}

struct BoundedMonitorStream {
    inner: tokio::net::TcpStream,
    _permit: tokio::sync::OwnedSemaphorePermit,
    deadline: std::pin::Pin<Box<tokio::time::Sleep>>,
    write_deadline: std::pin::Pin<Box<tokio::time::Sleep>>,
    write_stalled: bool,
    header_timeout: Duration,
    idle_timeout: Duration,
    write_timeout: Duration,
    awaiting_first_headers: bool,
    header_tail: [u8; 3],
    header_tail_len: usize,
}

impl BoundedMonitorStream {
    fn new(inner: tokio::net::TcpStream, permit: tokio::sync::OwnedSemaphorePermit) -> Self {
        Self::with_timeouts(
            inner,
            permit,
            MONITOR_HEADER_READ_TIMEOUT,
            MONITOR_KEEPALIVE_IDLE_TIMEOUT,
            MONITOR_WRITE_STALL_TIMEOUT,
        )
    }

    fn with_timeouts(
        inner: tokio::net::TcpStream,
        permit: tokio::sync::OwnedSemaphorePermit,
        header_timeout: Duration,
        idle_timeout: Duration,
        write_timeout: Duration,
    ) -> Self {
        Self {
            inner,
            _permit: permit,
            deadline: Box::pin(tokio::time::sleep(header_timeout)),
            write_deadline: Box::pin(tokio::time::sleep(write_timeout)),
            write_stalled: false,
            header_timeout,
            idle_timeout,
            write_timeout,
            awaiting_first_headers: true,
            header_tail: [0u8; 3],
            header_tail_len: 0,
        }
    }

    fn reset_idle_deadline(&mut self) {
        if !self.awaiting_first_headers {
            self.deadline
                .as_mut()
                .reset(tokio::time::Instant::now() + self.idle_timeout);
        }
    }

    fn poll_write_stall(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if !self.write_stalled {
            self.write_stalled = true;
            self.write_deadline
                .as_mut()
                .reset(tokio::time::Instant::now() + self.write_timeout);
        }
        if self.write_deadline.as_mut().poll(cx).is_ready() {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "monitor HTTP response write stalled",
            )));
        }
        std::task::Poll::Pending
    }

    fn scan_header_end(&mut self, chunk: &[u8]) {
        let _ = self.header_timeout;
        if !self.awaiting_first_headers || chunk.is_empty() {
            return;
        }
        let mut window = [0u8; 4];
        let mut len = self.header_tail_len;
        window[..len].copy_from_slice(&self.header_tail[..len]);
        for &b in chunk {
            if len < 4 {
                window[len] = b;
                len += 1;
            } else {
                window.copy_within(1.., 0);
                window[3] = b;
            }
            if len == 4 && window == *b"\r\n\r\n" {
                self.awaiting_first_headers = false;
                self.reset_idle_deadline();
                return;
            }
        }
        let keep = len.min(3);
        self.header_tail[..keep].copy_from_slice(&window[len - keep..len]);
        self.header_tail_len = keep;
    }
}

impl tokio::io::AsyncRead for BoundedMonitorStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        match std::pin::Pin::new(&mut self.inner).poll_read(cx, buf) {
            std::task::Poll::Ready(Ok(())) => {
                let newly_read = &buf.filled()[before..];
                if self.awaiting_first_headers {
                    self.scan_header_end(newly_read);
                }
                // Deliberately do NOT reset `self.deadline` on arbitrary post-header read bytes:
                // legitimate responses (and 15s SSE keep-alives) reset `self.deadline` via
                // `poll_write`, so a slow-body POST or 1-byte keep-alive drip cannot hold a
                // monitor connection permit indefinitely.
                std::task::Poll::Ready(Ok(()))
            }
            std::task::Poll::Ready(Err(err)) => std::task::Poll::Ready(Err(err)),
            std::task::Poll::Pending => {
                if self.deadline.as_mut().poll(cx).is_ready() {
                    let msg = if self.awaiting_first_headers {
                        "monitor HTTP request header read timed out"
                    } else {
                        "monitor HTTP keep-alive connection timed out"
                    };
                    return std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        msg,
                    )));
                }
                std::task::Poll::Pending
            }
        }
    }
}

impl tokio::io::AsyncWrite for BoundedMonitorStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match std::pin::Pin::new(&mut self.inner).poll_write(cx, buf) {
            std::task::Poll::Ready(Ok(n)) => {
                if n > 0 {
                    self.write_stalled = false;
                    self.reset_idle_deadline();
                }
                std::task::Poll::Ready(Ok(n))
            }
            std::task::Poll::Ready(Err(err)) => std::task::Poll::Ready(Err(err)),
            std::task::Poll::Pending => match self.poll_write_stall(cx) {
                std::task::Poll::Ready(Err(err)) => std::task::Poll::Ready(Err(err)),
                _ => std::task::Poll::Pending,
            },
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match std::pin::Pin::new(&mut self.inner).poll_flush(cx) {
            std::task::Poll::Ready(Ok(())) => {
                self.write_stalled = false;
                std::task::Poll::Ready(Ok(()))
            }
            std::task::Poll::Ready(Err(err)) => std::task::Poll::Ready(Err(err)),
            std::task::Poll::Pending => self.poll_write_stall(cx),
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl axum::serve::Listener for BoundedMonitorListener {
    type Io = BoundedMonitorStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let Ok(permit) = Arc::clone(&self.slots).acquire_owned().await else {
                std::future::pending::<()>().await;
                unreachable!();
            };
            match self.inner.accept().await {
                Ok((stream, addr)) => {
                    let _ = stream.set_nodelay(true);
                    return (BoundedMonitorStream::new(stream, permit), addr);
                }
                Err(err) => {
                    drop(permit);
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::Interrupted
                    ) {
                        debug!("[Monitor] Ignored benign accept error: {err}");
                        continue;
                    }
                    debug!("[Monitor] Accept error: {err}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

pub(super) struct StagedMonitorReload {
    theme: String,
    refresh_interval: Duration,
}

#[cfg(test)]
mod tests {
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
        async fn spawn(app: Arc<AppContext>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let shutdown = CancellationToken::new();
            let (tx, _rx) = broadcast::channel(8);
            let state = MonitorState {
                app,
                updater: Arc::new(UpdateManager::new(None, None)),
                tx,
                sse_slots: Arc::new(Semaphore::new(4)),
                shutdown: shutdown.clone(),
                default_theme: Arc::new(ArcSwap::from_pointee("midnight".to_string())),
                local_port: addr.port(),
            };
            let server_shutdown = shutdown.clone();
            let task = tokio::spawn(async move {
                let app = build_router(state);
                axum::serve(listener, app.into_make_service())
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
    async fn monitor_server_serves_dashboard_status_history_and_update_apis() {
        let app = Arc::new(AppContext::new());
        let metrics = app.metrics();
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
        app.record_client_event(
            "TUIC v5",
            ClientEventKind::AuthFailed,
            "198.51.100.99:40001".parse().unwrap(),
            "Invalid authentication token",
        );
        app.record_client_event(
            "Trojan",
            ClientEventKind::HandshakeFailed,
            "198.51.100.99:40002".parse().unwrap(),
            "TLS handshake timed out",
        );
        metrics.users().configure_limits([(
            "admin-user-1".to_string(),
            crate::metrics::UserLimits {
                tuic_admin: true,
                trojan_admin: false,
                max_connections: Some(8),
                max_bytes_per_sec: None,
            },
        )]);
        let _user_guard = metrics
            .try_acquire_user_connection("admin-user-1", "TUIC v5")
            .unwrap();
        _user_guard.stats().add_tx(1024);
        _user_guard.stats().add_rx(2048);
        app.record_local_access_block(
            "Trojan",
            "198.51.100.99:40003".parse().unwrap(),
            "Blocked 127.0.0.1:9090",
        );
        let mon = TestMonitor::spawn(Arc::clone(&app)).await;
        let host = "Host: localhost\r\n";

        let health_resp = mon.get("/healthz", host).await;
        assert!(health_resp.starts_with("HTTP/1.1 200"));
        assert!(health_resp.contains("\"status\":\"ok\""));
        assert!(health_resp.contains("frame-ancestors 'none'"));

        let ok_resp = mon.get("/api/status", host).await;
        assert!(ok_resp.starts_with("HTTP/1.1 200"));
        assert!(ok_resp.contains("\"TUIC v5\""));
        assert!(ok_resp.contains("192.0.2.55:50000"));
        assert!(ok_resp.contains("example.com:443"));
        assert!(ok_resp.contains("\"clients\""));
        assert!(ok_resp.contains("\"recent_client_events\""));
        assert!(ok_resp.contains("198.51.100.99"));
        assert!(ok_resp.contains("Invalid authentication token"));
        assert!(ok_resp.contains("TLS handshake timed out"));
        assert!(ok_resp.contains("\"admin_protocols\":[\"TUIC v5\"]"));
        assert!(ok_resp.contains("\"Local Blocked\""));

        let prom_resp = mon.get("/metrics", host).await;
        assert!(prom_resp.starts_with("HTTP/1.1 200"));
        assert!(prom_resp.contains("iway_user_active_connections{user=\"admin-user-1\"} 1"));
        assert!(prom_resp.contains("iway_user_bytes_tx_total{user=\"admin-user-1\"} 1024"));
        assert!(prom_resp.contains("iway_user_bytes_rx_total{user=\"admin-user-1\"} 2048"));

        let hist_resp = mon.get("/api/history?range=24h", host).await;
        assert!(hist_resp.starts_with("HTTP/1.1 200"));
        assert!(hist_resp.contains("\"range\":\"24h\""));
        assert!(hist_resp.contains("\"window_secs\":86400"));

        let html_resp = mon.get("/", host).await;
        assert!(html_resp.starts_with("HTTP/1.1 200"));
        assert!(html_resp.contains("iWay Runtime Monitor"));
        assert!(html_resp.contains("id=\"update-btn\""));

        let update_status = mon.get("/api/update/status", host).await;
        assert!(update_status.starts_with("HTTP/1.1 200"));
        assert!(update_status.contains(crate::VERSION));
        assert!(update_status.contains(crate::BUILD_TARGET));
        assert!(update_status.contains("\"phase\":\"idle\""));

        let apply_without_handoff = mon.post_json("/api/update/apply", host, "{}").await;
        assert!(apply_without_handoff.starts_with("HTTP/1.1 400"));

        // Direct DNS rebinding Host (`evil.example:<local_port>`) is rejected with 403,
        // while reverse-proxy Host (`monitor.example.com`) and loopback/IP hosts succeed.
        let rebind_host = format!("Host: evil.example:{}\r\n", mon.addr.port());
        let rebind_resp = mon.get("/api/status", &rebind_host).await;
        assert!(
            rebind_resp.starts_with("HTTP/1.1 403"),
            "expected 403 for direct DNS rebind Host, got: {rebind_resp}"
        );
        let rp_resp = mon
            .get("/api/status", "Host: monitor.example.com\r\n")
            .await;
        assert!(
            rp_resp.starts_with("HTTP/1.1 200"),
            "reverse-proxy Host must remain allowed, got: {rp_resp}"
        );

        // Cross-site POST and simple form POST (without X-Iway-Monitor or application/json) are blocked.
        let xsite_post = mon
            .post_json(
                "/api/update/apply",
                "Host: localhost\r\nOrigin: https://evil.example\r\nSec-Fetch-Site: cross-site\r\n",
                "{}",
            )
            .await;
        assert!(xsite_post.starts_with("HTTP/1.1 403"));
        let simple_form = mon
            .send("POST /api/update/apply HTTP/1.1\r\nHost: localhost\r\nContent-Type: text/plain\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        assert!(simple_form.starts_with("HTTP/1.1 403"));
        let hdr_post = mon
            .send("POST /api/update/apply HTTP/1.1\r\nHost: localhost\r\nX-Iway-Monitor: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        assert!(
            hdr_post.starts_with("HTTP/1.1 400"),
            "same-origin X-Iway-Monitor POST should pass CSRF middleware and reach handler, got: {hdr_post}"
        );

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
        let app = Arc::new(AppContext::new());
        let metrics = app.metrics();
        metrics.register_server("TUIC v5", "[::]:443", "Running");
        metrics.register_server("Trojan", "[::]:8443", "Stopped");
        metrics.trojan.udp_packets_tx.add(7);
        metrics.trojan.udp_packets_rx.add(11);
        metrics
            .tuic
            .max_connections
            .store(512, std::sync::atomic::Ordering::Relaxed);

        let mut server = MonitorServer::new_with_config(
            Arc::new(initial_cfg),
            CancellationToken::new(),
            Arc::clone(&app),
            false,
            None,
        )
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
        let staged = server.prepare_reload(&updated_cfg).await.unwrap();
        server.commit_reload(staged);
        assert_eq!(server.refresh_interval, Duration::from_millis(500));
        assert_eq!(*rx.borrow(), Duration::from_millis(500));

        let prom = render_prometheus_metrics(&app);
        assert!(prom.contains("# HELP iway_tx_bytes_per_second "));
        assert!(prom.contains("iway_tuic_max_connections 512"));
        assert!(prom.contains("iway_trojan_udp_packets_tx_total 7"));
        assert!(prom.contains("iway_trojan_udp_packets_rx_total 11"));
        assert!(prom.contains("iway_server_up{server=\"TUIC v5\"} 1"));
        assert!(prom.contains("iway_server_up{server=\"Trojan\"} 0"));
    }

    #[tokio::test]
    async fn monitor_healthz_degraded_returns_503() {
        let app = Arc::new(AppContext::new());
        app.metrics()
            .register_server("TUIC v5", "[::]:443", "Stopped");
        let mon = TestMonitor::spawn(Arc::clone(&app)).await;
        let host = format!("Host: 127.0.0.1:{}\r\n", mon.addr.port());

        let health = mon.get("/healthz", &host).await;
        assert!(
            health.starts_with("HTTP/1.1 503"),
            "expected 503, got {health}"
        );
        assert!(health.contains("\"status\":\"degraded\""));

        mon.stop().await;
    }

    #[tokio::test]
    async fn monitor_sse_streams_events_caps_clients_and_closes_on_shutdown() {
        let app = Arc::new(AppContext::new());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let (tx, _rx) = broadcast::channel::<Arc<str>>(8);
        let state = MonitorState {
            app,
            updater: Arc::new(UpdateManager::new(None, None)),
            tx: tx.clone(),
            sse_slots: Arc::new(Semaphore::new(1)),
            shutdown: shutdown.clone(),
            default_theme: Arc::new(ArcSwap::from_pointee("midnight".to_string())),
            local_port: addr.port(),
        };
        let server_shutdown = shutdown.clone();
        let task = tokio::spawn(async move {
            axum::serve(listener, build_router(state).into_make_service())
                .with_graceful_shutdown(async move {
                    server_shutdown.cancelled().await;
                })
                .await
                .unwrap();
        });

        let mut sse1 = TcpStream::connect(addr).await.unwrap();
        sse1.write_all(
            format!(
                "GET /api/events HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
                addr.port()
            )
            .as_bytes(),
        )
        .await
        .unwrap();

        // Read initial headers + `event: init` frame.
        let mut init_buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !String::from_utf8_lossy(&init_buf).contains("event: init") {
            let n = tokio::time::timeout_at(deadline, sse1.read(&mut chunk))
                .await
                .expect("timed out waiting for SSE init event")
                .unwrap();
            assert!(n > 0, "SSE stream closed before init event");
            init_buf.extend_from_slice(&chunk[..n]);
        }
        let init_text = String::from_utf8_lossy(&init_buf);
        assert!(init_text.starts_with("HTTP/1.1 200"));
        assert!(init_text.contains("text/event-stream"));

        // Second concurrent SSE client must hit the max_clients=1 cap with 503.
        let mut sse2 = TcpStream::connect(addr).await.unwrap();
        sse2.write_all(
            format!(
                "GET /api/events HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
                addr.port()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut resp2 = String::new();
        tokio::time::timeout(Duration::from_secs(2), sse2.read_to_string(&mut resp2))
            .await
            .unwrap()
            .unwrap();
        assert!(
            resp2.starts_with("HTTP/1.1 503"),
            "expected 503, got {resp2}"
        );

        // Broadcast a live tick and verify delivery.
        let _ = tx.send(Arc::from(r#"{"tick":1}"#));
        let mut tick_buf = Vec::new();
        let tick_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !String::from_utf8_lossy(&tick_buf).contains("event: tick") {
            let n = tokio::time::timeout_at(tick_deadline, sse1.read(&mut chunk))
                .await
                .expect("timed out waiting for SSE tick event")
                .unwrap();
            assert!(n > 0, "SSE stream closed before tick event");
            tick_buf.extend_from_slice(&chunk[..n]);
        }
        assert!(String::from_utf8_lossy(&tick_buf).contains(r#"{"tick":1}"#));

        // Cancelling shutdown token must terminate the active SSE stream cleanly.
        shutdown.cancel();
        let mut drained = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), sse1.read_to_end(&mut drained))
            .await
            .expect("SSE stream must close promptly on shutdown")
            .unwrap();

        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn bounded_monitor_stream_enforces_header_slowloris_and_write_stall_timeouts() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let slots = Arc::new(Semaphore::new(4));

        // 1. Slowloris partial header must time out within `header_timeout`.
        let (client_res, accept_res) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let mut client = client_res.unwrap();
        let (srv_raw, _) = accept_res.unwrap();
        let permit = Arc::clone(&slots).acquire_owned().await.unwrap();
        let mut bounded = BoundedMonitorStream::with_timeouts(
            srv_raw,
            permit,
            Duration::from_millis(80),
            Duration::from_millis(80),
            Duration::from_millis(80),
        );
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: x")
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let _ = bounded.read(&mut buf).await.unwrap();
        let err = tokio::time::timeout(Duration::from_secs(2), bounded.read(&mut buf))
            .await
            .expect("header timeout did not fire")
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        drop(bounded);
        drop(client);

        // 2. Write stall against a silent peer that never reads must time out within `write_timeout`.
        let (client_res, accept_res) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let _silent_peer = client_res.unwrap();
        let (srv_raw, _) = accept_res.unwrap();
        let permit = Arc::clone(&slots).acquire_owned().await.unwrap();
        let mut bounded = BoundedMonitorStream::with_timeouts(
            srv_raw,
            permit,
            Duration::from_secs(5),
            Duration::from_secs(5),
            Duration::from_millis(80),
        );
        let big = vec![0x42u8; 256 * 1024];
        let write_err = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                bounded.write_all(&big).await?;
            }
            #[allow(unreachable_code)]
            Ok::<(), std::io::Error>(())
        })
        .await
        .expect("write stall timeout did not fire")
        .unwrap_err();
        assert_eq!(write_err.kind(), std::io::ErrorKind::TimedOut);
    }
}
