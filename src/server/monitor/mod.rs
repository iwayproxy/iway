mod auth;
mod dashboard;
mod prometheus;
mod routes;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Error, Result, bail};
use arc_swap::{ArcSwap, ArcSwapOption};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, broadcast, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::common::run_dynamic_interval;
use crate::runtime::AppContext;
use crate::updater::UpdateManager;

use super::ServerStatus;
use auth::{AuthRateLimiter, MonitorAuthToken};
use routes::build_router;

#[derive(Clone)]
struct MonitorState {
    app: Arc<AppContext>,
    updater: Arc<UpdateManager>,
    tx: broadcast::Sender<Arc<str>>,
    auth_token: Arc<ArcSwapOption<MonitorAuthToken>>,
    allowed_hosts: Arc<ArcSwap<Vec<String>>>,
    auth_rate: Arc<AuthRateLimiter>,
    sse_slots: Arc<Semaphore>,
    sse_revocation: Arc<ArcSwap<CancellationToken>>,
    default_theme: Arc<ArcSwap<String>>,
}

pub struct MonitorServer {
    name: &'static str,
    listen_addr: SocketAddr,
    allow_reuse_port: bool,
    updater: Arc<UpdateManager>,
    auth_token: Arc<ArcSwapOption<MonitorAuthToken>>,
    allowed_hosts: Arc<ArcSwap<Vec<String>>>,
    default_theme: Arc<ArcSwap<String>>,
    refresh_interval: Duration,
    refresh_interval_tx: watch::Sender<Duration>,
    max_clients: usize,
    shutdown_grace_period: Duration,
    listener: Option<TcpListener>,
    status: ServerStatus,
    app: Arc<AppContext>,
    shutdown: CancellationToken,
    sse_revocation: Arc<ArcSwap<CancellationToken>>,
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

        let auth_token =
            Arc::new(ArcSwapOption::new(monitor.auth_token().map(|token| {
                Arc::new(MonitorAuthToken::from_bytes(token.as_bytes()))
            })));

        app.metrics()
            .register_server("Monitor", &listen_addr.to_string(), "Initializing");

        let sse_revocation = Arc::new(ArcSwap::from_pointee(shutdown.child_token()));
        let refresh_interval = monitor.refresh_interval();
        let (refresh_interval_tx, _) = watch::channel(refresh_interval);
        let updater = updater.unwrap_or_else(|| Arc::new(UpdateManager::new(None, None)));

        Ok(Self {
            name: "Monitor",
            listen_addr,
            allow_reuse_port,
            updater,
            auth_token,
            allowed_hosts: Arc::new(ArcSwap::from_pointee(monitor.allowed_hosts().to_vec())),
            default_theme: Arc::new(ArcSwap::from_pointee(monitor.theme().to_string())),
            refresh_interval,
            refresh_interval_tx,
            max_clients: monitor.max_clients(),
            shutdown_grace_period: config.runtime().shutdown_grace_period(),
            listener: None,
            status: ServerStatus::Initializing(Instant::now()),
            app,
            shutdown,
            sse_revocation,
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

        if !self.listen_addr.ip().is_loopback() && self.auth_token.load().is_none() {
            warn!(
                "[Monitor] Binding to non-loopback address {} without auth_token; consider setting [monitor].auth_token",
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

        let (tx, _rx) = broadcast::channel::<Arc<str>>(32);
        let state = MonitorState {
            app: Arc::clone(&self.app),
            updater: Arc::clone(&self.updater),
            tx: tx.clone(),
            auth_token: Arc::clone(&self.auth_token),
            allowed_hosts: Arc::clone(&self.allowed_hosts),
            auth_rate: Arc::new(AuthRateLimiter::new()),
            sse_slots: Arc::new(Semaphore::new(self.max_clients.max(1))),
            sse_revocation: Arc::clone(&self.sse_revocation),
            default_theme: Arc::clone(&self.default_theme),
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
            axum::serve(
                bounded_listener,
                app.into_make_service_with_connect_info::<MonitorPeerAddr>(),
            )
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
            auth_token: monitor
                .auth_token()
                .map(|token| Arc::new(MonitorAuthToken::from_bytes(token.as_bytes()))),
            allowed_hosts: monitor.allowed_hosts().to_vec(),
            theme: monitor.theme().to_string(),
            refresh_interval: monitor.refresh_interval(),
        })
    }

    pub(super) fn commit_reload(&mut self, staged: StagedMonitorReload) {
        let prev_token = self.auth_token.swap(staged.auth_token.clone());
        let token_changed = match (prev_token.as_deref(), staged.auth_token.as_deref()) {
            (Some(a), Some(b)) => !a.ct_eq_token(b),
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
        self.allowed_hosts.store(Arc::new(staged.allowed_hosts));
        self.default_theme.store(Arc::new(staged.theme.clone()));
        if staged.refresh_interval != self.refresh_interval {
            self.refresh_interval = staged.refresh_interval;
            let _ = self.refresh_interval_tx.send(staged.refresh_interval);
        }
        info!(
            "[Monitor] Hot-reloaded auth token, theme ({}), and refresh_interval ({:?})",
            staged.theme, self.refresh_interval
        );
    }
}

/// Bounded `TcpListener` wrapper for `axum::serve` that caps concurrent HTTP connections,
/// enforces an initial HTTP header read deadline (15s) to neutralize Slowloris probes, and
/// enforces an idle keep-alive timeout (30s, refreshed on read/write progress so 15s SSE
/// keep-alives remain open) so unauthenticated keep-alive sockets cannot exhaust permits.
const MONITOR_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
const MONITOR_KEEPALIVE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const MONITOR_WRITE_STALL_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug)]
pub(super) struct MonitorPeerAddr(pub(super) SocketAddr);

impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, BoundedMonitorListener>>
    for MonitorPeerAddr
{
    fn connect_info(stream: axum::serve::IncomingStream<'_, BoundedMonitorListener>) -> Self {
        Self(*stream.remote_addr())
    }
}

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
    auth_token: Option<Arc<MonitorAuthToken>>,
    allowed_hosts: Vec<String>,
    theme: String,
    refresh_interval: Duration,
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
        async fn spawn(app: Arc<AppContext>, auth_token: Option<&[u8]>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let shutdown = CancellationToken::new();
            let (tx, _rx) = broadcast::channel(8);
            let state = MonitorState {
                app,
                updater: Arc::new(UpdateManager::new(None, None)),
                tx,
                auth_token: Arc::new(ArcSwapOption::new(
                    auth_token.map(|t| Arc::new(MonitorAuthToken::from_bytes(t))),
                )),
                allowed_hosts: Arc::new(ArcSwap::from_pointee(Vec::new())),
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
        let mon = TestMonitor::spawn(Arc::clone(&app), Some(b"secret123")).await;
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
        assert!(
            app.security()
                .is_ip_banned("198.51.100.99".parse().unwrap())
        );

        let unban_resp = mon
            .post_json("/api/security/unban", auth, r#"{"ip":"198.51.100.99"}"#)
            .await;
        assert!(unban_resp.starts_with("HTTP/1.1 200"));
        assert!(
            !app.security()
                .is_ip_banned("198.51.100.99".parse().unwrap())
        );

        let html_resp = mon.get("/", auth).await;
        assert!(html_resp.starts_with("HTTP/1.1 200"));
        assert!(html_resp.contains("iWay Runtime Monitor"));
        assert!(html_resp.contains("id=\"update-btn\""));

        let unauth_update = mon.get("/api/update/status", "Host: localhost\r\n").await;
        assert!(unauth_update.starts_with("HTTP/1.1 401"));

        let update_status = mon.get("/api/update/status", auth).await;
        assert!(update_status.starts_with("HTTP/1.1 200"));
        assert!(update_status.contains(crate::VERSION));
        assert!(update_status.contains(crate::BUILD_TARGET));
        assert!(update_status.contains("\"phase\":\"idle\""));

        let apply_without_handoff = mon.post_json("/api/update/apply", auth, "{}").await;
        assert!(apply_without_handoff.starts_with("HTTP/1.1 400"));

        mon.stop().await;
    }

    #[tokio::test]
    async fn monitor_auth_rate_limits_repeated_failures() {
        let mon = TestMonitor::spawn(Arc::new(AppContext::new()), Some(b"real-secret")).await;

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
        // Loopback monitor without `auth_token` must work behind reverse proxies (e.g. Nginx,
        // Caddy, Cloudflare Tunnel) that forward custom `Host` headers and terminate auth.
        let unauth = TestMonitor::spawn(Arc::new(AppContext::new()), None).await;
        let r1 = unauth
            .get("/api/status", "Host: monitor.example.com\r\n")
            .await;
        assert!(
            r1.starts_with("HTTP/1.1 200"),
            "reverse-proxy Host header must succeed without auth_token: {r1}"
        );

        let body = r#"{"ip":"198.51.100.1","duration_secs":60}"#;
        let r2 = unauth
            .post_json(
                "/api/security/ban",
                "Host: monitor.example.com\r\nOrigin: https://monitor.example.com\r\nSec-Fetch-Site: same-origin\r\n",
                body,
            )
            .await;
        assert!(r2.starts_with("HTTP/1.1 200"), "expected 200, got {r2}");

        let r3 = unauth
            .post_json(
                "/api/security/ban",
                "Host: monitor.example.com\r\nOrigin: https://evil.example\r\nSec-Fetch-Site: cross-site\r\n",
                body,
            )
            .await;
        assert!(r3.starts_with("HTTP/1.1 403"), "expected 403, got {r3}");
        assert!(r3.to_ascii_lowercase().contains("connection: close"));
        unauth.stop().await;

        let authed = TestMonitor::spawn(Arc::new(AppContext::new()), Some(b"proxy-secret")).await;
        let r_unauth = authed
            .get("/api/status", "Host: monitor.example.com\r\n")
            .await;
        assert!(r_unauth.starts_with("HTTP/1.1 401"));
        assert!(r_unauth.to_ascii_lowercase().contains("connection: close"));
        authed.stop().await;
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
    async fn monitor_healthz_degraded_and_invalid_security_ip_returns_400() {
        let app = Arc::new(AppContext::new());
        app.metrics()
            .register_server("TUIC v5", "[::]:443", "Stopped");
        let mon = TestMonitor::spawn(Arc::clone(&app), None).await;
        let host = format!("Host: 127.0.0.1:{}\r\n", mon.addr.port());

        let health = mon.get("/healthz", &host).await;
        assert!(
            health.starts_with("HTTP/1.1 503"),
            "expected 503, got {health}"
        );
        assert!(health.contains("\"status\":\"degraded\""));

        let bad_ban = mon
            .post_json("/api/security/ban", &host, r#"{"ip":"not-an-ip"}"#)
            .await;
        assert!(
            bad_ban.starts_with("HTTP/1.1 400"),
            "expected 400, got {bad_ban}"
        );

        let bad_unban = mon
            .post_json("/api/security/unban", &host, r#"{"ip":"999.999.1.1"}"#)
            .await;
        assert!(
            bad_unban.starts_with("HTTP/1.1 400"),
            "expected 400, got {bad_unban}"
        );

        mon.stop().await;
    }

    #[tokio::test]
    async fn monitor_sse_streams_events_caps_clients_and_revokes_on_reload() {
        let app = Arc::new(AppContext::new());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let (tx, _rx) = broadcast::channel::<Arc<str>>(8);
        let sse_revocation = Arc::new(ArcSwap::from_pointee(shutdown.child_token()));
        let state = MonitorState {
            app,
            updater: Arc::new(UpdateManager::new(None, None)),
            tx: tx.clone(),
            auth_token: Arc::new(ArcSwapOption::new(None)),
            allowed_hosts: Arc::new(ArcSwap::from_pointee(Vec::new())),
            auth_rate: Arc::new(AuthRateLimiter::new()),
            sse_slots: Arc::new(Semaphore::new(1)),
            sse_revocation: Arc::clone(&sse_revocation),
            default_theme: Arc::new(ArcSwap::from_pointee("midnight".to_string())),
        };
        let server_shutdown = shutdown.clone();
        let task = tokio::spawn(async move {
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

        // Revoking SSE token (as auth_token hot-reload does) must terminate the active stream.
        let prev = sse_revocation.swap(Arc::new(shutdown.child_token()));
        prev.cancel();
        let mut drained = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), sse1.read_to_end(&mut drained))
            .await
            .expect("SSE stream must close promptly on revocation")
            .unwrap();

        shutdown.cancel();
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

    #[tokio::test]
    async fn monitor_enforces_allowed_hosts_and_rejects_same_site_csrf() {
        let app = Arc::new(AppContext::new());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let (tx, _rx) = broadcast::channel::<Arc<str>>(8);
        let state = MonitorState {
            app,
            updater: Arc::new(UpdateManager::new(None, None)),
            tx,
            auth_token: Arc::new(ArcSwapOption::new(None)),
            allowed_hosts: Arc::new(ArcSwap::from_pointee(vec![
                "monitor.example.com".to_string(),
            ])),
            auth_rate: Arc::new(AuthRateLimiter::new()),
            sse_slots: Arc::new(Semaphore::new(4)),
            sse_revocation: Arc::new(ArcSwap::from_pointee(shutdown.child_token())),
            default_theme: Arc::new(ArcSwap::from_pointee("midnight".to_string())),
        };
        let server_shutdown = shutdown.clone();
        let task = tokio::spawn(async move {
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

        let send = |req: String| async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(req.as_bytes()).await.unwrap();
            let mut resp = String::new();
            tokio::time::timeout(Duration::from_secs(2), s.read_to_string(&mut resp))
                .await
                .unwrap()
                .unwrap();
            resp
        };

        // Allowed configured reverse-proxy host succeeds.
        let ok = send(
            "GET /api/status HTTP/1.1\r\nHost: monitor.example.com\r\nConnection: close\r\n\r\n"
                .to_string(),
        )
        .await;
        assert!(ok.starts_with("HTTP/1.1 200"), "got: {ok}");
        assert!(ok.contains("frame-ancestors 'none'"));

        // Unlisted DNS-rebound Host is rejected with 403.
        let rebound = send(
            "GET /api/status HTTP/1.1\r\nHost: evil.rebind.example\r\nConnection: close\r\n\r\n"
                .to_string(),
        )
        .await;
        assert!(rebound.starts_with("HTTP/1.1 403"), "got: {rebound}");

        // `Sec-Fetch-Site: same-site` on mutating POST is rejected (403) even with matching Host.
        let same_site = send(
            "POST /api/security/ban HTTP/1.1\r\nHost: monitor.example.com\r\nSec-Fetch-Site: same-site\r\nContent-Type: application/json\r\nContent-Length: 20\r\nConnection: close\r\n\r\n{\"ip\":\"198.51.100.1\"}"
                .to_string(),
        )
        .await;
        assert!(same_site.starts_with("HTTP/1.1 403"), "got: {same_site}");

        shutdown.cancel();
        task.await.unwrap();
    }
}
