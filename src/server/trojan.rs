use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::authenticate::trojan::TrojanAuthenticationManager;
use crate::metrics::ClientEventKind;
use crate::net::relay::is_peer_abort_io_error;
use crate::processor::trojan::{RuntimeContext, TrojanConnectionProcessor};
use crate::runtime::AppContext;
use crate::server::tls::{
    FastTlsAcceptor, StagedTlsReload, TlsCertManager, build_tls_server_config,
};

use super::{
    ServerStatus, bind_reuse_port_shards, drain_connections, drain_connections_for_upgrade,
    join_all_first_error, wait_for_connection_slot,
};

use anyhow::{Context, Error, Result, bail};
use arc_swap::ArcSwap;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info};
use zeroize::Zeroizing;

#[derive(Clone)]
struct TrojanTlsConfig {
    acceptor: FastTlsAcceptor,
    #[cfg(target_os = "linux")]
    server_config: Arc<rustls::ServerConfig>,
}

impl TrojanTlsConfig {
    fn new(config: Arc<rustls::ServerConfig>) -> Self {
        let acceptor = FastTlsAcceptor::new(Arc::clone(&config));
        Self {
            acceptor,
            #[cfg(target_os = "linux")]
            server_config: config,
        }
    }
}

pub struct TrojanServer {
    name: &'static str,
    socket_addr: SocketAddr,
    tcp_listeners: usize,
    allow_reuse_port: bool,
    listeners: Vec<TcpListener>,
    tls_config: Option<TrojanTlsConfig>,
    certs: TlsCertManager,
    auth: Arc<TrojanAuthenticationManager>,
    status: ServerStatus,
    processor: Arc<TrojanConnectionProcessor>,
    fallback_addr: Arc<ArcSwap<Option<SocketAddr>>>,
    fallback_slots: Arc<tokio::sync::Semaphore>,
    max_connection_tasks: usize,
    tcp_connect_timeout: Duration,
    tls_handshake_timeout: Duration,
    shutdown_grace_period: Duration,
    accept_stop: CancellationToken,
    upgrade_drain_timeout_ms: Arc<AtomicU64>,
    shutdown: CancellationToken,
    app: Arc<AppContext>,
    accept_tasks: Vec<JoinHandle<Result<(), Error>>>,
}

use crate::config::validate_fallback_not_self;

impl TrojanServer {
    pub fn new_with_config(
        config: Arc<crate::config::Config>,
        shutdown: CancellationToken,
        app: Arc<AppContext>,
        allow_reuse_port: bool,
    ) -> Result<Self, Error> {
        let socket: SocketAddr = config
            .trojan()
            .server_addr()
            .parse()
            .with_context(|| "Failed to parse server address")?;

        let user_secrets = config.trojan().parse_user_secrets()?;
        let auth = Arc::new(TrojanAuthenticationManager::from_user_secrets(user_secrets));
        let parsed_fallback = config.trojan().parse_fallback_addr()?;
        validate_fallback_not_self(socket, parsed_fallback)?;
        let fallback_addr = Arc::new(ArcSwap::from_pointee(parsed_fallback));

        let max_connection_tasks = config.runtime().max_connection_tasks();
        let fallback_slots = Arc::new(tokio::sync::Semaphore::new(
            (max_connection_tasks / 4).clamp(32, 512),
        ));
        app.metrics()
            .trojan
            .max_connections
            .store(max_connection_tasks, Ordering::Relaxed);
        app.metrics()
            .register_server("Trojan", &socket.to_string(), "Initializing");

        let processor = Arc::new(
            TrojanConnectionProcessor::new(Arc::clone(&auth), Arc::clone(&app))
                .with_shared_fallback_addr(Arc::clone(&fallback_addr))
                .with_fallback_slots(Arc::clone(&fallback_slots))
                .with_timeouts(
                    config.runtime().tcp_connect_timeout(),
                    config.runtime().auth_timeout(),
                )
                .with_udp_timeouts(
                    config.udp_session().session_timeout(),
                    config.udp_session().socket_timeout(),
                ),
        );

        let accept_stop = shutdown.child_token();
        Ok(Self {
            name: "Trojan",
            socket_addr: socket,
            tcp_listeners: config.trojan().tcp_listeners().max(1),
            allow_reuse_port,
            listeners: Vec::new(),
            tls_config: None,
            certs: TlsCertManager::new(
                "Trojan",
                PathBuf::from(config.trojan().cert_path()),
                PathBuf::from(config.trojan().key_path()),
            ),
            auth,
            status: ServerStatus::Initializing(Instant::now()),
            processor,
            fallback_addr,
            fallback_slots,
            max_connection_tasks,
            tcp_connect_timeout: config.runtime().tcp_connect_timeout(),
            tls_handshake_timeout: config.runtime().tls_handshake_timeout(),
            shutdown_grace_period: config.runtime().shutdown_grace_period(),
            accept_stop,
            upgrade_drain_timeout_ms: Arc::new(AtomicU64::new(0)),
            shutdown,
            app,
            accept_tasks: Vec::new(),
        })
    }
}

impl TrojanServer {
    pub(super) fn name(&self) -> &'static str {
        self.name
    }

    pub(super) async fn init(&mut self) -> Result<Instant, Error> {
        let instant = Instant::now();

        info!("[Trojan] Initializing server at {}", self.socket_addr);

        let (resolver, cert_snap) = self.certs.init()?;
        self.app
            .metrics()
            .register_certificate(self.name, cert_snap.path, cert_snap.expires_at);
        let server_config = Arc::new(
            build_tls_server_config(resolver)
                .with_context(|| "Failed to build TLS server config")?,
        );
        let tls_config = TrojanTlsConfig::new(server_config);

        let listeners = bind_reuse_port_shards(
            self.tcp_listeners,
            self.socket_addr,
            self.allow_reuse_port,
            "Trojan",
            "listener",
            |idx, bind_addr, reuse_port, _| {
                let listener = crate::net::tcp::bind_tcp_listener_with_reuse_port(
                    bind_addr,
                    crate::net::tcp::DEFAULT_TCP_LISTEN_BACKLOG,
                    reuse_port,
                )
                .with_context(|| {
                    format!("Failed to bind Trojan TCP listener #{idx} on {bind_addr}")
                })?;
                let resolved = listener.local_addr().ok();
                Ok((listener, resolved))
            },
        )?;

        let local_addr = listeners[0].local_addr().unwrap_or(self.socket_addr);
        info!(
            "[Trojan] Bound {} listener(s) on {}",
            listeners.len(),
            local_addr
        );

        self.listeners = listeners;
        self.tls_config = Some(tls_config);
        self.status = ServerStatus::Initialized(instant);
        self.app
            .metrics()
            .register_server(self.name, &local_addr.to_string(), "Initialized");

        info!("[Trojan] Initialization completed");

        Ok(instant)
    }

    pub(super) async fn start(&mut self) -> Result<Instant, Error> {
        let instant = Instant::now();

        self.status().ensure_initialized()?;

        if self.listeners.is_empty() {
            bail!("Trojan listener not initialized; call init() first");
        }
        let tls_config = self
            .tls_config
            .take()
            .context("Trojan TLS config not initialized; call init() first")?;

        let local_addr = self.listeners[0].local_addr().unwrap_or(self.socket_addr);
        info!(
            "[Trojan] Starting server on {} ({} TCP listener(s), ktls={})",
            local_addr,
            self.listeners.len(),
            if self.app.ktls_enabled() {
                "enabled"
            } else {
                "disabled"
            }
        );

        let accept_ctx = Arc::new(TrojanAcceptContext {
            tls_config,
            processor: Arc::clone(&self.processor),
            connection_slots: Arc::new(tokio::sync::Semaphore::new(self.max_connection_tasks)),
            fallback_slots: Arc::clone(&self.fallback_slots),
            fallback_addr: Arc::clone(&self.fallback_addr),
            tcp_connect_timeout: self.tcp_connect_timeout,
            tls_handshake_timeout: self.tls_handshake_timeout,
            shutdown_grace_period: self.shutdown_grace_period,
            accept_stop: self.accept_stop.clone(),
            upgrade_drain_timeout_ms: Arc::clone(&self.upgrade_drain_timeout_ms),
            shutdown: self.shutdown.clone(),
            app: Arc::clone(&self.app),
        });
        let listeners = std::mem::take(&mut self.listeners);
        self.accept_tasks.clear();
        for listener in listeners {
            self.accept_tasks
                .push(tokio::spawn(accept_loop(listener, Arc::clone(&accept_ctx))));
        }

        self.status = ServerStatus::Running(instant);
        self.app.metrics().set_server_status(self.name, "Running");

        info!("[Trojan] Server started");

        Ok(instant)
    }

    pub(super) async fn stop(&mut self) -> Result<Instant, Error> {
        let instant = Instant::now();

        info!("[Trojan] Stopping server");

        self.shutdown.cancel();
        self.listeners.clear();
        self.tls_config = None;

        self.status = ServerStatus::Stopped(instant);
        self.app.metrics().set_server_status(self.name, "Stopped");

        join_all_first_error(
            self.accept_tasks.drain(..),
            "Trojan accept loop task failed",
        )
        .await?;

        info!("[Trojan] Server stopped");

        Ok(instant)
    }

    /// Stops accepting new TCP connections immediately (dropping listening sockets so the
    /// replacement worker owns 100% of new SYNs) while allowing all active Trojan connections
    /// to finish cleanly up to `drain_timeout` (or until `SIGTERM` cancels `self.shutdown`).
    pub(super) async fn drain_for_upgrade(
        &mut self,
        drain_timeout: Duration,
    ) -> Result<Instant, Error> {
        let instant = Instant::now();

        info!(
            "[Trojan] Entering upgrade drain mode (max drain {:?}); active TCP connections preserved",
            drain_timeout
        );
        let timeout_ms = drain_timeout.as_millis().clamp(1, u64::MAX as u128) as u64;
        self.upgrade_drain_timeout_ms
            .store(timeout_ms, Ordering::Release);
        self.accept_stop.cancel();
        self.listeners.clear();
        self.tls_config = None;

        self.status = ServerStatus::Stopped(instant);
        self.app.metrics().set_server_status(self.name, "Draining");

        join_all_first_error(
            self.accept_tasks.drain(..),
            "Trojan accept loop task failed during upgrade drain",
        )
        .await?;

        self.app.metrics().set_server_status(self.name, "Stopped");
        info!("[Trojan] Upgrade drain completed");
        Ok(Instant::now())
    }

    pub(super) fn status(&self) -> &ServerStatus {
        &self.status
    }

    pub(super) async fn prepare_reload(
        &self,
        config: &crate::config::Config,
    ) -> Result<StagedTrojanReload, Error> {
        if !config.trojan().enabled() {
            bail!("Cannot disable running Trojan server via hot-reload; restart required");
        }
        let user_secrets = config.trojan().parse_user_secrets()?;
        let next_fallback = config.trojan().parse_fallback_addr()?;
        validate_fallback_not_self(self.socket_addr, next_fallback)?;
        let cert_path = PathBuf::from(config.trojan().cert_path());
        let key_path = PathBuf::from(config.trojan().key_path());
        let staged_tls =
            tokio::task::spawn_blocking(move || TlsCertManager::stage_reload(cert_path, key_path))
                .await
                .context("Trojan TLS reload task panicked")??;
        Ok(StagedTrojanReload {
            user_secrets,
            next_fallback,
            staged_tls,
        })
    }

    pub(super) fn commit_reload(&mut self, staged: StagedTrojanReload) {
        let user_count = staged.user_secrets.len();
        let next_fallback = staged.next_fallback;
        let cert_snap = self.certs.commit_reload(staged.staged_tls);
        self.app
            .metrics()
            .register_certificate(self.name, cert_snap.path, cert_snap.expires_at);
        self.auth.update_user_secrets(staged.user_secrets);
        self.fallback_addr.store(Arc::new(next_fallback));
        info!(
            "[Trojan] Hot-reloaded TLS certificate, {} user(s), fallback={}",
            user_count,
            next_fallback
                .map(|addr| addr.to_string())
                .unwrap_or_else(|| "none".to_string())
        );
    }

    pub(super) async fn reload_cert_if_changed(&mut self) -> Result<bool, Error> {
        let Some(cert_snap) = self.certs.reload_if_changed_async().await? else {
            return Ok(false);
        };
        self.app
            .metrics()
            .register_certificate(self.name, cert_snap.path, cert_snap.expires_at);
        Ok(true)
    }
}

pub(super) struct StagedTrojanReload {
    user_secrets: Vec<(String, Zeroizing<String>, bool)>,
    next_fallback: Option<SocketAddr>,
    staged_tls: StagedTlsReload,
}

struct TrojanAcceptContext {
    tls_config: TrojanTlsConfig,
    processor: Arc<TrojanConnectionProcessor>,
    connection_slots: Arc<tokio::sync::Semaphore>,
    fallback_slots: Arc<tokio::sync::Semaphore>,
    fallback_addr: Arc<ArcSwap<Option<SocketAddr>>>,
    tcp_connect_timeout: Duration,
    tls_handshake_timeout: Duration,
    shutdown_grace_period: Duration,
    accept_stop: CancellationToken,
    upgrade_drain_timeout_ms: Arc<AtomicU64>,
    shutdown: CancellationToken,
    app: Arc<AppContext>,
}

fn record_tls_handshake_failure(
    app: &AppContext,
    peer_addr: SocketAddr,
    event_detail: String,
    log_msg: &str,
) {
    app.metrics()
        .trojan
        .tls_handshake_failures
        .fetch_add(1, Ordering::Relaxed);
    app.record_client_event(
        "Trojan",
        ClientEventKind::HandshakeFailed,
        peer_addr,
        event_detail,
    );
    debug!("[Trojan] {log_msg}");
}

async fn accept_loop(listener: TcpListener, ctx: Arc<TrojanAcceptContext>) -> Result<(), Error> {
    let mut connections = JoinSet::new();
    let mut last_accept_err_log: Option<Instant> = None;
    loop {
        if !wait_for_connection_slot(
            &ctx.connection_slots,
            &mut connections,
            &ctx.accept_stop,
            "Trojan",
        )
        .await
        {
            break;
        }

        let accepted = tokio::select! {
            biased;
            _ = ctx.accept_stop.cancelled() => None,
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                if let Err(error) = result {
                    error!("[Trojan] Connection task failed: {}", error);
                }
                continue;
            }
            result = listener.accept() => Some(result),
        };
        let Some(accepted) = accepted else {
            break;
        };

        let (tcp_stream, peer_addr) = match accepted {
            Ok(connection) => connection,
            Err(e) => {
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::Interrupted
                ) {
                    debug!("[Trojan] Ignored benign accept error: {}", e);
                    continue;
                }
                let now = Instant::now();
                if last_accept_err_log
                    .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(5))
                {
                    last_accept_err_log = Some(now);
                    error!("[Trojan] Failed to accept connection: {}", e);
                }
                tokio::select! {
                    biased;
                    _ = ctx.accept_stop.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                }
                continue;
            }
        };
        let Ok(permit) = Arc::clone(&ctx.connection_slots).try_acquire_owned() else {
            debug!(
                "[Trojan] Connection limit reached; dropping connection from {}",
                peer_addr
            );
            drop(tcp_stream);
            continue;
        };
        crate::net::tcp::configure_accepted_tcp_stream(&tcp_stream);

        debug!("[Trojan] Accepted connection from {}", peer_addr);
        let conn_ctx = Arc::clone(&ctx);
        let conn_shutdown = ctx.shutdown.clone();
        connections.spawn(async move {
            handle_connection(tcp_stream, peer_addr, conn_ctx, conn_shutdown, permit).await;
        });
    }

    drop(listener);
    let upgrade_drain_ms = ctx.upgrade_drain_timeout_ms.load(Ordering::Acquire);
    if upgrade_drain_ms > 0 && !ctx.shutdown.is_cancelled() {
        drain_connections_for_upgrade(
            &mut connections,
            Duration::from_millis(upgrade_drain_ms),
            &ctx.shutdown,
            ctx.shutdown_grace_period,
            "Trojan",
        )
        .await;
    } else {
        ctx.shutdown.cancel();
        drain_connections(&mut connections, ctx.shutdown_grace_period, "Trojan").await;
    }

    Ok(())
}

async fn await_handshake_step<T, E, Fut>(
    shutdown: &CancellationToken,
    deadline: tokio::time::Instant,
    fut: Fut,
    ctx: &TrojanAcceptContext,
    peer_addr: SocketAddr,
    on_err: impl FnOnce(E) -> Option<(String, String)>,
    on_timeout: impl FnOnce(Duration) -> (String, String),
) -> Option<T>
where
    Fut: std::future::Future<Output = std::result::Result<T, E>>,
{
    let result = tokio::select! {
        biased;
        _ = shutdown.cancelled() => return None,
        res = tokio::time::timeout_at(deadline, fut) => res,
    };
    match result {
        Ok(Ok(val)) => Some(val),
        Ok(Err(err)) => {
            if let Some((event_detail, log_msg)) = on_err(err) {
                record_tls_handshake_failure(&ctx.app, peer_addr, event_detail, &log_msg);
            }
            None
        }
        Err(_) => {
            let (event_detail, log_msg) = on_timeout(ctx.tls_handshake_timeout);
            record_tls_handshake_failure(&ctx.app, peer_addr, event_detail, &log_msg);
            None
        }
    }
}

async fn handle_plaintext_fallback(
    tcp_stream: TcpStream,
    peer_addr: SocketAddr,
    first_byte: u8,
    ctx: &TrojanAcceptContext,
    incoming_guard: &crate::metrics::IncomingConnGuard,
    shutdown: &CancellationToken,
) {
    ctx.app
        .metrics()
        .trojan
        .plaintext_fallbacks
        .fetch_add(1, Ordering::Relaxed);
    ctx.app.record_client_event(
        "Trojan",
        ClientEventKind::PlaintextProbe,
        peer_addr,
        format!("Non-TLS first byte 0x{first_byte:02x}"),
    );
    incoming_guard.set_state("Fallback (Plaintext)");
    let Some(fallback_addr) = **ctx.fallback_addr.load() else {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => {}
            _ = crate::processor::trojan::fallback::handle_default_response(tcp_stream) => {}
        }
        return;
    };
    let outgoing = if ctx.app.metrics().detailed_tracking_enabled() {
        let incoming_entry = incoming_guard.entry_opt();
        let client_addr: Arc<str> = incoming_entry
            .as_ref()
            .map(|e| Arc::clone(&e.peer_addr))
            .unwrap_or_else(|| Arc::from(peer_addr.to_string()));
        Some(ctx.app.metrics().track_outgoing(
            "Trojan Fallback",
            client_addr,
            fallback_addr.to_string(),
            "Connecting",
            incoming_entry,
        ))
    } else {
        None
    };
    let fallback_res = tokio::select! {
        biased;
        _ = shutdown.cancelled() => Ok(()),
        res = crate::processor::trojan::fallback::handle_plaintext_fallback_tracked(
            tcp_stream,
            fallback_addr,
            ctx.tcp_connect_timeout,
            outgoing.as_ref(),
        ) => res,
    };
    if let Err(error) = fallback_res {
        debug!("[Trojan] Fallback failed for {}: {:#}", peer_addr, error);
    }
}

async fn handle_connection(
    tcp_stream: TcpStream,
    peer_addr: SocketAddr,
    ctx: Arc<TrojanAcceptContext>,
    shutdown: CancellationToken,
    conn_permit: tokio::sync::OwnedSemaphorePermit,
) {
    let _conn_guard = ctx.app.metrics().trojan.track_connection();
    ctx.app
        .metrics()
        .record_client_connection(peer_addr.ip(), "Trojan");
    let incoming_guard = ctx
        .app
        .metrics()
        .track_incoming("Trojan", peer_addr, "Handshaking");
    let handshake_deadline = tokio::time::Instant::now() + ctx.tls_handshake_timeout;
    let mut first_byte = [0u8; 1];

    let Some(peeked) = await_handshake_step(
        &shutdown,
        handshake_deadline,
        tcp_stream.peek(&mut first_byte),
        &ctx,
        peer_addr,
        |error| {
            if is_peer_abort_io_error(&error) {
                debug!("[Trojan] Client {peer_addr} aborted before ClientHello: {error}");
                return None;
            }
            Some((
                format!("Initial socket read failed: {error}"),
                format!("Failed to inspect connection from {peer_addr}: {error}"),
            ))
        },
        |timeout| {
            (
                format!("Timed out waiting for ClientHello ({timeout:?})"),
                format!("Timed out waiting for a client hello from {peer_addr}"),
            )
        },
    )
    .await
    else {
        return;
    };

    if peeked == 0 {
        return;
    }
    if first_byte[0] != 0x16 {
        // Release the main proxy connection slot and switch to the dedicated fallback semaphore
        // so unauthenticated plaintext probes can never starve authenticated Trojan users.
        drop(conn_permit);
        let Ok(_fallback_permit) = Arc::clone(&ctx.fallback_slots).try_acquire_owned() else {
            debug!(
                "[Trojan] Fallback concurrency limit reached; dropping plaintext probe from {}",
                peer_addr
            );
            return;
        };
        handle_plaintext_fallback(
            tcp_stream,
            peer_addr,
            first_byte[0],
            &ctx,
            &incoming_guard,
            &shutdown,
        )
        .await;
        return;
    }
    let conn_permit = Some(conn_permit);

    let tls_timeout_msgs = |timeout: Duration| {
        (
            format!("TLS handshake timed out ({timeout:?})"),
            format!("TLS handshake timed out with {peer_addr} after {timeout:?}"),
        )
    };

    #[cfg(target_os = "linux")]
    if ctx.app.ktls_enabled() {
        let Some(ktls) = await_handshake_step(
            &shutdown,
            handshake_deadline,
            crate::net::ktls::accept_ktls(tcp_stream, Arc::clone(&ctx.tls_config.server_config)),
            &ctx,
            peer_addr,
            |e| {
                if crate::net::relay::is_peer_abort_error(&e) {
                    debug!("[Trojan] Client {peer_addr} aborted kTLS handshake: {e:#}");
                    return None;
                }
                Some((
                    format!("kTLS handshake failed: {e}"),
                    format!("kTLS handshake failed with client IP: {peer_addr}, Error: {e:#}"),
                ))
            },
            tls_timeout_msgs,
        )
        .await
        else {
            return;
        };
        debug!(
            "[Trojan] kTLS 1.3 offload active for {} (kx={:?}, suite={:?})",
            peer_addr, ktls.kx, ktls.suite
        );
        incoming_guard.set_state("Authenticating");
        let context = Arc::new(RuntimeContext::with_incoming(
            peer_addr,
            incoming_guard.entry_opt(),
        ));
        if let Err(e) = ctx
            .processor
            .process_connection_ktls_with_shutdown(
                ktls.stream,
                ktls.initial_plaintext,
                ktls.peer_closed,
                context,
                shutdown,
                conn_permit,
            )
            .await
        {
            debug!("[Trojan] kTLS connection processing error: {}", e);
        }
        return;
    }

    let Some(tls_stream) = await_handshake_step(
        &shutdown,
        handshake_deadline,
        ctx.tls_config.acceptor.accept(tcp_stream),
        &ctx,
        peer_addr,
        |e| {
            if is_peer_abort_io_error(&e) {
                debug!("[Trojan] Client {peer_addr} aborted TLS handshake: {e}");
                return None;
            }
            Some((
                format!("TLS handshake failed: {e}"),
                format!("TLS handshake failed with client IP: {peer_addr}, Error: {e}"),
            ))
        },
        tls_timeout_msgs,
    )
    .await
    else {
        return;
    };

    debug!(
        "[Trojan] TLS handshake completed with {} (kx={:?}, suite={:?})",
        peer_addr,
        tls_stream.negotiated_kx(),
        tls_stream.negotiated_cipher()
    );
    incoming_guard.set_state("Authenticating");
    let context = Arc::new(RuntimeContext::with_incoming(
        peer_addr,
        incoming_guard.entry_opt(),
    ));

    if let Err(e) = ctx
        .processor
        .process_fast_tls_stream(tls_stream, context, shutdown, conn_permit)
        .await
    {
        debug!("[Trojan] Connection processing error: {}", e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{
        ServerConfig,
        server::{ClientHello, ResolvesServerCert},
        sign::CertifiedKey,
    };
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_util::sync::CancellationToken;

    #[derive(Debug)]
    struct NoCertificateResolver;

    impl ResolvesServerCert for NoCertificateResolver {
        fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            None
        }
    }

    fn test_tls_config() -> TrojanTlsConfig {
        let config = ServerConfig::builder_with_provider(crate::server::tls::build_tls_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(NoCertificateResolver));
        TrojanTlsConfig::new(Arc::new(config))
    }

    #[tokio::test]
    async fn accept_loop_forwards_plaintext_probe_to_fallback() {
        let fallback_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fallback_addr = fallback_listener.local_addr().unwrap();
        let fallback_task = tokio::spawn(async move {
            let (mut fallback, _) = fallback_listener.accept().await.unwrap();
            let mut request = Vec::new();
            fallback.read_to_end(&mut request).await.unwrap();
            assert_eq!(request, b"GET /probe HTTP/1.1\r\n\r\n");
            fallback.write_all(b"fallback response").await.unwrap();
            fallback.shutdown().await.unwrap();
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let app = Arc::new(AppContext::new());
        let accept_task = tokio::spawn(accept_loop(
            listener,
            Arc::new(TrojanAcceptContext {
                tls_config: test_tls_config(),
                processor: Arc::new(TrojanConnectionProcessor::new(
                    Arc::new(crate::authenticate::trojan::TrojanAuthenticationManager::new(vec![])),
                    Arc::clone(&app),
                )),
                connection_slots: Arc::new(tokio::sync::Semaphore::new(1)),
                fallback_slots: Arc::new(tokio::sync::Semaphore::new(4)),
                fallback_addr: Arc::new(ArcSwap::from_pointee(Some(fallback_addr))),
                tcp_connect_timeout: Duration::from_secs(1),
                tls_handshake_timeout: Duration::from_secs(1),
                shutdown_grace_period: Duration::from_secs(1),
                accept_stop: shutdown.child_token(),
                upgrade_drain_timeout_ms: Arc::new(AtomicU64::new(0)),
                shutdown: shutdown.clone(),
                app,
            }),
        ));

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client
            .write_all(b"GET /probe HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        client.shutdown().await.unwrap();

        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response, b"fallback response");
        fallback_task.await.unwrap();

        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(2), accept_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn failed_reload_config_preserves_existing_auth_and_cert_paths() {
        use sha2::{Digest, Sha224};

        let initial_toml = r#"
[trojan]
enabled = true
server_addr = "127.0.0.1:0"
cert_path = "server.crt"
key_path = "server.key"
fallback_addr = "127.0.0.1:8080"

[[trojan.users]]
uuid = "e3f1c2b4a5d6478e9f0b1c2d3e4f5a6b"
password = "original-password"
"#;
        let initial_cfg: crate::config::Config = toml::from_str(initial_toml).unwrap();
        let server = TrojanServer::new_with_config(
            Arc::new(initial_cfg),
            CancellationToken::new(),
            Arc::new(AppContext::new()),
            false,
        )
        .unwrap();

        let bad_toml = r#"
[trojan]
enabled = true
server_addr = "127.0.0.1:0"
cert_path = "/nonexistent/cert.pem"
key_path = "/nonexistent/key.pem"
fallback_addr = "127.0.0.1:9090"

[[trojan.users]]
uuid = "e3f1c2b4a5d6478e9f0b1c2d3e4f5a6b"
password = "new-password"
"#;
        let bad_cfg: crate::config::Config = toml::from_str(bad_toml).unwrap();
        assert!(server.prepare_reload(&bad_cfg).await.is_err());

        let mut hasher = Sha224::new();
        hasher.update(b"original-password");
        let original_hash = hex::encode(hasher.finalize());
        assert!(server.auth.verify_password_hash(&original_hash));
        assert_eq!(
            **server.fallback_addr.load(),
            Some("127.0.0.1:8080".parse().unwrap())
        );
        assert_eq!(
            server.certs.paths(),
            (
                std::path::Path::new("server.crt"),
                std::path::Path::new("server.key")
            )
        );
    }

    #[tokio::test]
    async fn reload_config_hot_reloads_fallback_addr_and_rejects_invalid_fallback() {
        let initial_toml = r#"
[trojan]
enabled = true
server_addr = "127.0.0.1:0"
cert_path = "server.crt"
key_path = "server.key"
fallback_addr = "127.0.0.1:8080"

[[trojan.users]]
uuid = "e3f1c2b4a5d6478e9f0b1c2d3e4f5a6b"
password = "initial-password"
"#;
        let initial_cfg: crate::config::Config = toml::from_str(initial_toml).unwrap();
        let mut server = TrojanServer::new_with_config(
            Arc::new(initial_cfg),
            CancellationToken::new(),
            Arc::new(AppContext::new()),
            false,
        )
        .unwrap();
        server.init().await.unwrap();

        let bad_fallback_toml = r#"
[trojan]
enabled = true
server_addr = "127.0.0.1:0"
cert_path = "server.crt"
key_path = "server.key"
fallback_addr = "not-a-socket-addr"

[[trojan.users]]
uuid = "e3f1c2b4a5d6478e9f0b1c2d3e4f5a6b"
password = "initial-password"
"#;
        let bad_fallback_cfg: crate::config::Config = toml::from_str(bad_fallback_toml).unwrap();
        assert!(server.prepare_reload(&bad_fallback_cfg).await.is_err());
        assert_eq!(
            **server.fallback_addr.load(),
            Some("127.0.0.1:8080".parse().unwrap())
        );

        let updated_toml = r#"
[trojan]
enabled = true
server_addr = "127.0.0.1:0"
cert_path = "server.crt"
key_path = "server.key"
fallback_addr = "127.0.0.1:8443"

[[trojan.users]]
uuid = "e3f1c2b4a5d6478e9f0b1c2d3e4f5a6b"
password = "updated-password"
"#;
        let updated_cfg: crate::config::Config = toml::from_str(updated_toml).unwrap();
        let staged = server.prepare_reload(&updated_cfg).await.unwrap();
        server.commit_reload(staged);
        assert_eq!(
            **server.fallback_addr.load(),
            Some("127.0.0.1:8443".parse().unwrap())
        );

        // Clearing fallback_addr removes external forwarding cleanly.
        let cleared_toml = r#"
[trojan]
enabled = true
server_addr = "127.0.0.1:0"
cert_path = "server.crt"
key_path = "server.key"

[[trojan.users]]
uuid = "e3f1c2b4a5d6478e9f0b1c2d3e4f5a6b"
password = "updated-password"
"#;
        let cleared_cfg: crate::config::Config = toml::from_str(cleared_toml).unwrap();
        let staged = server.prepare_reload(&cleared_cfg).await.unwrap();
        server.commit_reload(staged);
        assert_eq!(**server.fallback_addr.load(), None);
    }

    #[tokio::test]
    async fn abrupt_client_handshake_abort_does_not_inflate_handshake_failures() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let app = Arc::new(AppContext::new());
        let metrics = Arc::clone(app.metrics());
        let accept_task = tokio::spawn(accept_loop(
            listener,
            Arc::new(TrojanAcceptContext {
                tls_config: test_tls_config(),
                processor: Arc::new(TrojanConnectionProcessor::new(
                    Arc::new(crate::authenticate::trojan::TrojanAuthenticationManager::new(vec![])),
                    Arc::clone(&app),
                )),
                connection_slots: Arc::new(tokio::sync::Semaphore::new(4)),
                fallback_slots: Arc::new(tokio::sync::Semaphore::new(4)),
                fallback_addr: Arc::new(ArcSwap::from_pointee(None)),
                tcp_connect_timeout: Duration::from_secs(1),
                tls_handshake_timeout: Duration::from_secs(1),
                shutdown_grace_period: Duration::from_secs(1),
                accept_stop: shutdown.child_token(),
                upgrade_drain_timeout_ms: Arc::new(AtomicU64::new(0)),
                shutdown: shutdown.clone(),
                app: Arc::clone(&app),
            }),
        ));

        // Send a truncated TLS record header (0x16 ...) and close immediately without completing
        // ClientHello, simulating a speculative browser preconnect or mobile client abort.
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client
            .write_all(&[0x16, 0x03, 0x01, 0x00, 0x20])
            .await
            .unwrap();
        drop(client);

        // Wait until the server has cleaned up the connection task.
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if metrics.trojan.total_connections.load(Ordering::Relaxed) >= 1
                    && metrics.trojan.active_connections.load(Ordering::Relaxed) == 0
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();

        assert_eq!(
            metrics
                .trojan
                .tls_handshake_failures
                .load(Ordering::Relaxed),
            0,
            "client-aborted TLS handshake must not inflate tls_handshake_failures"
        );
        let snap = metrics.snapshot();
        assert!(
            snap.recent_client_events.is_empty(),
            "client-aborted TLS handshake must not emit Handshake Failed event: {:?}",
            snap.recent_client_events
        );

        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(2), accept_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[test]
    fn validate_fallback_not_self_rejects_self_loop_addresses() {
        let exact: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let wildcard_v4: SocketAddr = "0.0.0.0:8443".parse().unwrap();
        let wildcard_v6: SocketAddr = "[::]:8443".parse().unwrap();
        let other_port: SocketAddr = "127.0.0.1:8080".parse().unwrap();

        assert!(validate_fallback_not_self(exact, Some(exact)).is_err());
        assert!(validate_fallback_not_self(wildcard_v4, Some(exact)).is_err());
        assert!(validate_fallback_not_self(exact, Some(wildcard_v4)).is_err());
        assert!(
            validate_fallback_not_self(wildcard_v6, Some("[::1]:8443".parse().unwrap())).is_err()
        );
        assert!(
            validate_fallback_not_self("[::1]:8443".parse().unwrap(), Some(wildcard_v6)).is_err()
        );
        assert!(
            validate_fallback_not_self(wildcard_v4, Some("[::1]:8443".parse().unwrap())).is_ok()
        );
        assert!(validate_fallback_not_self(wildcard_v4, Some(other_port)).is_ok());
        assert!(validate_fallback_not_self(exact, None).is_ok());
    }

    #[derive(Debug)]
    struct TestAcceptAnyCert(Arc<rustls::crypto::CryptoProvider>);

    impl rustls::client::danger::ServerCertVerifier for TestAcceptAnyCert {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    #[tokio::test]
    async fn tls_fallback_probes_release_connection_slot_for_authenticated_users() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let certs = crate::server::tls::load_certs(&dir.join("server.crt")).unwrap();
        let key = crate::server::tls::load_key(&dir.join("server.key")).unwrap();
        let resolver = Arc::new(crate::server::resolver::PeerAwareCertResolver::new(
            crate::server::tls::build_certified_key(certs, key).unwrap(),
        ));
        let server_cfg = Arc::new(build_tls_server_config(resolver).unwrap());
        let provider = crate::server::tls::build_tls_provider();
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(crate::server::tls::TLS_PROTOCOL_VERSIONS)
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(TestAcceptAnyCert(provider)))
                .with_no_client_auth(),
        );

        let fallback_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fallback_addr = fallback_listener.local_addr().unwrap();
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let fallback_task = tokio::spawn(async move {
            let (mut conn, _) = fallback_listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = conn.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"GET /probe HTTP/1.1\r\n\r\n");
            let _ = entered_tx.send(());
            let _ = release_rx.await;
            conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
            let _ = conn.shutdown().await;
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let app = Arc::new(AppContext::new());
        let connection_slots = Arc::new(tokio::sync::Semaphore::new(1));
        let fallback_slots = Arc::new(tokio::sync::Semaphore::new(2));
        let shared_fallback = Arc::new(ArcSwap::from_pointee(Some(fallback_addr)));
        let processor = Arc::new(
            TrojanConnectionProcessor::new(
                Arc::new(crate::authenticate::trojan::TrojanAuthenticationManager::new(vec![])),
                Arc::clone(&app),
            )
            .with_shared_fallback_addr(Arc::clone(&shared_fallback))
            .with_fallback_slots(Arc::clone(&fallback_slots)),
        );

        let accept_task = tokio::spawn(accept_loop(
            listener,
            Arc::new(TrojanAcceptContext {
                tls_config: TrojanTlsConfig::new(server_cfg),
                processor,
                connection_slots: Arc::clone(&connection_slots),
                fallback_slots: Arc::clone(&fallback_slots),
                fallback_addr: shared_fallback,
                tcp_connect_timeout: Duration::from_secs(2),
                tls_handshake_timeout: Duration::from_secs(2),
                shutdown_grace_period: Duration::from_secs(2),
                accept_stop: shutdown.child_token(),
                upgrade_drain_timeout_ms: Arc::new(AtomicU64::new(0)),
                shutdown: shutdown.clone(),
                app: Arc::clone(&app),
            }),
        ));

        let tcp = TcpStream::connect(proxy_addr).await.unwrap();
        let connector = tokio_rustls::TlsConnector::from(client_cfg);
        let mut tls_client = connector
            .connect(
                rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                tcp,
            )
            .await
            .unwrap();
        tls_client
            .write_all(b"GET /probe HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        tls_client.flush().await.unwrap();

        tokio::time::timeout(Duration::from_secs(2), entered_rx)
            .await
            .expect("TLS probe must reach fallback backend")
            .unwrap();

        assert_eq!(
            connection_slots.available_permits(),
            1,
            "TLS fallback probe must release its connection_slots permit before relaying fallback"
        );
        assert_eq!(
            fallback_slots.available_permits(),
            1,
            "TLS fallback probe must hold only its fallback_slots permit while relaying fallback"
        );

        let _ = release_tx.send(());
        let mut response = Vec::new();
        tls_client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");

        fallback_task.await.unwrap();
        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(2), accept_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}
