use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use crate::authenticate::trojan::TrojanAuthenticationManager;
use crate::metrics::{ClientEventKind, ServerMetrics};
use crate::processor::trojan::{RuntimeContext, TrojanConnectionProcessor};
use crate::server::tls::{TlsCertManager, build_tls_server_config};

use super::{Server, ServerStatus, wait_for_shutdown};

use anyhow::{Context, Error, Result, bail};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch::Receiver;
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info};

#[derive(Clone)]
struct TrojanTlsConfig {
    acceptor: TlsAcceptor,
    #[cfg(target_os = "linux")]
    server_config: Arc<rustls::ServerConfig>,
}

impl TrojanTlsConfig {
    fn new(config: Arc<rustls::ServerConfig>) -> Self {
        let acceptor = TlsAcceptor::from(Arc::clone(&config));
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
    listeners: Vec<TcpListener>,
    tls_config: Option<TrojanTlsConfig>,
    certs: TlsCertManager,
    auth: Arc<TrojanAuthenticationManager>,
    status: ServerStatus,
    processor: Arc<TrojanConnectionProcessor>,
    fallback_addr: Arc<ArcSwap<Option<SocketAddr>>>,
    shutdown_rx: Option<Receiver<()>>,
    max_connection_tasks: usize,
    tcp_connect_timeout: Duration,
    tls_handshake_timeout: Duration,
    shutdown_grace_period: Duration,
    shutdown: CancellationToken,
    metrics: Arc<ServerMetrics>,
    accept_tasks: Vec<JoinHandle<Result<(), Error>>>,
}

impl TrojanServer {
    pub fn new_with_config(
        config: Arc<crate::config::Config>,
        shutdown_rx: Option<Receiver<()>>,
        metrics: Arc<ServerMetrics>,
    ) -> Result<Self, Error> {
        let socket: SocketAddr = config
            .trojan()
            .server_addr()
            .parse()
            .with_context(|| "Failed to parse server address")?;

        let passwords: Vec<String> = config
            .trojan()
            .users()
            .iter()
            .map(|u| u.password().to_string())
            .collect();

        let auth = Arc::new(TrojanAuthenticationManager::new(passwords));

        let fallback_addr = Arc::new(ArcSwap::from_pointee(parse_fallback_addr(&config)?));

        let max_connection_tasks = config.runtime().max_connection_tasks();
        metrics
            .trojan
            .max_connections
            .store(max_connection_tasks, Ordering::Relaxed);
        metrics.register_server("Trojan", &socket.to_string(), "Initializing");

        let processor = Arc::new(
            TrojanConnectionProcessor::new(Arc::clone(&auth))
                .with_shared_fallback_addr(Arc::clone(&fallback_addr))
                .with_timeouts(
                    config.runtime().tcp_connect_timeout(),
                    config.runtime().tls_handshake_timeout(),
                )
                .with_udp_idle_timeout(config.udp_session().session_timeout())
                .with_metrics(Arc::clone(&metrics)),
        );

        Ok(Self {
            name: "Trojan",
            socket_addr: socket,
            tcp_listeners: config.trojan().tcp_listeners().max(1),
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
            shutdown_rx,
            max_connection_tasks,
            tcp_connect_timeout: config.runtime().tcp_connect_timeout(),
            tls_handshake_timeout: config.runtime().tls_handshake_timeout(),
            shutdown_grace_period: config.runtime().shutdown_grace_period(),
            shutdown: CancellationToken::new(),
            metrics,
            accept_tasks: Vec::new(),
        })
    }
}

#[async_trait]
impl Server for TrojanServer {
    fn name(&self) -> &'static str {
        self.name
    }

    async fn init(&mut self) -> Result<Instant, Error> {
        let instant = Instant::now();

        info!("[Trojan] Initializing server at {}", self.socket_addr);

        let resolver = self.certs.init(&self.metrics)?;
        let server_config = Arc::new(
            build_tls_server_config(resolver)
                .with_context(|| "Failed to build TLS server config")?,
        );
        let tls_config = TrojanTlsConfig::new(server_config);

        let requested_listeners = self.tcp_listeners.max(1);
        #[cfg(target_os = "linux")]
        let listener_count = requested_listeners;
        #[cfg(not(target_os = "linux"))]
        let listener_count = {
            if requested_listeners > 1 {
                tracing::warn!(
                    "[Trojan] SO_REUSEPORT multi-listener sharding requires Linux kernel load-balancing; falling back to 1 listener"
                );
            }
            1
        };
        let reuse_port = listener_count > 1;

        let mut bind_addr = self.socket_addr;
        let mut listeners = Vec::with_capacity(listener_count);
        for idx in 0..listener_count {
            let listener = crate::net::tcp::bind_tcp_listener_with_reuse_port(
                bind_addr,
                crate::net::tcp::DEFAULT_TCP_LISTEN_BACKLOG,
                reuse_port,
            )
            .with_context(|| format!("Failed to bind Trojan TCP listener #{idx} on {bind_addr}"))?;
            if idx == 0 && bind_addr.port() == 0 {
                bind_addr = listener.local_addr().unwrap_or(bind_addr);
            }
            listeners.push(listener);
        }

        let local_addr = listeners[0].local_addr().unwrap_or(self.socket_addr);
        info!(
            "[Trojan] Bound {} listener(s) on {}",
            listeners.len(),
            local_addr
        );

        self.listeners = listeners;
        self.tls_config = Some(tls_config);
        self.status = ServerStatus::Initialized(instant);
        self.metrics
            .register_server(self.name, &local_addr.to_string(), "Initialized");

        info!("[Trojan] Initialization completed");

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

        if self.listeners.is_empty() {
            bail!("Trojan listener not initialized; call init() first");
        }
        let tls_config = self
            .tls_config
            .take()
            .context("Trojan TLS config not initialized; call init() first")?;

        info!(
            "[Trojan] Starting server on {} ({} TCP listener(s), ktls={})",
            self.socket_addr,
            self.listeners.len(),
            if crate::net::ktls::is_available() {
                "enabled"
            } else {
                "disabled"
            }
        );

        let connection_slots = Arc::new(tokio::sync::Semaphore::new(self.max_connection_tasks));
        let listeners = std::mem::take(&mut self.listeners);
        self.accept_tasks.clear();
        for listener in listeners {
            let processor = Arc::clone(&self.processor);
            let shutdown_rx = self.shutdown_rx.as_ref().cloned();
            self.accept_tasks.push(tokio::spawn(accept_loop(
                listener,
                tls_config.clone(),
                processor,
                shutdown_rx,
                AcceptLoopSettings {
                    connection_slots: Arc::clone(&connection_slots),
                    fallback_addr: Arc::clone(&self.fallback_addr),
                    tcp_connect_timeout: self.tcp_connect_timeout,
                    tls_handshake_timeout: self.tls_handshake_timeout,
                    shutdown_grace_period: self.shutdown_grace_period,
                    shutdown: self.shutdown.clone(),
                    metrics: Arc::clone(&self.metrics),
                },
            )));
        }

        self.status = ServerStatus::Running(instant);
        self.metrics.set_server_status(self.name, "Running");

        info!("[Trojan] Server started");

        Ok(instant)
    }

    async fn stop(&mut self) -> Result<Instant, Error> {
        let instant = Instant::now();

        info!("[Trojan] Stopping server");

        self.shutdown.cancel();
        self.listeners.clear();
        self.tls_config = None;

        self.status = ServerStatus::Stopped(instant);
        self.metrics.set_server_status(self.name, "Stopped");

        let mut first_error = None;
        for accept_task in self.accept_tasks.drain(..) {
            match accept_task.await.context("Trojan accept loop task failed") {
                Ok(Ok(())) => {}
                Ok(Err(err)) | Err(err) => {
                    if first_error.is_none() {
                        first_error = Some(err);
                    }
                }
            }
        }
        if let Some(error) = first_error {
            return Err(error);
        }

        info!("[Trojan] Server stopped");

        Ok(instant)
    }

    fn status(&self) -> &ServerStatus {
        &self.status
    }

    async fn validate_reload(&self, config: &crate::config::Config) -> Result<(), Error> {
        if !config.trojan().enabled() {
            bail!("Cannot disable running Trojan server via hot-reload; restart required");
        }
        for user in config.trojan().users() {
            if user.password().is_empty() {
                bail!("Trojan user passwords must not be empty");
            }
        }
        let _ = parse_fallback_addr(config)?;
        TlsCertManager::validate_pair(
            std::path::Path::new(config.trojan().cert_path()),
            std::path::Path::new(config.trojan().key_path()),
        )?;
        Ok(())
    }

    async fn reload_config(&mut self, config: &crate::config::Config) -> Result<(), Error> {
        if !config.trojan().enabled() {
            bail!("Cannot disable running Trojan server via hot-reload; restart required");
        }
        let passwords: Vec<String> = config
            .trojan()
            .users()
            .iter()
            .map(|u| {
                if u.password().is_empty() {
                    bail!("Trojan user passwords must not be empty");
                }
                Ok(u.password().to_string())
            })
            .collect::<Result<Vec<_>>>()?;
        let next_fallback = parse_fallback_addr(config)?;
        let user_count = passwords.len();
        let cert_path = PathBuf::from(config.trojan().cert_path());
        let key_path = PathBuf::from(config.trojan().key_path());

        // Load and validate the new TLS certificate before mutating auth, fallback, or stored paths.
        self.certs.reload_from(cert_path, key_path, &self.metrics)?;
        self.auth.update_passwords(passwords);
        self.fallback_addr.store(Arc::new(next_fallback));
        info!(
            "[Trojan] Hot-reloaded TLS certificate, {} user(s), fallback={}",
            user_count,
            next_fallback
                .map(|addr| addr.to_string())
                .unwrap_or_else(|| "none".to_string())
        );
        Ok(())
    }

    async fn reload_cert_if_changed(&mut self) -> Result<bool, Error> {
        self.certs.reload_if_changed(&self.metrics)
    }
}

fn parse_fallback_addr(config: &crate::config::Config) -> Result<Option<SocketAddr>, Error> {
    config
        .trojan()
        .fallback_addr()
        .map(|addr| {
            addr.parse()
                .with_context(|| format!("Failed to parse [trojan].fallback_addr: {addr}"))
        })
        .transpose()
}

struct AcceptLoopSettings {
    connection_slots: Arc<tokio::sync::Semaphore>,
    fallback_addr: Arc<ArcSwap<Option<SocketAddr>>>,
    tcp_connect_timeout: Duration,
    tls_handshake_timeout: Duration,
    shutdown_grace_period: Duration,
    shutdown: CancellationToken,
    metrics: Arc<ServerMetrics>,
}

async fn accept_loop(
    listener: TcpListener,
    tls_config: TrojanTlsConfig,
    processor: Arc<TrojanConnectionProcessor>,
    mut shutdown_rx: Option<Receiver<()>>,
    settings: AcceptLoopSettings,
) -> Result<(), Error> {
    let mut connections = JoinSet::new();
    loop {
        // When saturated (0 free slots), pause accepting so kernel backlog absorbs bursts
        // while continuously reaping finished tasks — without hoarding permits across idle
        // `accept()` calls so multi-listener SO_REUSEPORT shards never starve each other.
        if settings.connection_slots.available_permits() == 0 {
            let slot_ready = tokio::select! {
                biased;
                _ = settings.shutdown.cancelled() => false,
                _ = wait_for_shutdown(&mut shutdown_rx) => {
                    settings.shutdown.cancel();
                    false
                }
                Some(result) = connections.join_next(), if !connections.is_empty() => {
                    if let Err(error) = result {
                        error!("[Trojan] Connection task failed: {}", error);
                    }
                    continue;
                }
                permit = settings.connection_slots.acquire() => permit.is_ok(),
            };
            if !slot_ready {
                break;
            }
        }

        let accepted = tokio::select! {
            biased;
            _ = settings.shutdown.cancelled() => None,
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                settings.shutdown.cancel();
                None
            }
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
                error!("[Trojan] Failed to accept connection: {}", e);
                tokio::select! {
                    biased;
                    _ = settings.shutdown.cancelled() => break,
                    _ = wait_for_shutdown(&mut shutdown_rx) => {
                        settings.shutdown.cancel();
                        break;
                    }
                    _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                }
                continue;
            }
        };
        if settings.metrics.check_and_count_banned(peer_addr.ip()) {
            debug!("[Trojan] Rejected connection from banned IP {}", peer_addr);
            drop(tcp_stream);
            continue;
        }
        let Ok(permit) = Arc::clone(&settings.connection_slots).try_acquire_owned() else {
            debug!(
                "[Trojan] Connection limit reached; dropping connection from {}",
                peer_addr
            );
            drop(tcp_stream);
            continue;
        };
        crate::net::tcp::configure_tcp_stream(&tcp_stream);

        debug!("[Trojan] Accepted connection from {}", peer_addr);
        let tls = tls_config.clone();
        let proc = Arc::clone(&processor);
        let fallback_addr = **settings.fallback_addr.load();
        let conn_shutdown = settings.shutdown.child_token();
        let metrics = Arc::clone(&settings.metrics);
        connections.spawn(async move {
            let _permit = permit;
            handle_connection(
                tcp_stream,
                peer_addr,
                tls,
                proc,
                fallback_addr,
                settings.tcp_connect_timeout,
                settings.tls_handshake_timeout,
                conn_shutdown,
                metrics,
            )
            .await;
        });
    }

    settings.shutdown.cancel();

    let drain_connections = async {
        while let Some(result) = connections.join_next().await {
            if let Err(error) = result {
                error!("[Trojan] Connection task failed during shutdown: {}", error);
            }
        }
    };
    if tokio::time::timeout(settings.shutdown_grace_period, drain_connections)
        .await
        .is_err()
    {
        connections.abort_all();
        while connections.join_next().await.is_some() {}
        info!("[Trojan] Aborted connections after shutdown grace period");
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_connection(
    tcp_stream: TcpStream,
    peer_addr: SocketAddr,
    tls_config: TrojanTlsConfig,
    processor: Arc<TrojanConnectionProcessor>,
    fallback_addr: Option<SocketAddr>,
    tcp_connect_timeout: Duration,
    tls_handshake_timeout: Duration,
    shutdown: CancellationToken,
    metrics: Arc<ServerMetrics>,
) {
    let _conn_guard = metrics.trojan.track_connection();
    metrics.record_client_connection(peer_addr.ip(), "Trojan");
    let incoming_guard = metrics.track_incoming("Trojan", peer_addr, "Handshaking");
    let handshake_deadline = tokio::time::Instant::now() + tls_handshake_timeout;
    let mut first_byte = [0u8; 1];

    let peek_result = tokio::select! {
        biased;
        _ = shutdown.cancelled() => return,
        res = tokio::time::timeout_at(handshake_deadline, tcp_stream.peek(&mut first_byte)) => res,
    };

    match peek_result {
        Ok(Ok(0)) => return,
        Ok(Ok(_)) if first_byte[0] != 0x16 => {
            metrics
                .trojan
                .plaintext_fallbacks
                .fetch_add(1, Ordering::Relaxed);
            metrics.record_client_event(
                "Trojan",
                ClientEventKind::PlaintextProbe,
                peer_addr,
                format!("Non-TLS first byte 0x{:02x}", first_byte[0]),
            );
            incoming_guard.set_state("Fallback (Plaintext)");
            if let Some(fallback_addr) = fallback_addr {
                let outgoing = metrics.track_outgoing(
                    "Trojan Fallback",
                    Arc::clone(&incoming_guard.entry().peer_addr),
                    fallback_addr.to_string(),
                    "Connecting",
                    Some(incoming_guard.entry()),
                );
                let fallback_res = tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => Ok(()),
                    res = crate::server::trojan_fallback::FallbackHandler::handle_plaintext_fallback_tracked(
                        tcp_stream,
                        fallback_addr,
                        tcp_connect_timeout,
                        Some(&outgoing),
                    ) => res,
                };
                if let Err(error) = fallback_res {
                    debug!("[Trojan] Fallback failed for {}: {:#}", peer_addr, error);
                }
            } else {
                let _ = crate::server::trojan_fallback::FallbackHandler::handle_default_response(
                    tcp_stream,
                )
                .await;
            }
            return;
        }
        Ok(Ok(_)) => {}
        Ok(Err(error)) => {
            metrics
                .trojan
                .tls_handshake_failures
                .fetch_add(1, Ordering::Relaxed);
            metrics.record_client_event(
                "Trojan",
                ClientEventKind::HandshakeFailed,
                peer_addr,
                format!("Initial socket read failed: {error}"),
            );
            debug!(
                "[Trojan] Failed to inspect connection from {}: {}",
                peer_addr, error
            );
            return;
        }
        Err(_) => {
            metrics
                .trojan
                .tls_handshake_failures
                .fetch_add(1, Ordering::Relaxed);
            metrics.record_client_event(
                "Trojan",
                ClientEventKind::HandshakeFailed,
                peer_addr,
                format!("Timed out waiting for ClientHello ({tls_handshake_timeout:?})"),
            );
            debug!(
                "[Trojan] Timed out waiting for a client hello from {}",
                peer_addr
            );
            return;
        }
    }

    #[cfg(target_os = "linux")]
    if crate::net::ktls::is_available() {
        let ktls_result = tokio::select! {
            biased;
            _ = shutdown.cancelled() => return,
            res = tokio::time::timeout_at(
                handshake_deadline,
                crate::net::ktls::accept_ktls(tcp_stream, tls_config.server_config),
            ) => res,
        };
        match ktls_result {
            Ok(Ok(ktls)) => {
                debug!(
                    "[Trojan] kTLS 1.3 offload active for {} (kx={}, suite={})",
                    peer_addr, ktls.kx, ktls.suite
                );
                incoming_guard.set_state("Authenticating");
                let context = Arc::new(RuntimeContext::with_incoming(
                    peer_addr,
                    incoming_guard.entry(),
                ));
                if let Err(e) = processor
                    .process_connection_ktls_with_shutdown(
                        ktls.stream,
                        ktls.initial_plaintext,
                        context,
                        shutdown,
                    )
                    .await
                {
                    debug!("[Trojan] kTLS connection processing error: {}", e);
                }
            }
            Ok(Err(e)) => {
                metrics
                    .trojan
                    .tls_handshake_failures
                    .fetch_add(1, Ordering::Relaxed);
                metrics.record_client_event(
                    "Trojan",
                    ClientEventKind::HandshakeFailed,
                    peer_addr,
                    format!("kTLS handshake failed: {e}"),
                );
                debug!(
                    "[Trojan] kTLS handshake failed with client IP: {}, Error: {:#}",
                    peer_addr, e
                );
            }
            Err(_) => {
                metrics
                    .trojan
                    .tls_handshake_failures
                    .fetch_add(1, Ordering::Relaxed);
                metrics.record_client_event(
                    "Trojan",
                    ClientEventKind::HandshakeFailed,
                    peer_addr,
                    format!("TLS handshake timed out ({tls_handshake_timeout:?})"),
                );
                debug!(
                    "[Trojan] TLS handshake timed out with {} after {:?}",
                    peer_addr, tls_handshake_timeout
                );
            }
        }
        return;
    }

    let tls_result = tokio::select! {
        biased;
        _ = shutdown.cancelled() => return,
        res = tokio::time::timeout_at(handshake_deadline, tls_config.acceptor.accept(tcp_stream)) => res,
    };

    match tls_result {
        Ok(Ok(mut tls_stream)) => {
            // Raise rustls's internal ciphertext buffer from the 64 KiB default to 1 MiB so
            // bulk downloads encrypt and flush up to 64 x 16 KiB records in one `writev(2)`.
            tls_stream.get_mut().1.set_buffer_limit(Some(1024 * 1024));
            {
                let conn = tls_stream.get_ref().1;
                let kx = conn
                    .negotiated_key_exchange_group()
                    .map(|g| format!("{:?}", g.name()))
                    .unwrap_or_else(|| "-".to_string());
                let suite = conn
                    .negotiated_cipher_suite()
                    .map(|s| format!("{:?}", s.suite()))
                    .unwrap_or_else(|| "-".to_string());
                debug!(
                    "[Trojan] TLS handshake completed with {} (kx={}, suite={})",
                    peer_addr, kx, suite
                );
            }
            incoming_guard.set_state("Authenticating");
            let context = Arc::new(RuntimeContext::with_incoming(
                peer_addr,
                incoming_guard.entry(),
            ));

            if let Err(e) = processor
                .process_connection_tls_with_shutdown(tls_stream, context, shutdown)
                .await
            {
                debug!("[Trojan] Connection processing error: {}", e);
            }
        }
        Ok(Err(e)) => {
            metrics
                .trojan
                .tls_handshake_failures
                .fetch_add(1, Ordering::Relaxed);
            metrics.record_client_event(
                "Trojan",
                ClientEventKind::HandshakeFailed,
                peer_addr,
                format!("TLS handshake failed: {e}"),
            );
            debug!(
                "[Trojan] TLS handshake failed with client IP: {}, Error: {}",
                peer_addr, e
            );
        }
        Err(_) => {
            metrics
                .trojan
                .tls_handshake_failures
                .fetch_add(1, Ordering::Relaxed);
            metrics.record_client_event(
                "Trojan",
                ClientEventKind::HandshakeFailed,
                peer_addr,
                format!("TLS handshake timed out ({tls_handshake_timeout:?})"),
            );
            debug!(
                "[Trojan] TLS handshake timed out with {} after {:?}",
                peer_addr, tls_handshake_timeout
            );
        }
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
        let accept_task = tokio::spawn(accept_loop(
            listener,
            test_tls_config(),
            Arc::new(TrojanConnectionProcessor::new(Arc::new(
                crate::authenticate::trojan::TrojanAuthenticationManager::new(vec![]),
            ))),
            None,
            AcceptLoopSettings {
                connection_slots: Arc::new(tokio::sync::Semaphore::new(1)),
                fallback_addr: Arc::new(ArcSwap::from_pointee(Some(fallback_addr))),
                tcp_connect_timeout: Duration::from_secs(1),
                tls_handshake_timeout: Duration::from_secs(1),
                shutdown_grace_period: Duration::from_secs(1),
                shutdown: shutdown.clone(),
                metrics: Arc::new(ServerMetrics::new()),
            },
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
        let mut server = TrojanServer::new_with_config(
            Arc::new(initial_cfg),
            None,
            Arc::new(ServerMetrics::new()),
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
        assert!(server.reload_config(&bad_cfg).await.is_err());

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
            None,
            Arc::new(ServerMetrics::new()),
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
        assert!(server.validate_reload(&bad_fallback_cfg).await.is_err());
        assert!(server.reload_config(&bad_fallback_cfg).await.is_err());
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
        server.validate_reload(&updated_cfg).await.unwrap();
        server.reload_config(&updated_cfg).await.unwrap();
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
        server.reload_config(&cleared_cfg).await.unwrap();
        assert_eq!(**server.fallback_addr.load(), None);
    }
}
