use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime};

use crate::authenticate::trojan::TrojanAuthenticationManager;
use crate::metrics::{ClientEventKind, ServerMetrics};
use crate::processor::trojan::{RuntimeContext, TrojanConnectionProcessor};
use crate::server::resolver::PeerAwareCertResolver;
use crate::server::tls::{
    build_certified_key, build_tls_acceptor_with_resolver, file_mtime, load_certs, load_key,
    parse_cert_not_after_unix,
};

use super::{Server, ServerStatus};

use anyhow::{Context, Error, Result, bail};
use async_trait::async_trait;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch::Receiver;
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info};

pub struct TrojanServer {
    name: &'static str,
    socket_addr: SocketAddr,
    listener: Option<TcpListener>,
    tls_acceptor: Option<TlsAcceptor>,
    cert_resolver: Option<Arc<PeerAwareCertResolver>>,
    cert_mtimes: (Option<SystemTime>, Option<SystemTime>),
    auth: Arc<TrojanAuthenticationManager>,
    status: ServerStatus,
    processor: Arc<TrojanConnectionProcessor>,
    fallback_addr: Option<SocketAddr>,
    shutdown_rx: Option<Receiver<()>>,
    cert_path: PathBuf,
    key_path: PathBuf,
    max_connection_tasks: usize,
    tcp_connect_timeout: Duration,
    tls_handshake_timeout: Duration,
    shutdown_grace_period: Duration,
    shutdown: CancellationToken,
    metrics: Arc<ServerMetrics>,
    accept_task: Option<JoinHandle<Result<(), Error>>>,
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

        let fallback_addr: Option<SocketAddr> = config
            .trojan()
            .fallback_addr()
            .map(|addr| {
                addr.parse()
                    .with_context(|| format!("Failed to parse [trojan].fallback_addr: {addr}"))
            })
            .transpose()?;

        let max_connection_tasks = config.runtime().max_connection_tasks();
        metrics
            .trojan
            .max_connections
            .store(max_connection_tasks, Ordering::Relaxed);
        metrics.register_server("Trojan", &socket.to_string(), "Initializing");

        let processor = Arc::new(
            TrojanConnectionProcessor::new(Arc::clone(&auth))
                .with_optional_fallback_addr(fallback_addr)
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
            listener: None,
            tls_acceptor: None,
            cert_resolver: None,
            cert_mtimes: (None, None),
            auth,
            status: ServerStatus::Initializing(Instant::now()),
            processor,
            fallback_addr,
            shutdown_rx,
            cert_path: PathBuf::from(config.trojan().cert_path()),
            key_path: PathBuf::from(config.trojan().key_path()),
            max_connection_tasks,
            tcp_connect_timeout: config.runtime().tcp_connect_timeout(),
            tls_handshake_timeout: config.runtime().tls_handshake_timeout(),
            shutdown_grace_period: config.runtime().shutdown_grace_period(),
            shutdown: CancellationToken::new(),
            metrics,
            accept_task: None,
        })
    }

    fn reload_tls_certificate(&mut self) -> Result<()> {
        let certs = load_certs(&self.cert_path)?;
        let expires_at = certs.first().and_then(parse_cert_not_after_unix);
        let key = load_key(&self.key_path)?;
        let cert_key = build_certified_key(certs, key)?;
        if let Some(resolver) = &self.cert_resolver {
            resolver.update(cert_key);
        }
        self.cert_mtimes = (file_mtime(&self.cert_path), file_mtime(&self.key_path));
        self.metrics.register_certificate(
            self.name,
            self.cert_path.display().to_string(),
            expires_at,
        );
        Ok(())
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

        let certs = load_certs(&self.cert_path)?;
        let expires_at = certs.first().and_then(parse_cert_not_after_unix);
        let key = load_key(&self.key_path)?;
        let cert_key = build_certified_key(certs, key)?;
        let (tls_acceptor, cert_resolver) = build_tls_acceptor_with_resolver(cert_key)
            .with_context(|| "Failed to build TLS acceptor")?;

        let listener = TcpListener::bind(self.socket_addr)
            .await
            .with_context(|| format!("Failed to bind to {}", self.socket_addr))?;

        info!("[Trojan] Bound listener on {}", self.socket_addr);

        self.listener = Some(listener);
        self.tls_acceptor = Some(tls_acceptor);
        self.cert_resolver = Some(cert_resolver);
        self.cert_mtimes = (file_mtime(&self.cert_path), file_mtime(&self.key_path));
        self.metrics.register_certificate(
            self.name,
            self.cert_path.display().to_string(),
            expires_at,
        );
        self.status = ServerStatus::Initialized(instant);
        self.metrics.set_server_status(self.name, "Initialized");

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

        let listener = self
            .listener
            .take()
            .context("Trojan listener not initialized; call init() first")?;
        let tls_acceptor = self
            .tls_acceptor
            .take()
            .context("Trojan TLS acceptor not initialized; call init() first")?;

        info!("[Trojan] Starting server on {}", self.socket_addr);

        let processor = Arc::clone(&self.processor);
        let shutdown_rx = self.shutdown_rx.take();

        self.accept_task = Some(tokio::spawn(accept_loop(
            listener,
            tls_acceptor,
            processor,
            shutdown_rx,
            AcceptLoopSettings {
                connection_slots: Arc::new(tokio::sync::Semaphore::new(self.max_connection_tasks)),
                fallback_addr: self.fallback_addr,
                tcp_connect_timeout: self.tcp_connect_timeout,
                tls_handshake_timeout: self.tls_handshake_timeout,
                shutdown_grace_period: self.shutdown_grace_period,
                shutdown: self.shutdown.clone(),
                metrics: Arc::clone(&self.metrics),
            },
        )));

        self.status = ServerStatus::Running(instant);
        self.metrics.set_server_status(self.name, "Running");

        info!("[Trojan] Server started");

        Ok(instant)
    }

    async fn stop(&mut self) -> Result<Instant, Error> {
        let instant = Instant::now();

        info!("[Trojan] Stopping server");

        self.shutdown.cancel();
        self.listener = None;
        self.tls_acceptor = None;

        self.status = ServerStatus::Stopped(instant);
        self.metrics.set_server_status(self.name, "Stopped");

        if let Some(accept_task) = self.accept_task.take() {
            accept_task
                .await
                .context("Trojan accept loop task failed")??;
        }

        info!("[Trojan] Server stopped");

        Ok(instant)
    }

    fn status(&self) -> &ServerStatus {
        &self.status
    }

    async fn reload_config(&mut self, config: &crate::config::Config) -> Result<(), Error> {
        let passwords: Vec<String> = config
            .trojan()
            .users()
            .iter()
            .map(|u| u.password().to_string())
            .collect();
        let user_count = passwords.len();
        self.auth.update_passwords(passwords);
        self.cert_path = PathBuf::from(config.trojan().cert_path());
        self.key_path = PathBuf::from(config.trojan().key_path());
        self.reload_tls_certificate()?;
        info!(
            "[Trojan] Hot-reloaded TLS certificate and {} user(s)",
            user_count
        );
        Ok(())
    }

    async fn reload_cert_if_changed(&mut self) -> Result<bool, Error> {
        if self.cert_resolver.is_none() {
            return Ok(false);
        }
        let current = (file_mtime(&self.cert_path), file_mtime(&self.key_path));
        if current == self.cert_mtimes || current.0.is_none() || current.1.is_none() {
            return Ok(false);
        }
        self.reload_tls_certificate()?;
        Ok(true)
    }
}

struct AcceptLoopSettings {
    connection_slots: Arc<tokio::sync::Semaphore>,
    fallback_addr: Option<SocketAddr>,
    tcp_connect_timeout: Duration,
    tls_handshake_timeout: Duration,
    shutdown_grace_period: Duration,
    shutdown: CancellationToken,
    metrics: Arc<ServerMetrics>,
}

async fn accept_loop(
    listener: TcpListener,
    tls_acceptor: TlsAcceptor,
    processor: Arc<TrojanConnectionProcessor>,
    mut shutdown_rx: Option<Receiver<()>>,
    settings: AcceptLoopSettings,
) -> Result<(), Error> {
    let mut connections = JoinSet::new();
    loop {
        let accepted = tokio::select! {
            biased;
            _ = settings.shutdown.cancelled() => None,
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                settings.shutdown.cancel();
                None
            }
            result = listener.accept() => Some(result),
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                if let Err(error) = result {
                    error!("[Trojan] Connection task failed: {}", error);
                }
                continue;
            }
        };
        let Some(accepted) = accepted else {
            break;
        };

        let (tcp_stream, peer_addr) = match accepted {
            Ok(connection) => connection,
            Err(e) => {
                error!("[Trojan] Failed to accept connection: {}", e);
                continue;
            }
        };
        if settings.metrics.check_and_count_banned(peer_addr.ip()) {
            debug!("[Trojan] Rejected connection from banned IP {}", peer_addr);
            drop(tcp_stream);
            continue;
        }
        let _ = tcp_stream.set_nodelay(true);

        let permit = tokio::select! {
            biased;
            _ = settings.shutdown.cancelled() => break,
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                settings.shutdown.cancel();
                break;
            }
            permit = Arc::clone(&settings.connection_slots).acquire_owned() => permit,
        };
        let Ok(permit) = permit else {
            break;
        };

        debug!("[Trojan] Accepted connection from {}", peer_addr);
        let acceptor = tls_acceptor.clone();
        let proc = Arc::clone(&processor);
        let conn_shutdown = settings.shutdown.child_token();
        let metrics = Arc::clone(&settings.metrics);
        connections.spawn(async move {
            let _permit = permit;
            handle_connection(
                tcp_stream,
                peer_addr,
                acceptor,
                proc,
                settings.fallback_addr,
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

async fn wait_for_shutdown(shutdown_rx: &mut Option<Receiver<()>>) {
    if let Some(rx) = shutdown_rx {
        let _ = rx.changed().await;
    } else {
        std::future::pending::<()>().await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_connection(
    tcp_stream: TcpStream,
    peer_addr: SocketAddr,
    tls_acceptor: TlsAcceptor,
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
                    peer_addr.to_string(),
                    fallback_addr.to_string(),
                    "Connecting",
                    Some(incoming_guard.entry()),
                );
                let fallback_res = tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => Ok(()),
                    res = crate::server::trojan_fallback::FallbackHandler::handle_fallback_tracked(
                        tcp_stream,
                        &[],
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

    let tls_result = tokio::select! {
        biased;
        _ = shutdown.cancelled() => return,
        res = tokio::time::timeout_at(handshake_deadline, tls_acceptor.accept(tcp_stream)) => res,
    };

    match tls_result {
        Ok(Ok(tls_stream)) => {
            debug!("[Trojan] TLS handshake completed with {}", peer_addr);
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

    fn test_tls_acceptor() -> tokio_rustls::TlsAcceptor {
        let config =
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(NoCertificateResolver));
        tokio_rustls::TlsAcceptor::from(Arc::new(config))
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
            test_tls_acceptor(),
            Arc::new(TrojanConnectionProcessor::new(Arc::new(
                crate::authenticate::trojan::TrojanAuthenticationManager::new(vec![]),
            ))),
            None,
            AcceptLoopSettings {
                connection_slots: Arc::new(tokio::sync::Semaphore::new(1)),
                fallback_addr: Some(fallback_addr),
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
}
