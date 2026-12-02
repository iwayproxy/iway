use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime};

use crate::authenticate::tuic::{SecretBytes, TuicAuthenticationManager};
use crate::metrics::{ClientEventKind, ServerMetrics};
use crate::processor::tuic::TuicConnectionProcessor;
use crate::processor::tuic::context::RuntimeContext;
use crate::processor::tuic::notifier::OneShotNotifier;
use crate::server::resolver::PeerAwareCertResolver;
use crate::server::tls::{
    TLS_PROTOCOL_VERSIONS, build_certified_key, build_ring_provider, file_mtime, load_certs,
    load_key, parse_cert_not_after_unix,
};

use super::{Server, ServerStatus};

use anyhow::{Context, Error, Result, anyhow, bail};
use async_trait::async_trait;
use quinn::congestion::BbrConfig;
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Endpoint, ServerConfig, TransportConfig, VarInt};
use rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256;
use tokio::sync::watch::Receiver;
use tokio::task::{JoinHandle, JoinSet};
use tracing::{debug, info};

pub struct TuicServer {
    name: &'static str,
    socket: SocketAddr,
    ep: Option<Endpoint>,
    cert_resolver: Option<Arc<PeerAwareCertResolver>>,
    cert_mtimes: (Option<SystemTime>, Option<SystemTime>),
    auth: Arc<TuicAuthenticationManager>,
    status: ServerStatus,
    processor: Arc<TuicConnectionProcessor>,
    cert_path: PathBuf,
    key_path: PathBuf,
    max_reassembly_bytes_per_session: usize,
    max_udp_sessions: usize,
    session_timeout: Duration,
    socket_timeout: Duration,
    max_connections: usize,
    max_tasks_per_connection: usize,
    connection_handshake_timeout: Duration,
    auth_timeout: Duration,
    shutdown_grace_period: Duration,
    shutdown_rx: Option<Receiver<()>>,
    metrics: Arc<ServerMetrics>,
    accept_task: Option<JoinHandle<()>>,
}

impl TuicServer {
    pub fn new_with_config(
        config: Arc<crate::config::Config>,
        shutdown_rx: Option<Receiver<()>>,
        metrics: Arc<ServerMetrics>,
    ) -> Result<Self, Error> {
        let socket: SocketAddr = config
            .tuic()
            .server_addr()
            .parse()
            .with_context(|| "Failed to parse TUIC server address")?;

        let user_entries = config
            .tuic()
            .users()
            .iter()
            .map(|u| {
                let id = uuid::Uuid::parse_str(u.uuid())
                    .with_context(|| format!("Invalid TUIC user UUID: {}", u.uuid()))?;
                Ok((
                    id,
                    Arc::new(SecretBytes::from_slice(u.password().as_bytes())),
                ))
            })
            .collect::<Result<Vec<_>>>()?;

        let max_connections = config.runtime().max_tuic_connections();
        metrics
            .tuic
            .max_connections
            .store(max_connections, Ordering::Relaxed);
        metrics.register_server("TUIC v5", &socket.to_string(), "Initializing");

        let auth = Arc::new(TuicAuthenticationManager::new(user_entries));
        let processor = Arc::new(TuicConnectionProcessor::with_auth(
            Arc::clone(&auth),
            config.runtime().max_connection_tasks(),
            config.runtime().max_datagrams_per_connection(),
            config.runtime().tcp_connect_timeout(),
            config.runtime().auth_timeout(),
            Arc::clone(&metrics),
        ));

        Ok(Self {
            name: "TUIC v5",
            socket,
            ep: None,
            cert_resolver: None,
            cert_mtimes: (None, None),
            auth,
            status: ServerStatus::Initializing(Instant::now()),
            processor,
            cert_path: PathBuf::from(config.tuic().cert_path()),
            key_path: PathBuf::from(config.tuic().key_path()),
            max_reassembly_bytes_per_session: config
                .udp_session()
                .max_reassembly_bytes_per_session(),
            max_udp_sessions: config.udp_session().max_sessions(),
            session_timeout: config.udp_session().session_timeout(),
            socket_timeout: config.udp_session().socket_timeout(),
            max_connections,
            max_tasks_per_connection: config.runtime().max_tasks_per_connection(),
            connection_handshake_timeout: config.runtime().tls_handshake_timeout(),
            auth_timeout: config.runtime().auth_timeout(),
            shutdown_grace_period: config.runtime().shutdown_grace_period(),
            shutdown_rx,
            metrics,
            accept_task: None,
        })
    }
}

async fn wait_for_shutdown(shutdown_rx: &mut Option<Receiver<()>>) {
    if let Some(rx) = shutdown_rx {
        let _ = rx.changed().await;
    } else {
        std::future::pending::<()>().await;
    }
}

struct TuicAcceptSettings {
    max_reassembly_bytes_per_session: usize,
    max_udp_sessions: usize,
    session_timeout: Duration,
    socket_timeout: Duration,
    max_connections: usize,
    max_tasks_per_connection: usize,
    connection_handshake_timeout: Duration,
    auth_timeout: Duration,
    shutdown_grace_period: Duration,
    metrics: Arc<ServerMetrics>,
}

async fn run_accept_loop(
    endpoint: Endpoint,
    processor: Arc<TuicConnectionProcessor>,
    settings: TuicAcceptSettings,
    mut shutdown_rx: Option<Receiver<()>>,
) {
    let connection_slots = Arc::new(tokio::sync::Semaphore::new(settings.max_connections));
    let mut connections = JoinSet::new();

    loop {
        let incoming = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                info!("TUIC server received shutdown signal");
                break;
            }
            incoming = endpoint.accept() => match incoming {
                Some(incoming) => incoming,
                None => break,
            },
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                if let Err(error) = result {
                    debug!("TUIC connection task failed: {}", error);
                }
                continue;
            }
        };

        if settings
            .metrics
            .check_and_count_banned(incoming.remote_address().ip())
        {
            debug!(
                "Rejected TUIC connection from banned IP {}",
                incoming.remote_address()
            );
            incoming.ignore();
            continue;
        }

        let permit = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                info!("TUIC server received shutdown signal");
                break;
            }
            permit = Arc::clone(&connection_slots).acquire_owned() => match permit {
                Ok(permit) => permit,
                Err(_) => break,
            },
        };

        let processor = Arc::clone(&processor);
        let metrics = Arc::clone(&settings.metrics);
        connections.spawn(async move {
            let _permit = permit;
            let peer_addr = incoming.remote_address();
            metrics.record_client_connection(peer_addr.ip(), "TUIC v5");
            let connecting = match incoming.accept() {
                Ok(connecting) => connecting,
                Err(error) => {
                    metrics
                        .tuic
                        .handshake_failures
                        .fetch_add(1, Ordering::Relaxed);
                    metrics.record_client_event(
                        "TUIC v5",
                        ClientEventKind::HandshakeFailed,
                        peer_addr,
                        format!("QUIC accept failed: {error}"),
                    );
                    debug!("Failed to accept incoming TUIC connection: {}", error);
                    return;
                }
            };
            let connection =
                match tokio::time::timeout(settings.connection_handshake_timeout, connecting).await
                {
                    Ok(Ok(connection)) => connection,
                    Ok(Err(error)) => {
                        metrics
                            .tuic
                            .handshake_failures
                            .fetch_add(1, Ordering::Relaxed);
                        metrics.record_client_event(
                            "TUIC v5",
                            ClientEventKind::HandshakeFailed,
                            peer_addr,
                            format!("QUIC handshake failed: {error}"),
                        );
                        debug!("TUIC connection handshake failed: {}", error);
                        return;
                    }
                    Err(_) => {
                        metrics
                            .tuic
                            .handshake_failures
                            .fetch_add(1, Ordering::Relaxed);
                        metrics.record_client_event(
                            "TUIC v5",
                            ClientEventKind::HandshakeFailed,
                            peer_addr,
                            format!(
                                "QUIC handshake timed out ({:?})",
                                settings.connection_handshake_timeout
                            ),
                        );
                        debug!(
                            "TUIC connection handshake timed out after {:?}",
                            settings.connection_handshake_timeout
                        );
                        return;
                    }
                };

            let _conn_guard = metrics.tuic.track_connection();
            let incoming_guard =
                metrics.track_incoming("TUIC v5", connection.remote_address(), "Authenticating");
            let context = Arc::new(RuntimeContext::with_task_limit(
                OneShotNotifier::with_timeout(settings.auth_timeout),
                settings.max_reassembly_bytes_per_session,
                settings.session_timeout,
                settings.socket_timeout,
                settings.max_udp_sessions,
                settings.max_tasks_per_connection,
                Some(metrics),
                Some(incoming_guard.entry()),
            ));
            let connection = Arc::new(connection);
            debug!("New TUIC connection (ID: {})", connection.stable_id());

            let (uni_result, bidi_result, datagram_result) = tokio::join!(
                processor.process_uni(Arc::clone(&context), Arc::clone(&connection)),
                processor.process_bidirectional(Arc::clone(&context), Arc::clone(&connection)),
                processor.process_datagram(Arc::clone(&context), Arc::clone(&connection)),
            );
            context.close_all_sessions();
            for result in [uni_result, bidi_result, datagram_result] {
                if let Err(error) = result {
                    debug!(
                        "TUIC connection {} processing failed: {}",
                        connection.stable_id(),
                        error
                    );
                }
            }
            debug!("TUIC connection {} closed", connection.stable_id());
        });
    }

    let drain_connections = async {
        while let Some(result) = connections.join_next().await {
            if let Err(error) = result {
                debug!("TUIC connection task failed during shutdown: {}", error);
            }
        }
    };
    if tokio::time::timeout(settings.shutdown_grace_period, drain_connections)
        .await
        .is_err()
    {
        connections.abort_all();
        while connections.join_next().await.is_some() {}
        info!("Aborted TUIC connections after shutdown grace period");
    }
}

impl TuicServer {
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
impl Server for TuicServer {
    fn name(&self) -> &'static str {
        self.name
    }

    async fn init(&mut self) -> Result<Instant, Error> {
        let certs = load_certs(&self.cert_path)?;
        let expires_at = certs.first().and_then(parse_cert_not_after_unix);
        let key = load_key(&self.key_path)?;
        let cert_key = build_certified_key(certs, key)?;
        let cert_resolver = Arc::new(PeerAwareCertResolver::new(cert_key));

        let mut rustls_config = rustls::ServerConfig::builder_with_provider(build_ring_provider())
            .with_protocol_versions(TLS_PROTOCOL_VERSIONS)
            .with_context(|| "Failed to set TLS protocol versions")?
            .with_no_client_auth()
            .with_cert_resolver(
                Arc::clone(&cert_resolver) as Arc<dyn rustls::server::ResolvesServerCert>
            );

        rustls_config.alpn_protocols = vec![b"h3".to_vec()];
        rustls_config.max_early_data_size = u32::MAX;
        rustls_config.send_half_rtt_data = true;

        let quic_server_config = QuicServerConfig::with_initial(
            Arc::new(rustls_config),
            TLS13_AES_128_GCM_SHA256
                .tls13()
                .ok_or_else(|| anyhow!("Failed to get TLS 1.3 cipher suite"))?
                .quic_suite()
                .ok_or_else(|| anyhow!("Failed to get QUIC cipher suite"))?,
        )
        .with_context(|| "Failed to create QUIC server config")?;

        let mut config = ServerConfig::with_crypto(Arc::new(quic_server_config));

        let transport_config = {
            let mut tc = TransportConfig::default();

            tc.max_concurrent_bidi_streams(1024u32.into())
                .max_concurrent_uni_streams(1024u32.into())
                .stream_receive_window(VarInt::from_u32(1 << 21))
                .receive_window(VarInt::from_u32(1 << 22))
                .send_window(1 << 22)
                .keep_alive_interval(Some(Duration::from_secs(10)))
                .congestion_controller_factory(Arc::new(BbrConfig::default()))
                .max_idle_timeout(Some(
                    Duration::from_secs(30)
                        .try_into()
                        .with_context(|| "Invalid idle timeout")?,
                ));
            tc
        };

        config.transport_config(Arc::new(transport_config));

        let ep = Endpoint::server(config, self.socket)?;

        self.ep = Some(ep);
        self.cert_resolver = Some(cert_resolver);
        self.cert_mtimes = (file_mtime(&self.cert_path), file_mtime(&self.key_path));
        self.metrics.register_certificate(
            self.name,
            self.cert_path.display().to_string(),
            expires_at,
        );
        self.status = ServerStatus::Initialized(Instant::now());
        self.metrics.set_server_status(self.name, "Initialized");
        Ok(Instant::now())
    }

    async fn start(&mut self) -> Result<Instant, Error> {
        let status = self.status();

        match status {
            ServerStatus::Initializing(_) => {
                bail!("Server is still initializing");
            }
            ServerStatus::Initialized(_) => {
                // Spawn the accept loop so start() returns promptly (consistent with Trojan)
                let ep_clone = if let Some(ep) = &self.ep {
                    let addr = ep
                        .local_addr()
                        .with_context(|| "Failed to get local address")?;
                    info!("Starting TUIC server on {}", addr);
                    ep.clone()
                } else {
                    bail!("Need to initialize EndPoint first, call init() method");
                };

                let tuic_processor = Arc::clone(&self.processor);
                let shutdown_rx = self.shutdown_rx.as_mut().cloned();
                let accept_settings = TuicAcceptSettings {
                    max_reassembly_bytes_per_session: self.max_reassembly_bytes_per_session,
                    max_udp_sessions: self.max_udp_sessions,
                    session_timeout: self.session_timeout,
                    socket_timeout: self.socket_timeout,
                    max_connections: self.max_connections,
                    max_tasks_per_connection: self.max_tasks_per_connection,
                    connection_handshake_timeout: self.connection_handshake_timeout,
                    auth_timeout: self.auth_timeout,
                    shutdown_grace_period: self.shutdown_grace_period,
                    metrics: Arc::clone(&self.metrics),
                };
                self.accept_task = Some(tokio::spawn(run_accept_loop(
                    ep_clone,
                    tuic_processor,
                    accept_settings,
                    shutdown_rx,
                )));

                let instant = Instant::now();
                self.status = ServerStatus::Running(instant);
                self.metrics.set_server_status(self.name, "Running");
                Ok(instant)
            }
            ServerStatus::Running(_) => {
                bail!("Server is already running");
            }
            ServerStatus::Stopped(instant) => {
                bail!("Cannot start: server was stopped at {:?}", instant)
            }
        }
    }

    async fn stop(&mut self) -> Result<Instant, Error> {
        match self.status {
            ServerStatus::Running(_) | ServerStatus::Initialized(_) => {
                info!("Stopping TUIC server");
                self.status = ServerStatus::Stopped(Instant::now());
                self.metrics.set_server_status(self.name, "Stopped");

                if let Some(ep) = &self.ep {
                    ep.close(0u32.into(), b"Server shutdown");
                    info!("TUIC endpoint closed");
                }
                if let Some(accept_task) = self.accept_task.take() {
                    accept_task.await.context("TUIC accept loop task failed")?;
                }
                Ok(Instant::now())
            }
            ServerStatus::Initializing(_) => bail!("Cannot stop: server is still initializing"),
            ServerStatus::Stopped(instant) => bail!("Server is already stopped at {:?}", instant),
        }
    }

    fn status(&self) -> &ServerStatus {
        &self.status
    }

    async fn reload_config(&mut self, config: &crate::config::Config) -> Result<(), Error> {
        let user_entries = config
            .tuic()
            .users()
            .iter()
            .map(|u| {
                let id = uuid::Uuid::parse_str(u.uuid())
                    .with_context(|| format!("Invalid TUIC user UUID: {}", u.uuid()))?;
                Ok((
                    id,
                    Arc::new(SecretBytes::from_slice(u.password().as_bytes())),
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        let user_count = user_entries.len();
        self.auth.update_users(user_entries);
        self.cert_path = PathBuf::from(config.tuic().cert_path());
        self.key_path = PathBuf::from(config.tuic().key_path());
        self.reload_tls_certificate()?;
        info!(
            "[TUIC v5] Hot-reloaded TLS certificate and {} user(s)",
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
