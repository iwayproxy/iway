use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use crate::authenticate::tuic::SecretBytes;
use crate::metrics::ServerMetrics;
use crate::processor::tuic::TuicConnectionProcessor;
use crate::processor::tuic::context::RuntimeContext;
use crate::processor::tuic::notifier::OneShotNotifier;
use crate::server::tls::{TLS_PROTOCOL_VERSIONS, build_ring_provider, load_certs, load_key};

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

        let processor = Arc::new(TuicConnectionProcessor::new(
            user_entries,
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
            let connecting = match incoming.accept() {
                Ok(connecting) => connecting,
                Err(error) => {
                    metrics
                        .tuic
                        .handshake_failures
                        .fetch_add(1, Ordering::Relaxed);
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
                        debug!("TUIC connection handshake failed: {}", error);
                        return;
                    }
                    Err(_) => {
                        metrics
                            .tuic
                            .handshake_failures
                            .fetch_add(1, Ordering::Relaxed);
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

#[async_trait]
impl Server for TuicServer {
    fn name(&self) -> &'static str {
        self.name
    }

    async fn init(&mut self) -> Result<Instant, Error> {
        let certs = load_certs(&self.cert_path)?;
        let key = load_key(&self.key_path)?;

        let mut rustls_config = rustls::ServerConfig::builder_with_provider(build_ring_provider())
            .with_protocol_versions(TLS_PROTOCOL_VERSIONS)
            .with_context(|| "Failed to set TLS protocol versions")?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .with_context(|| "Failed to configure TLS certificate")?;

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
}
