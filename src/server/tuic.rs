use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use std::{net::SocketAddr, path::Path, time::Instant};

use crate::processor::tuic::TuicConnectionProcessor;
use crate::processor::tuic::context::RuntimeContext;
use crate::processor::tuic::notifier::OneShotNotifier;

use super::{Server, ServerStatus};

use anyhow::{Context, Error, Result, anyhow, bail};
use async_trait::async_trait;
use quinn::congestion::BbrConfig;
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Endpoint, ServerConfig, TransportConfig, VarInt};
use rustls::CipherSuite;
use rustls::crypto;
use rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::sync::watch::Receiver;
use tokio::task::{JoinHandle, JoinSet};
use tracing::{debug, info};

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let certs = CertificateDer::pem_file_iter(path)
        .with_context(|| format!("Failed to read certificate file: {:?}", path))?
        .collect::<std::result::Result<Vec<CertificateDer<'static>>, _>>()
        .with_context(|| "Failed to parse certificates!")?;

    if certs.is_empty() {
        bail!("No certificates found in file");
    }

    Ok(certs)
}

fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    let key = PrivateKeyDer::from_pem_file(path)
        .with_context(|| format!("Failed to read private key file: {:?}", path))?;
    Ok(key)
}

pub static TLS_PROTOCOL_VERSIONS: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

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
    connection_handshake_timeout: Duration,
    shutdown_grace_period: Duration,
    shutdown_rx: Option<Receiver<()>>,
    accept_task: Option<JoinHandle<()>>,
}

impl TuicServer {
    pub fn new_with_config(
        config: std::sync::Arc<crate::config::Config>,
        shutdown_rx: Option<Receiver<()>>,
    ) -> Result<Self, Error> {
        let socket = config
            .tuic()
            .server_addr()
            .parse()
            .with_context(|| "Failed to parse server adress with error")?;

        let user_entries = config
            .tuic()
            .users()
            .iter()
            .filter_map(|u| {
                uuid::Uuid::parse_str(u.uuid())
                    .ok()
                    .map(|id| (id, Arc::from(u.password().as_bytes())))
            })
            .collect::<Vec<_>>();

        let processor = Arc::new(TuicConnectionProcessor::new(
            user_entries,
            config.runtime().max_connection_tasks(),
            config.runtime().max_datagrams_per_connection(),
            config.runtime().tcp_connect_timeout(),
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
            max_connections: config.runtime().max_tuic_connections(),
            connection_handshake_timeout: config.runtime().tls_handshake_timeout(),
            shutdown_grace_period: config.runtime().shutdown_grace_period(),
            shutdown_rx,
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
    connection_handshake_timeout: Duration,
    shutdown_grace_period: Duration,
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
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                info!("TUIC server received shutdown signal");
                break;
            }
        };

        let permit = tokio::select! {
            permit = Arc::clone(&connection_slots).acquire_owned() => match permit {
                Ok(permit) => permit,
                Err(_) => break,
            },
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                info!("TUIC server received shutdown signal");
                break;
            }
        };

        let processor = Arc::clone(&processor);
        connections.spawn(async move {
            let _permit = permit;
            let connecting = match incoming.accept() {
                Ok(connecting) => connecting,
                Err(error) => {
                    debug!("Failed to accept incoming TUIC connection: {}", error);
                    return;
                }
            };
            let connection =
                match tokio::time::timeout(settings.connection_handshake_timeout, connecting).await
                {
                    Ok(Ok(connection)) => connection,
                    Ok(Err(error)) => {
                        debug!("TUIC connection handshake failed: {}", error);
                        return;
                    }
                    Err(_) => {
                        debug!(
                            "TUIC connection handshake timed out after {:?}",
                            settings.connection_handshake_timeout
                        );
                        return;
                    }
                };

            let context = Arc::new(RuntimeContext::new(
                OneShotNotifier::default(),
                settings.max_reassembly_bytes_per_session,
                settings.session_timeout,
                settings.socket_timeout,
                settings.max_udp_sessions,
            ));
            let connection = Arc::new(connection);
            debug!("New TUIC connection (ID: {})", connection.stable_id());

            let (uni_result, bidi_result, datagram_result) = tokio::join!(
                processor.process_uni(Arc::clone(&context), Arc::clone(&connection)),
                processor.process_bidirectional(Arc::clone(&context), Arc::clone(&connection)),
                processor.process_datagram(context, Arc::clone(&connection)),
            );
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

        let mut provider = crypto::ring::default_provider();

        provider.cipher_suites.retain(|suite| {
            matches!(
                suite.suite(),
                CipherSuite::TLS13_AES_256_GCM_SHA384 | CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
            )
        });

        let mut rustls_config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(TLS_PROTOCOL_VERSIONS)
            .with_context(|| "Failed to set TLS protocol versions!")?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .with_context(|| "Failed to configure TLS certificate!")?;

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
        .with_context(|| "Failed to create QUIC server config!")?;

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
                        .with_context(|| "Invalid idle timeout!")?,
                ));
            tc
        };

        config.transport_config(Arc::new(transport_config));

        let ep = Endpoint::server(config, self.socket)?;

        self.ep = Some(ep);
        self.status = ServerStatus::Initialized(Instant::now());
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
                    bail!("Need to initialize EndPoint first, call init() method",);
                };

                let tuic_processor = Arc::clone(&self.processor);
                let max_reassembly_bytes_per_session = self.max_reassembly_bytes_per_session;
                let max_udp_sessions = self.max_udp_sessions;
                let session_timeout = self.session_timeout;
                let socket_timeout = self.socket_timeout;
                let shutdown_rx = self.shutdown_rx.as_mut().cloned();
                let accept_settings = TuicAcceptSettings {
                    max_reassembly_bytes_per_session,
                    max_udp_sessions,
                    session_timeout,
                    socket_timeout,
                    max_connections: self.max_connections,
                    connection_handshake_timeout: self.connection_handshake_timeout,
                    shutdown_grace_period: self.shutdown_grace_period,
                };
                self.accept_task = Some(tokio::spawn(run_accept_loop(
                    ep_clone,
                    tuic_processor,
                    accept_settings,
                    shutdown_rx,
                )));

                let instant = Instant::now();
                self.status = ServerStatus::Running(instant);
                return Ok(instant);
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

                if let Some(ep) = &self.ep {
                    ep.close(0u32.into(), b"Server shutdown");
                    info!("TUIC endpoint closed");
                }
                if let Some(accept_task) = self.accept_task.take() {
                    accept_task.await.context("TUIC accept loop task failed")?;
                }
                Ok(Instant::now())
            }
            ServerStatus::Initializing(_) => bail!("Cannot stop: server is still initializing",),
            ServerStatus::Stopped(instant) => bail!("Server is already stopped at {:?}", instant),
        }
    }

    fn status(&self) -> &ServerStatus {
        &self.status
    }
}
