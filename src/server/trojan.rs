use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::authenticate::trojan::TrojanAuthenticationManager;
use crate::processor::trojan::{RuntimeContext, TrojanConnectionProcessor};
use crate::server::tls::{build_certified_key, load_certs, load_key};

use super::{Server, ServerStatus};

use anyhow::{Context, Error, Result, bail};
use async_trait::async_trait;
use std::net::SocketAddr;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch::Receiver;
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info};

use std::path::PathBuf;

pub struct TrojanServer {
    name: &'static str,
    socket_addr: std::net::SocketAddr,
    listener: Option<TcpListener>,
    status: ServerStatus,
    processor: Arc<TrojanConnectionProcessor>,
    fallback_addr: std::net::SocketAddr,
    shutdown_rx: Option<Receiver<()>>,
    cert_path: std::path::PathBuf,
    key_path: std::path::PathBuf,
    max_connection_tasks: usize,
    tcp_connect_timeout: Duration,
    tls_handshake_timeout: Duration,
    shutdown_grace_period: Duration,
    shutdown: CancellationToken,
    accept_task: Option<JoinHandle<Result<(), Error>>>,
}

impl TrojanServer {
    pub fn new_with_config(
        config: std::sync::Arc<crate::config::Config>,
        shutdown_rx: Option<Receiver<()>>,
    ) -> Result<Self, Error> {
        let socket = config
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

        let fallback_addr: std::net::SocketAddr = config.trojan().fallback_addr().parse()?;

        let processor = Arc::new(
            TrojanConnectionProcessor::new(auth)
                .with_fallback_addr(fallback_addr)
                .with_timeouts(
                    config.runtime().tcp_connect_timeout(),
                    config.runtime().tls_handshake_timeout(),
                ),
        );

        Ok(Self {
            name: "Trojan",
            socket_addr: socket,
            listener: None,
            status: ServerStatus::Initializing(Instant::now()),
            processor,
            fallback_addr,
            shutdown_rx,
            cert_path: PathBuf::from(config.trojan().cert_path()),
            key_path: PathBuf::from(config.trojan().key_path()),
            max_connection_tasks: config.runtime().max_connection_tasks(),
            tcp_connect_timeout: config.runtime().tcp_connect_timeout(),
            tls_handshake_timeout: config.runtime().tls_handshake_timeout(),
            shutdown_grace_period: config.runtime().shutdown_grace_period(),
            shutdown: CancellationToken::new(),
            accept_task: None,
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

        self.status = ServerStatus::Initialized(instant);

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

        info!("[Trojan] Starting server at {}", self.socket_addr);

        let certs = load_certs(&self.cert_path)?;
        let key = load_key(&self.key_path)?;

        let cert_key = build_certified_key(certs, key)?;

        let listener = TcpListener::bind(self.socket_addr)
            .await
            .with_context(|| format!("Failed to bind to {}", self.socket_addr))?;

        info!("[Trojan] Listening on {}", self.socket_addr);

        self.listener = Some(listener);

        if let Some(listener) = self.listener.take() {
            let processor = Arc::clone(&self.processor);
            let shutdown_rx = self.shutdown_rx.take();

            // Build a single shared TlsAcceptor and reuse it
            let tls_acceptor = crate::server::tls::build_tls_acceptor(Arc::clone(&cert_key))
                .with_context(|| "Failed to build TLS acceptor")?;

            self.accept_task = Some(tokio::spawn(accept_loop(
                listener,
                tls_acceptor,
                processor,
                shutdown_rx,
                AcceptLoopSettings {
                    connection_slots: Arc::new(tokio::sync::Semaphore::new(
                        self.max_connection_tasks,
                    )),
                    fallback_addr: self.fallback_addr,
                    tcp_connect_timeout: self.tcp_connect_timeout,
                    tls_handshake_timeout: self.tls_handshake_timeout,
                    shutdown_grace_period: self.shutdown_grace_period,
                    shutdown: self.shutdown.clone(),
                },
            )));
        }

        self.status = ServerStatus::Running(instant);

        info!("[Trojan] Server started");

        Ok(instant)
    }

    async fn stop(&mut self) -> Result<Instant, Error> {
        let instant = Instant::now();

        info!("[Trojan] Stopping server");

        self.shutdown.cancel();
        self.listener = None;

        self.status = ServerStatus::Stopped(instant);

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
}

struct AcceptLoopSettings {
    connection_slots: Arc<tokio::sync::Semaphore>,
    fallback_addr: SocketAddr,
    tcp_connect_timeout: Duration,
    tls_handshake_timeout: Duration,
    shutdown_grace_period: Duration,
    shutdown: CancellationToken,
}

async fn accept_loop(
    listener: TcpListener,
    tls_acceptor: tokio_rustls::TlsAcceptor,
    processor: Arc<TrojanConnectionProcessor>,
    mut shutdown_rx: Option<Receiver<()>>,
    settings: AcceptLoopSettings,
) -> Result<(), Error> {
    let mut connections = JoinSet::new();
    loop {
        let accepted = tokio::select! {
            biased;
            _ = settings.shutdown.cancelled() => None,
            _ = wait_for_shutdown(&mut shutdown_rx) => None,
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

        let permit = tokio::select! {
            permit = Arc::clone(&settings.connection_slots).acquire_owned() => permit,
            _ = settings.shutdown.cancelled() => break,
            _ = wait_for_shutdown(&mut shutdown_rx) => break,
        };
        let Ok(permit) = permit else {
            break;
        };

        debug!("[Trojan] Accepted connection from {}", peer_addr);
        let acceptor = tls_acceptor.clone();
        let proc = Arc::clone(&processor);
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
            )
            .await;
        });
    }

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

async fn handle_connection(
    tcp_stream: TcpStream,
    peer_addr: SocketAddr,
    tls_acceptor: tokio_rustls::TlsAcceptor,
    processor: Arc<TrojanConnectionProcessor>,
    fallback_addr: SocketAddr,
    tcp_connect_timeout: Duration,
    tls_handshake_timeout: Duration,
) {
    let mut first_byte = [0u8; 1];
    match tokio::time::timeout(tls_handshake_timeout, tcp_stream.peek(&mut first_byte)).await {
        Ok(Ok(0)) => return,
        Ok(Ok(_)) if first_byte[0] != 0x16 => {
            if let Err(error) = crate::server::trojan_fallback::FallbackHandler::handle_fallback(
                tcp_stream,
                fallback_addr,
                tcp_connect_timeout,
            )
            .await
            {
                debug!("[Trojan] Fallback failed for {}: {}", peer_addr, error);
            }
            return;
        }
        Ok(Ok(_)) => {}
        Ok(Err(error)) => {
            debug!(
                "[Trojan] Failed to inspect connection from {}: {}",
                peer_addr, error
            );
            return;
        }
        Err(_) => {
            debug!(
                "[Trojan] Timed out waiting for a client hello from {}",
                peer_addr
            );
            return;
        }
    }

    match tokio::time::timeout(tls_handshake_timeout, tls_acceptor.accept(tcp_stream)).await {
        Ok(Ok(tls_stream)) => {
            debug!("[Trojan] TLS handshake completed with {}", peer_addr);
            let context = Arc::new(RuntimeContext::new(peer_addr));

            if let Err(e) = processor.process_connection_tls(tls_stream, context).await {
                debug!("[Trojan] Connection processing error: {}", e);
            }
        }
        Ok(Err(e)) => {
            debug!(
                "[Trojan] TLS handshake failed with client IP: {}, Error: {}",
                peer_addr, e
            );
        }
        Err(_) => {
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
                fallback_addr,
                tcp_connect_timeout: Duration::from_secs(1),
                tls_handshake_timeout: Duration::from_secs(1),
                shutdown_grace_period: Duration::from_secs(1),
                shutdown: shutdown.clone(),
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
