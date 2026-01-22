pub mod handler;
pub mod udp_proxy;

use crate::processor::anytls::AnyTlsConnectionProcessor;

use std::sync::Arc;
use std::time::Instant;

use crate::authenticate::anytls::AnyTlsAuthenticationManager;
use crate::server::tls::{build_certified_key, build_tls_acceptor, load_certs, load_key};

use super::{Server, ServerStatus};

use anyhow::{Context, Error, Result};
use async_trait::async_trait;
use std::net::SocketAddr;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch::Receiver;
use tracing::{debug, error, info};

use rustls::sign::CertifiedKey;
use std::path::PathBuf;

pub struct AnyTlsServer {
    name: &'static str,
    socket_addr: std::net::SocketAddr,
    listener: Option<TcpListener>,
    status: ServerStatus,
    processor: Arc<AnyTlsConnectionProcessor>,
    shutdown_rx: Option<Receiver<()>>,
    cert_path: std::path::PathBuf,
    key_path: std::path::PathBuf,
}

impl AnyTlsServer {
    pub fn new_with_config(
        config: std::sync::Arc<crate::config::Config>,
        shutdown_rx: Option<Receiver<()>>,
    ) -> Result<Self, Error> {
        let socket = config
            .anytls()
            .server_addr()
            .parse()
            .with_context(|| "Failed to parse anytls server address")?;

        let passwords: Vec<String> = config
            .anytls()
            .users()
            .iter()
            .map(|u| u.password().to_string())
            .collect();

        let auth = Arc::new(AnyTlsAuthenticationManager::new(passwords));

        let processor = Arc::new(AnyTlsConnectionProcessor::new(auth));

        Ok(Self {
            name: "AnyTls",
            socket_addr: socket,
            listener: None,
            status: ServerStatus::Initializing(Instant::now()),
            processor,
            shutdown_rx,
            cert_path: PathBuf::from(config.anytls().cert_path()),
            key_path: PathBuf::from(config.anytls().key_path()),
        })
    }
}

#[async_trait]
impl Server for AnyTlsServer {
    fn name(&self) -> &'static str {
        self.name
    }

    async fn init(&mut self) -> Result<Instant, Error> {
        let instant = Instant::now();

        info!("[AnyTls] Initializing server at {}", self.socket_addr);

        self.status = ServerStatus::Initializing(instant);

        info!("[AnyTls] Initialization completed");

        Ok(instant)
    }

    async fn start(&mut self) -> Result<Instant, Error> {
        let instant = Instant::now();

        info!("[AnyTls] Starting server at {}", self.socket_addr);

        let certs = load_certs(&self.cert_path)?;
        let key = load_key(&self.key_path)?;

        let cert_key = build_certified_key(certs, key)?;

        let listener = TcpListener::bind(self.socket_addr)
            .await
            .with_context(|| format!("Failed to bind to {}", self.socket_addr))?;

        info!("[AnyTls] Listening on {}", self.socket_addr);

        self.listener = Some(listener);

        if let Some(listener) = self.listener.take() {
            let processor = Arc::clone(&self.processor);
            let shutdown_rx = self.shutdown_rx.take();

            tokio::spawn(async move {
                if let Err(e) = accept_loop(listener, cert_key, processor, shutdown_rx).await {
                    error!("[AnyTls] Accept loop exited with error: {}", e);
                }
            });
        }

        self.status = ServerStatus::Running(instant);

        info!("[AnyTls] Server started");

        Ok(instant)
    }

    async fn stop(&mut self) -> Result<Instant, Error> {
        let instant = Instant::now();

        info!("[AnyTls] Stopping server");

        self.listener = None;

        self.status = ServerStatus::Stopped(instant);

        info!("[AnyTls] Server stopped");

        Ok(instant)
    }

    async fn status(&mut self) -> Result<&ServerStatus, Error> {
        Ok(&self.status)
    }
}

async fn accept_loop(
    listener: TcpListener,
    cert_key: Arc<CertifiedKey>,
    processor: Arc<AnyTlsConnectionProcessor>,
    mut shutdown_rx: Option<Receiver<()>>,
) -> Result<(), Error> {
    loop {
        let accept_fut = listener.accept();

        if let Some(ref mut rx) = shutdown_rx {
            tokio::select! {
                biased;
                res = accept_fut => {
                    match res {
                        Ok((tcp_stream, peer_addr)) => {
                            debug!("[AnyTls] Accepted connection from {}", peer_addr);
                            let key = Arc::clone(&cert_key);
                            let proc = Arc::clone(&processor);
                            tokio::spawn(handle_connection(tcp_stream, peer_addr, key, proc));
                        }
                        Err(e) => {
                            error!("[AnyTls] Failed to accept connection: {}", e);
                        }
                    }
                }
                _ = rx.changed() => {
                    info!("[AnyTls] Shutdown signal received, stopping accept loop");
                    break;
                }
            }
        } else {
            match accept_fut.await {
                Ok((tcp_stream, peer_addr)) => {
                    debug!("[AnyTls] Accepted connection from {}", peer_addr);
                    let key = Arc::clone(&cert_key);
                    let proc = Arc::clone(&processor);
                    tokio::spawn(handle_connection(tcp_stream, peer_addr, key, proc));
                }
                Err(e) => {
                    error!("[AnyTls] Failed to accept connection: {}", e);
                }
            }
        }
    }

    Ok(())
}

async fn handle_connection(
    tcp_stream: TcpStream,
    peer_addr: SocketAddr,
    cert_key: Arc<CertifiedKey>,
    processor: Arc<AnyTlsConnectionProcessor>,
) {
    let tls_acceptor = build_tls_acceptor(cert_key, peer_addr);

    let tls_acceptor = match tls_acceptor {
        Ok(a) => a,
        Err(e) => {
            debug!("[AnyTls] TLS acceptor not initialized {}", e);
            return;
        }
    };

    match tls_acceptor.accept(tcp_stream).await {
        Ok(tls_stream) => {
            debug!("[AnyTls] TLS handshake completed with {}", peer_addr);
            let context = Arc::new(crate::processor::anytls::RuntimeContext::new(peer_addr));

            if let Err(e) = processor.process_connection_tls(tls_stream, context).await {
                debug!("[AnyTls] Connection processing error: {}", e);
            }
        }
        Err(e) => {
            debug!(
                "[AnyTls] TLS handshake failed with client IP: {}, Error: {}",
                peer_addr, e
            );
        }
    }
}
