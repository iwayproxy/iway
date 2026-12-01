mod udp;

use crate::authenticate::trojan::TrojanAuthenticationManager;
use crate::net::tcp as net_tcp;
use crate::protocol::trojan::command::{CommandType, ReadTrojanRequest, TrojanRequest};
use crate::server::trojan_fallback::FallbackHandler;
use anyhow::{Context, Result, bail};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio_rustls::server::TlsStream;
use tokio_util::sync::CancellationToken;

#[allow(dead_code)]
pub struct RuntimeContext {
    pub client_addr: SocketAddr,
    pub authenticated: bool,
}

impl RuntimeContext {
    pub fn new(client_addr: SocketAddr) -> Self {
        Self {
            client_addr,
            authenticated: false,
        }
    }
}

pub struct TrojanConnectionProcessor {
    auth: Arc<TrojanAuthenticationManager>,
    fallback_addr: SocketAddr,
    connect_timeout: Duration,
    request_timeout: Duration,
    udp_idle_timeout: Duration,
}

impl TrojanConnectionProcessor {
    pub fn new(auth: Arc<TrojanAuthenticationManager>) -> Self {
        Self {
            auth,
            fallback_addr: SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
                80,
            ),
            connect_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(10),
            udp_idle_timeout: Duration::from_secs(30),
        }
    }

    pub fn with_fallback_addr(mut self, fallback_addr: SocketAddr) -> Self {
        self.fallback_addr = fallback_addr;
        self
    }

    pub fn with_timeouts(mut self, connect_timeout: Duration, request_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self.request_timeout = request_timeout;
        self
    }

    pub fn with_udp_idle_timeout(mut self, udp_idle_timeout: Duration) -> Self {
        self.udp_idle_timeout = udp_idle_timeout;
        self
    }

    pub async fn process_connection_tls<S>(
        &self,
        tls_stream: TlsStream<S>,
        context: Arc<RuntimeContext>,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.process_stream(tls_stream, context, CancellationToken::new())
            .await
    }

    pub async fn process_connection_tls_with_shutdown<S>(
        &self,
        tls_stream: TlsStream<S>,
        context: Arc<RuntimeContext>,
        shutdown: CancellationToken,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.process_stream(tls_stream, context, shutdown).await
    }

    pub async fn process_stream<S>(
        &self,
        mut stream: S,
        context: Arc<RuntimeContext>,
        shutdown: CancellationToken,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let read_result = tokio::select! {
            biased;
            _ = shutdown.cancelled() => return Ok(()),
            res = tokio::time::timeout(
                self.request_timeout,
                TrojanRequest::read_from_with_fallback(&mut stream, &self.auth),
            ) => res,
        };

        let (trojan_request, initial_payload) = match read_result {
            Err(_) => bail!(
                "Timed out waiting for a Trojan request after {:?}",
                self.request_timeout
            ),
            Ok(Ok(ReadTrojanRequest::Eof)) => return Ok(()),
            Ok(Ok(ReadTrojanRequest::Fallback(prefix))) => {
                tracing::debug!(
                    "[Trojan] Forwarding non-Trojan TLS connection from {} to fallback {}",
                    context.client_addr,
                    self.fallback_addr
                );
                return tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => Ok(()),
                    res = FallbackHandler::handle_fallback_with_prefix(
                        stream,
                        &prefix,
                        self.fallback_addr,
                        self.connect_timeout,
                    ) => res,
                };
            }
            Ok(Ok(ReadTrojanRequest::Request {
                request,
                initial_payload,
            })) => (request, initial_payload),
            Ok(Err(error)) => return Err(error),
        };

        match trojan_request.command {
            CommandType::Connect => {
                self.handle_connect_stream(
                    stream,
                    trojan_request,
                    initial_payload,
                    context,
                    shutdown,
                )
                .await?;
            }
            CommandType::UdpAssociate => {
                udp::handle_udp_associate_stream(
                    stream,
                    initial_payload,
                    self.connect_timeout,
                    self.udp_idle_timeout,
                    shutdown,
                )
                .await?;
            }
        }

        Ok(())
    }

    async fn handle_connect_stream<S>(
        &self,
        stream: S,
        request: TrojanRequest,
        initial_payload: Vec<u8>,
        _context: Arc<RuntimeContext>,
        shutdown: CancellationToken,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let target_addrs =
            tokio::time::timeout(self.connect_timeout, request.address.resolve_socket_addrs())
                .await
                .context("Timed out resolving Trojan target address")??;

        let mut server_stream = net_tcp::connect_any(target_addrs, self.connect_timeout)
            .await
            .with_context(|| format!("Failed to connect to {}", request.address))?;

        if !initial_payload.is_empty() {
            server_stream.write_all(&initial_payload).await?;
        }

        tokio::select! {
            biased;
            _ = shutdown.cancelled() => Ok(()),
            res = relay_tcp(stream, server_stream, 32 * 1024) => res,
        }
    }
}

pub async fn relay_tcp(
    mut left: impl AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    mut right: impl AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    buf_size: usize,
) -> anyhow::Result<()> {
    let buf_size = buf_size.clamp(1024, 64 * 1024);
    tokio::io::copy_bidirectional_with_sizes(&mut left, &mut right, buf_size, buf_size).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::{Duration, timeout};

    #[tokio::test]
    async fn relay_preserves_response_after_client_half_close() {
        let (mut client, proxy_left) = tokio::io::duplex(128);
        let (proxy_right, mut upstream) = tokio::io::duplex(128);
        let relay = tokio::spawn(relay_tcp(proxy_left, proxy_right, 8 * 1024));

        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap();

        let mut request = Vec::new();
        timeout(Duration::from_secs(2), upstream.read_to_end(&mut request))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(request, b"request");

        upstream.write_all(b"response").await.unwrap();
        upstream.shutdown().await.unwrap();

        let mut response = Vec::new();
        timeout(Duration::from_secs(2), client.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response, b"response");
        relay.await.unwrap().unwrap();
    }
}
