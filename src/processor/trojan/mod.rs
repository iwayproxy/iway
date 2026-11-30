mod udp;

use crate::net::tcp as net_tcp;
use anyhow::{Context, Result, bail};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::server::TlsStream;

use crate::authenticate::trojan::TrojanAuthenticationManager;
use crate::protocol::trojan::command::{CommandType, TrojanRequest};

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

    pub async fn process_connection_tls<S>(
        &self,
        mut tls_stream: TlsStream<S>,
        context: Arc<RuntimeContext>,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let trojan_request = match tokio::time::timeout(
            self.request_timeout,
            TrojanRequest::read_from(&mut tls_stream, &self.auth),
        )
        .await
        {
            Err(_) => bail!(
                "Timed out waiting for a Trojan request after {:?}",
                self.request_timeout
            ),
            Ok(Ok(Some(request))) => request,
            Ok(Ok(None)) => return Ok(()),
            Ok(Err(error)) => return Err(error),
        };

        match trojan_request.command {
            CommandType::Connect => {
                self.handle_connect_tls(tls_stream, trojan_request, context)
                    .await?;
            }
            CommandType::UdpAssociate => {
                udp::handle_udp_associate_tls(tls_stream).await?;
            }
        }

        Ok(())
    }

    async fn handle_connect_tls<S>(
        &self,
        tls_stream: TlsStream<S>,
        request: TrojanRequest,
        _context: Arc<RuntimeContext>,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let target_addrs =
            tokio::time::timeout(self.connect_timeout, request.address.resolve_socket_addrs())
                .await
                .context("Timed out resolving Trojan target address")??;

        let server_stream = net_tcp::connect_any(target_addrs, self.connect_timeout)
            .await
            .with_context(|| format!("Failed to connect to {}", request.address))?;

        relay_tcp(tls_stream, server_stream, 32 * 1024).await?;
        Ok(())
    }
}

pub async fn relay_tcp(
    mut left: impl AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    mut right: impl AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    buf_size: usize,
) -> anyhow::Result<()> {
    let buf_size = buf_size.clamp(1, 16 * 1024);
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
