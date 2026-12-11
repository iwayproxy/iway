use anyhow::Result;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, warn};

use crate::metrics::{CountingStream, OutgoingConnGuard};

pub struct FallbackHandler;

impl FallbackHandler {
    pub async fn handle_fallback(
        client_stream: TcpStream,
        fallback_addr: SocketAddr,
        connect_timeout: Duration,
    ) -> Result<()> {
        Self::handle_plaintext_fallback_tracked(client_stream, fallback_addr, connect_timeout, None)
            .await
    }

    /// Zero-copy (`splice(2)` on Linux, `copy_bidirectional` fallback on non-Linux) TCP
    /// fallback handler for plaintext probes when both client and upstream are raw `TcpStream`s.
    pub async fn handle_plaintext_fallback_tracked(
        mut client_stream: TcpStream,
        fallback_addr: SocketAddr,
        connect_timeout: Duration,
        outgoing: Option<&OutgoingConnGuard>,
    ) -> Result<()> {
        match crate::net::tcp::connect_any([fallback_addr], connect_timeout).await {
            Ok(mut fallback_stream) => {
                if let Some(guard) = outgoing {
                    guard.set_resolved_addr(fallback_addr);
                    guard.set_state("Relaying");
                }
                crate::net::io_uring_engine::relay_tcp_zero_copy(
                    &mut client_stream,
                    &mut fallback_stream,
                    |n| {
                        if let Some(guard) = outgoing {
                            guard.add_tx(n);
                        }
                    },
                    |n| {
                        if let Some(guard) = outgoing {
                            guard.add_rx(n);
                        }
                    },
                )
                .await?;
                debug!("[Trojan] Plaintext fallback connection closed");
                Ok(())
            }
            Err(error) => {
                if let Some(guard) = outgoing {
                    guard.mark_failed(format!("{error:#}"));
                }
                warn!(
                    "[Trojan] Failed to connect to fallback server {}: {:#}",
                    fallback_addr, error
                );

                drain_buffered_input(&mut client_stream).await;
                let _ = client_stream
                    .write_all(
                        b"HTTP/1.1 502 Bad Gateway\r\n\
                          Content-Length: 0\r\n\
                          Connection: close\r\n\
                          \r\n",
                    )
                    .await;
                let _ = client_stream.shutdown().await;
                Err(error.context("Fallback server connection failed"))
            }
        }
    }

    pub async fn handle_fallback_tracked<S>(
        mut client_stream: S,
        prefix: &[u8],
        fallback_addr: SocketAddr,
        connect_timeout: Duration,
        outgoing: Option<&OutgoingConnGuard>,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        match crate::net::tcp::connect_any([fallback_addr], connect_timeout).await {
            Ok(mut fallback_stream) => {
                if let Some(guard) = outgoing {
                    guard.set_resolved_addr(fallback_addr);
                    guard.set_state("Relaying");
                }
                if !prefix.is_empty() {
                    fallback_stream.write_all(prefix).await?;
                    if let Some(guard) = outgoing {
                        guard.add_tx(prefix.len() as u64);
                    }
                }
                if let Some(guard) = outgoing {
                    let mut counted = CountingStream::for_connection(
                        fallback_stream,
                        guard.rx_counter(),
                        guard.tx_counter(),
                        guard.parent_rx_counter(),
                        guard.parent_tx_counter(),
                    );
                    crate::processor::trojan::relay_tcp(
                        &mut client_stream,
                        &mut counted,
                        256 * 1024,
                    )
                    .await?;
                } else {
                    crate::processor::trojan::relay_tcp(
                        &mut client_stream,
                        &mut fallback_stream,
                        256 * 1024,
                    )
                    .await?;
                }
                debug!("[Trojan] Fallback connection closed");
                Ok(())
            }
            Err(error) => {
                if let Some(guard) = outgoing {
                    guard.mark_failed(format!("{error:#}"));
                }
                warn!(
                    "[Trojan] Failed to connect to fallback server {}: {:#}",
                    fallback_addr, error
                );

                drain_buffered_input(&mut client_stream).await;
                let _ = client_stream
                    .write_all(
                        b"HTTP/1.1 502 Bad Gateway\r\n\
                          Content-Length: 0\r\n\
                          Connection: close\r\n\
                          \r\n",
                    )
                    .await;
                let _ = client_stream.shutdown().await;
                Err(error.context("Fallback server connection failed"))
            }
        }
    }

    /// Serves a lightweight built-in HTTP response when no external `fallback_addr` is configured.
    pub async fn handle_default_response<S>(mut client_stream: S) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        drain_buffered_input(&mut client_stream).await;
        let _ = client_stream
            .write_all(
                b"HTTP/1.1 404 Not Found\r\n\
                  Content-Type: text/plain\r\n\
                  Content-Length: 9\r\n\
                  Connection: close\r\n\
                  \r\n\
                  Not Found",
            )
            .await;
        let _ = client_stream.shutdown().await;
        Ok(())
    }
}

/// Non-blocking drain of already-buffered client request bytes (up to 8 KiB) before closing
/// a 404/502 fallback socket so the kernel sends a clean FIN instead of TCP RST.
async fn drain_buffered_input<S: AsyncRead + Unpin>(stream: &mut S) {
    use std::pin::Pin;
    use std::task::Poll;

    let mut scratch = [0u8; 2048];
    let mut remaining = 8 * 1024;
    while remaining > 0 {
        let to_read = remaining.min(scratch.len());
        let read = std::future::poll_fn(|cx| {
            let mut buf = tokio::io::ReadBuf::new(&mut scratch[..to_read]);
            match Pin::new(&mut *stream).poll_read(cx, &mut buf) {
                Poll::Ready(Ok(())) => Poll::Ready(buf.filled().len()),
                Poll::Ready(Err(_)) | Poll::Pending => Poll::Ready(0),
            }
        })
        .await;
        if read == 0 {
            break;
        }
        remaining -= read;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::timeout;

    #[tokio::test]
    async fn fallback_relay_preserves_response_after_client_half_close() {
        let fallback_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fallback_addr = fallback_listener.local_addr().unwrap();
        let fallback_task = tokio::spawn(async move {
            let (mut fallback, _) = timeout(Duration::from_secs(2), fallback_listener.accept())
                .await
                .unwrap()
                .unwrap();
            let mut request = Vec::new();
            timeout(Duration::from_secs(2), fallback.read_to_end(&mut request))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(request, b"probe");
            fallback.write_all(b"response").await.unwrap();
            fallback.shutdown().await.unwrap();
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let client_task =
            tokio::spawn(async move { TcpStream::connect(proxy_addr).await.unwrap() });
        let (proxy_client, _) = timeout(Duration::from_secs(2), proxy_listener.accept())
            .await
            .unwrap()
            .unwrap();
        let client = timeout(Duration::from_secs(2), client_task)
            .await
            .unwrap()
            .unwrap();
        let (mut client_read, mut client_write) = client.into_split();
        let relay_task = tokio::spawn(FallbackHandler::handle_fallback(
            proxy_client,
            fallback_addr,
            Duration::from_secs(1),
        ));

        client_write.write_all(b"probe").await.unwrap();
        client_write.shutdown().await.unwrap();

        let mut response = Vec::new();
        timeout(
            Duration::from_secs(2),
            client_read.read_to_end(&mut response),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(response, b"response");
        timeout(Duration::from_secs(2), relay_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        timeout(Duration::from_secs(2), fallback_task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn default_response_returns_clean_404_when_no_fallback_configured() {
        let (mut client, server) = tokio::io::duplex(256);
        FallbackHandler::handle_default_response(server)
            .await
            .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 404 Not Found\r\n"));
        assert!(response.ends_with("\r\n\r\nNot Found"));
    }
}
