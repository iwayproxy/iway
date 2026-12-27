use anyhow::Result;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tracing::debug;

use crate::metrics::{CountingStream, OutgoingConnGuard};
use crate::net::relay::drain_with_idle_timeout;

/// Hard timeout on writing and shutting down built-in 404/502 fallback responses so stalled
/// unauthenticated peers cannot hold connection slots indefinitely.
const FALLBACK_RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum idle duration (no bytes transferred in either direction) for an active fallback
/// relay so keep-alive probes from unauthenticated peers cannot hold slots indefinitely.
const FALLBACK_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Hard upper bound on total wall-clock duration for an unauthenticated fallback connection
/// so trickle probes cannot hold slots indefinitely by sending 1 byte every 59s.
const FALLBACK_MAX_DURATION: Duration = Duration::from_secs(120);
/// Relay buffer size for unauthenticated fallback connections (64 KiB vs 512 KiB for proxy).
const FALLBACK_RELAY_BUFFER_SIZE: usize = 64 * 1024;

struct ProgressTrackedStream<'a, S> {
    inner: S,
    progress: &'a AtomicBool,
}

impl<S: AsyncRead + Unpin> AsyncRead for ProgressTrackedStream<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(res, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.progress.store(true, Ordering::Relaxed);
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ProgressTrackedStream<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = res
            && n > 0
        {
            self.progress.store(true, Ordering::Relaxed);
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Zero-copy (`splice(2)` on Linux, `copy_bidirectional` fallback on non-Linux) TCP
/// fallback handler for plaintext probes when both client and upstream are raw `TcpStream`s.
pub(crate) async fn handle_plaintext_fallback_tracked(
    mut client_stream: TcpStream,
    fallback_addr: SocketAddr,
    connect_timeout: Duration,
    outgoing: Option<&OutgoingConnGuard>,
) -> Result<()> {
    let mut fallback_stream =
        connect_fallback(&mut client_stream, fallback_addr, connect_timeout, outgoing).await?;
    let progress = AtomicBool::new(false);
    if let Ok(Some(res)) = tokio::time::timeout(
        FALLBACK_MAX_DURATION,
        drain_with_idle_timeout(
            crate::net::relay::relay_tcp_zero_copy(
                &mut client_stream,
                &mut fallback_stream,
                |n| {
                    progress.store(true, Ordering::Relaxed);
                    if let Some(guard) = outgoing {
                        guard.add_tx(n);
                    }
                },
                |n| {
                    progress.store(true, Ordering::Relaxed);
                    if let Some(guard) = outgoing {
                        guard.add_rx(n);
                    }
                },
            ),
            &progress,
            FALLBACK_IDLE_TIMEOUT,
        ),
    )
    .await
    {
        res?;
    }
    debug!("[Trojan] Plaintext fallback connection closed");
    Ok(())
}

pub(crate) async fn handle_fallback_tracked<S>(
    mut client_stream: S,
    prefix: &[u8],
    fallback_addr: SocketAddr,
    connect_timeout: Duration,
    outgoing: Option<&OutgoingConnGuard>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut fallback_stream =
        connect_fallback(&mut client_stream, fallback_addr, connect_timeout, outgoing).await?;
    if !prefix.is_empty() {
        tokio::time::timeout(connect_timeout, fallback_stream.write_all(prefix)).await??;
        if let Some(guard) = outgoing {
            guard.add_tx(prefix.len() as u64);
        }
    }
    let progress = AtomicBool::new(false);
    let relay_res = if let Some(guard) = outgoing {
        let mut tracked = ProgressTrackedStream {
            inner: CountingStream::for_outgoing(fallback_stream, guard),
            progress: &progress,
        };
        tokio::time::timeout(
            FALLBACK_MAX_DURATION,
            drain_with_idle_timeout(
                crate::net::relay::relay_tcp(
                    &mut client_stream,
                    &mut tracked,
                    FALLBACK_RELAY_BUFFER_SIZE,
                ),
                &progress,
                FALLBACK_IDLE_TIMEOUT,
            ),
        )
        .await
    } else {
        let mut tracked = ProgressTrackedStream {
            inner: fallback_stream,
            progress: &progress,
        };
        tokio::time::timeout(
            FALLBACK_MAX_DURATION,
            drain_with_idle_timeout(
                crate::net::relay::relay_tcp(
                    &mut client_stream,
                    &mut tracked,
                    FALLBACK_RELAY_BUFFER_SIZE,
                ),
                &progress,
                FALLBACK_IDLE_TIMEOUT,
            ),
        )
        .await
    };
    if let Ok(Some(res)) = relay_res {
        res?;
    }
    debug!("[Trojan] Fallback connection closed");
    Ok(())
}

/// Serves a lightweight built-in HTTP response when no external `fallback_addr` is configured.
pub(crate) async fn handle_default_response<S>(mut client_stream: S) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    write_http_and_close(
        &mut client_stream,
        b"HTTP/1.1 404 Not Found\r\n\
          Content-Type: text/plain\r\n\
          Content-Length: 9\r\n\
          Connection: close\r\n\
          \r\n\
          Not Found",
    )
    .await;
    Ok(())
}

async fn connect_fallback<S: AsyncRead + AsyncWrite + Unpin>(
    client_stream: &mut S,
    fallback_addr: SocketAddr,
    connect_timeout: Duration,
    outgoing: Option<&OutgoingConnGuard>,
) -> Result<TcpStream> {
    match crate::net::tcp::connect_any([fallback_addr], connect_timeout).await {
        Ok(stream) => {
            if let Some(guard) = outgoing {
                guard.set_resolved_addr(fallback_addr);
                guard.set_state("Relaying");
            }
            Ok(stream)
        }
        Err(error) => {
            if let Some(guard) = outgoing {
                guard.mark_failed(format!("{error:#}"));
            }
            debug!(
                "[Trojan] Failed to connect to fallback server {}: {:#}",
                fallback_addr, error
            );
            write_http_and_close(
                client_stream,
                b"HTTP/1.1 502 Bad Gateway\r\n\
                  Content-Length: 0\r\n\
                  Connection: close\r\n\
                  \r\n",
            )
            .await;
            Err(error.context("Fallback server connection failed"))
        }
    }
}

async fn write_http_and_close<S: AsyncRead + AsyncWrite + Unpin>(
    client_stream: &mut S,
    response: &[u8],
) {
    let _ = tokio::time::timeout(FALLBACK_RESPONSE_TIMEOUT, async {
        drain_buffered_input(client_stream).await;
        let _ = client_stream.write_all(response).await;
        let _ = client_stream.shutdown().await;
    })
    .await;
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
        let relay_task = tokio::spawn(handle_plaintext_fallback_tracked(
            proxy_client,
            fallback_addr,
            Duration::from_secs(1),
            None,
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
        handle_default_response(server).await.unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 404 Not Found\r\n"));
        assert!(response.ends_with("\r\n\r\nNot Found"));
    }
}
