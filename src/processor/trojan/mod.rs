mod udp;

use crate::authenticate::trojan::TrojanAuthenticationManager;
use crate::metrics::{ClientEventKind, CountingStream, IncomingConnEntry, ServerMetrics};
use crate::net::tcp as net_tcp;
use crate::protocol::trojan::command::{CommandType, ReadTrojanRequest, TrojanRequest};
use crate::server::trojan_fallback::FallbackHandler;
use anyhow::{Result, bail};
use arc_swap::ArcSwap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio_rustls::server::TlsStream;
use tokio_util::sync::CancellationToken;

#[allow(dead_code)]
pub struct RuntimeContext {
    pub client_addr: SocketAddr,
    pub authenticated: bool,
    pub incoming: Option<Arc<IncomingConnEntry>>,
}

impl RuntimeContext {
    pub fn new(client_addr: SocketAddr) -> Self {
        Self {
            client_addr,
            authenticated: false,
            incoming: None,
        }
    }

    pub fn with_incoming(client_addr: SocketAddr, incoming: Arc<IncomingConnEntry>) -> Self {
        Self {
            client_addr,
            authenticated: false,
            incoming: Some(incoming),
        }
    }
}

pub struct TrojanConnectionProcessor {
    auth: Arc<TrojanAuthenticationManager>,
    fallback_addr: Arc<ArcSwap<Option<SocketAddr>>>,
    connect_timeout: Duration,
    request_timeout: Duration,
    udp_idle_timeout: Duration,
    metrics: Arc<ServerMetrics>,
}

impl TrojanConnectionProcessor {
    pub fn new(auth: Arc<TrojanAuthenticationManager>) -> Self {
        Self {
            auth,
            fallback_addr: Arc::new(ArcSwap::from_pointee(None)),
            connect_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(10),
            udp_idle_timeout: Duration::from_secs(30),
            metrics: Arc::new(ServerMetrics::new()),
        }
    }

    pub fn with_optional_fallback_addr(self, fallback_addr: Option<SocketAddr>) -> Self {
        self.fallback_addr.store(Arc::new(fallback_addr));
        self
    }

    pub fn with_shared_fallback_addr(
        mut self,
        fallback_addr: Arc<ArcSwap<Option<SocketAddr>>>,
    ) -> Self {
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

    pub fn with_metrics(mut self, metrics: Arc<ServerMetrics>) -> Self {
        self.metrics = metrics;
        self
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
            Err(_) => {
                self.metrics.record_client_event(
                    "Trojan",
                    ClientEventKind::RequestTimeout,
                    context.client_addr,
                    format!("Timed out waiting for request ({:?})", self.request_timeout),
                );
                bail!(
                    "Timed out waiting for a Trojan request after {:?}",
                    self.request_timeout
                );
            }
            Ok(Ok(ReadTrojanRequest::Eof)) => return Ok(()),
            Ok(Ok(ReadTrojanRequest::Fallback(prefix))) => {
                self.metrics
                    .trojan
                    .tls_fallbacks
                    .fetch_add(1, Ordering::Relaxed);
                let is_hash_mismatch = prefix.len() >= 58
                    && &prefix[56..58] == b"\r\n"
                    && prefix[..56].iter().all(u8::is_ascii_hexdigit);
                if is_hash_mismatch {
                    self.metrics.record_client_event(
                        "Trojan",
                        ClientEventKind::AuthFailed,
                        context.client_addr,
                        "Invalid Trojan password hash",
                    );
                } else {
                    let preview = summarize_probe_prefix(&prefix);
                    self.metrics.record_client_event(
                        "Trojan",
                        ClientEventKind::TlsFallback,
                        context.client_addr,
                        preview,
                    );
                }
                if let Some(incoming) = &context.incoming {
                    incoming.set_state("Fallback (TLS)");
                }
                let Some(fallback_addr) = **self.fallback_addr.load() else {
                    tracing::debug!(
                        "[Trojan] Serving default fallback response to {} (no fallback_addr configured)",
                        context.client_addr
                    );
                    return FallbackHandler::handle_default_response(stream).await;
                };
                let client_addr: Arc<str> = context
                    .incoming
                    .as_ref()
                    .map(|i| Arc::clone(&i.peer_addr))
                    .unwrap_or_else(|| Arc::from(context.client_addr.to_string()));
                let outgoing = self.metrics.track_outgoing(
                    "Trojan Fallback",
                    client_addr,
                    fallback_addr.to_string(),
                    "Connecting",
                    context.incoming.clone(),
                );
                tracing::debug!(
                    "[Trojan] Forwarding non-Trojan TLS connection from {} to fallback {}",
                    context.client_addr,
                    fallback_addr
                );
                return tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => Ok(()),
                    res = FallbackHandler::handle_fallback_tracked(
                        stream,
                        &prefix,
                        fallback_addr,
                        self.connect_timeout,
                        Some(&outgoing),
                    ) => res,
                };
            }
            Ok(Ok(ReadTrojanRequest::Request {
                request,
                initial_payload,
            })) => {
                self.metrics
                    .trojan
                    .auth_successes
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .record_client_auth_success(context.client_addr.ip(), "Trojan");
                if let Some(incoming) = &context.incoming {
                    incoming.set_state("Active");
                }
                (request, initial_payload)
            }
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
                    Arc::clone(&self.metrics),
                    context.client_addr,
                    context.incoming.clone(),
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
        context: Arc<RuntimeContext>,
        shutdown: CancellationToken,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let client_addr: Arc<str> = context
            .incoming
            .as_ref()
            .map(|i| Arc::clone(&i.peer_addr))
            .unwrap_or_else(|| Arc::from(context.client_addr.to_string()));
        let outgoing = self.metrics.track_outgoing(
            "Trojan TCP",
            client_addr,
            request.address.to_string(),
            "Connecting",
            context.incoming.clone(),
        );

        let dial_deadline = tokio::time::Instant::now() + self.connect_timeout;
        let (target_addrs, from_dns_cache) =
            if let Some(cached) = request.address.resolve_cached_all() {
                (
                    cached,
                    matches!(
                        request.address,
                        crate::protocol::trojan::address::Address::Domain(..)
                    ),
                )
            } else {
                let resolve_result = tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => return Ok(()),
                    res = tokio::time::timeout_at(
                        dial_deadline,
                        request.address.resolve_socket_addrs(),
                    ) => res,
                };
                match resolve_result {
                    Ok(Ok(addrs)) => (addrs, false),
                    Ok(Err(err)) => {
                        self.metrics
                            .trojan
                            .tcp_dial_failures
                            .fetch_add(1, Ordering::Relaxed);
                        outgoing.mark_failed(err.to_string());
                        return Err(err);
                    }
                    Err(err) => {
                        self.metrics
                            .trojan
                            .tcp_dial_failures
                            .fetch_add(1, Ordering::Relaxed);
                        outgoing.mark_failed("DNS resolution timeout");
                        return Err(anyhow::Error::from(err)
                            .context("Timed out resolving Trojan target address"));
                    }
                }
            };

        let target_addrs = match crate::net::acl::filter_allowed_addrs(target_addrs) {
            Ok(addrs) => addrs,
            Err(err) => {
                self.metrics
                    .trojan
                    .tcp_dial_failures
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics.record_acl_block(
                    "Trojan",
                    context.client_addr,
                    format!("Blocked TCP target {}", request.address),
                );
                outgoing.mark_failed(err.to_string());
                return Err(err.context(format!("Blocked Trojan TCP target {}", request.address)));
            }
        };

        let first_timeout = dial_deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .max(Duration::from_millis(1));
        let connect_result = tokio::select! {
            biased;
            _ = shutdown.cancelled() => return Ok(()),
            res = net_tcp::connect_any(target_addrs.clone(), first_timeout) => res,
        };
        let connect_result = match connect_result {
            Ok(s) => Ok(s),
            Err(first_err) if from_dns_cache => {
                if let crate::protocol::trojan::address::Address::Domain(host, _) = &request.address
                {
                    crate::net::dns::invalidate_host(host);
                }
                let left = dial_deadline.saturating_duration_since(tokio::time::Instant::now());
                if left >= Duration::from_millis(200) {
                    let fresh = tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => return Ok(()),
                        res = tokio::time::timeout_at(
                            dial_deadline,
                            request.address.resolve_socket_addrs(),
                        ) => res,
                    };
                    if let Ok(Ok(fresh_addrs)) = fresh
                        && let Ok(allowed) = crate::net::acl::filter_allowed_addrs(fresh_addrs)
                        && allowed != target_addrs
                    {
                        let retry_timeout = dial_deadline
                            .saturating_duration_since(tokio::time::Instant::now())
                            .max(Duration::from_millis(1));
                        tokio::select! {
                            biased;
                            _ = shutdown.cancelled() => return Ok(()),
                            res = net_tcp::connect_any(allowed, retry_timeout) => res,
                        }
                    } else {
                        Err(first_err)
                    }
                } else {
                    Err(first_err)
                }
            }
            Err(err) => Err(err),
        };
        let mut server_stream = match connect_result {
            Ok(s) => s,
            Err(err) => {
                self.metrics
                    .trojan
                    .tcp_dial_failures
                    .fetch_add(1, Ordering::Relaxed);
                outgoing.mark_failed(format!("{err:#}"));
                return Err(err.context(format!("Failed to connect to {}", request.address)));
            }
        };

        if let Ok(peer) = server_stream.peer_addr() {
            if let crate::protocol::trojan::address::Address::Domain(host, _) = &request.address {
                crate::net::dns::record_tcp_winner(host, peer.ip());
            }
            outgoing.set_resolved_addr(peer);
        }
        outgoing.set_state("Relaying");

        let _relay_guard = self.metrics.trojan.track_tcp_relay();
        if !initial_payload.is_empty() {
            server_stream.write_all(&initial_payload).await?;
            let initial_len = initial_payload.len() as u64;
            self.metrics
                .trojan
                .bytes_tx
                .fetch_add(initial_len, Ordering::Relaxed);
            outgoing.add_tx(initial_len);
        }

        let counted_upstream = CountingStream::new(
            server_stream,
            Arc::clone(&self.metrics.trojan.bytes_rx),
            Arc::clone(&self.metrics.trojan.bytes_tx),
        )
        .with_connection_counters(
            outgoing.rx_counter(),
            outgoing.tx_counter(),
            outgoing.parent_rx_counter(),
            outgoing.parent_tx_counter(),
        );

        let res = tokio::select! {
            biased;
            _ = shutdown.cancelled() => Ok(()),
            res = relay_tcp(stream, counted_upstream, 64 * 1024) => res,
        };
        if let Err(err) = &res {
            outgoing.mark_failed(err.to_string());
        }
        res
    }
}

fn summarize_probe_prefix(prefix: &[u8]) -> String {
    let first_line = prefix
        .split(|&b| b == b'\r' || b == b'\n')
        .next()
        .unwrap_or(&[]);
    let printable: String = first_line
        .iter()
        .take(48)
        .take_while(|b| b.is_ascii_graphic() || **b == b' ')
        .map(|&b| b as char)
        .collect();
    if printable.len() >= 4 {
        format!("Non-Trojan TLS probe: {printable}")
    } else {
        format!("Non-Trojan TLS payload ({} bytes)", prefix.len())
    }
}

struct AdaptiveCopyBuf {
    buf: Vec<u8>,
    max_cap: usize,
    pos: usize,
    cap: usize,
    bytes_copied: u64,
    read_done: bool,
    need_flush: bool,
    shutdown_done: bool,
}

impl AdaptiveCopyBuf {
    fn new(max_cap: usize) -> Self {
        Self {
            // Allocate lazily on first read so unidirectional/idle directions use 0 bytes.
            buf: Vec::new(),
            max_cap,
            pos: 0,
            cap: 0,
            bytes_copied: 0,
            read_done: false,
            need_flush: false,
            shutdown_done: false,
        }
    }

    fn poll_copy<R, W>(
        &mut self,
        cx: &mut std::task::Context<'_>,
        reader: &mut R,
        writer: &mut W,
    ) -> std::task::Poll<std::io::Result<()>>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        use std::pin::Pin;
        use std::task::Poll;

        loop {
            if self.pos == self.cap && !self.read_done {
                self.buf.clear();
                if self.buf.capacity() == 0 {
                    // Uninitialized allocation: touches only bytes actually read (no zero-fill,
                    // no mid-stream reallocation or ring-buffer misalignment on bulk flows).
                    self.buf = Vec::with_capacity(self.max_cap);
                }
                let mut read_buf = tokio::io::ReadBuf::uninit(self.buf.spare_capacity_mut());
                match Pin::new(&mut *reader).poll_read(cx, &mut read_buf) {
                    Poll::Ready(Ok(())) => {
                        let n = read_buf.filled().len();
                        if n == 0 {
                            self.read_done = true;
                        } else {
                            // SAFETY: `ReadBuf::filled().len()` bytes at the start of
                            // `spare_capacity_mut()` were initialized by `poll_read`.
                            unsafe {
                                self.buf.set_len(n);
                            }
                            self.pos = 0;
                            self.cap = n;
                            self.bytes_copied = self.bytes_copied.wrapping_add(n as u64);
                        }
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => {
                        if self.need_flush {
                            match Pin::new(&mut *writer).poll_flush(cx) {
                                Poll::Ready(Ok(())) => self.need_flush = false,
                                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                                Poll::Pending => return Poll::Pending,
                            }
                        }
                        return Poll::Pending;
                    }
                }
            }

            while self.pos < self.cap {
                match Pin::new(&mut *writer).poll_write(cx, &self.buf[self.pos..self.cap]) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::WriteZero,
                            "write zero byte into writer",
                        )));
                    }
                    Poll::Ready(Ok(n)) => {
                        self.pos += n;
                        self.bytes_copied = self.bytes_copied.wrapping_add(n as u64);
                        self.need_flush = true;
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                }
            }

            if self.pos == self.cap && self.read_done {
                if self.need_flush {
                    match Pin::new(&mut *writer).poll_flush(cx) {
                        Poll::Ready(Ok(())) => self.need_flush = false,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                match Pin::new(&mut *writer).poll_shutdown(cx) {
                    Poll::Ready(Ok(())) => {
                        self.shutdown_done = true;
                        self.buf = Vec::new();
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                }
            }
        }
    }
}

/// Maximum idle time (with zero bytes transferred) to wait for the second direction to
/// close once one half has shut down. Active slow downloads reset this timer.
const TROJAN_HALF_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

pub async fn relay_tcp(
    left: impl AsyncRead + tokio::io::AsyncWrite + Unpin,
    right: impl AsyncRead + tokio::io::AsyncWrite + Unpin,
    buf_size: usize,
) -> anyhow::Result<()> {
    relay_tcp_with_half_close_timeout(left, right, buf_size, TROJAN_HALF_CLOSE_DRAIN_TIMEOUT).await
}

async fn relay_tcp_with_half_close_timeout(
    mut left: impl AsyncRead + tokio::io::AsyncWrite + Unpin,
    mut right: impl AsyncRead + tokio::io::AsyncWrite + Unpin,
    buf_size: usize,
    half_close_timeout: Duration,
) -> anyhow::Result<()> {
    let max_buf = buf_size.clamp(1024, 64 * 1024);
    let mut left_to_right = AdaptiveCopyBuf::new(max_buf);
    let mut right_to_left = AdaptiveCopyBuf::new(max_buf);
    let mut half_close_sleep: Option<std::pin::Pin<Box<tokio::time::Sleep>>> = None;
    let mut progress_since_half_close_check = false;

    std::future::poll_fn(|cx| {
        let before = left_to_right
            .bytes_copied
            .wrapping_add(right_to_left.bytes_copied);
        if !left_to_right.shutdown_done
            && let std::task::Poll::Ready(Err(err)) =
                left_to_right.poll_copy(cx, &mut left, &mut right)
        {
            return std::task::Poll::Ready(Err(err));
        }
        if !right_to_left.shutdown_done
            && let std::task::Poll::Ready(Err(err)) =
                right_to_left.poll_copy(cx, &mut right, &mut left)
        {
            return std::task::Poll::Ready(Err(err));
        }
        if left_to_right.shutdown_done && right_to_left.shutdown_done {
            return std::task::Poll::Ready(Ok(()));
        }
        if left_to_right.shutdown_done || right_to_left.shutdown_done {
            let after = left_to_right
                .bytes_copied
                .wrapping_add(right_to_left.bytes_copied);
            if let Some(sleep) = half_close_sleep.as_mut() {
                if after != before {
                    progress_since_half_close_check = true;
                }
                if sleep.as_mut().poll(cx).is_ready() {
                    if progress_since_half_close_check {
                        progress_since_half_close_check = false;
                        sleep
                            .as_mut()
                            .reset(tokio::time::Instant::now() + half_close_timeout);
                        // Re-poll immediately so the current task waker is registered
                        // with the timer wheel for the new deadline.
                        if sleep.as_mut().poll(cx).is_ready() {
                            return std::task::Poll::Ready(Ok(()));
                        }
                    } else {
                        return std::task::Poll::Ready(Ok(()));
                    }
                }
            } else {
                let mut sleep = Box::pin(tokio::time::sleep(half_close_timeout));
                if sleep.as_mut().poll(cx).is_ready() {
                    return std::task::Poll::Ready(Ok(()));
                }
                half_close_sleep = Some(sleep);
            }
        }
        std::task::Poll::Pending
    })
    .await?;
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

    #[tokio::test]
    async fn adaptive_relay_transfers_bulk_payloads_faithfully() {
        let (mut client, proxy_left) = tokio::io::duplex(32 * 1024);
        let (proxy_right, mut upstream) = tokio::io::duplex(32 * 1024);
        let relay = tokio::spawn(relay_tcp(proxy_left, proxy_right, 64 * 1024));

        // 256 KiB payload exercises multiple adaptive buffer doublings (8 KiB -> 16 -> 32 -> 64 KiB).
        let req_payload: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 251) as u8).collect();
        let resp_payload: Vec<u8> = (0..(192 * 1024)).map(|i| ((i * 7) % 251) as u8).collect();

        let expected_req = req_payload.clone();
        let expected_resp = resp_payload.clone();

        let upstream_task = tokio::spawn(async move {
            let mut got = Vec::with_capacity(expected_req.len());
            upstream.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, expected_req);
            upstream.write_all(&resp_payload).await.unwrap();
            upstream.shutdown().await.unwrap();
        });

        client.write_all(&req_payload).await.unwrap();
        client.shutdown().await.unwrap();

        let mut got_resp = Vec::with_capacity(expected_resp.len());
        timeout(Duration::from_secs(5), client.read_to_end(&mut got_resp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got_resp, expected_resp);

        upstream_task.await.unwrap();
        relay.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn half_close_drain_timeout_reclaims_zombie_stream_promptly() {
        let (mut client, proxy_left) = tokio::io::duplex(256);
        let (proxy_right, mut upstream) = tokio::io::duplex(256);
        let relay = tokio::spawn(relay_tcp_with_half_close_timeout(
            proxy_left,
            proxy_right,
            8 * 1024,
            Duration::from_millis(80),
        ));

        // Upstream sends a response and closes, while client never sends FIN.
        upstream.write_all(b"done").await.unwrap();
        upstream.shutdown().await.unwrap();
        let mut buf = [0u8; 4];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"done");

        // Relay must exit after the bounded half-close timeout instead of hanging forever.
        timeout(Duration::from_secs(1), relay)
            .await
            .expect("zombie half-closed relay must terminate within drain timeout")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn active_slow_download_survives_past_half_close_idle_timeout() {
        let (mut client, proxy_left) = tokio::io::duplex(256);
        let (proxy_right, mut upstream) = tokio::io::duplex(256);
        let relay = tokio::spawn(relay_tcp_with_half_close_timeout(
            proxy_left,
            proxy_right,
            8 * 1024,
            Duration::from_millis(140),
        ));

        // Client sends request and half-closes immediately.
        client.write_all(b"GET /large").await.unwrap();
        client.shutdown().await.unwrap();

        let mut req = Vec::new();
        timeout(Duration::from_secs(1), upstream.read_to_end(&mut req))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(req, b"GET /large");

        // Upstream streams 7 chunks spaced 40ms apart (280ms total = 2x idle timeout).
        let upstream_task = tokio::spawn(async move {
            for i in 0..7u8 {
                tokio::time::sleep(Duration::from_millis(40)).await;
                upstream.write_all(&[b'a' + i; 16]).await.unwrap();
            }
            upstream.shutdown().await.unwrap();
        });

        let mut got = Vec::new();
        timeout(Duration::from_secs(2), client.read_to_end(&mut got))
            .await
            .unwrap()
            .unwrap();
        let expected: Vec<u8> = (0..7u8).flat_map(|i| [b'a' + i; 16]).collect();
        assert_eq!(got, expected);

        upstream_task.await.unwrap();
        relay.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn stalled_download_after_initial_progress_is_still_reclaimed() {
        let (mut client, proxy_left) = tokio::io::duplex(256);
        let (proxy_right, mut upstream) = tokio::io::duplex(256);
        let relay = tokio::spawn(relay_tcp_with_half_close_timeout(
            proxy_left,
            proxy_right,
            8 * 1024,
            Duration::from_millis(70),
        ));

        client.write_all(b"GET /stall").await.unwrap();
        client.shutdown().await.unwrap();

        let mut req = Vec::new();
        upstream.read_to_end(&mut req).await.unwrap();
        assert_eq!(req, b"GET /stall");

        // Upstream sends one chunk (arming and resetting the idle timer), then hangs forever.
        tokio::time::sleep(Duration::from_millis(20)).await;
        upstream.write_all(b"partial").await.unwrap();

        let mut buf = [0u8; 7];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"partial");

        // Relay must still reclaim the stalled half-closed stream after the next idle window.
        timeout(Duration::from_secs(1), relay)
            .await
            .expect("stalled stream after initial progress must be reclaimed")
            .unwrap()
            .unwrap();
        drop(upstream);
    }
}
