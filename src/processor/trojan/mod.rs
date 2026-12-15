mod udp;

use crate::authenticate::trojan::TrojanAuthenticationManager;
use crate::metrics::{
    ActiveGuard, ClientEventKind, CountingStream, IncomingConnEntry, OutgoingConnGuard,
    ServerMetrics,
};
use crate::processor::outbound::{
    OutboundTarget, TcpDialContext, dial_outbound_tcp, outgoing_client_addr,
};
use crate::protocol::trojan::command::{CommandType, ReadTrojanRequest, TrojanRequest};
use crate::server::trojan_fallback::FallbackHandler;
use anyhow::{Result, bail};
use arc_swap::ArcSwap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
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

    /// Processes a Trojan connection whose TLS 1.3 layer has been offloaded to Linux kTLS
    /// (`SOL_TLS` TX+RX), forwarding TCP `CONNECT` payloads via zero-copy kernel `splice(2)`.
    pub async fn process_connection_ktls_with_shutdown(
        &self,
        tcp_stream: TcpStream,
        initial_plaintext: Vec<u8>,
        context: Arc<RuntimeContext>,
        shutdown: CancellationToken,
    ) -> Result<()> {
        let mut prefixed = PrefixedStream::new(initial_plaintext, tcp_stream);
        let Some((trojan_request, mut initial_payload)) = self
            .read_request_or_fallback(&mut prefixed, &context, &shutdown)
            .await?
        else {
            return Ok(());
        };

        match trojan_request.command {
            CommandType::Connect => {
                let (remaining_prefix, client_tcp) = prefixed.into_parts();
                if !remaining_prefix.is_empty() {
                    initial_payload.extend_from_slice(&remaining_prefix);
                }
                self.handle_connect_ktls(
                    client_tcp,
                    trojan_request,
                    initial_payload,
                    context,
                    shutdown,
                )
                .await?;
            }
            CommandType::UdpAssociate => {
                udp::handle_udp_associate_stream(
                    prefixed,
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

    pub async fn process_stream<S>(
        &self,
        mut stream: S,
        context: Arc<RuntimeContext>,
        shutdown: CancellationToken,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let Some((trojan_request, initial_payload)) = self
            .read_request_or_fallback(&mut stream, &context, &shutdown)
            .await?
        else {
            return Ok(());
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

    async fn read_request_or_fallback<S>(
        &self,
        stream: &mut S,
        context: &Arc<RuntimeContext>,
        shutdown: &CancellationToken,
    ) -> Result<Option<(TrojanRequest, Vec<u8>)>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let read_result = tokio::select! {
            biased;
            _ = shutdown.cancelled() => return Ok(None),
            res = tokio::time::timeout(
                self.request_timeout,
                TrojanRequest::read_from_with_fallback(&mut *stream, &self.auth),
            ) => res,
        };

        match read_result {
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
            Ok(Ok(ReadTrojanRequest::Eof)) => Ok(None),
            Ok(Ok(ReadTrojanRequest::Fallback(prefix))) => {
                self.handle_tls_fallback(stream, &prefix, context, shutdown)
                    .await?;
                Ok(None)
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
                Ok(Some((request, initial_payload)))
            }
            Ok(Err(error)) => Err(error),
        }
    }

    async fn handle_tls_fallback<S>(
        &self,
        stream: &mut S,
        prefix: &[u8],
        context: &Arc<RuntimeContext>,
        shutdown: &CancellationToken,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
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
            self.metrics.record_client_event(
                "Trojan",
                ClientEventKind::TlsFallback,
                context.client_addr,
                summarize_probe_prefix(prefix),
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
        let client_addr = outgoing_client_addr(context.incoming.as_ref(), context.client_addr);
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
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => Ok(()),
            res = FallbackHandler::handle_fallback_tracked(
                stream,
                prefix,
                fallback_addr,
                self.connect_timeout,
                Some(&outgoing),
            ) => res,
        }
    }

    async fn prepare_connect_relay(
        &self,
        request: &TrojanRequest,
        initial_payload: &[u8],
        context: &Arc<RuntimeContext>,
        shutdown: &CancellationToken,
    ) -> Result<Option<(TcpStream, OutgoingConnGuard, ActiveGuard)>> {
        let client_addr = outgoing_client_addr(context.incoming.as_ref(), context.client_addr);
        let outgoing = self.metrics.track_outgoing(
            "Trojan TCP",
            client_addr,
            request.address.to_string(),
            "Connecting",
            context.incoming.clone(),
        );

        let dial_ctx = TcpDialContext {
            protocol_label: "Trojan",
            client_addr: context.client_addr,
            timeout: self.connect_timeout,
            metrics: &self.metrics,
            dial_failures: &self.metrics.trojan.tcp_dial_failures,
            outgoing: &outgoing,
            shutdown: Some(shutdown),
        };
        let Some(mut server_stream) =
            dial_outbound_tcp(OutboundTarget::from_trojan(&request.address), &dial_ctx).await?
        else {
            return Ok(None);
        };

        let relay_guard = self.metrics.trojan.track_tcp_relay();
        if !initial_payload.is_empty() {
            server_stream.write_all(initial_payload).await?;
            let initial_len = initial_payload.len() as u64;
            self.metrics.trojan.bytes_tx.add(initial_len);
            outgoing.add_tx(initial_len);
        }
        Ok(Some((server_stream, outgoing, relay_guard)))
    }

    async fn handle_connect_ktls(
        &self,
        mut client_stream: TcpStream,
        request: TrojanRequest,
        initial_payload: Vec<u8>,
        context: Arc<RuntimeContext>,
        shutdown: CancellationToken,
    ) -> Result<()> {
        let Some((mut server_stream, outgoing, _relay_guard)) = self
            .prepare_connect_relay(&request, &initial_payload, &context, &shutdown)
            .await?
        else {
            return Ok(());
        };

        let tx_global = Arc::clone(&self.metrics.trojan.bytes_tx);
        let rx_global = Arc::clone(&self.metrics.trojan.bytes_rx);
        let res = tokio::select! {
            biased;
            _ = shutdown.cancelled() => Ok(()),
            res = crate::net::io_uring_engine::relay_tcp_zero_copy(
                &mut client_stream,
                &mut server_stream,
                |n| {
                    tx_global.add(n);
                    outgoing.add_tx(n);
                },
                |n| {
                    rx_global.add(n);
                    outgoing.add_rx(n);
                },
            ) => res.map_err(anyhow::Error::from),
        };
        if let Err(err) = &res {
            outgoing.mark_failed(err.to_string());
        }
        res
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
        let Some((server_stream, outgoing, _relay_guard)) = self
            .prepare_connect_relay(&request, &initial_payload, &context, &shutdown)
            .await?
        else {
            return Ok(());
        };

        let counted_upstream = CountingStream::with_sharded(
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
            res = relay_tcp(stream, counted_upstream, 256 * 1024) => res,
        };
        if let Err(err) = &res {
            outgoing.mark_failed(err.to_string());
        }
        res
    }
}

struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }

    fn into_parts(self) -> (Vec<u8>, S) {
        let remaining = if self.pos < self.prefix.len() {
            self.prefix[self.pos..].to_vec()
        } else {
            Vec::new()
        };
        (remaining, self.inner)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let avail = &self.prefix[self.pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            self.pos += n;
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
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

pub use crate::net::relay::relay_tcp;

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn ktls_processor_preserves_large_pipelined_plaintext_and_relays_zero_copy() {
        use sha2::{Digest, Sha224};

        let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();

        let pipelined_body: Vec<u8> = (0..1024).map(|i| (i % 251) as u8).collect();
        let streamed_tail: Vec<u8> = (0..4096).map(|i| ((i * 3) % 251) as u8).collect();
        let mut expected_upload = Vec::with_capacity(pipelined_body.len() + streamed_tail.len());
        expected_upload.extend_from_slice(&pipelined_body);
        expected_upload.extend_from_slice(&streamed_tail);
        let expected_download: Vec<u8> = (0..8192).map(|i| ((i * 5) % 251) as u8).collect();

        let expected_upload_clone = expected_upload.clone();
        let expected_download_clone = expected_download.clone();
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream_listener.accept().await.unwrap();
            let mut got = Vec::new();
            sock.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, expected_upload_clone);
            sock.write_all(&expected_download_clone).await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();

        let auth = Arc::new(TrojanAuthenticationManager::new(vec![
            "ktls-secret".to_string(),
        ]));
        let metrics = Arc::new(ServerMetrics::new());
        let processor = TrojanConnectionProcessor::new(auth).with_metrics(Arc::clone(&metrics));

        let mut hasher = Sha224::new();
        hasher.update(b"ktls-secret");
        let hash = hex::encode(hasher.finalize());
        let mut initial_plaintext = Vec::new();
        initial_plaintext.extend_from_slice(hash.as_bytes());
        initial_plaintext.extend_from_slice(b"\r\n");
        initial_plaintext.push(0x01); // CONNECT
        initial_plaintext.push(0x01); // IPv4
        match upstream_addr.ip() {
            std::net::IpAddr::V4(v4) => initial_plaintext.extend_from_slice(&v4.octets()),
            _ => unreachable!(),
        }
        initial_plaintext.extend_from_slice(&upstream_addr.port().to_be_bytes());
        initial_plaintext.extend_from_slice(b"\r\n");
        // Pipeline >512 bytes directly behind the Trojan header to prove zero reordering/loss.
        initial_plaintext.extend_from_slice(&pipelined_body);

        let client_task = tokio::spawn(async move {
            let mut client = TcpStream::connect(proxy_addr).await.unwrap();
            client.write_all(&streamed_tail).await.unwrap();
            client.shutdown().await.unwrap();
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await.unwrap();
            resp
        });

        let (server_tcp, peer_addr) = proxy_listener.accept().await.unwrap();
        let ctx = Arc::new(RuntimeContext::new(peer_addr));
        processor
            .process_connection_ktls_with_shutdown(
                server_tcp,
                initial_plaintext,
                ctx,
                CancellationToken::new(),
            )
            .await
            .unwrap();

        let got_download = client_task.await.unwrap();
        upstream_task.await.unwrap();
        assert_eq!(got_download, expected_download);
        assert_eq!(metrics.trojan.bytes_tx.load(), expected_upload.len() as u64);
        assert_eq!(
            metrics.trojan.bytes_rx.load(),
            expected_download.len() as u64
        );
    }
}
