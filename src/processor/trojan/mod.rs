mod udp;

use crate::authenticate::trojan::TrojanAuthenticationManager;
use crate::metrics::{ClientEventKind, CountingStream, IncomingConnEntry, ServerMetrics};
use crate::net::tcp as net_tcp;
use crate::protocol::trojan::command::{CommandType, ReadTrojanRequest, TrojanRequest};
use crate::server::trojan_fallback::FallbackHandler;
use anyhow::{Result, bail};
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
    fallback_addr: Option<SocketAddr>,
    connect_timeout: Duration,
    request_timeout: Duration,
    udp_idle_timeout: Duration,
    metrics: Arc<ServerMetrics>,
}

impl TrojanConnectionProcessor {
    pub fn new(auth: Arc<TrojanAuthenticationManager>) -> Self {
        Self {
            auth,
            fallback_addr: None,
            connect_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(10),
            udp_idle_timeout: Duration::from_secs(30),
            metrics: Arc::new(ServerMetrics::new()),
        }
    }

    pub fn with_fallback_addr(mut self, fallback_addr: SocketAddr) -> Self {
        self.fallback_addr = Some(fallback_addr);
        self
    }

    pub fn with_optional_fallback_addr(mut self, fallback_addr: Option<SocketAddr>) -> Self {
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
                let Some(fallback_addr) = self.fallback_addr else {
                    tracing::debug!(
                        "[Trojan] Serving default fallback response to {} (no fallback_addr configured)",
                        context.client_addr
                    );
                    return FallbackHandler::handle_default_response(stream).await;
                };
                let outgoing = self.metrics.track_outgoing(
                    "Trojan Fallback",
                    context.client_addr.to_string(),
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
        let outgoing = self.metrics.track_outgoing(
            "Trojan TCP",
            context.client_addr.to_string(),
            request.address.to_string(),
            "Connecting",
            context.incoming.clone(),
        );

        let target_addrs = if let Some(cached) = request.address.resolve_cached_all() {
            cached
        } else {
            let resolve_result = tokio::select! {
                biased;
                _ = shutdown.cancelled() => return Ok(()),
                res = tokio::time::timeout(
                    self.connect_timeout,
                    request.address.resolve_socket_addrs(),
                ) => res,
            };
            match resolve_result {
                Ok(Ok(addrs)) => addrs,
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
                outgoing.mark_failed(err.to_string());
                return Err(err.context(format!("Blocked Trojan TCP target {}", request.address)));
            }
        };

        let connect_result = tokio::select! {
            biased;
            _ = shutdown.cancelled() => return Ok(()),
            res = net_tcp::connect_any(target_addrs, self.connect_timeout) => res,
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
