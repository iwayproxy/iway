pub(crate) mod fallback;
mod udp;

use crate::authenticate::trojan::TrojanAuthenticationManager;
use crate::metrics::{
    ActiveGuard, ClientEventKind, CountingStream, IncomingConnEntry, OutgoingConnGuard,
    UserConnGuard, UserStats,
};
use crate::net::relay::is_peer_abort_error;
use crate::processor::outbound::{
    OutboundTarget, TcpDialContext, dial_outbound_tcp, outgoing_client_addr, run_cancellable,
};
use crate::protocol::trojan::command::{CommandType, ReadTrojanRequest, TrojanRequest};
use crate::runtime::AppContext;
use anyhow::{Result, bail};
use arc_swap::ArcSwap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
#[cfg(any(target_os = "linux", test))]
use tokio::io::ReadBuf;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

pub(crate) struct RuntimeContext {
    pub(crate) client_addr: SocketAddr,
    pub(crate) incoming: Option<Arc<IncomingConnEntry>>,
}

impl RuntimeContext {
    #[cfg(test)]
    pub(crate) fn new(client_addr: SocketAddr) -> Self {
        Self {
            client_addr,
            incoming: None,
        }
    }

    pub(crate) fn with_incoming(
        client_addr: SocketAddr,
        incoming: Option<Arc<IncomingConnEntry>>,
    ) -> Self {
        Self {
            client_addr,
            incoming,
        }
    }
}

pub(crate) struct TrojanConnectionProcessor {
    auth: Arc<TrojanAuthenticationManager>,
    fallback_addr: Arc<ArcSwap<Option<SocketAddr>>>,
    fallback_slots: Option<Arc<tokio::sync::Semaphore>>,
    connect_timeout: Duration,
    request_timeout: Duration,
    udp_idle_timeout: Duration,
    udp_socket_timeout: Duration,
    app: Arc<AppContext>,
}

impl TrojanConnectionProcessor {
    pub(crate) fn new(auth: Arc<TrojanAuthenticationManager>, app: Arc<AppContext>) -> Self {
        Self {
            auth,
            fallback_addr: Arc::new(ArcSwap::from_pointee(None)),
            fallback_slots: None,
            connect_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(10),
            udp_idle_timeout: Duration::from_secs(30),
            udp_socket_timeout: Duration::from_secs(10),
            app,
        }
    }

    pub(crate) fn with_shared_fallback_addr(
        mut self,
        fallback_addr: Arc<ArcSwap<Option<SocketAddr>>>,
    ) -> Self {
        self.fallback_addr = fallback_addr;
        self
    }

    pub(crate) fn with_fallback_slots(mut self, slots: Arc<tokio::sync::Semaphore>) -> Self {
        self.fallback_slots = Some(slots);
        self
    }

    pub(crate) fn with_timeouts(
        mut self,
        connect_timeout: Duration,
        request_timeout: Duration,
    ) -> Self {
        self.connect_timeout = connect_timeout;
        self.request_timeout = request_timeout;
        self
    }

    pub(crate) fn with_udp_timeouts(
        mut self,
        udp_idle_timeout: Duration,
        udp_socket_timeout: Duration,
    ) -> Self {
        self.udp_idle_timeout = udp_idle_timeout;
        self.udp_socket_timeout = udp_socket_timeout;
        self
    }

    /// Processes a Trojan connection whose TLS 1.3 layer has been offloaded to Linux kTLS
    /// (`SOL_TLS` TX+RX), forwarding TCP `CONNECT` payloads via zero-copy kernel `splice(2)`.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) async fn process_connection_ktls_with_shutdown(
        &self,
        tcp_stream: TcpStream,
        initial_plaintext: Vec<u8>,
        peer_closed: bool,
        context: Arc<RuntimeContext>,
        shutdown: CancellationToken,
        mut conn_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ) -> Result<()> {
        let mut prefixed = PrefixedStream::new(initial_plaintext, tcp_stream, peer_closed);
        let Some((trojan_request, mut initial_payload, _user_guard, is_admin)) = self
            .read_request_or_fallback(&mut prefixed, &context, &shutdown, &mut conn_permit)
            .await?
        else {
            return Ok(());
        };
        let _conn_permit = conn_permit;
        let user_stats = _user_guard.as_ref().map(|g| Arc::clone(g.stats()));
        let allow_local = is_admin;

        match trojan_request.command {
            CommandType::Connect => {
                let (remaining_prefix, mut client_tcp) = prefixed.into_parts();
                if !remaining_prefix.is_empty() {
                    initial_payload.extend_from_slice(&remaining_prefix);
                }
                let tx_global = Arc::clone(&self.app.metrics().trojan.bytes_tx);
                let rx_global = Arc::clone(&self.app.metrics().trojan.bytes_rx);
                let user_tx = user_stats.clone();
                let user_rx = user_stats.clone();
                let user_init = user_stats.clone();
                self.run_connect_relay(
                    &trojan_request,
                    &initial_payload,
                    &context,
                    user_init.as_deref(),
                    allow_local,
                    &shutdown,
                    |mut server_stream, outgoing| async move {
                        crate::net::relay::relay_tcp_zero_copy_ktls(
                            &mut client_tcp,
                            &mut server_stream,
                            peer_closed,
                            user_stats.as_ref(),
                            |n| {
                                tx_global.add(n);
                                outgoing.add_tx(n);
                                if let Some(u) = &user_tx {
                                    u.add_tx(n);
                                }
                            },
                            |n| {
                                rx_global.add(n);
                                outgoing.add_rx(n);
                                if let Some(u) = &user_rx {
                                    u.add_rx(n);
                                }
                            },
                        )
                        .await
                        .map_err(anyhow::Error::from)
                    },
                )
                .await
            }
            CommandType::UdpAssociate => {
                self.handle_udp_associate(
                    prefixed,
                    initial_payload,
                    &context,
                    user_stats,
                    allow_local,
                    shutdown,
                )
                .await
            }
        }
    }

    /// Processes a Trojan connection backed by [`crate::net::fast_tls::FastTlsStream`],
    /// using the zero-copy-upload `relay_fast_tls` data plane for TCP `CONNECT` relays.
    pub(crate) async fn process_fast_tls_stream<S>(
        &self,
        mut stream: crate::net::fast_tls::FastTlsStream<S>,
        context: Arc<RuntimeContext>,
        shutdown: CancellationToken,
        mut conn_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let Some((trojan_request, initial_payload, _user_guard, is_admin)) = self
            .read_request_or_fallback(&mut stream, &context, &shutdown, &mut conn_permit)
            .await?
        else {
            return Ok(());
        };
        let _conn_permit = conn_permit;
        let user_stats = _user_guard.as_ref().map(|g| Arc::clone(g.stats()));
        let allow_local = is_admin;

        match trojan_request.command {
            CommandType::Connect => {
                let bytes_rx = Arc::clone(&self.app.metrics().trojan.bytes_rx);
                let bytes_tx = Arc::clone(&self.app.metrics().trojan.bytes_tx);
                let user_init = user_stats.clone();
                self.run_connect_relay(
                    &trojan_request,
                    &initial_payload,
                    &context,
                    user_init.as_deref(),
                    allow_local,
                    &shutdown,
                    |server_stream, outgoing| async move {
                        let counted_upstream =
                            CountingStream::with_sharded(server_stream, bytes_rx, bytes_tx)
                                .with_outgoing(&outgoing)
                                .with_user(user_stats);
                        crate::net::fast_tls::relay_fast_tls(stream, counted_upstream, 256 * 1024)
                            .await
                    },
                )
                .await
            }
            CommandType::UdpAssociate => {
                self.handle_udp_associate(
                    stream,
                    initial_payload,
                    &context,
                    user_stats,
                    allow_local,
                    shutdown,
                )
                .await
            }
        }
    }

    #[cfg(test)]
    pub async fn process_stream<S>(
        &self,
        mut stream: S,
        context: Arc<RuntimeContext>,
        shutdown: CancellationToken,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut no_permit = None;
        let Some((trojan_request, initial_payload, _user_guard, is_admin)) = self
            .read_request_or_fallback(&mut stream, &context, &shutdown, &mut no_permit)
            .await?
        else {
            return Ok(());
        };
        let user_stats = _user_guard.as_ref().map(|g| Arc::clone(g.stats()));
        let allow_local = is_admin;

        match trojan_request.command {
            CommandType::Connect => {
                let bytes_rx = Arc::clone(&self.app.metrics().trojan.bytes_rx);
                let bytes_tx = Arc::clone(&self.app.metrics().trojan.bytes_tx);
                let user_init = user_stats.clone();
                self.run_connect_relay(
                    &trojan_request,
                    &initial_payload,
                    &context,
                    user_init.as_deref(),
                    allow_local,
                    &shutdown,
                    |server_stream, outgoing| async move {
                        let counted_upstream =
                            CountingStream::with_sharded(server_stream, bytes_rx, bytes_tx)
                                .with_outgoing(&outgoing)
                                .with_user(user_stats);
                        relay_tcp(stream, counted_upstream, 512 * 1024).await
                    },
                )
                .await
            }
            CommandType::UdpAssociate => {
                self.handle_udp_associate(
                    stream,
                    initial_payload,
                    &context,
                    user_stats,
                    allow_local,
                    shutdown,
                )
                .await
            }
        }
    }

    async fn handle_udp_associate<S>(
        &self,
        stream: S,
        initial_payload: Vec<u8>,
        context: &RuntimeContext,
        user: Option<Arc<UserStats>>,
        allow_local: bool,
        shutdown: CancellationToken,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        udp::handle_udp_associate_stream(
            stream,
            initial_payload,
            udp::UdpAssociateConfig {
                dns_timeout: self.udp_socket_timeout,
                idle_timeout: self.udp_idle_timeout,
                shutdown,
                app: Arc::clone(&self.app),
                client_addr: context.client_addr,
                incoming: context.incoming.clone(),
                user,
                allow_local,
            },
        )
        .await
    }

    async fn read_request_or_fallback<S>(
        &self,
        stream: &mut S,
        context: &Arc<RuntimeContext>,
        shutdown: &CancellationToken,
        conn_permit: &mut Option<tokio::sync::OwnedSemaphorePermit>,
    ) -> Result<Option<(TrojanRequest, Vec<u8>, Option<UserConnGuard>, bool)>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut matched_user: Option<(Arc<str>, bool)> = None;
        let Some(read_result) = run_cancellable(
            Some(shutdown),
            tokio::time::timeout(
                self.request_timeout,
                TrojanRequest::read_from_with_verifier(&mut *stream, |hash| {
                    if let Some((uid, is_admin)) = self.auth.authenticate_hash_bytes(hash) {
                        matched_user = Some((uid, is_admin));
                        true
                    } else {
                        false
                    }
                }),
            ),
        )
        .await
        else {
            return Ok(None);
        };

        match read_result {
            Err(_) => {
                self.app.record_client_event(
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
                // Release the main proxy connection slot before switching to `fallback_slots`
                // so unauthenticated TLS probes cannot starve authenticated Trojan users.
                conn_permit.take();
                self.handle_tls_fallback(stream, &prefix, context, shutdown)
                    .await?;
                Ok(None)
            }
            Ok(Ok(ReadTrojanRequest::Request {
                request,
                initial_payload,
            })) => {
                let (user_guard, is_admin) = if let Some((uid, is_admin)) = matched_user.as_ref() {
                    let Some(guard) = self
                        .app
                        .metrics()
                        .try_acquire_user_connection(uid, "Trojan")
                    else {
                        self.app.record_client_event(
                            "Trojan",
                            ClientEventKind::ConnectionLimited,
                            context.client_addr,
                            format!("User {uid} reached max_connections limit"),
                        );
                        bail!("Trojan user {uid} reached max_connections limit");
                    };
                    (Some(guard), *is_admin)
                } else {
                    (None, false)
                };
                self.app
                    .metrics()
                    .trojan
                    .auth_successes
                    .fetch_add(1, Ordering::Relaxed);
                self.app
                    .record_auth_success(context.client_addr.ip(), "Trojan");
                if let Some(incoming) = &context.incoming {
                    incoming.set_state("Active");
                }
                Ok(Some((request, initial_payload, user_guard, is_admin)))
            }
            Ok(Err(error)) if is_peer_abort_error(&error) => {
                tracing::debug!(
                    "[Trojan] Client {} disconnected before completing request: {}",
                    context.client_addr,
                    error
                );
                Ok(None)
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
        self.app
            .metrics()
            .trojan
            .tls_fallbacks
            .fetch_add(1, Ordering::Relaxed);
        let is_hash_mismatch = prefix.len() >= 58
            && &prefix[56..58] == b"\r\n"
            && prefix[..56].iter().all(u8::is_ascii_hexdigit);
        if is_hash_mismatch {
            self.app.record_client_event(
                "Trojan",
                ClientEventKind::AuthFailed,
                context.client_addr,
                "Invalid Trojan password hash",
            );
        } else {
            self.app.record_client_event(
                "Trojan",
                ClientEventKind::TlsFallback,
                context.client_addr,
                summarize_probe_prefix(prefix),
            );
        }
        if let Some(incoming) = &context.incoming {
            incoming.set_state("Fallback (TLS)");
        }
        let _fallback_permit = if let Some(slots) = &self.fallback_slots {
            match Arc::clone(slots).try_acquire_owned() {
                Ok(permit) => Some(permit),
                Err(_) => {
                    tracing::debug!(
                        "[Trojan] Fallback concurrency limit reached; dropping probe from {}",
                        context.client_addr
                    );
                    return Ok(());
                }
            }
        } else {
            None
        };
        let Some(fallback_addr) = **self.fallback_addr.load() else {
            tracing::debug!(
                "[Trojan] Serving default fallback response to {} (no fallback_addr configured)",
                context.client_addr
            );
            return run_cancellable(Some(shutdown), fallback::handle_default_response(stream))
                .await
                .unwrap_or(Ok(()));
        };
        let client_addr = outgoing_client_addr(context.incoming.as_ref(), context.client_addr);
        let outgoing = self.app.metrics().track_outgoing(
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
        match run_cancellable(
            Some(shutdown),
            fallback::handle_fallback_tracked(
                stream,
                prefix,
                fallback_addr,
                self.connect_timeout,
                Some(&outgoing),
            ),
        )
        .await
        .unwrap_or(Ok(()))
        {
            Ok(()) => Ok(()),
            Err(error) if is_peer_abort_error(&error) => {
                tracing::debug!(
                    "[Trojan] Client {} aborted TLS fallback: {}",
                    context.client_addr,
                    error
                );
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    async fn prepare_connect_relay(
        &self,
        request: &TrojanRequest,
        initial_payload: &[u8],
        context: &RuntimeContext,
        user: Option<&crate::metrics::UserStats>,
        allow_local: bool,
        shutdown: &CancellationToken,
    ) -> Result<Option<(TcpStream, OutgoingConnGuard, ActiveGuard)>> {
        let outgoing =
            self.app
                .metrics()
                .track_outgoing_with("Trojan TCP", context.incoming.clone(), || {
                    let client_addr =
                        outgoing_client_addr(context.incoming.as_ref(), context.client_addr);
                    (client_addr, request.address.to_string(), "Connecting")
                });

        let dial_ctx = TcpDialContext {
            protocol_label: "Trojan",
            client_addr: context.client_addr,
            timeout: self.connect_timeout,
            app: &self.app,
            dial_failures: &self.app.metrics().trojan.tcp_dial_failures,
            outgoing: &outgoing,
            shutdown: Some(shutdown),
            allow_local,
        };
        let Some(mut server_stream) =
            dial_outbound_tcp(OutboundTarget::from_trojan(&request.address), &dial_ctx).await?
        else {
            return Ok(None);
        };

        let relay_guard = self.app.metrics().trojan.track_tcp_relay();
        if !initial_payload.is_empty() {
            let Some(write_res) = run_cancellable(
                Some(shutdown),
                tokio::time::timeout(
                    self.connect_timeout,
                    server_stream.write_all(initial_payload),
                ),
            )
            .await
            else {
                return Ok(None);
            };
            write_res.map_err(|_| {
                anyhow::anyhow!("Timed out writing initial Trojan payload to upstream")
            })??;
            let initial_len = initial_payload.len() as u64;
            self.app.metrics().trojan.bytes_tx.add(initial_len);
            outgoing.add_tx(initial_len);
            if let Some(u) = user {
                u.add_tx(initial_len);
                if u.has_rate_limit()
                    && run_cancellable(Some(shutdown), u.pace(initial_len))
                        .await
                        .is_none()
                {
                    return Ok(None);
                }
            }
        }
        Ok(Some((server_stream, outgoing, relay_guard)))
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_connect_relay<F, Fut>(
        &self,
        request: &TrojanRequest,
        initial_payload: &[u8],
        context: &RuntimeContext,
        user: Option<&crate::metrics::UserStats>,
        allow_local: bool,
        shutdown: &CancellationToken,
        relay: F,
    ) -> Result<()>
    where
        F: FnOnce(TcpStream, Arc<OutgoingConnGuard>) -> Fut,
        Fut: std::future::Future<Output = Result<()>>,
    {
        let Some((server_stream, outgoing, _relay_guard)) = self
            .prepare_connect_relay(
                request,
                initial_payload,
                context,
                user,
                allow_local,
                shutdown,
            )
            .await?
        else {
            return Ok(());
        };
        let outgoing = Arc::new(outgoing);
        let res = run_cancellable(Some(shutdown), relay(server_stream, Arc::clone(&outgoing)))
            .await
            .unwrap_or(Ok(()));
        match res {
            Ok(()) => Ok(()),
            Err(err) if is_peer_abort_error(&err) => {
                tracing::debug!(
                    "[Trojan] Client {} aborted TCP relay to {}: {}",
                    context.client_addr,
                    request.address,
                    err
                );
                Ok(())
            }
            Err(err) => {
                outgoing.mark_failed(err.to_string());
                Err(err)
            }
        }
    }
}

#[cfg(any(target_os = "linux", test))]
struct PrefixedStream {
    prefix: Vec<u8>,
    pos: usize,
    peer_closed: bool,
    #[cfg(target_os = "linux")]
    ktls: bool,
    #[cfg(target_os = "linux")]
    close_notify_sent: bool,
    #[cfg(target_os = "linux")]
    consecutive_non_data: u8,
    inner: TcpStream,
}

#[cfg(any(target_os = "linux", test))]
impl PrefixedStream {
    fn new(prefix: Vec<u8>, inner: TcpStream, peer_closed: bool) -> Self {
        #[cfg(target_os = "linux")]
        let ktls = {
            use std::os::fd::AsRawFd;
            crate::net::ktls::is_ktls_socket(inner.as_raw_fd())
        };
        Self {
            prefix,
            pos: 0,
            peer_closed,
            #[cfg(target_os = "linux")]
            ktls,
            #[cfg(target_os = "linux")]
            close_notify_sent: false,
            #[cfg(target_os = "linux")]
            consecutive_non_data: 0,
            inner,
        }
    }

    fn into_parts(self) -> (Vec<u8>, TcpStream) {
        let remaining = if self.pos < self.prefix.len() {
            self.prefix[self.pos..].to_vec()
        } else {
            Vec::new()
        };
        (remaining, self.inner)
    }
}

#[cfg(any(target_os = "linux", test))]
impl AsyncRead for PrefixedStream {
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
        if self.peer_closed {
            return std::task::Poll::Ready(Ok(()));
        }
        #[cfg(target_os = "linux")]
        if self.ktls {
            use crate::net::relay::splice::{KtlsReadOutcome, recv_ktls_or_plain};
            use std::os::fd::AsRawFd;
            use std::task::Poll;
            use tokio::io::Interest;

            const MAX_CONSECUTIVE_NON_DATA: u8 = 64;

            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            loop {
                match self.inner.poll_read_ready(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Ready(Ok(())) => {}
                }
                let fd = self.inner.as_raw_fd();
                // SAFETY: `recv_ktls_or_plain` only writes initialized bytes into the returned
                // `n`-byte prefix, and we call `assume_init(n)` + `advance(n)` below.
                let res = self.inner.try_io(Interest::READABLE, || {
                    let spare = unsafe { buf.unfilled_mut() };
                    recv_ktls_or_plain(fd, spare)
                });
                match res {
                    Ok(KtlsReadOutcome::Eof) => {
                        self.peer_closed = true;
                        return Poll::Ready(Ok(()));
                    }
                    Ok(KtlsReadOutcome::Data(0)) => {
                        self.consecutive_non_data = self.consecutive_non_data.saturating_add(1);
                        if self.consecutive_non_data > MAX_CONSECUTIVE_NON_DATA {
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "too many consecutive kTLS non-data records",
                            )));
                        }
                        continue;
                    }
                    Ok(KtlsReadOutcome::Data(n) | KtlsReadOutcome::NonKtls(n)) => {
                        self.consecutive_non_data = 0;
                        // SAFETY: `recv_ktls_or_plain` initialized the first `n` bytes.
                        unsafe {
                            buf.assume_init(n);
                        }
                        buf.advance(n);
                        return Poll::Ready(Ok(()));
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(err) => return Poll::Ready(Err(err)),
                }
            }
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

#[cfg(any(target_os = "linux", test))]
impl AsyncWrite for PrefixedStream {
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
        #[cfg(target_os = "linux")]
        if self.ktls && !self.close_notify_sent {
            use std::task::Poll;
            loop {
                match self.inner.poll_write_ready(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(_)) => {
                        self.close_notify_sent = true;
                        break;
                    }
                    Poll::Ready(Ok(())) => {}
                }
                match crate::net::ktls::try_send_close_notify(&self.inner) {
                    Ok(()) => {
                        self.close_notify_sent = true;
                        break;
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(_) => {
                        self.close_notify_sent = true;
                        break;
                    }
                }
            }
        }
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

        let auth = Arc::new(TrojanAuthenticationManager::from_user_secrets(vec![(
            "ktls-admin".to_string(),
            zeroize::Zeroizing::new("ktls-secret".to_string()),
            true,
        )]));
        let app = Arc::new(AppContext::new());
        let metrics = Arc::clone(app.metrics());
        let processor = TrojanConnectionProcessor::new(auth, app);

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
                false,
                ctx,
                CancellationToken::new(),
                None,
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

    #[tokio::test]
    async fn client_abrupt_disconnect_closes_upstream_without_marking_failed() {
        use sha2::{Digest, Sha224};
        use std::io;
        use std::pin::Pin;
        use std::task::{Context, Poll};

        /// Simulates a TLS client stream that delivers a valid Trojan CONNECT request and then
        /// returns `UnexpectedEof` (e.g. client closed TCP without sending TLS `close_notify`).
        struct AbortingClientStream {
            wire: Vec<u8>,
            pos: usize,
            abort_rx: tokio::sync::oneshot::Receiver<()>,
        }

        impl AsyncRead for AbortingClientStream {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if self.pos < self.wire.len() {
                    let avail = &self.wire[self.pos..];
                    let n = avail.len().min(buf.remaining());
                    buf.put_slice(&avail[..n]);
                    self.pos += n;
                    return Poll::Ready(Ok(()));
                }
                match Pin::new(&mut self.abort_rx).poll(cx) {
                    Poll::Ready(_) => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "peer closed connection without sending TLS close_notify",
                    ))),
                    Poll::Pending => Poll::Pending,
                }
            }
        }

        impl AsyncWrite for AbortingClientStream {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream_listener.accept().await.unwrap();
            let _ = accepted_tx.send(());
            let mut buf = [0u8; 16];
            let _ = sock.read(&mut buf).await;
        });

        let auth = Arc::new(TrojanAuthenticationManager::from_user_secrets(vec![(
            "abort-admin".to_string(),
            zeroize::Zeroizing::new("abort-secret".to_string()),
            true,
        )]));
        let app = Arc::new(AppContext::new());
        let metrics = Arc::clone(app.metrics());
        let processor = TrojanConnectionProcessor::new(auth, app);

        let mut hasher = Sha224::new();
        hasher.update(b"abort-secret");
        let hash = hex::encode(hasher.finalize());
        let mut wire = Vec::new();
        wire.extend_from_slice(hash.as_bytes());
        wire.extend_from_slice(b"\r\n");
        wire.push(0x01); // CONNECT
        wire.push(0x01); // IPv4
        match upstream_addr.ip() {
            std::net::IpAddr::V4(v4) => wire.extend_from_slice(&v4.octets()),
            _ => unreachable!(),
        }
        wire.extend_from_slice(&upstream_addr.port().to_be_bytes());
        wire.extend_from_slice(b"\r\n");

        let (abort_tx, abort_rx) = tokio::sync::oneshot::channel();
        let client_stream = AbortingClientStream {
            wire,
            pos: 0,
            abort_rx,
        };
        let ctx = Arc::new(RuntimeContext::new("127.0.0.1:51111".parse().unwrap()));
        let task = tokio::spawn(async move {
            processor
                .process_stream(client_stream, ctx, CancellationToken::new())
                .await
        });

        tokio::time::timeout(Duration::from_secs(2), accepted_rx)
            .await
            .unwrap()
            .unwrap();

        // Trigger abrupt client disconnect without TLS close_notify.
        let _ = abort_tx.send(());

        tokio::time::timeout(Duration::from_millis(500), task)
            .await
            .expect("Trojan relay must tear down promptly on client abort")
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_millis(500), upstream_task)
            .await
            .expect("upstream socket must close promptly on client abort")
            .unwrap();

        let snap = metrics.snapshot();
        assert_eq!(snap.recent_closed.len(), 1);
        assert_eq!(
            snap.recent_closed[0].outcome, "Closed",
            "abrupt client disconnect must not be recorded as a server failure"
        );
    }
}
