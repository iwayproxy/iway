use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use crate::authenticate::tuic::{SecretBytes, TuicAuthenticationManager};
use crate::metrics::{ClientEventKind, ServerMetrics};
use crate::net::util::bind_tuned_udp_socket_with_reuse_port;
use crate::processor::tuic::TuicConnectionProcessor;
use crate::processor::tuic::context::RuntimeContext;
use crate::processor::tuic::notifier::OneShotNotifier;
use crate::server::tls::{TlsCertManager, build_quic_tls_server_config};

use super::{Server, ServerStatus, wait_for_shutdown};

use anyhow::{Context, Error, Result, bail};
use async_trait::async_trait;
use quinn::congestion::CubicConfig;
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{
    AckFrequencyConfig, AsyncUdpSocket, Endpoint, EndpointConfig, ServerConfig, TokioRuntime,
    TransportConfig, UdpPoller, VarInt,
};
use tokio::sync::watch::Receiver;
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info};

pub struct TuicServer {
    name: &'static str,
    socket: SocketAddr,
    udp_endpoints: usize,
    eps: Vec<Endpoint>,
    certs: TlsCertManager,
    auth: Arc<TuicAuthenticationManager>,
    status: ServerStatus,
    processor: Arc<TuicConnectionProcessor>,
    max_reassembly_bytes_per_session: usize,
    max_udp_sessions: usize,
    session_timeout: Duration,
    socket_timeout: Duration,
    max_connections: usize,
    max_tasks_per_connection: usize,
    connection_handshake_timeout: Duration,
    auth_timeout: Duration,
    shutdown_grace_period: Duration,
    shutdown: CancellationToken,
    shutdown_rx: Option<Receiver<()>>,
    metrics: Arc<ServerMetrics>,
    accept_tasks: Vec<JoinHandle<()>>,
}

impl TuicServer {
    pub fn new_with_config(
        config: Arc<crate::config::Config>,
        shutdown_rx: Option<Receiver<()>>,
        metrics: Arc<ServerMetrics>,
    ) -> Result<Self, Error> {
        let socket: SocketAddr = config
            .tuic()
            .server_addr()
            .parse()
            .with_context(|| "Failed to parse TUIC server address")?;

        let user_entries = parse_tuic_users(&config)?;

        let max_connections = config.runtime().max_tuic_connections();
        metrics
            .tuic
            .max_connections
            .store(max_connections, Ordering::Relaxed);
        metrics.register_server("TUIC v5", &socket.to_string(), "Initializing");

        let auth = Arc::new(TuicAuthenticationManager::new(user_entries));
        let processor = Arc::new(TuicConnectionProcessor::with_auth(
            Arc::clone(&auth),
            config.runtime().max_connection_tasks(),
            config.runtime().max_datagrams_per_connection(),
            config.runtime().tcp_connect_timeout(),
            config.runtime().auth_timeout(),
            Arc::clone(&metrics),
        ));

        Ok(Self {
            name: "TUIC v5",
            socket,
            udp_endpoints: config.tuic().udp_endpoints().max(1),
            eps: Vec::new(),
            certs: TlsCertManager::new(
                "TUIC v5",
                PathBuf::from(config.tuic().cert_path()),
                PathBuf::from(config.tuic().key_path()),
            ),
            auth,
            status: ServerStatus::Initializing(Instant::now()),
            processor,
            max_reassembly_bytes_per_session: config
                .udp_session()
                .max_reassembly_bytes_per_session(),
            max_udp_sessions: config.udp_session().max_sessions(),
            session_timeout: config.udp_session().session_timeout(),
            socket_timeout: config.udp_session().socket_timeout(),
            max_connections,
            max_tasks_per_connection: config.runtime().max_tasks_per_connection(),
            connection_handshake_timeout: config.runtime().tls_handshake_timeout(),
            auth_timeout: config.runtime().auth_timeout(),
            shutdown_grace_period: config.runtime().shutdown_grace_period(),
            shutdown: CancellationToken::new(),
            shutdown_rx,
            metrics,
            accept_tasks: Vec::new(),
        })
    }
}

fn record_handshake_failure(
    metrics: &ServerMetrics,
    peer_addr: SocketAddr,
    hs_meta: Option<&str>,
    reason: &str,
) {
    metrics
        .tuic
        .handshake_failures
        .fetch_add(1, Ordering::Relaxed);
    let detail = match hs_meta {
        Some(meta) => format!("QUIC handshake {reason} [{meta}]"),
        None => format!("QUIC handshake {reason}"),
    };
    metrics.record_client_event(
        "TUIC v5",
        ClientEventKind::HandshakeFailed,
        peer_addr,
        detail.clone(),
    );
    debug!("TUIC connection {detail}");
}

struct TuicAcceptSettings {
    max_reassembly_bytes_per_session: usize,
    max_udp_sessions: usize,
    session_timeout: Duration,
    socket_timeout: Duration,
    connection_slots: Arc<tokio::sync::Semaphore>,
    max_tasks_per_connection: usize,
    connection_handshake_timeout: Duration,
    auth_timeout: Duration,
    shutdown_grace_period: Duration,
    shutdown: CancellationToken,
    metrics: Arc<ServerMetrics>,
}

async fn run_accept_loop(
    endpoint: Endpoint,
    processor: Arc<TuicConnectionProcessor>,
    settings: TuicAcceptSettings,
    mut shutdown_rx: Option<Receiver<()>>,
) {
    let connection_slots = settings.connection_slots;
    let mut connections = JoinSet::new();

    loop {
        // When saturated, pause accepting without hoarding permits across idle `accept()`
        // calls so multi-endpoint SO_REUSEPORT shards never starve or black-hole each other.
        if connection_slots.available_permits() == 0 {
            let slot_ready = tokio::select! {
                biased;
                _ = settings.shutdown.cancelled() => false,
                _ = wait_for_shutdown(&mut shutdown_rx) => {
                    info!("TUIC server received shutdown signal");
                    settings.shutdown.cancel();
                    false
                }
                Some(result) = connections.join_next(), if !connections.is_empty() => {
                    if let Err(error) = result {
                        debug!("TUIC connection task failed: {}", error);
                    }
                    continue;
                }
                permit = connection_slots.acquire() => permit.is_ok(),
            };
            if !slot_ready {
                break;
            }
        }

        let incoming = tokio::select! {
            biased;
            _ = settings.shutdown.cancelled() => break,
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                info!("TUIC server received shutdown signal");
                settings.shutdown.cancel();
                break;
            }
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                if let Err(error) = result {
                    debug!("TUIC connection task failed: {}", error);
                }
                continue;
            }
            incoming = endpoint.accept() => match incoming {
                Some(incoming) => incoming,
                None => break,
            },
        };

        if settings
            .metrics
            .check_and_count_banned(incoming.remote_address().ip())
        {
            debug!(
                "Rejected TUIC connection from banned IP {}",
                incoming.remote_address()
            );
            incoming.ignore();
            continue;
        }
        let Ok(permit) = Arc::clone(&connection_slots).try_acquire_owned() else {
            debug!(
                "TUIC connection limit reached; refusing connection from {}",
                incoming.remote_address()
            );
            incoming.refuse();
            continue;
        };

        let processor = Arc::clone(&processor);
        let metrics = Arc::clone(&settings.metrics);
        connections.spawn(async move {
            let _permit = permit;
            let peer_addr = incoming.remote_address();
            metrics.record_client_connection(peer_addr.ip(), "TUIC v5");
            let mut connecting = match incoming.accept() {
                Ok(connecting) => connecting,
                Err(error) => {
                    record_handshake_failure(
                        &metrics,
                        peer_addr,
                        None,
                        &format!("accept failed: {error}"),
                    );
                    return;
                }
            };
            let handshake_deadline =
                tokio::time::Instant::now() + settings.connection_handshake_timeout;
            let hs_meta = match tokio::time::timeout_at(
                handshake_deadline,
                connecting.handshake_data(),
            )
            .await
            {
                Ok(Ok(data)) => data
                    .downcast_ref::<quinn::crypto::rustls::HandshakeData>()
                    .map(|hs| {
                        let sni = hs.server_name.as_deref().unwrap_or("-");
                        let alpn = hs
                            .protocol
                            .as_deref()
                            .map(|p| String::from_utf8_lossy(p).into_owned())
                            .unwrap_or_else(|| "-".to_string());
                        format!("sni={sni}, alpn={alpn}")
                    }),
                Ok(Err(error)) => {
                    record_handshake_failure(
                        &metrics,
                        peer_addr,
                        None,
                        &format!("failed: {error}"),
                    );
                    return;
                }
                Err(_) => {
                    record_handshake_failure(
                        &metrics,
                        peer_addr,
                        None,
                        &format!("timed out ({:?})", settings.connection_handshake_timeout),
                    );
                    return;
                }
            };
            let (connection, zero_rtt_accepted) = match connecting.into_0rtt() {
                Ok((connection, zero_rtt_accepted)) => (connection, Some(zero_rtt_accepted)),
                Err(connecting) => {
                    match tokio::time::timeout_at(handshake_deadline, connecting).await {
                        Ok(Ok(connection)) => (connection, None),
                        Ok(Err(error)) => {
                            record_handshake_failure(
                                &metrics,
                                peer_addr,
                                hs_meta.as_deref(),
                                &format!("failed: {error}"),
                            );
                            return;
                        }
                        Err(_) => {
                            record_handshake_failure(
                                &metrics,
                                peer_addr,
                                hs_meta.as_deref(),
                                &format!("timed out ({:?})", settings.connection_handshake_timeout),
                            );
                            return;
                        }
                    }
                }
            };

            let _conn_guard = metrics.tuic.track_connection();
            let incoming_guard =
                metrics.track_incoming("TUIC v5", connection.remote_address(), "Authenticating");
            let (hs_tx, hs_rx) =
                tokio::sync::watch::channel::<Option<bool>>(if zero_rtt_accepted.is_some() {
                    None
                } else {
                    Some(true)
                });
            let context = Arc::new(
                RuntimeContext::with_task_limit(
                    OneShotNotifier::with_timeout(settings.auth_timeout),
                    settings.max_reassembly_bytes_per_session,
                    settings.session_timeout,
                    settings.socket_timeout,
                    settings.max_udp_sessions,
                    settings.max_tasks_per_connection,
                    Some(Arc::clone(&metrics)),
                    Some(incoming_guard.entry()),
                )
                .with_handshake_done(hs_rx)
                .with_handshake_meta(hs_meta.clone()),
            );
            let connection = Arc::new(connection);
            debug!("New TUIC connection (ID: {})", connection.stable_id());

            let hs_conn = Arc::clone(&connection);
            let hs_metrics = Arc::clone(&metrics);
            let hs_context = Arc::clone(&context);
            let hs_timeout = settings.connection_handshake_timeout;
            let handshake_monitor = async move {
                let Some(zero_rtt_accepted) = zero_rtt_accepted else {
                    return;
                };
                tokio::select! {
                    biased;
                    _accepted_0rtt = zero_rtt_accepted => {
                        if let Some(error) = hs_conn.close_reason()
                            && !hs_context.is_authenticated()
                        {
                            if !matches!(
                                error,
                                quinn::ConnectionError::LocallyClosed
                                    | quinn::ConnectionError::ApplicationClosed(_)
                            ) {
                                record_handshake_failure(
                                    &hs_metrics,
                                    peer_addr,
                                    hs_meta.as_deref(),
                                    &format!("failed: {error}"),
                                );
                            }
                            hs_context.mark_auth_recorded();
                            let _ = hs_tx.send(Some(false));
                            hs_context.auth_done(false).await;
                            return;
                        }
                        let _ = hs_tx.send(Some(true));
                    }
                    _ = tokio::time::sleep_until(handshake_deadline) => {
                        hs_context.mark_auth_recorded();
                        let _ = hs_tx.send(Some(false));
                        hs_context.auth_done(false).await;
                        record_handshake_failure(
                            &hs_metrics,
                            peer_addr,
                            hs_meta.as_deref(),
                            &format!("timed out ({hs_timeout:?})"),
                        );
                        hs_conn.close(0u32.into(), b"handshake timeout");
                    }
                }
            };

            let ((), uni_result, bidi_result, datagram_result) = tokio::join!(
                handshake_monitor,
                processor.process_uni(Arc::clone(&context), Arc::clone(&connection)),
                processor.process_bidirectional(Arc::clone(&context), Arc::clone(&connection)),
                processor.process_datagram(Arc::clone(&context), Arc::clone(&connection)),
            );
            context.close_all_sessions();
            for result in [uni_result, bidi_result, datagram_result] {
                if let Err(error) = result {
                    debug!(
                        "TUIC connection {} processing failed: {}",
                        connection.stable_id(),
                        error
                    );
                }
            }
            debug!("TUIC connection {} closed", connection.stable_id());
        });
    }

    let drain_connections = async {
        while let Some(result) = connections.join_next().await {
            if let Err(error) = result {
                debug!("TUIC connection task failed during shutdown: {}", error);
            }
        }
    };
    if tokio::time::timeout(settings.shutdown_grace_period, drain_connections)
        .await
        .is_err()
    {
        connections.abort_all();
        while connections.join_next().await.is_some() {}
        info!("Aborted TUIC connections after shutdown grace period");
    }
}

/// High-throughput `quinn::AsyncUdpSocket` wrapper around `quinn_udp::UdpSocketState` that
/// skips per-transmit `Arc` clones, `writable()` future allocations, and Tokio reactor readiness
/// checks on the 99.99% non-blocking UDP send fast path, falling back to Tokio's multi-waiter
/// `writable()` notification only when the OS actually returns `WouldBlock`.
#[derive(Debug)]
struct FastQuicUdpSocket {
    io: tokio::net::UdpSocket,
    inner: quinn_udp::UdpSocketState,
    send_blocked: AtomicBool,
}

type WritableFuture = Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync + 'static>>;

struct FastUdpPoller {
    socket: Arc<FastQuicUdpSocket>,
    waiter: Option<WritableFuture>,
}

impl fmt::Debug for FastUdpPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FastUdpPoller")
            .field("waiting", &self.waiter.is_some())
            .finish()
    }
}

impl UdpPoller for FastUdpPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.waiter.is_none() && !this.socket.send_blocked.load(Ordering::Acquire) {
            return Poll::Ready(Ok(()));
        }
        let socket = &this.socket;
        let fut = this.waiter.get_or_insert_with(|| {
            let sock = Arc::clone(socket);
            Box::pin(async move { sock.io.writable().await })
        });
        match fut.as_mut().poll(cx) {
            Poll::Ready(res) => {
                this.waiter = None;
                this.socket.send_blocked.store(false, Ordering::Release);
                Poll::Ready(res)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncUdpSocket for FastQuicUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(FastUdpPoller {
            socket: self,
            waiter: None,
        })
    }

    fn try_send(&self, transmit: &quinn_udp::Transmit) -> io::Result<()> {
        match self.inner.send((&self.io).into(), transmit) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                // Clear Tokio's cached write readiness so `writable().await` waits for the next
                // OS readiness edge instead of busy-spinning.
                let _ = self.io.try_io(tokio::io::Interest::WRITABLE, || {
                    Err::<(), _>(io::Error::from(io::ErrorKind::WouldBlock))
                });
                self.send_blocked.store(true, Ordering::Release);
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    fn poll_recv(
        &self,
        cx: &mut TaskContext<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [quinn_udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            match self.io.try_io(tokio::io::Interest::READABLE, || {
                self.inner.recv((&self.io).into(), bufs, meta)
            }) {
                Ok(n) => return Poll::Ready(Ok(n)),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    std::task::ready!(self.io.poll_recv_ready(cx))?;
                }
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_gso_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.gro_segments()
    }
}

/// Wraps a non-blocking `std::net::UdpSocket` into a zero-overhead `quinn::AsyncUdpSocket`
/// backed by `quinn-udp` (`sendmsg_x`/`recvmsg_x` on Apple, `UDP_SEGMENT` GSO + `UDP_GRO` +
/// `recvmmsg` on Linux).
pub fn wrap_fast_quic_udp_socket(sock: std::net::UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
    let inner = quinn_udp::UdpSocketState::new((&sock).into())?;
    let io = tokio::net::UdpSocket::from_std(sock)?;
    Ok(Arc::new(FastQuicUdpSocket {
        io,
        inner,
        send_blocked: AtomicBool::new(false),
    }))
}

/// Maximum UDP payload size advertised in QUIC `max_udp_payload_size` transport parameter
/// and used as the PLPMTUD upper bound (9000 B jumbo Ethernet minus IPv6+UDP headers).
pub const TUIC_MAX_UDP_PAYLOAD_SIZE: u16 = 8952;

pub fn build_tuic_endpoint_config() -> Result<EndpointConfig, Error> {
    let mut ec = EndpointConfig::default();
    ec.max_udp_payload_size(TUIC_MAX_UDP_PAYLOAD_SIZE)
        .map_err(|err| anyhow::anyhow!("Invalid TUIC max_udp_payload_size: {err}"))?;
    Ok(ec)
}

pub fn build_tuic_transport_config() -> Result<TransportConfig, Error> {
    let mut tc = TransportConfig::default();

    let mut mtu_discovery = quinn::MtuDiscoveryConfig::default();
    // Safe on all paths: RFC 8899 PLPMTUD probes upward with isolated PING packets from the
    // 1200 B initial floor, converging to ~1452 B on standard Internet paths while unlocking
    // up to ~8952 B jumbo frames on cloud VPCs (AWS/GCP/Azure), LANs, and loopback (~6x fewer
    // QUIC packets, AEAD tags, and UDP syscalls per megabyte).
    mtu_discovery
        .upper_bound(TUIC_MAX_UDP_PAYLOAD_SIZE)
        .minimum_change(64)
        .interval(Duration::from_secs(60))
        .black_hole_cooldown(Duration::from_secs(30));

    let mut ack_freq = AckFrequencyConfig::default();
    // Cut bulk-transfer ACK packet rate by ~5.5x (1 ACK per 11 packets instead of 1 per 2) while
    // keeping `max_ack_delay = 1 ms` so stream tails, startup, and interactive traffic never wait.
    // Peers without the QUIC ACK frequency extension cleanly ignore these frames.
    ack_freq
        .ack_eliciting_threshold(VarInt::from_u32(10))
        .max_ack_delay(Some(Duration::from_millis(1)))
        .reordering_threshold(VarInt::from_u32(4));

    let mut cubic = CubicConfig::default();
    // RFC 8312 CUBIC with a 512 KiB initial congestion window avoids Quinn's experimental BBR
    // startup `ProbeRtt` stall (200 ms window collapse on the first ACK) and unwired BBR pacing
    // rate, reaching high-BDP line speed within ~1–2 RTTs.
    cubic.initial_window(512 * 1024);

    // Keep `initial_mtu` at the RFC 9000 §14.1 safe floor (1200 B UDP payload) so large
    // post-quantum TLS 1.3 handshake flights never black-hole on constrained-MTU paths
    // (IPv6 1280, VPN/WireGuard, PPPoE, cellular) before PLPMTUD probes upward.
    tc.max_concurrent_bidi_streams(1024u32.into())
        .max_concurrent_uni_streams(1024u32.into())
        .stream_receive_window(VarInt::from_u32(32 * 1024 * 1024))
        .receive_window(VarInt::from_u32(64 * 1024 * 1024))
        .send_window(64 * 1024 * 1024)
        .send_fairness(false)
        .packet_threshold(5)
        .ack_frequency_config(Some(ack_freq))
        .datagram_receive_buffer_size(Some(4 * 1024 * 1024))
        .datagram_send_buffer_size(4 * 1024 * 1024)
        .initial_rtt(Duration::from_millis(100))
        .initial_mtu(1200)
        .min_mtu(1200)
        .mtu_discovery_config(Some(mtu_discovery))
        .keep_alive_interval(Some(Duration::from_secs(15)))
        .congestion_controller_factory(Arc::new(cubic))
        .max_idle_timeout(Some(
            Duration::from_secs(60)
                .try_into()
                .with_context(|| "Invalid idle timeout")?,
        ));
    Ok(tc)
}

#[async_trait]
impl Server for TuicServer {
    fn name(&self) -> &'static str {
        self.name
    }

    async fn init(&mut self) -> Result<Instant, Error> {
        let cert_resolver = self.certs.init(&self.metrics)?;

        let mut rustls_config = build_quic_tls_server_config(cert_resolver)?;

        rustls_config.alpn_protocols = vec![b"h3".to_vec(), b"h3-29".to_vec(), b"tuic".to_vec()];

        let quic_server_config = QuicServerConfig::try_from(rustls_config)
            .with_context(|| "Failed to create QUIC server config")?;

        let mut config = ServerConfig::with_crypto(Arc::new(quic_server_config));

        let transport_config = build_tuic_transport_config()?;

        config.transport_config(Arc::new(transport_config));

        const QUIC_UDP_SOCKET_BUF_BYTES: usize = 16 * 1024 * 1024;
        let requested_endpoints = self.udp_endpoints.max(1);
        // Only Linux provides kernel 4-tuple hash load-balancing across SO_REUSEPORT UDP sockets;
        // on macOS/BSD multiple UDP sockets on the same port can misroute QUIC handshakes.
        #[cfg(target_os = "linux")]
        let endpoint_count = requested_endpoints;
        #[cfg(not(target_os = "linux"))]
        let endpoint_count = {
            if requested_endpoints > 1 {
                tracing::warn!(
                    "[TUIC v5] SO_REUSEPORT multi-endpoint UDP sharding requires Linux 4-tuple hashing; falling back to 1 endpoint"
                );
            }
            1
        };
        let reuse_port = endpoint_count > 1;

        let mut bind_addr = self.socket;
        let mut eps = Vec::with_capacity(endpoint_count);
        for idx in 0..endpoint_count {
            let std_socket = bind_tuned_udp_socket_with_reuse_port(
                bind_addr,
                QUIC_UDP_SOCKET_BUF_BYTES,
                reuse_port,
            )
            .with_context(|| format!("Failed to bind TUIC UDP socket #{idx} on {bind_addr}"))?;
            if idx == 0 {
                if bind_addr.port() == 0 {
                    bind_addr = std_socket.local_addr().unwrap_or(bind_addr);
                }
                let sock_ref = socket2::SockRef::from(&std_socket);
                if let (Ok(rcv), Ok(snd)) =
                    (sock_ref.recv_buffer_size(), sock_ref.send_buffer_size())
                {
                    info!(
                        "[TUIC v5] UDP socket buffers: rcvbuf={} KiB, sndbuf={} KiB (endpoints={})",
                        rcv / 1024,
                        snd / 1024,
                        endpoint_count
                    );
                }
            }
            let ep = Endpoint::new_with_abstract_socket(
                build_tuic_endpoint_config()?,
                Some(config.clone()),
                wrap_fast_quic_udp_socket(std_socket)?,
                Arc::new(TokioRuntime),
            )?;
            eps.push(ep);
        }

        let local_addr = eps[0].local_addr().unwrap_or(self.socket);
        self.eps = eps;
        self.status = ServerStatus::Initialized(Instant::now());
        self.metrics
            .register_server(self.name, &local_addr.to_string(), "Initialized");
        Ok(Instant::now())
    }

    async fn start(&mut self) -> Result<Instant, Error> {
        let status = self.status();

        match status {
            ServerStatus::Initializing(_) => {
                bail!("Server is still initializing");
            }
            ServerStatus::Initialized(_) => {
                // Spawn the accept loop(s) so start() returns promptly (consistent with Trojan)
                if self.eps.is_empty() {
                    bail!("Need to initialize EndPoint first, call init() method");
                }
                let addr = self.eps[0]
                    .local_addr()
                    .with_context(|| "Failed to get local address")?;
                info!(
                    "Starting TUIC server on {} ({} UDP endpoint(s))",
                    addr,
                    self.eps.len()
                );

                let connection_slots = Arc::new(tokio::sync::Semaphore::new(self.max_connections));
                self.accept_tasks.clear();
                for ep in &self.eps {
                    let tuic_processor = Arc::clone(&self.processor);
                    let shutdown_rx = self.shutdown_rx.as_mut().cloned();
                    let accept_settings = TuicAcceptSettings {
                        max_reassembly_bytes_per_session: self.max_reassembly_bytes_per_session,
                        max_udp_sessions: self.max_udp_sessions,
                        session_timeout: self.session_timeout,
                        socket_timeout: self.socket_timeout,
                        connection_slots: Arc::clone(&connection_slots),
                        max_tasks_per_connection: self.max_tasks_per_connection,
                        connection_handshake_timeout: self.connection_handshake_timeout,
                        auth_timeout: self.auth_timeout,
                        shutdown_grace_period: self.shutdown_grace_period,
                        shutdown: self.shutdown.clone(),
                        metrics: Arc::clone(&self.metrics),
                    };
                    self.accept_tasks.push(tokio::spawn(run_accept_loop(
                        ep.clone(),
                        tuic_processor,
                        accept_settings,
                        shutdown_rx,
                    )));
                }

                let instant = Instant::now();
                self.status = ServerStatus::Running(instant);
                self.metrics.set_server_status(self.name, "Running");
                Ok(instant)
            }
            ServerStatus::Running(_) => {
                bail!("Server is already running");
            }
            ServerStatus::Stopped(instant) => {
                bail!("Cannot start: server was stopped at {:?}", instant)
            }
        }
    }

    async fn stop(&mut self) -> Result<Instant, Error> {
        match self.status {
            ServerStatus::Running(_) | ServerStatus::Initialized(_) => {
                info!("Stopping TUIC server");
                self.status = ServerStatus::Stopped(Instant::now());
                self.metrics.set_server_status(self.name, "Stopped");
                self.shutdown.cancel();

                for ep in &self.eps {
                    ep.close(0u32.into(), b"Server shutdown");
                }
                if !self.eps.is_empty() {
                    info!("TUIC endpoint(s) closed");
                }
                self.eps.clear();
                for accept_task in self.accept_tasks.drain(..) {
                    accept_task.await.context("TUIC accept loop task failed")?;
                }
                Ok(Instant::now())
            }
            ServerStatus::Initializing(_) => bail!("Cannot stop: server is still initializing"),
            ServerStatus::Stopped(instant) => bail!("Server is already stopped at {:?}", instant),
        }
    }

    fn status(&self) -> &ServerStatus {
        &self.status
    }

    async fn validate_reload(&self, config: &crate::config::Config) -> Result<(), Error> {
        if !config.tuic().enabled() {
            bail!("Cannot disable running TUIC server via hot-reload; restart required");
        }
        let _ = parse_tuic_users(config)?;
        TlsCertManager::validate_pair(
            std::path::Path::new(config.tuic().cert_path()),
            std::path::Path::new(config.tuic().key_path()),
        )?;
        Ok(())
    }

    async fn reload_config(&mut self, config: &crate::config::Config) -> Result<(), Error> {
        if !config.tuic().enabled() {
            bail!("Cannot disable running TUIC server via hot-reload; restart required");
        }
        let user_entries = parse_tuic_users(config)?;
        let user_count = user_entries.len();
        let cert_path = PathBuf::from(config.tuic().cert_path());
        let key_path = PathBuf::from(config.tuic().key_path());

        // Load and validate the new TLS certificate before mutating auth or stored paths.
        self.certs.reload_from(cert_path, key_path, &self.metrics)?;
        self.auth.update_users(user_entries);
        info!(
            "[TUIC v5] Hot-reloaded TLS certificate and {} user(s)",
            user_count
        );
        Ok(())
    }

    async fn reload_cert_if_changed(&mut self) -> Result<bool, Error> {
        self.certs.reload_if_changed(&self.metrics)
    }
}

fn parse_tuic_users(
    config: &crate::config::Config,
) -> Result<Vec<(uuid::Uuid, Arc<SecretBytes>)>, Error> {
    let mut seen = std::collections::HashSet::with_capacity(config.tuic().users().len());
    config
        .tuic()
        .users()
        .iter()
        .map(|u| {
            let id = uuid::Uuid::parse_str(u.uuid())
                .with_context(|| format!("Invalid TUIC user UUID: {}", u.uuid()))?;
            if !seen.insert(id) {
                bail!("Duplicate TUIC user UUID: {id}");
            }
            if u.password().is_empty() {
                bail!("TUIC user passwords must not be empty");
            }
            Ok((
                id,
                Arc::new(SecretBytes::from_slice(u.password().as_bytes())),
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tuic_transport_config_uses_rfc_safe_initial_mtu_and_tuned_ack_frequency() {
        let tc = build_tuic_transport_config().unwrap();
        let debug_repr = format!("{tc:?}");
        assert!(
            debug_repr.contains("initial_mtu: 1200"),
            "initial_mtu must stay at 1200 to prevent QUIC handshake black-holing: {debug_repr}"
        );
        assert!(
            debug_repr.contains("min_mtu: 1200"),
            "min_mtu must stay at 1200: {debug_repr}"
        );
        assert!(
            debug_repr.contains("mtu_discovery_config: Some("),
            "PLPMTUD should remain enabled to probe upward after handshake: {debug_repr}"
        );
        assert!(
            debug_repr.contains("ack_frequency_config: Some("),
            "low-delay ACK decimation should be enabled for high-throughput QUIC: {debug_repr}"
        );
        assert!(
            debug_repr.contains("send_fairness: false"),
            "send_fairness should be disabled so multi-stream writes pack full GSO bursts: {debug_repr}"
        );
    }
}
