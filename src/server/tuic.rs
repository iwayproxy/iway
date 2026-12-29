use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::authenticate::tuic::TuicAuthenticationManager;
use crate::common::SecretBytes;
use crate::config::TuicCongestionControl;
use crate::metrics::ClientEventKind;
use crate::net::quic_bpf::TaggedCidGenerator;
use crate::net::quic_cc::TuicBbrConfig;
use crate::net::quic_udp::wrap_fast_quic_udp_socket_with_drop_signal;
use crate::net::util::bind_tuned_udp_socket_with_reuse_port;
use crate::processor::tuic::TuicConnectionProcessor;
use crate::processor::tuic::context::{RuntimeContext, UdpSessionSettings};
use crate::processor::tuic::notifier::OneShotNotifier;
use crate::runtime::AppContext;
use crate::server::tls::{StagedTlsReload, TlsCertManager, build_quic_tls_server_config};

use super::{
    ServerStatus, bind_reuse_port_shards, drain_connections, drain_connections_for_upgrade,
    join_all_first_error, wait_for_connection_slot,
};

use anyhow::{Context, Error, Result, bail};
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Endpoint, EndpointConfig, ServerConfig, TokioRuntime, TransportConfig, VarInt};
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

pub struct TuicServer {
    name: &'static str,
    socket: SocketAddr,
    udp_endpoints: usize,
    allow_reuse_port: bool,
    quic_generation: u8,
    quic_dual_gen_upgrade: bool,
    cbpf_active: bool,
    #[cfg(target_os = "linux")]
    cbpf_control_sock: Option<std::net::UdpSocket>,
    congestion_control: TuicCongestionControl,
    eps: Vec<Endpoint>,
    ep_drop_signals: Vec<Arc<tokio::sync::Notify>>,
    certs: TlsCertManager,
    auth: Arc<TuicAuthenticationManager>,
    status: ServerStatus,
    accept_ctx: Arc<TuicAcceptContext>,
    accept_tasks: Vec<JoinHandle<Result<(), Error>>>,
}

impl TuicServer {
    pub fn new_with_config(
        config: Arc<crate::config::Config>,
        shutdown: CancellationToken,
        app: Arc<AppContext>,
        allow_reuse_port: bool,
        quic_generation: u8,
        quic_dual_gen_upgrade: bool,
    ) -> Result<Self, Error> {
        let socket: SocketAddr = config
            .tuic()
            .server_addr()
            .parse()
            .with_context(|| "Failed to parse TUIC server address")?;

        let user_entries = config.tuic().parse_users()?;

        let max_connections = config.runtime().max_tuic_connections();
        app.metrics()
            .tuic
            .max_connections
            .store(max_connections, Ordering::Relaxed);
        app.metrics()
            .register_server("TUIC v5", &socket.to_string(), "Initializing");

        let auth = Arc::new(TuicAuthenticationManager::with_admin(user_entries));
        let processor = Arc::new(TuicConnectionProcessor::with_auth(
            Arc::clone(&auth),
            config.runtime().max_connection_tasks(),
            config.runtime().max_datagrams_per_connection(),
            config.runtime().tcp_connect_timeout(),
            config.runtime().auth_timeout(),
            Arc::clone(&app),
        ));

        let udp_settings = UdpSessionSettings::from_config(config.udp_session());
        let global_max_udp_sessions = udp_settings
            .max_sessions
            .saturating_mul(4)
            .clamp(1024, 16_384);
        let accept_stop = shutdown.child_token();
        let accept_ctx = Arc::new(TuicAcceptContext {
            processor,
            udp: udp_settings,
            connection_slots: Arc::new(tokio::sync::Semaphore::new(max_connections)),
            global_udp_sessions: Arc::new(tokio::sync::Semaphore::new(global_max_udp_sessions)),
            max_tasks_per_connection: config.runtime().max_tasks_per_connection(),
            connection_handshake_timeout: config.runtime().tls_handshake_timeout(),
            auth_timeout: config.runtime().auth_timeout(),
            shutdown_grace_period: config.runtime().shutdown_grace_period(),
            accept_stop,
            upgrade_drain_timeout_ms: AtomicU64::new(0),
            shutdown,
            app,
        });

        Ok(Self {
            name: "TUIC v5",
            socket,
            udp_endpoints: config.tuic().udp_endpoints().max(1),
            allow_reuse_port,
            quic_generation: quic_generation & 1,
            quic_dual_gen_upgrade,
            cbpf_active: false,
            #[cfg(target_os = "linux")]
            cbpf_control_sock: None,
            congestion_control: config.tuic().congestion_control(),
            eps: Vec::new(),
            ep_drop_signals: Vec::new(),
            certs: TlsCertManager::new(
                "TUIC v5",
                PathBuf::from(config.tuic().cert_path()),
                PathBuf::from(config.tuic().key_path()),
            ),
            auth,
            status: ServerStatus::Initializing(Instant::now()),
            accept_ctx,
            accept_tasks: Vec::new(),
        })
    }
}

fn record_handshake_failure(
    app: &AppContext,
    peer_addr: SocketAddr,
    hs_meta: Option<&str>,
    reason: &str,
) {
    app.metrics()
        .tuic
        .handshake_failures
        .fetch_add(1, Ordering::Relaxed);
    let detail = match hs_meta {
        Some(meta) => format!("QUIC handshake {reason} [{meta}]"),
        None => format!("QUIC handshake {reason}"),
    };
    app.record_client_event(
        "TUIC v5",
        ClientEventKind::HandshakeFailed,
        peer_addr,
        detail.clone(),
    );
    debug!("TUIC connection {detail}");
}

/// Maximum UDP payload bytes an unauthenticated TUIC connection may push into Quinn's
/// receive buffers before `Authenticate` succeeds. Prevents unauthenticated peers from
/// filling the 128 MiB BDP receive window + 8 MiB datagram buffer during `auth_timeout`.
const PRE_AUTH_MAX_RX_BYTES: u64 = 2 * 1024 * 1024;
const PRE_AUTH_RX_POLL_INTERVAL: Duration = Duration::from_millis(50);

struct TuicAcceptContext {
    processor: Arc<TuicConnectionProcessor>,
    udp: UdpSessionSettings,
    connection_slots: Arc<tokio::sync::Semaphore>,
    global_udp_sessions: Arc<tokio::sync::Semaphore>,
    max_tasks_per_connection: usize,
    connection_handshake_timeout: Duration,
    auth_timeout: Duration,
    shutdown_grace_period: Duration,
    accept_stop: CancellationToken,
    upgrade_drain_timeout_ms: AtomicU64,
    shutdown: CancellationToken,
    app: Arc<AppContext>,
}

async fn run_accept_loop(endpoint: Endpoint, ctx: Arc<TuicAcceptContext>) -> Result<(), Error> {
    let mut connections = JoinSet::new();

    loop {
        if !wait_for_connection_slot(
            &ctx.connection_slots,
            &mut connections,
            &ctx.accept_stop,
            "TUIC v5",
        )
        .await
        {
            break;
        }

        let incoming = tokio::select! {
            biased;
            _ = ctx.accept_stop.cancelled() => break,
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

        let Ok(permit) = Arc::clone(&ctx.connection_slots).try_acquire_owned() else {
            debug!(
                "TUIC connection limit reached; refusing connection from {}",
                incoming.remote_address()
            );
            incoming.refuse();
            continue;
        };

        let conn_ctx = Arc::clone(&ctx);
        connections.spawn(async move {
            let _permit = permit;
            handle_incoming_connection(incoming, conn_ctx).await;
        });
    }

    let upgrade_drain_ms = ctx.upgrade_drain_timeout_ms.load(Ordering::Acquire);
    if upgrade_drain_ms > 0 && !ctx.shutdown.is_cancelled() {
        drain_connections_for_upgrade(
            &mut connections,
            Duration::from_millis(upgrade_drain_ms),
            &ctx.shutdown,
            ctx.shutdown_grace_period,
            "TUIC v5",
        )
        .await;
    } else {
        ctx.shutdown.cancel();
        drain_connections(&mut connections, ctx.shutdown_grace_period, "TUIC v5").await;
    }
    Ok(())
}

async fn await_quic_handshake_step<T, Fut>(
    ctx: &TuicAcceptContext,
    peer_addr: SocketAddr,
    hs_meta: Option<&str>,
    deadline: tokio::time::Instant,
    fut: Fut,
) -> Option<T>
where
    Fut: std::future::Future<Output = std::result::Result<T, quinn::ConnectionError>>,
{
    let result = tokio::select! {
        biased;
        _ = ctx.shutdown.cancelled() => return None,
        res = tokio::time::timeout_at(deadline, fut) => res,
    };
    match result {
        Ok(Ok(val)) => Some(val),
        Ok(Err(
            ref error @ (quinn::ConnectionError::LocallyClosed
            | quinn::ConnectionError::ApplicationClosed(_)),
        )) => {
            debug!("TUIC client {peer_addr} closed QUIC handshake cleanly: {error}");
            None
        }
        Ok(Err(error)) => {
            record_handshake_failure(&ctx.app, peer_addr, hs_meta, &format!("failed: {error}"));
            None
        }
        Err(_) => {
            record_handshake_failure(
                &ctx.app,
                peer_addr,
                hs_meta,
                &format!("timed out ({:?})", ctx.connection_handshake_timeout),
            );
            None
        }
    }
}

async fn monitor_zero_rtt_handshake(
    zero_rtt_accepted: impl std::future::Future<Output = bool>,
    hs_tx: tokio::sync::watch::Sender<Option<bool>>,
    connection: &quinn::Connection,
    context: &RuntimeContext,
    ctx: &TuicAcceptContext,
    hs_meta: Option<&str>,
    deadline: tokio::time::Instant,
) {
    let peer_addr = connection.remote_address();
    tokio::select! {
        biased;
        _accepted_0rtt = zero_rtt_accepted => {
            if let Some(error) = connection.close_reason()
                && !context.is_authenticated()
            {
                if !matches!(
                    error,
                    quinn::ConnectionError::LocallyClosed
                        | quinn::ConnectionError::ApplicationClosed(_)
                ) {
                    record_handshake_failure(
                        &ctx.app,
                        peer_addr,
                        hs_meta,
                        &format!("failed: {error}"),
                    );
                }
                context.mark_auth_recorded();
                let _ = hs_tx.send(Some(false));
                context.auth_done(false).await;
                return;
            }
            let _ = hs_tx.send(Some(true));
        }
        _ = tokio::time::sleep_until(deadline) => {
            context.mark_auth_recorded();
            let _ = hs_tx.send(Some(false));
            context.auth_done(false).await;
            record_handshake_failure(
                &ctx.app,
                peer_addr,
                hs_meta,
                &format!("timed out ({:?})", ctx.connection_handshake_timeout),
            );
            connection.close(0u32.into(), b"handshake timeout");
        }
    }
}

async fn handle_incoming_connection(incoming: quinn::Incoming, ctx: Arc<TuicAcceptContext>) {
    let peer_addr = incoming.remote_address();
    let _conn_guard = ctx.app.metrics().tuic.track_connection();
    ctx.app
        .metrics()
        .record_client_connection(peer_addr.ip(), "TUIC v5");
    let incoming_guard = ctx
        .app
        .metrics()
        .track_incoming("TUIC v5", peer_addr, "Handshaking");
    let mut connecting = match incoming.accept() {
        Ok(connecting) => connecting,
        Err(error) => {
            record_handshake_failure(
                &ctx.app,
                peer_addr,
                None,
                &format!("accept failed: {error}"),
            );
            return;
        }
    };
    let handshake_deadline = tokio::time::Instant::now() + ctx.connection_handshake_timeout;
    let hs_meta = {
        let Some(hs_data) = await_quic_handshake_step(
            &ctx,
            peer_addr,
            None,
            handshake_deadline,
            connecting.handshake_data(),
        )
        .await
        else {
            return;
        };
        hs_data
            .downcast_ref::<quinn::crypto::rustls::HandshakeData>()
            .map(|hs| {
                let sni = hs.server_name.as_deref().unwrap_or("-");
                let alpn = hs
                    .protocol
                    .as_deref()
                    .map(|p| String::from_utf8_lossy(p).into_owned())
                    .unwrap_or_else(|| "-".to_string());
                format!("sni={sni}, alpn={alpn}")
            })
    };
    let (connection, zero_rtt_accepted) = match connecting.into_0rtt() {
        Ok((connection, zero_rtt_accepted)) => (connection, Some(zero_rtt_accepted)),
        Err(connecting) => {
            let Some(connection) = await_quic_handshake_step(
                &ctx,
                peer_addr,
                hs_meta.as_deref(),
                handshake_deadline,
                connecting,
            )
            .await
            else {
                return;
            };
            (connection, None)
        }
    };

    incoming_guard.set_state("Authenticating");
    let (hs_tx, hs_rx) =
        tokio::sync::watch::channel::<Option<bool>>(if zero_rtt_accepted.is_some() {
            None
        } else {
            Some(true)
        });
    let context = Arc::new(
        RuntimeContext::new(
            OneShotNotifier::with_timeout(ctx.auth_timeout),
            ctx.udp,
            ctx.max_tasks_per_connection,
            Some(Arc::clone(&ctx.app)),
            incoming_guard.entry_opt(),
        )
        .with_global_udp_sessions(Arc::clone(&ctx.global_udp_sessions))
        .with_handshake_done(hs_rx)
        .with_handshake_meta(hs_meta.clone()),
    );
    let connection = Arc::new(connection);
    debug!("New TUIC connection (ID: {})", connection.stable_id());

    let shutdown_watcher = async {
        tokio::select! {
            biased;
            _ = connection.closed() => {}
            _ = ctx.shutdown.cancelled() => {
                connection.close(0u32.into(), b"Server shutdown");
            }
        }
    };

    let pre_auth_rx_guard = async {
        let mut interval = tokio::time::interval(PRE_AUTH_RX_POLL_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let conn_closed = connection.closed();
        let wait_auth = context.wait_for_auth();
        tokio::pin!(conn_closed);
        tokio::pin!(wait_auth);
        loop {
            tokio::select! {
                biased;
                _ = &mut conn_closed => break,
                _ = &mut wait_auth => break,
                _ = interval.tick() => {
                    let rx_bytes = connection.stats().udp_rx.bytes;
                    if rx_bytes > PRE_AUTH_MAX_RX_BYTES {
                        context
                            .fail_auth_once(
                                &connection,
                                &ctx.app,
                                ClientEventKind::AuthFailed,
                                true,
                                format!(
                                    "Pre-authentication RX byte limit exceeded ({rx_bytes} > {PRE_AUTH_MAX_RX_BYTES} bytes)"
                                ),
                                b"pre-auth byte limit exceeded",
                            )
                            .await;
                        break;
                    }
                }
            }
        }
    };

    let handshake_monitor = async {
        if let Some(zero_rtt) = zero_rtt_accepted {
            monitor_zero_rtt_handshake(
                zero_rtt,
                hs_tx,
                &connection,
                &context,
                &ctx,
                hs_meta.as_deref(),
                handshake_deadline,
            )
            .await;
        }
    };

    // Run `process_bidirectional` and `process_datagram` on independent child tasks so high-PPS
    // UDP bursts never cross-poll `AcceptBi`/`AcceptUni` (`quinn::Connection::state.lock`) or
    // serialize against TCP stream accepts. Abort both automatically if the parent task cancels.
    struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);
    impl<T> Drop for AbortOnDrop<T> {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let mut bidi_task = AbortOnDrop(tokio::spawn({
        let processor = Arc::clone(&ctx.processor);
        let context = Arc::clone(&context);
        let connection = Arc::clone(&connection);
        async move { processor.process_bidirectional(context, connection).await }
    }));
    let mut datagram_task = AbortOnDrop(tokio::spawn({
        let processor = Arc::clone(&ctx.processor);
        let context = Arc::clone(&context);
        let connection = Arc::clone(&connection);
        async move { processor.process_datagram(context, connection).await }
    }));

    let udp_reap_loop = async {
        let mut ticker = crate::common::make_skip_interval(Duration::from_secs(15));
        let closed = connection.closed();
        tokio::pin!(closed);
        loop {
            tokio::select! {
                biased;
                _ = &mut closed => break,
                _ = ticker.tick() => {
                    context.reap_expired_sessions();
                }
            }
        }
    };

    let ((), (), (), (), uni_result, bidi_join, datagram_join) = tokio::join!(
        shutdown_watcher,
        pre_auth_rx_guard,
        handshake_monitor,
        udp_reap_loop,
        ctx.processor
            .process_uni(Arc::clone(&context), Arc::clone(&connection)),
        &mut bidi_task.0,
        &mut datagram_task.0,
    );
    let bidi_result = match bidi_join {
        Ok(res) => res,
        Err(err) => Err(anyhow::anyhow!("TUIC bidirectional task failed: {err}")),
    };
    let datagram_result = match datagram_join {
        Ok(res) => res,
        Err(err) => Err(anyhow::anyhow!("TUIC datagram task failed: {err}")),
    };
    context.close_all_sessions_async().await;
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
}

/// Maximum UDP payload size advertised in QUIC `max_udp_payload_size` transport parameter
/// and used as the PLPMTUD upper bound (1500 B standard Internet Ethernet MTU minus 40 B IPv6
/// and 8 B UDP headers). Keeping this at 1452 B prevents Quinn's binary-search PLPMTUD from
/// blasting 5 KB / 3 KB / 2 KB black-holed probes on real Internet paths (which otherwise waste
/// ~10 s stuck at 1200 B and can trigger ISP/NAT UDP policing).
pub const TUIC_MAX_UDP_PAYLOAD_SIZE: u16 = 1452;

pub fn build_tuic_endpoint_config() -> Result<EndpointConfig, Error> {
    let mut ec = EndpointConfig::default();
    ec.max_udp_payload_size(TUIC_MAX_UDP_PAYLOAD_SIZE)
        .map_err(|err| anyhow::anyhow!("Invalid TUIC max_udp_payload_size: {err}"))?;
    Ok(ec)
}

pub fn build_tuic_transport_config() -> Result<TransportConfig, Error> {
    build_tuic_transport_config_with_cc(TuicCongestionControl::Bbr)
}

pub fn build_tuic_transport_config_with_cc(
    cc: TuicCongestionControl,
) -> Result<TransportConfig, Error> {
    let mut tc = TransportConfig::default();

    let mut mtu_discovery = quinn::MtuDiscoveryConfig::default();
    // Safe on all Internet paths: RFC 8899 PLPMTUD probes upward once after handshake from the
    // 1200 B floor to 1452 B in ~3 RTTs without sending oversized jumbo UDP probes.
    mtu_discovery
        .upper_bound(TUIC_MAX_UDP_PAYLOAD_SIZE)
        .minimum_change(32)
        .interval(Duration::from_secs(600))
        .black_hole_cooldown(Duration::from_secs(60));

    const INITIAL_CONGESTION_WINDOW: u64 = 512 * 1024;
    let cc_factory: Arc<dyn quinn::congestion::ControllerFactory + Send + Sync> = match cc {
        TuicCongestionControl::Bbr => {
            let mut bbr = TuicBbrConfig::default();
            bbr.initial_window(INITIAL_CONGESTION_WINDOW);
            Arc::new(bbr)
        }
        TuicCongestionControl::Cubic => {
            let mut cubic = quinn::congestion::CubicConfig::default();
            cubic.initial_window(INITIAL_CONGESTION_WINDOW);
            Arc::new(cubic)
        }
        TuicCongestionControl::NewReno => {
            let mut reno = quinn::congestion::NewRenoConfig::default();
            reno.initial_window(INITIAL_CONGESTION_WINDOW);
            Arc::new(reno)
        }
    };

    // Keep `initial_mtu` at the RFC 9000 §14.1 safe floor (1200 B UDP payload) so large
    // post-quantum TLS 1.3 handshake flights never black-hole on constrained-MTU paths.
    // Keep `initial_rtt` at 100 ms so >75 ms international WAN links never fire spurious
    // handshake PTOs or overflow first-hop ISP queues with a large initial pacer burst.
    // Keep RFC 9000 default `ack_frequency_config(None)` (ACK every 2 packets) and
    // `packet_threshold(3)`: aggressive 16-packet ACK batching forces `<16`-packet interactive
    // bursts (pings, jitter probes, gaming, DNS) to stall on peer `min_ack_delay` (10–25 ms
    // bimodal RTT jitter) and creates 23 KiB ACK-compressed micro-bursts.
    // Keep `datagram_send_buffer_size` bounded at 1 MiB (down from 8 MiB) so unreliable QUIC
    // DATAGRAM frames drop stale packets promptly under congestion instead of building
    // multi-hundred-millisecond queueing jitter.
    // Keep `send_fairness(true)` (Quinn default) so a sustained bulk download on one stream
    // never starves sibling TCP streams or QUIC-mode UDP replies sharing the TUIC connection.
    tc.max_concurrent_bidi_streams(1024u32.into())
        .max_concurrent_uni_streams(1024u32.into())
        .stream_receive_window(VarInt::from_u32(64 * 1024 * 1024))
        .receive_window(VarInt::from_u32(128 * 1024 * 1024))
        .send_window(128 * 1024 * 1024)
        .packet_threshold(3)
        .ack_frequency_config(None)
        .datagram_receive_buffer_size(Some(2 * 1024 * 1024))
        .datagram_send_buffer_size(1024 * 1024)
        .initial_rtt(Duration::from_millis(100))
        .initial_mtu(1200)
        .min_mtu(1200)
        .mtu_discovery_config(Some(mtu_discovery))
        .keep_alive_interval(Some(Duration::from_secs(15)))
        .congestion_controller_factory(cc_factory)
        .max_idle_timeout(Some(
            Duration::from_secs(60)
                .try_into()
                .with_context(|| "Invalid idle timeout")?,
        ));
    Ok(tc)
}

impl TuicServer {
    pub(super) fn name(&self) -> &'static str {
        self.name
    }

    pub(super) async fn init(&mut self) -> Result<Instant, Error> {
        let (cert_resolver, cert_snap) = self.certs.init()?;
        self.accept_ctx.app.metrics().register_certificate(
            self.name,
            cert_snap.path,
            cert_snap.expires_at,
        );

        let mut rustls_config = build_quic_tls_server_config(cert_resolver)?;

        rustls_config.alpn_protocols = vec![b"h3".to_vec(), b"h3-29".to_vec(), b"tuic".to_vec()];

        let quic_server_config = QuicServerConfig::try_from(rustls_config)
            .with_context(|| "Failed to create QUIC server config")?;

        let mut config = ServerConfig::with_crypto(Arc::new(quic_server_config));

        let transport_config = build_tuic_transport_config_with_cc(self.congestion_control)?;

        config.transport_config(Arc::new(transport_config));

        const QUIC_UDP_SOCKET_BUF_BYTES: usize = 16 * 1024 * 1024;
        let cc_mode = self.congestion_control;
        let quic_gen = self.quic_generation;
        let mut ep_drop_signals = Vec::with_capacity(self.udp_endpoints);
        #[cfg(target_os = "linux")]
        let mut control_sock: Option<std::net::UdpSocket> = None;

        let build_endpoint = |idx: usize,
                              std_socket: std::net::UdpSocket,
                              reuse_port: bool,
                              endpoint_count: usize,
                              control_sock_out: &mut Option<std::net::UdpSocket>,
                              drop_signals: &mut Vec<Arc<tokio::sync::Notify>>|
         -> Result<(Endpoint, Option<SocketAddr>), Error> {
            let resolved = std_socket.local_addr().ok();
            #[cfg(target_os = "linux")]
            if idx == 0 && reuse_port {
                *control_sock_out = std_socket.try_clone().ok();
            }
            #[cfg(not(target_os = "linux"))]
            let _ = control_sock_out;
            if idx == 0 {
                let sock_ref = socket2::SockRef::from(&std_socket);
                if let (Ok(rcv), Ok(snd)) =
                    (sock_ref.recv_buffer_size(), sock_ref.send_buffer_size())
                {
                    info!(
                        "[TUIC v5] UDP socket buffers: rcvbuf={} KiB, sndbuf={} KiB (endpoints={}, cc={})",
                        rcv / 1024,
                        snd / 1024,
                        endpoint_count,
                        cc_mode
                    );
                    if rcv < 1024 * 1024 || snd < 1024 * 1024 {
                        warn!(
                            "[TUIC v5] OS UDP socket buffer is small (rcvbuf={} KiB, sndbuf={} KiB) and will throttle QUIC throughput under bursty WAN traffic; raise net.core.rmem_max and net.core.wmem_max (e.g. `sysctl -w net.core.rmem_max=16777216 net.core.wmem_max=16777216`)",
                            rcv / 1024,
                            snd / 1024
                        );
                    }
                }
            }
            let mut ep_cfg = build_tuic_endpoint_config()?;
            if reuse_port {
                ep_cfg.cid_generator(move || Box::new(TaggedCidGenerator::new(quic_gen, idx)));
            }
            let (wrapped_sock, drop_notify) =
                wrap_fast_quic_udp_socket_with_drop_signal(std_socket)?;
            let ep = Endpoint::new_with_abstract_socket(
                ep_cfg,
                Some(config.clone()),
                wrapped_sock,
                Arc::new(TokioRuntime),
            )?;
            drop_signals.push(drop_notify);
            Ok((ep, resolved))
        };

        #[cfg(not(target_os = "linux"))]
        let mut control_sock: Option<std::net::UdpSocket> = None;

        #[cfg(target_os = "linux")]
        let eps = if self.udp_endpoints > 1 || self.allow_reuse_port {
            match crate::net::udp::bind_tuned_udp_shards_reverse_fd(
                self.socket,
                self.udp_endpoints,
                QUIC_UDP_SOCKET_BUF_BYTES,
            ) {
                Ok(sockets) => {
                    let count = sockets.len();
                    let mut out = Vec::with_capacity(count);
                    for (idx, std_socket) in sockets.into_iter().enumerate() {
                        let (ep, _) = build_endpoint(
                            idx,
                            std_socket,
                            true,
                            count,
                            &mut control_sock,
                            &mut ep_drop_signals,
                        )?;
                        out.push(ep);
                    }
                    out
                }
                Err(err) if self.udp_endpoints > 1 => {
                    warn!(
                        "[TUIC v5] Multi-shard SO_REUSEPORT bind failed ({err}); falling back to single endpoint"
                    );
                    bind_reuse_port_shards(
                        1,
                        self.socket,
                        self.allow_reuse_port,
                        "TUIC v5",
                        "endpoint",
                        |idx, bind_addr, reuse_port, endpoint_count| {
                            let std_socket = bind_tuned_udp_socket_with_reuse_port(
                                bind_addr,
                                QUIC_UDP_SOCKET_BUF_BYTES,
                                reuse_port,
                            )
                            .with_context(|| {
                                format!("Failed to bind TUIC UDP socket #{idx} on {bind_addr}")
                            })?;
                            build_endpoint(
                                idx,
                                std_socket,
                                reuse_port,
                                endpoint_count,
                                &mut control_sock,
                                &mut ep_drop_signals,
                            )
                        },
                    )?
                }
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!("Failed to bind TUIC UDP socket #0 on {}", self.socket)
                    });
                }
            }
        } else {
            bind_reuse_port_shards(
                self.udp_endpoints,
                self.socket,
                self.allow_reuse_port,
                "TUIC v5",
                "endpoint",
                |idx, bind_addr, reuse_port, endpoint_count| {
                    let std_socket = bind_tuned_udp_socket_with_reuse_port(
                        bind_addr,
                        QUIC_UDP_SOCKET_BUF_BYTES,
                        reuse_port,
                    )
                    .with_context(|| {
                        format!("Failed to bind TUIC UDP socket #{idx} on {bind_addr}")
                    })?;
                    build_endpoint(
                        idx,
                        std_socket,
                        reuse_port,
                        endpoint_count,
                        &mut control_sock,
                        &mut ep_drop_signals,
                    )
                },
            )?
        };

        #[cfg(not(target_os = "linux"))]
        let eps = bind_reuse_port_shards(
            self.udp_endpoints,
            self.socket,
            self.allow_reuse_port,
            "TUIC v5",
            "endpoint",
            |idx, bind_addr, reuse_port, endpoint_count| {
                let std_socket = bind_tuned_udp_socket_with_reuse_port(
                    bind_addr,
                    QUIC_UDP_SOCKET_BUF_BYTES,
                    reuse_port,
                )
                .with_context(|| format!("Failed to bind TUIC UDP socket #{idx} on {bind_addr}"))?;
                build_endpoint(
                    idx,
                    std_socket,
                    reuse_port,
                    endpoint_count,
                    &mut control_sock,
                    &mut ep_drop_signals,
                )
            },
        )?;

        #[cfg(target_os = "linux")]
        if let Some(ctrl) = control_sock {
            use std::os::fd::AsRawFd;
            let shards = eps.len() as u32;
            let shard_mismatch = self.quic_dual_gen_upgrade
                && std::env::var("IWAY_QUIC_OLD_SHARDS")
                    .ok()
                    .and_then(|v| v.trim().parse::<u32>().ok())
                    .is_some_and(|old| old != shards);
            if shard_mismatch {
                warn!(
                    "[TUIC v5] [tuic].udp_endpoints changed across rolling upgrade (new shards={shards}); deferring cBPF filter attachment until old worker finishes draining"
                );
                self.cbpf_active = false;
                self.cbpf_control_sock = Some(ctrl);
            } else {
                let prog = if self.quic_dual_gen_upgrade {
                    let old_gen = self.quic_generation ^ 1;
                    crate::net::quic_bpf::build_dual_gen_filter(shards, old_gen)
                } else {
                    crate::net::quic_bpf::build_single_gen_filter(shards)
                };
                match crate::net::quic_bpf::attach_reuseport_cbpf(ctrl.as_raw_fd(), &prog) {
                    Ok(()) => {
                        self.cbpf_active = true;
                        self.cbpf_control_sock = Some(ctrl);
                        info!(
                            "[TUIC v5] Attached unprivileged Linux SO_ATTACH_REUSEPORT_CBPF DCID filter (shards={}, gen={}, dual_gen={})",
                            shards, self.quic_generation, self.quic_dual_gen_upgrade
                        );
                    }
                    Err(err) => {
                        self.cbpf_active = false;
                        self.cbpf_control_sock = None;
                        debug!(
                            "[TUIC v5] SO_ATTACH_REUSEPORT_CBPF unavailable ({err}); using standard SO_REUSEPORT"
                        );
                    }
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = self.quic_dual_gen_upgrade;
            self.cbpf_active = false;
        }

        let local_addr = eps[0].local_addr().unwrap_or(self.socket);
        self.eps = eps;
        self.ep_drop_signals = ep_drop_signals;
        self.status = ServerStatus::Initialized(Instant::now());
        self.accept_ctx.app.metrics().register_server(
            self.name,
            &local_addr.to_string(),
            "Initialized",
        );
        Ok(Instant::now())
    }

    pub(super) async fn start(&mut self) -> Result<Instant, Error> {
        self.status().ensure_initialized()?;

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

        self.accept_tasks.clear();
        for ep in &self.eps {
            self.accept_tasks.push(tokio::spawn(run_accept_loop(
                ep.clone(),
                Arc::clone(&self.accept_ctx),
            )));
        }

        let instant = Instant::now();
        self.status = ServerStatus::Running(instant);
        self.accept_ctx
            .app
            .metrics()
            .set_server_status(self.name, "Running");
        Ok(instant)
    }

    pub(super) async fn stop(&mut self) -> Result<Instant, Error> {
        self.stop_with_reason(b"Server shutdown").await
    }

    /// Re-attaches the steady-state single-generation Linux cBPF filter once any draining
    /// predecessor worker has exited (or a failed upgrade rolled back).
    pub(super) fn reattach_solo_cbpf(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(ctrl) = &self.cbpf_control_sock {
            use std::os::fd::AsRawFd;
            let shards = self.eps.len().max(1) as u32;
            let prog = crate::net::quic_bpf::build_single_gen_filter(shards);
            match crate::net::quic_bpf::attach_reuseport_cbpf(ctrl.as_raw_fd(), &prog) {
                Ok(()) => {
                    self.cbpf_active = true;
                    self.quic_dual_gen_upgrade = false;
                    info!(
                        "[TUIC v5] Switched SO_ATTACH_REUSEPORT_CBPF to steady-state single-generation filter (shards={}, gen={})",
                        shards, self.quic_generation
                    );
                }
                Err(err) => {
                    warn!(
                        "[TUIC v5] Failed to switch SO_ATTACH_REUSEPORT_CBPF to solo mode: {err}"
                    );
                }
            }
        }
    }

    /// Drains active TUIC connections during a rolling upgrade:
    /// - When Linux cBPF DCID routing is active: stops accepting new handshakes while keeping
    ///   100% of established 1-RTT QUIC connections alive until they drain (bounded by
    ///   `drain_timeout` or `SIGTERM`), then drops UDP sockets in reverse order (`K-1..=0`)
    ///   so the replacement worker's shards land in exact slots `0..K-1`.
    /// - Otherwise (macOS, Windows, restricted container): sends graceful `CONNECTION_CLOSE`
    ///   (`"Server upgrading"`) and releases UDP sockets immediately so clients reconnect cleanly.
    pub(super) async fn drain_for_upgrade(
        &mut self,
        drain_timeout: Duration,
    ) -> Result<Instant, Error> {
        if !self.cbpf_active {
            return self.stop_with_reason(b"Server upgrading").await;
        }
        let instant = Instant::now();
        if matches!(self.status, ServerStatus::Stopped(_)) {
            return Ok(instant);
        }

        info!(
            "[TUIC v5] Entering zero-drop cBPF upgrade drain mode (max {:?}); established 1-RTT QUIC connections preserved",
            drain_timeout
        );
        let timeout_ms = drain_timeout.as_millis().clamp(1, u64::MAX as u128) as u64;
        self.accept_ctx
            .upgrade_drain_timeout_ms
            .store(timeout_ms, Ordering::Release);
        self.accept_ctx.accept_stop.cancel();
        self.status = ServerStatus::Stopped(instant);
        self.accept_ctx
            .app
            .metrics()
            .set_server_status(self.name, "Draining");

        join_all_first_error(
            self.accept_tasks.drain(..),
            "TUIC accept loop task failed during upgrade drain",
        )
        .await?;

        self.accept_ctx.shutdown.cancel();
        #[cfg(target_os = "linux")]
        {
            self.cbpf_control_sock = None;
        }
        // Close and drop endpoints in REVERSE order (`K-1` down to `0`), awaiting each OS UDP
        // socket's actual FD closure (`SocketDropSignal`) before moving to the next shard so
        // Linux's `reuseport_detach_sock` (`socks[i] = socks[--num_socks]`) moves the new
        // worker's shards `K..2K-1` into exact slots `0..K-1` without permuting shard indices.
        // If a higher shard's `3*PTO` ConnectionDriver outlives the wait bound on Linux, stop
        // dropping lower shards so remaining FDs stay alive until process exit (`exit_files()`
        // closes FDs in ascending numerical order = reverse shard order thanks to
        // `bind_tuned_udp_shards_reverse_fd`).
        let per_shard_wait = drain_timeout.min(Duration::from_millis(1500));
        while let Some(ep) = self.eps.pop() {
            let drop_notify = self.ep_drop_signals.pop();
            ep.close(0u32.into(), b"Server upgrading");
            drop(ep);
            if let Some(notify) = drop_notify {
                let closed = tokio::time::timeout(per_shard_wait, notify.notified())
                    .await
                    .is_ok();
                #[cfg(target_os = "linux")]
                if !closed && !self.eps.is_empty() {
                    // Close remaining endpoints (sending CONNECTION_CLOSE) and intentionally leak
                    // their handles until process exit so `Vec<Endpoint>`'s forward-index drop on
                    // `ServerManager` teardown never closes shard 0 ahead of a lingering high
                    // shard (`exit_files()` closes FDs in ascending numerical = reverse shard order).
                    for rem in &self.eps {
                        rem.close(0u32.into(), b"Server upgrading");
                    }
                    std::mem::forget(std::mem::take(&mut self.eps));
                    break;
                }
                #[cfg(not(target_os = "linux"))]
                let _ = closed;
            }
        }
        self.accept_ctx
            .app
            .metrics()
            .set_server_status(self.name, "Stopped");
        info!("[TUIC v5] Zero-drop upgrade drain completed");
        Ok(Instant::now())
    }

    async fn stop_with_reason(&mut self, close_reason: &[u8]) -> Result<Instant, Error> {
        let instant = Instant::now();
        if matches!(self.status, ServerStatus::Stopped(_)) {
            return Ok(instant);
        }

        info!("Stopping TUIC server");
        self.status = ServerStatus::Stopped(instant);
        self.accept_ctx
            .app
            .metrics()
            .set_server_status(self.name, "Stopped");
        self.accept_ctx.shutdown.cancel();

        #[cfg(target_os = "linux")]
        {
            self.cbpf_control_sock = None;
        }
        for ep in &self.eps {
            ep.close(0u32.into(), close_reason);
        }
        if !self.eps.is_empty() {
            info!("TUIC endpoint(s) closed");
        }
        join_all_first_error(self.accept_tasks.drain(..), "TUIC accept loop task failed").await?;
        while let Some(ep) = self.eps.pop() {
            let drop_notify = self.ep_drop_signals.pop();
            drop(ep);
            if let Some(notify) = drop_notify {
                let _ = tokio::time::timeout(Duration::from_millis(250), notify.notified()).await;
            }
        }
        Ok(Instant::now())
    }

    pub(super) fn status(&self) -> &ServerStatus {
        &self.status
    }

    pub(super) async fn prepare_reload(
        &self,
        config: &crate::config::Config,
    ) -> Result<StagedTuicReload, Error> {
        if !config.tuic().enabled() {
            bail!("Cannot disable running TUIC server via hot-reload; restart required");
        }
        let users = config.tuic().parse_users()?;
        let cert_path = PathBuf::from(config.tuic().cert_path());
        let key_path = PathBuf::from(config.tuic().key_path());
        let staged_tls =
            tokio::task::spawn_blocking(move || TlsCertManager::stage_reload(cert_path, key_path))
                .await
                .context("TUIC TLS reload task panicked")??;
        Ok(StagedTuicReload { users, staged_tls })
    }

    pub(super) fn commit_reload(&mut self, staged: StagedTuicReload) {
        let user_count = staged.users.len();
        let cert_snap = self.certs.commit_reload(staged.staged_tls);
        self.accept_ctx.app.metrics().register_certificate(
            self.name,
            cert_snap.path,
            cert_snap.expires_at,
        );
        self.auth.update_users_with_admin(staged.users);
        info!(
            "[TUIC v5] Hot-reloaded TLS certificate and {} user(s)",
            user_count
        );
    }

    pub(super) async fn reload_cert_if_changed(&mut self) -> Result<bool, Error> {
        let Some(cert_snap) = self.certs.reload_if_changed_async().await? else {
            return Ok(false);
        };
        self.accept_ctx.app.metrics().register_certificate(
            self.name,
            cert_snap.path,
            cert_snap.expires_at,
        );
        Ok(true)
    }
}

pub(super) struct StagedTuicReload {
    users: Vec<(uuid::Uuid, Arc<SecretBytes>, bool)>,
    staged_tls: StagedTlsReload,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tuic_transport_config_uses_rfc_safe_initial_mtu_and_default_ack_frequency() {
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
            debug_repr.contains("upper_bound: 1452"),
            "PLPMTUD upper_bound should stay at standard 1452 B Internet MTU to avoid black-holed jumbo probes: {debug_repr}"
        );
        assert!(
            debug_repr.contains("initial_rtt: 100ms"),
            "initial_rtt should be 100ms so WAN handshakes avoid spurious PTOs and initial queue blowouts: {debug_repr}"
        );
        assert!(
            debug_repr.contains("ack_frequency_config: None"),
            "ack_frequency_config should remain RFC 9000 default to prevent bimodal ACK-delay jitter: {debug_repr}"
        );
        assert!(
            debug_repr.contains("packet_threshold: 3"),
            "packet_threshold should remain RFC 9000 default (3) for fast loss recovery: {debug_repr}"
        );
        assert!(
            debug_repr.contains("datagram_send_buffer_size: 1048576"),
            "datagram_send_buffer_size should stay bounded at 1 MiB to prevent UDP queueing jitter: {debug_repr}"
        );
        assert!(
            debug_repr.contains("send_fairness: true"),
            "send_fairness must remain enabled so bulk downloads never starve sibling TUIC streams: {debug_repr}"
        );
        // Ensure alternative congestion controllers construct cleanly.
        assert!(build_tuic_transport_config_with_cc(TuicCongestionControl::Cubic).is_ok());
        assert!(build_tuic_transport_config_with_cc(TuicCongestionControl::NewReno).is_ok());
    }
}
