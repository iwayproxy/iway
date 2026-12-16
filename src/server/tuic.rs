use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use crate::authenticate::tuic::{SecretBytes, TuicAuthenticationManager};
use crate::metrics::{ClientEventKind, ServerMetrics};
use crate::net::quic_cc::TuicBbrConfig;
use crate::net::quic_udp::wrap_fast_quic_udp_socket;
use crate::net::util::bind_tuned_udp_socket_with_reuse_port;
use crate::processor::tuic::TuicConnectionProcessor;
use crate::processor::tuic::context::RuntimeContext;
use crate::processor::tuic::notifier::OneShotNotifier;
use crate::server::tls::{TlsCertManager, build_quic_tls_server_config};

use super::{
    Server, ServerStatus, bind_reuse_port_shards, drain_connections, join_all_first_error,
    wait_for_connection_slot, wait_for_shutdown,
};

use anyhow::{Context, Error, Result, bail};
use async_trait::async_trait;
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Endpoint, EndpointConfig, ServerConfig, TokioRuntime, TransportConfig, VarInt};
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
    accept_ctx: Arc<TuicAcceptContext>,
    shutdown_rx: Option<Receiver<()>>,
    accept_tasks: Vec<JoinHandle<Result<(), Error>>>,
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

        let user_entries = config.tuic().parse_users()?;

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

        let accept_ctx = Arc::new(TuicAcceptContext {
            processor,
            max_reassembly_bytes_per_session: config
                .udp_session()
                .max_reassembly_bytes_per_session(),
            max_udp_sessions: config.udp_session().max_sessions(),
            session_timeout: config.udp_session().session_timeout(),
            socket_timeout: config.udp_session().socket_timeout(),
            connection_slots: Arc::new(tokio::sync::Semaphore::new(max_connections)),
            max_tasks_per_connection: config.runtime().max_tasks_per_connection(),
            connection_handshake_timeout: config.runtime().tls_handshake_timeout(),
            auth_timeout: config.runtime().auth_timeout(),
            shutdown_grace_period: config.runtime().shutdown_grace_period(),
            shutdown: CancellationToken::new(),
            metrics,
        });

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
            accept_ctx,
            shutdown_rx,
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

struct TuicAcceptContext {
    processor: Arc<TuicConnectionProcessor>,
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
    ctx: Arc<TuicAcceptContext>,
    mut shutdown_rx: Option<Receiver<()>>,
) -> Result<(), Error> {
    let mut connections = JoinSet::new();

    loop {
        if !wait_for_connection_slot(
            &ctx.connection_slots,
            &mut connections,
            &ctx.shutdown,
            &mut shutdown_rx,
            "TUIC v5",
        )
        .await
        {
            break;
        }

        let incoming = tokio::select! {
            biased;
            _ = ctx.shutdown.cancelled() => break,
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                info!("TUIC server received shutdown signal");
                ctx.shutdown.cancel();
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

        if ctx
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

    ctx.shutdown.cancel();
    drain_connections(&mut connections, ctx.shutdown_grace_period, "TUIC v5").await;
    Ok(())
}

async fn await_quic_handshake_step<T, E, Fut>(
    ctx: &TuicAcceptContext,
    peer_addr: SocketAddr,
    hs_meta: Option<&str>,
    deadline: tokio::time::Instant,
    fut: Fut,
) -> Option<T>
where
    E: std::fmt::Display,
    Fut: std::future::Future<Output = std::result::Result<T, E>>,
{
    let result = tokio::select! {
        biased;
        _ = ctx.shutdown.cancelled() => return None,
        res = tokio::time::timeout_at(deadline, fut) => res,
    };
    match result {
        Ok(Ok(val)) => Some(val),
        Ok(Err(error)) => {
            record_handshake_failure(
                &ctx.metrics,
                peer_addr,
                hs_meta,
                &format!("failed: {error}"),
            );
            None
        }
        Err(_) => {
            record_handshake_failure(
                &ctx.metrics,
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
                        &ctx.metrics,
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
                &ctx.metrics,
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
    ctx.metrics
        .record_client_connection(peer_addr.ip(), "TUIC v5");
    let mut connecting = match incoming.accept() {
        Ok(connecting) => connecting,
        Err(error) => {
            record_handshake_failure(
                &ctx.metrics,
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

    let _conn_guard = ctx.metrics.tuic.track_connection();
    let incoming_guard =
        ctx.metrics
            .track_incoming("TUIC v5", connection.remote_address(), "Authenticating");
    let (hs_tx, hs_rx) =
        tokio::sync::watch::channel::<Option<bool>>(if zero_rtt_accepted.is_some() {
            None
        } else {
            Some(true)
        });
    let context = Arc::new(
        RuntimeContext::with_task_limit(
            OneShotNotifier::with_timeout(ctx.auth_timeout),
            ctx.max_reassembly_bytes_per_session,
            ctx.session_timeout,
            ctx.socket_timeout,
            ctx.max_udp_sessions,
            ctx.max_tasks_per_connection,
            Some(Arc::clone(&ctx.metrics)),
            Some(incoming_guard.entry()),
        )
        .with_handshake_done(hs_rx)
        .with_handshake_meta(hs_meta.clone()),
    );
    let connection = Arc::new(connection);
    debug!("New TUIC connection (ID: {})", connection.stable_id());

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

    let ((), uni_result, bidi_result, datagram_result) = tokio::join!(
        handshake_monitor,
        ctx.processor
            .process_uni(Arc::clone(&context), Arc::clone(&connection)),
        ctx.processor
            .process_bidirectional(Arc::clone(&context), Arc::clone(&connection)),
        ctx.processor
            .process_datagram(Arc::clone(&context), Arc::clone(&connection)),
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
    // Safe on all paths: RFC 8899 PLPMTUD probes upward once after handshake from the 1200 B
    // floor (converging to ~1452 B on standard Internet paths or up to 8952 B on jumbo VPCs/LANs).
    // Keep the RFC 8899 10-minute re-probe interval so standard 1500 B Internet paths are never
    // bombarded with oversized probes every minute (which can trigger ISP UDP policing).
    mtu_discovery
        .upper_bound(TUIC_MAX_UDP_PAYLOAD_SIZE)
        .minimum_change(64)
        .interval(Duration::from_secs(600))
        .black_hole_cooldown(Duration::from_secs(60));

    let mut bbr = TuicBbrConfig::default();
    // Loss-tolerant BBRv2-style congestion control with a 256 KiB initial window:
    // avoids CUBIC's gradual collapse under random WAN packet loss (0.2-2%) and fixes Quinn's
    // experimental BBR startup ProbeRtt stall, keeping WAN speed flat and high over long flows.
    bbr.initial_window(256 * 1024);

    // Keep `initial_mtu` at the RFC 9000 §14.1 safe floor (1200 B UDP payload) so large
    // post-quantum TLS 1.3 handshake flights never black-hole on constrained-MTU paths.
    // Leave `ack_frequency_config` at `None` (RFC default) so clients with a 25 ms `min_ack_delay`
    // never stall waiting for batched ACKs or delay loss recovery on WAN paths.
    // Keep `send_fairness(true)` (Quinn default) so a sustained bulk download on one stream
    // never starves sibling TCP streams or QUIC-mode UDP replies sharing the TUIC connection.
    tc.max_concurrent_bidi_streams(1024u32.into())
        .max_concurrent_uni_streams(1024u32.into())
        .stream_receive_window(VarInt::from_u32(16 * 1024 * 1024))
        .receive_window(VarInt::from_u32(32 * 1024 * 1024))
        .send_window(32 * 1024 * 1024)
        .packet_threshold(5)
        .datagram_receive_buffer_size(Some(4 * 1024 * 1024))
        .datagram_send_buffer_size(4 * 1024 * 1024)
        .initial_rtt(Duration::from_millis(100))
        .initial_mtu(1200)
        .min_mtu(1200)
        .mtu_discovery_config(Some(mtu_discovery))
        .keep_alive_interval(Some(Duration::from_secs(15)))
        .congestion_controller_factory(Arc::new(bbr))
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
        let cert_resolver = self.certs.init(&self.accept_ctx.metrics)?;

        let mut rustls_config = build_quic_tls_server_config(cert_resolver)?;

        rustls_config.alpn_protocols = vec![b"h3".to_vec(), b"h3-29".to_vec(), b"tuic".to_vec()];

        let quic_server_config = QuicServerConfig::try_from(rustls_config)
            .with_context(|| "Failed to create QUIC server config")?;

        let mut config = ServerConfig::with_crypto(Arc::new(quic_server_config));

        let transport_config = build_tuic_transport_config()?;

        config.transport_config(Arc::new(transport_config));

        const QUIC_UDP_SOCKET_BUF_BYTES: usize = 16 * 1024 * 1024;
        let eps = bind_reuse_port_shards(
            self.udp_endpoints,
            self.socket,
            "TUIC v5",
            "endpoint",
            |idx, bind_addr, reuse_port, endpoint_count| {
                let std_socket = bind_tuned_udp_socket_with_reuse_port(
                    bind_addr,
                    QUIC_UDP_SOCKET_BUF_BYTES,
                    reuse_port,
                )
                .with_context(|| format!("Failed to bind TUIC UDP socket #{idx} on {bind_addr}"))?;
                let resolved = std_socket.local_addr().ok();
                if idx == 0 {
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
                Ok((ep, resolved))
            },
        )?;

        let local_addr = eps[0].local_addr().unwrap_or(self.socket);
        self.eps = eps;
        self.status = ServerStatus::Initialized(Instant::now());
        self.accept_ctx
            .metrics
            .register_server(self.name, &local_addr.to_string(), "Initialized");
        Ok(Instant::now())
    }

    async fn start(&mut self) -> Result<Instant, Error> {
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
                self.shutdown_rx.clone(),
            )));
        }

        let instant = Instant::now();
        self.status = ServerStatus::Running(instant);
        self.accept_ctx
            .metrics
            .set_server_status(self.name, "Running");
        Ok(instant)
    }

    async fn stop(&mut self) -> Result<Instant, Error> {
        match self.status {
            ServerStatus::Running(_) | ServerStatus::Initialized(_) => {
                info!("Stopping TUIC server");
                self.status = ServerStatus::Stopped(Instant::now());
                self.accept_ctx
                    .metrics
                    .set_server_status(self.name, "Stopped");
                self.accept_ctx.shutdown.cancel();

                for ep in &self.eps {
                    ep.close(0u32.into(), b"Server shutdown");
                }
                if !self.eps.is_empty() {
                    info!("TUIC endpoint(s) closed");
                }
                self.eps.clear();
                join_all_first_error(self.accept_tasks.drain(..), "TUIC accept loop task failed")
                    .await?;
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
        let plan = prepare_reload(config)?;
        TlsCertManager::validate_pair(&plan.cert_path, &plan.key_path)?;
        Ok(())
    }

    async fn reload_config(&mut self, config: &crate::config::Config) -> Result<(), Error> {
        let plan = prepare_reload(config)?;
        let user_count = plan.users.len();

        // Load and validate the new TLS certificate before mutating auth or stored paths.
        self.certs
            .reload_from(plan.cert_path, plan.key_path, &self.accept_ctx.metrics)?;
        self.auth.update_users(plan.users);
        info!(
            "[TUIC v5] Hot-reloaded TLS certificate and {} user(s)",
            user_count
        );
        Ok(())
    }

    async fn reload_cert_if_changed(&mut self) -> Result<bool, Error> {
        self.certs.reload_if_changed(&self.accept_ctx.metrics)
    }
}

struct TuicReloadPlan {
    users: Vec<(uuid::Uuid, Arc<SecretBytes>)>,
    cert_path: PathBuf,
    key_path: PathBuf,
}

fn prepare_reload(config: &crate::config::Config) -> Result<TuicReloadPlan, Error> {
    if !config.tuic().enabled() {
        bail!("Cannot disable running TUIC server via hot-reload; restart required");
    }
    Ok(TuicReloadPlan {
        users: config.tuic().parse_users()?,
        cert_path: PathBuf::from(config.tuic().cert_path()),
        key_path: PathBuf::from(config.tuic().key_path()),
    })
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
            debug_repr.contains("ack_frequency_config: None"),
            "ack_frequency_config should stay None so WAN clients never stall on min_ack_delay: {debug_repr}"
        );
        assert!(
            debug_repr.contains("send_fairness: true"),
            "send_fairness must remain enabled so bulk downloads never starve sibling TUIC streams: {debug_repr}"
        );
    }
}
