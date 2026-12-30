use std::{
    net::SocketAddr,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::{Bytes, BytesMut};
use dashmap::DashMap;
use parking_lot::Mutex;
use quinn::Connection;
use tokio::net::UdpSocket;
use tokio::sync::{OnceCell, OwnedSemaphorePermit};
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::common::{ActivityTracker, FxBuildHasher};
use crate::config::DEFAULT_MAX_REASSEMBLY_BYTES_PER_SESSION;
use crate::metrics::{ActiveGuard, IncomingConnEntry, OutgoingConnGuard, ServerMetrics, UserStats};
use crate::net::udp_batch::{RecvBatchControl, UdpRecvBatch};
use crate::net::util::{
    OutboundBindConfig, ProxyUdpSockets, UDP_PROXY_SOCKET_BUF_BYTES,
    bind_proxy_udp_sockets_with_bind, is_transient_udp_recv_error, unmap_ipv4_mapped,
};
use crate::processor::tuic::reassembly::FragmentStore;
use crate::protocol::tuic::{address::Address, command::packet::Packet};

const DEFAULT_REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_SOCKET_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(test)]
const UDP_RECEIVE_BUFFER_SIZE: usize = u16::MAX as usize;

pub(crate) type UdpSessionMap = DashMap<u16, UdpSession, FxBuildHasher>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpRelayMode {
    Native,
    Quic,
}

#[derive(Clone)]
pub struct UdpSession {
    inner: Arc<UdpSessionInner>,
}

/// Non-owning handle stored in per-loop session caches (`process_uni`/`process_datagram`)
/// so idle-expired or dissociated UDP sessions drop their `ActiveGuard`, `OutgoingConnGuard`,
/// and OS sockets immediately rather than staying pinned until the QUIC connection closes.
#[derive(Clone)]
pub struct UdpSessionWeak {
    inner: Weak<UdpSessionInner>,
}

impl UdpSessionWeak {
    #[inline]
    pub fn upgrade(&self) -> Option<UdpSession> {
        self.inner.upgrade().map(|inner| UdpSession { inner })
    }
}

struct UdpSessionInner {
    fragments: Mutex<FragmentStore>,
    max_reassembly_bytes: usize,
    reassembly_timeout: Duration,
    #[cfg(test)]
    socket_timeout: Duration,
    activity: ActivityTracker,
    next_pkt_id: AtomicU16,
    last_tx_key: AtomicU64,
    closed: AtomicBool,
    cancel: CancellationToken,
    sockets: OnceCell<ProxyUdpSockets>,
    assoc_id: u16,
    registry: Option<Weak<UdpSessionMap>>,
    metrics: Option<Arc<ServerMetrics>>,
    outgoing: Option<OutgoingConnGuard>,
    user: Option<Arc<UserStats>>,
    outbound_bind: Option<Arc<OutboundBindConfig>>,
    _session_guard: Option<ActiveGuard>,
    global_semaphore: Option<Arc<tokio::sync::Semaphore>>,
    global_permit: Mutex<Option<OwnedSemaphorePermit>>,
    recv_tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl Default for UdpSession {
    fn default() -> Self {
        Self::new()
    }
}

impl UdpSession {
    pub fn new() -> Self {
        Self::with_reassembly_limits(
            DEFAULT_MAX_REASSEMBLY_BYTES_PER_SESSION,
            DEFAULT_REASSEMBLY_TIMEOUT,
            DEFAULT_SOCKET_TIMEOUT,
        )
    }

    pub fn with_reassembly_limits(
        max_reassembly_bytes: usize,
        reassembly_timeout: Duration,
        socket_timeout: Duration,
    ) -> Self {
        Self::with_metrics(
            max_reassembly_bytes,
            reassembly_timeout,
            socket_timeout,
            None,
            0,
            None,
        )
    }

    pub fn with_metrics(
        max_reassembly_bytes: usize,
        reassembly_timeout: Duration,
        #[allow(unused_variables)] socket_timeout: Duration,
        metrics: Option<Arc<ServerMetrics>>,
        assoc_id: u16,
        incoming: Option<Arc<IncomingConnEntry>>,
    ) -> Self {
        let session_guard = metrics.as_ref().map(|m| m.tuic.track_udp_session());
        let outgoing = metrics.as_ref().map(|m| {
            let incoming_for_build = incoming.clone();
            m.track_outgoing_with("TUIC UDP", incoming, move || {
                let client_addr: Arc<str> = incoming_for_build
                    .as_ref()
                    .map(|i| Arc::clone(&i.peer_addr))
                    .unwrap_or_else(|| Arc::from("unknown"));
                (client_addr, format!("UDP Assoc #{assoc_id}"), "Active")
            })
        });
        Self {
            inner: Arc::new(UdpSessionInner {
                fragments: Mutex::new(FragmentStore::default()),
                max_reassembly_bytes,
                reassembly_timeout,
                #[cfg(test)]
                socket_timeout,
                activity: ActivityTracker::new(),
                next_pkt_id: AtomicU16::new(0),
                last_tx_key: AtomicU64::new(0),
                closed: AtomicBool::new(false),
                cancel: CancellationToken::new(),
                sockets: OnceCell::new(),
                assoc_id,
                registry: None,
                metrics,
                outgoing,
                user: None,
                outbound_bind: None,
                _session_guard: session_guard,
                global_semaphore: None,
                global_permit: Mutex::new(None),
                recv_tasks: Mutex::new(Vec::new()),
            }),
        }
    }

    pub fn with_user(mut self, user: Option<Arc<UserStats>>) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.user = user;
        }
        self
    }

    pub fn with_outbound_bind(mut self, bind: Option<Arc<OutboundBindConfig>>) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.outbound_bind = bind;
        }
        self
    }

    pub(crate) fn with_registry(mut self, registry: Weak<UdpSessionMap>) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.registry = Some(registry);
        }
        self
    }

    fn remove_from_registry(&self) {
        if let Some(registry) = self.inner.registry.as_ref().and_then(Weak::upgrade) {
            registry.remove_if(&self.inner.assoc_id, |_, existing| {
                Arc::ptr_eq(&existing.inner, &self.inner)
            });
        }
    }

    #[inline]
    pub fn downgrade(&self) -> UdpSessionWeak {
        UdpSessionWeak {
            inner: Arc::downgrade(&self.inner),
        }
    }

    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Acquire)
    }

    pub fn close(&self) {
        if !self.inner.closed.swap(true, Ordering::AcqRel) {
            self.inner.cancel.cancel();
        }
        self.inner.global_permit.lock().take();
    }

    /// Cancels this session and drains its tracked `run_udp_recv_loop` task handles so
    /// connection shutdown never leaves detached tasks holding UDP sockets or guards.
    pub(crate) fn take_recv_tasks(&self) -> Vec<tokio::task::JoinHandle<()>> {
        std::mem::take(&mut *self.inner.recv_tasks.lock())
    }

    pub fn set_last_target_resolved(&self, address: &Address, resolved: SocketAddr) {
        self.set_last_target_if_changed(resolved, || address.to_string());
    }

    #[inline]
    fn pack_target_key(addr: SocketAddr) -> u64 {
        const IPV4_TARGET_KEY_TAG: u64 = 1u64 << 48;
        const IPV6_TARGET_KEY_TAG: u64 = 1u64 << 63;
        match addr {
            SocketAddr::V4(v4) => {
                IPV4_TARGET_KEY_TAG | (u64::from(u32::from(*v4.ip())) << 16) | u64::from(v4.port())
            }
            SocketAddr::V6(v6) => {
                let bits = v6.ip().to_bits();
                let hi = (bits >> 64) as u64;
                let lo = bits as u64;
                let mut h = hi.wrapping_mul(0x9E37_79B9_7F4A_7C15)
                    ^ lo.wrapping_mul(0xBF58_476D_1CE4_E5B9)
                    ^ (u64::from(v6.port()).wrapping_mul(0x94D0_49BB_1331_11EB));
                h ^= h >> 30;
                h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9);
                h ^= h >> 27;
                IPV6_TARGET_KEY_TAG | (h & !IPV6_TARGET_KEY_TAG)
            }
        }
    }

    pub fn set_last_target_if_changed(
        &self,
        resolved: SocketAddr,
        make_target: impl FnOnce() -> String,
    ) {
        let Some(outgoing) = &self.inner.outgoing else {
            return;
        };
        let key = Self::pack_target_key(resolved);
        if self.inner.last_tx_key.load(Ordering::Relaxed) == key {
            return;
        }
        if outgoing.resolved_addr_matches(resolved) {
            self.inner.last_tx_key.store(key, Ordering::Relaxed);
            return;
        }
        outgoing.set_target(make_target());
    }

    fn record_tx(&self, remote_addr: SocketAddr, bytes: u64) {
        self.record_tx_packets(remote_addr, 1, bytes);
    }

    fn record_tx_packets(&self, remote_addr: SocketAddr, packets: u64, bytes: u64) {
        if let Some(outgoing) = &self.inner.outgoing {
            let key = Self::pack_target_key(remote_addr);
            if self.inner.last_tx_key.load(Ordering::Relaxed) != key {
                outgoing.set_resolved_addr(remote_addr);
                self.inner.last_tx_key.store(key, Ordering::Relaxed);
            }
        }
        if let Some(metrics) = &self.inner.metrics {
            metrics
                .tuic
                .record_udp_tx(packets, bytes, self.inner.outgoing.as_ref());
        } else if let Some(outgoing) = &self.inner.outgoing {
            outgoing.add_tx(bytes);
        }
        if let Some(user) = &self.inner.user {
            user.add_tx(bytes);
        }
    }

    /// Returns the initialized outbound UDP socket and formatted destination address for batched
    /// `sendmmsg`/`io_uring` transmission when this association is open and already initialized
    /// (supports both dual-stack and split IPv4/IPv6 sockets).
    #[inline]
    pub(crate) fn batch_socket_if_ready(
        &self,
        remote_addr: SocketAddr,
    ) -> Option<(&Arc<UdpSocket>, SocketAddr)> {
        if self.is_closed() {
            return None;
        }
        self.inner.sockets.get()?.resolve_send_target(remote_addr)
    }

    /// Touches session activity and records a completed batched UDP transmit.
    #[inline]
    pub(crate) fn record_tx_batch(&self, last_remote_addr: SocketAddr, packets: u64, bytes: u64) {
        self.inner
            .activity
            .touch_coalesced(self.inner.reassembly_timeout);
        self.record_tx_packets(last_remote_addr, packets, bytes);
    }

    #[inline]
    pub(crate) fn has_tx_rate_limit(&self) -> bool {
        self.inner.user.as_ref().is_some_and(|u| u.has_rate_limit())
    }

    #[inline]
    pub(crate) async fn pace_tx_or_closed(&self, bytes: u64, connection: &Connection) {
        if let Some(user) = &self.inner.user
            && user.has_rate_limit()
        {
            tokio::select! {
                biased;
                _ = self.inner.cancel.cancelled() => {}
                _ = connection.closed() => {}
                _ = user.pace(bytes) => {}
            }
        }
    }

    /// Attempts a non-blocking, zero-spawn send on an already-initialized persistent UDP socket.
    /// Returns `Ok(true)` if sent immediately, or `Ok(false)` when the caller should fall back
    /// to the async `send_packet` path (first packet socket init, rate-limited user, or `WouldBlock`).
    pub fn try_send_packet_fast(
        &self,
        remote_addr: SocketAddr,
        data: &[u8],
    ) -> anyhow::Result<bool> {
        if self.is_closed() {
            anyhow::bail!("TUIC UDP association {} is closed", self.inner.assoc_id);
        }
        if self.has_tx_rate_limit() {
            return Ok(false);
        }
        let Some(sockets) = self.inner.sockets.get() else {
            return Ok(false);
        };

        match sockets.try_send_to(data, remote_addr) {
            Ok(sent) => {
                self.inner
                    .activity
                    .touch_coalesced(self.inner.reassembly_timeout);
                self.record_tx(remote_addr, sent as u64);
                Ok(true)
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => Ok(false),
            Err(err) => Err(err.into()),
        }
    }

    pub fn with_global_semaphore(mut self, semaphore: Arc<tokio::sync::Semaphore>) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.global_semaphore = Some(semaphore);
        }
        self
    }

    #[inline]
    pub fn has_sockets(&self) -> bool {
        self.inner.sockets.initialized()
    }

    /// Acquires the global UDP session permit lazily when this session binds OS sockets.
    pub(crate) fn try_acquire_global_permit(&self) -> anyhow::Result<()> {
        let mut guard = self.inner.global_permit.lock();
        if self.is_closed() {
            anyhow::bail!("TUIC UDP association {} is closed", self.inner.assoc_id);
        }
        if let Some(slots) = &self.inner.global_semaphore
            && guard.is_none()
        {
            let permit = Arc::clone(slots).try_acquire_owned().map_err(|_| {
                debug!(
                    associate_id = self.inner.assoc_id,
                    "Global TUIC UDP association session limit reached"
                );
                anyhow::anyhow!("Global TUIC UDP association session limit reached")
            })?;
            *guard = Some(permit);
        }
        Ok(())
    }

    pub fn touch_if_active(&self, now: Instant, timeout: Duration) -> bool {
        !self.is_closed() && self.inner.activity.touch_if_active_with_slack(now, timeout)
    }

    pub fn is_expired(&self, now: Instant, timeout: Duration) -> bool {
        self.is_closed() || self.inner.activity.is_expired_with_slack(now, timeout)
    }

    fn remaining_idle(&self, now: Instant, timeout: Duration) -> Duration {
        self.inner.activity.remaining_with_slack(now, timeout)
    }

    /// Sends a UDP payload via this association's persistent Full-Cone socket,
    /// spawning its receive loop on first use to forward incoming replies back
    /// over `connection` using `relay_mode`.
    pub async fn send_packet(
        &self,
        assoc_id: u16,
        remote_addr: SocketAddr,
        data: &[u8],
        relay_mode: UdpRelayMode,
        connection: Arc<Connection>,
    ) -> anyhow::Result<()> {
        if self.is_closed() {
            anyhow::bail!("TUIC UDP association {assoc_id} is closed");
        }
        let sockets = self
            .inner
            .sockets
            .get_or_try_init(|| async {
                init_persistent_sockets(self.clone(), assoc_id, relay_mode, Arc::clone(&connection))
                    .await
            })
            .await?;

        self.touch_if_active(Instant::now(), self.inner.reassembly_timeout);
        let sent = sockets.send_to(data, remote_addr).await?;
        let sent_u64 = sent as u64;
        self.record_tx(remote_addr, sent_u64);
        self.pace_tx_or_closed(sent_u64, &connection).await;
        Ok(())
    }

    #[cfg(test)]
    pub async fn send_and_recv(
        &self,
        remote_addr: SocketAddr,
        data: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        let deadline = tokio::time::Instant::now() + self.inner.socket_timeout;
        let bind_addr = match remote_addr {
            SocketAddr::V4(_) => "0.0.0.0:0",
            SocketAddr::V6(_) => "[::]:0",
        };

        tokio::time::timeout_at(deadline, async {
            let socket = UdpSocket::bind(bind_addr).await?;
            socket.connect(remote_addr).await?;
            socket.send(data).await?;

            let mut receive_buffer = Vec::with_capacity(UDP_RECEIVE_BUFFER_SIZE);
            socket.recv_buf(&mut receive_buffer).await?;
            Ok::<_, anyhow::Error>(receive_buffer)
        })
        .await
        .map_err(|error| {
            anyhow::anyhow!(
                "UDP socket operation timed out after {:?}: {error}",
                self.inner.socket_timeout
            )
        })?
    }

    pub fn expire_fragments(&self, now: Instant) {
        self.inner
            .fragments
            .lock()
            .expire_if_needed(now, self.inner.reassembly_timeout);
    }

    /// Inserts a fragment and, if this completes the packet, extracts and reassembles it
    /// atomically under the same lock so no concurrent packet or expiration sweep can
    /// race between completion and extraction.
    #[inline]
    pub fn accept_and_take(
        &self,
        packet: Packet,
    ) -> anyhow::Result<Option<(Bytes, Option<Address>)>> {
        let mut fragments = self.inner.fragments.lock();
        let Some(completed_id) = fragments.accept(
            packet,
            self.inner.max_reassembly_bytes,
            self.inner.reassembly_timeout,
        )?
        else {
            return Ok(None);
        };
        Ok(fragments.take(completed_id))
    }

    /// Zero-copy inline variant of [`Self::accept_and_take`] that avoids constructing a `Packet`
    /// (and avoids cloning `Bytes` or allocating `Address` on non-zero continuation fragments).
    #[inline]
    pub fn accept_parts_and_take(
        &self,
        pkt_id: u16,
        frag_total: u8,
        frag_id: u8,
        payload: &[u8],
        address: Option<Address>,
    ) -> anyhow::Result<Option<(Bytes, Option<Address>)>> {
        let mut fragments = self.inner.fragments.lock();
        let Some(completed_id) = fragments.accept_parts(
            pkt_id,
            frag_total,
            frag_id,
            payload,
            address,
            self.inner.max_reassembly_bytes,
            self.inner.reassembly_timeout,
        )?
        else {
            return Ok(None);
        };
        Ok(fragments.take(completed_id))
    }

    #[inline]
    pub fn accept(&self, packet: Packet) -> anyhow::Result<Option<u16>> {
        let mut fragments = self.inner.fragments.lock();
        fragments.accept(
            packet,
            self.inner.max_reassembly_bytes,
            self.inner.reassembly_timeout,
        )
    }

    #[inline]
    pub fn take_fragmented_packet(&self, pkt_id: u16) -> Option<(Bytes, Option<Address>)> {
        self.inner.fragments.lock().take(pkt_id)
    }
}

async fn init_persistent_sockets(
    session: UdpSession,
    assoc_id: u16,
    relay_mode: UdpRelayMode,
    connection: Arc<Connection>,
) -> anyhow::Result<ProxyUdpSockets> {
    // Acquire the global UDP session slot lazily only when the session actually binds OS
    // sockets so uninitialized fragment-only sessions cannot exhaust global UDP capacity.
    session.try_acquire_global_permit()?;
    let default_bind = OutboundBindConfig::default();
    let bind = session
        .inner
        .outbound_bind
        .as_deref()
        .unwrap_or(&default_bind);
    let sockets = match bind_proxy_udp_sockets_with_bind(UDP_PROXY_SOCKET_BUF_BYTES, bind) {
        Ok(s) => s,
        Err(err) => {
            session.inner.global_permit.lock().take();
            return Err(err.into());
        }
    };
    let mut handles = Vec::new();
    sockets.for_each_socket(|socket| {
        handles.push(tokio::spawn(run_udp_recv_loop(
            Arc::clone(socket),
            session.clone(),
            assoc_id,
            relay_mode,
            Arc::clone(&connection),
        )));
    });
    let mut recv_tasks = session.inner.recv_tasks.lock();
    if session.is_closed() {
        drop(recv_tasks);
        for handle in handles {
            handle.abort();
        }
        session.inner.global_permit.lock().take();
        anyhow::bail!("TUIC UDP association {assoc_id} is closed");
    }
    recv_tasks.extend(handles);
    Ok(sockets)
}

struct NativeForwardOutcome {
    sent: bool,
    fatal: bool,
}

fn forward_native_udp_datagram(
    connection: &Connection,
    assoc_id: u16,
    pkt_id: u16,
    unmapped_src: SocketAddr,
    payload: &[u8],
    max_datagram_size: Option<usize>,
    encode_slab: &mut BytesMut,
) -> NativeForwardOutcome {
    let mut send_error: Option<anyhow::Error> = None;
    if let Err(error) = Packet::encode_socket_packets_into(
        payload,
        assoc_id,
        pkt_id,
        unmapped_src,
        max_datagram_size,
        encode_slab,
        |encoded| {
            if send_error.is_none()
                && let Err(e) = connection.send_datagram(encoded)
            {
                send_error = Some(anyhow::anyhow!(
                    "Failed to send UDP datagram to client {}: {e}",
                    connection.remote_address()
                ));
            }
        },
    ) {
        send_error = Some(error);
    }
    if let Some(error) = send_error {
        debug!(
            "Failed to forward TUIC UDP response for assoc_id={assoc_id} from {unmapped_src}: {error}"
        );
        return NativeForwardOutcome {
            sent: false,
            fatal: connection.close_reason().is_some(),
        };
    }
    NativeForwardOutcome {
        sent: true,
        fatal: false,
    }
}

async fn flush_quic_udp_frames(
    quic_frames: &mut Vec<(Bytes, usize)>,
    session: &UdpSession,
    connection: &Connection,
    mut cancel: std::pin::Pin<&mut tokio_util::sync::WaitForCancellationFuture<'_>>,
    mut conn_closed: std::pin::Pin<&mut impl std::future::Future<Output = quinn::ConnectionError>>,
    mut write_sleep: std::pin::Pin<&mut tokio::time::Sleep>,
) -> (u64, u64, bool) {
    let assoc_id = session.inner.assoc_id;
    let idle_timeout = session.inner.reassembly_timeout;
    let mut deadline_armed = false;
    let mut sent_packets = 0u64;
    let mut sent_bytes = 0u64;

    for (encoded, payload_bytes) in quic_frames.drain(..) {
        if session.is_closed() {
            return (sent_packets, sent_bytes, true);
        }
        // `SendStream::drop` unconditionally calls `finish()` under `conn.state.lock()`, so
        // omitting a separate `stream.finish()?` before drop eliminates 1 lock + wake per frame.
        let write_fut = async {
            let mut stream = connection.open_uni().await?;
            stream.write_chunk(encoded).await?;
            Ok::<_, anyhow::Error>(())
        };
        tokio::pin!(write_fut);

        // Fast path: when the QUIC send window has space, `open_uni` + `write_chunk` complete
        // on the first poll without touching the Tokio timer wheel (`Instant::now()` + `reset`).
        let quick_res = {
            let mut quick_cx = std::task::Context::from_waker(std::task::Waker::noop());
            std::future::Future::poll(write_fut.as_mut(), &mut quick_cx)
        };
        let res = match quick_res {
            std::task::Poll::Ready(res) => res,
            std::task::Poll::Pending => {
                if !deadline_armed {
                    write_sleep
                        .as_mut()
                        .reset(tokio::time::Instant::now() + idle_timeout);
                    deadline_armed = true;
                }
                tokio::select! {
                    biased;
                    _ = cancel.as_mut() => return (sent_packets, sent_bytes, true),
                    _ = conn_closed.as_mut() => return (sent_packets, sent_bytes, true),
                    _ = write_sleep.as_mut() => {
                        debug!(
                            "Timed out writing TUIC QUIC UDP stream for assoc_id={assoc_id} after {:?}",
                            idle_timeout
                        );
                        return (sent_packets, sent_bytes, true);
                    }
                    res = write_fut.as_mut() => res,
                }
            }
        };
        match res {
            Ok(()) => {
                sent_packets += 1;
                sent_bytes += payload_bytes as u64;
            }
            Err(error) => {
                debug!("Failed to write TUIC QUIC UDP stream for assoc_id={assoc_id}: {error}");
                if connection.close_reason().is_some() {
                    return (sent_packets, sent_bytes, true);
                }
            }
        }
    }
    (sent_packets, sent_bytes, false)
}

async fn run_udp_recv_loop(
    socket: Arc<UdpSocket>,
    session: UdpSession,
    assoc_id: u16,
    relay_mode: UdpRelayMode,
    connection: Arc<Connection>,
) {
    const UDP_RECV_MAX_BATCHES_PER_WAKE: usize = 4;

    // Allocate lazily and check out batched recv buffers (`recvmmsg` on Linux, pooled 64 KiB
    // on non-Linux) only while readable so idle UDP associations hold 0 bytes of recv RAM.
    let mut encode_slab = BytesMut::new();
    let mut quic_frames = Vec::new();
    let idle_timeout = session.inner.reassembly_timeout;
    let idle_sleep = tokio::time::sleep(idle_timeout);
    let quic_write_sleep = tokio::time::sleep(idle_timeout);
    let cancel = session.inner.cancel.cancelled();
    let conn_closed = connection.closed();
    tokio::pin!(idle_sleep);
    tokio::pin!(quic_write_sleep);
    tokio::pin!(cancel);
    tokio::pin!(conn_closed);

    // Cache `max_datagram_size()` once (refreshing every 64 wakeups for PLPMTUD growth) instead
    // of acquiring `quinn::Connection::state.lock` on every single UDP socket wakeup.
    let mut cached_max_dgram = (relay_mode == UdpRelayMode::Native)
        .then(|| connection.max_datagram_size().unwrap_or(1200));
    let mut wake_count: u64 = 0;
    let mut last_mtu_refresh_ns: u64 = crate::common::coarse_now_ns();

    loop {
        tokio::select! {
            biased;
            _ = &mut cancel => break,
            _ = &mut conn_closed => break,
            result = socket.readable() => {
                if let Err(error) = result {
                    debug!("TUIC UDP socket readability error for assoc_id={assoc_id}: {error}");
                    break;
                }
            }
            _ = &mut idle_sleep => {
                let now = Instant::now();
                session.expire_fragments(now);
                if session.is_expired(now, idle_timeout) {
                    debug!("TUIC UDP association {assoc_id} expired due to inactivity");
                    break;
                }
                let next = tokio::time::Instant::now() + session.remaining_idle(now, idle_timeout);
                idle_sleep.as_mut().reset(next);
                continue;
            }
        }

        let mut burst_packets = 0u64;
        let mut burst_bytes = 0u64;
        let mut fatal = false;
        quic_frames.clear();

        let max_batches = if relay_mode == UdpRelayMode::Native {
            UDP_RECV_MAX_BATCHES_PER_WAKE
        } else {
            1
        };
        wake_count = wake_count.wrapping_add(1);
        if relay_mode == UdpRelayMode::Native {
            let now_ns = crate::common::coarse_now_ns();
            if (wake_count & 63) == 0 || now_ns.saturating_sub(last_mtu_refresh_ns) >= 1_000_000_000
            {
                cached_max_dgram = Some(connection.max_datagram_size().unwrap_or(1200));
                last_mtu_refresh_ns = now_ns;
            }
        }
        let native_max_datagram_size = cached_max_dgram;

        let drain_res = UdpRecvBatch::drain_batches(&socket, max_batches, |src, payload| {
            let unmapped_src = unmap_ipv4_mapped(src);
            let pkt_id = session.inner.next_pkt_id.fetch_add(1, Ordering::Relaxed);

            match relay_mode {
                UdpRelayMode::Native => {
                    let outcome = forward_native_udp_datagram(
                        &connection,
                        assoc_id,
                        pkt_id,
                        unmapped_src,
                        payload,
                        native_max_datagram_size,
                        &mut encode_slab,
                    );
                    if outcome.sent {
                        burst_packets += 1;
                        burst_bytes += payload.len() as u64;
                    }
                    if outcome.fatal {
                        fatal = true;
                        return RecvBatchControl::Stop;
                    }
                }
                UdpRelayMode::Quic => {
                    let payload_len = payload.len();
                    let mut remaining = payload_len;
                    if let Err(error) = Packet::encode_socket_packets_into(
                        payload,
                        assoc_id,
                        pkt_id,
                        unmapped_src,
                        None,
                        &mut encode_slab,
                        |encoded| {
                            // Attribute `payload_len` once to the first (and in QUIC mode, only)
                            // frame so `flush_quic_udp_frames` accounts exact delivered bytes.
                            let bytes_attr = std::mem::take(&mut remaining);
                            quic_frames.push((encoded, bytes_attr));
                        },
                    ) {
                        debug!(
                            "Failed to encode TUIC QUIC UDP response for assoc_id={assoc_id} from {unmapped_src}: {error}"
                        );
                    }
                }
            }
            if session.is_closed() {
                RecvBatchControl::Stop
            } else {
                RecvBatchControl::Continue
            }
        });
        if let Err(error) = drain_res {
            if is_transient_udp_recv_error(&error) {
                debug!("Ignoring transient TUIC UDP recv error for assoc_id={assoc_id}: {error}");
                if crate::net::util::is_non_draining_udp_recv_error(&error) {
                    tokio::select! {
                        biased;
                        _ = session.inner.cancel.cancelled() => break,
                        _ = tokio::time::sleep(Duration::from_millis(10)) => {}
                    }
                }
            } else {
                debug!("TUIC UDP socket recv error for assoc_id={assoc_id}: {error}");
                fatal = true;
            }
        }

        if relay_mode == UdpRelayMode::Quic && !quic_frames.is_empty() {
            let (sent_pkts, sent_bytes, quic_fatal) = flush_quic_udp_frames(
                &mut quic_frames,
                &session,
                &connection,
                cancel.as_mut(),
                conn_closed.as_mut(),
                quic_write_sleep.as_mut(),
            )
            .await;
            burst_packets += sent_pkts;
            burst_bytes += sent_bytes;
            if quic_fatal {
                fatal = true;
            }
        }

        if burst_packets > 0 {
            session.touch_if_active(Instant::now(), idle_timeout);
            if let Some(metrics) = &session.inner.metrics {
                metrics.tuic.record_udp_rx(
                    burst_packets,
                    burst_bytes,
                    session.inner.outgoing.as_ref(),
                );
            } else if let Some(outgoing) = &session.inner.outgoing {
                outgoing.add_rx(burst_bytes);
            }
            if let Some(user) = &session.inner.user {
                user.add_rx(burst_bytes);
                if user.has_rate_limit() {
                    tokio::select! {
                        biased;
                        _ = &mut cancel => break,
                        _ = &mut conn_closed => break,
                        _ = user.pace(burst_bytes) => {}
                    }
                }
            }
        }

        if fatal {
            break;
        }
    }

    // Always clean up and deregister the session on any exit path (idle expiry, socket error,
    // or QUIC close) so a dead receive loop can never black-hole return traffic indefinitely.
    session.close();
    session.remove_from_registry();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn touch_if_active_rejects_expired_sessions_without_mutexes() {
        let session = UdpSession::new();
        tokio::time::sleep(Duration::from_millis(5)).await;

        assert!(!session.touch_if_active(Instant::now(), Duration::from_millis(1)));
        assert!(session.touch_if_active(Instant::now(), Duration::from_secs(1)));
    }

    #[test]
    fn timestamp_updates_never_move_backwards() {
        let session = UdpSession::new();
        let start = Instant::now();

        assert!(session.touch_if_active(start + Duration::from_millis(2), Duration::from_secs(1)));
        let latest = session.inner.activity.last_active_nanos();
        assert!(session.touch_if_active(start + Duration::from_millis(1), Duration::from_secs(1)));
        assert_eq!(session.inner.activity.last_active_nanos(), latest);
    }

    #[test]
    fn coalesces_session_timestamp_updates() {
        let session = UdpSession::new();
        let timeout = Duration::from_secs(30);
        let start = Instant::now();

        assert!(session.touch_if_active(start + Duration::from_secs(1), timeout));
        let first_update = session.inner.activity.last_active_nanos();

        assert!(session.touch_if_active(start + Duration::from_millis(1_050), timeout));
        assert_eq!(session.inner.activity.last_active_nanos(), first_update);

        assert!(session.touch_if_active(start + Duration::from_millis(1_150), timeout));
        assert!(session.inner.activity.last_active_nanos() > first_update);
    }

    #[test]
    fn session_expiration_allows_touch_interval_slack() {
        let session = UdpSession::new();
        let timeout = Duration::from_secs(1);
        let start = Instant::now();

        assert!(session.touch_if_active(start + Duration::from_secs(1), timeout));
        assert!(!session.is_expired(start + Duration::from_millis(2_050), timeout));
        assert!(session.is_expired(start + Duration::from_millis(2_101), timeout));
    }

    #[tokio::test]
    async fn receives_large_udp_responses() {
        let responder = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let responder_addr = responder.local_addr().unwrap();
        let responder_task = tokio::spawn(async move {
            let mut buf = vec![0u8; UDP_RECEIVE_BUFFER_SIZE];
            for _ in 0..5 {
                let (len, peer) = responder.recv_from(&mut buf).await.unwrap();
                responder.send_to(&buf[..len], peer).await.unwrap();
            }
        });

        let session = UdpSession::new();
        let payload = vec![0x5a; 8_192];
        for _ in 0..5 {
            let response = session
                .send_and_recv(responder_addr, &payload)
                .await
                .unwrap();
            assert_eq!(response, payload);
        }

        responder_task.await.unwrap();
    }

    #[tokio::test]
    async fn concurrent_udp_requests_use_independent_sockets() {
        let responder = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let responder_addr = responder.local_addr().unwrap();
        let (peer_tx, mut peer_rx) = tokio::sync::mpsc::channel(2);
        let responder_task = tokio::spawn(async move {
            let mut replies = Vec::new();
            for _ in 0..2 {
                let mut buf = vec![0u8; UDP_RECEIVE_BUFFER_SIZE];
                let (len, peer) = responder.recv_from(&mut buf).await.unwrap();
                peer_tx.send(peer).await.unwrap();
                replies.push((peer, buf[..len].to_vec()));
            }

            for (peer, payload) in replies.into_iter().rev() {
                responder.send_to(&payload, peer).await.unwrap();
            }
        });

        let session = UdpSession::new();
        let first = tokio::spawn({
            let session = session.clone();
            async move {
                session
                    .send_and_recv(responder_addr, b"first")
                    .await
                    .unwrap()
            }
        });
        let second = tokio::spawn(async move {
            session
                .send_and_recv(responder_addr, b"second")
                .await
                .unwrap()
        });

        assert_eq!(first.await.unwrap(), b"first");
        assert_eq!(second.await.unwrap(), b"second");

        let first_peer = peer_rx.recv().await.unwrap();
        let second_peer = peer_rx.recv().await.unwrap();
        assert_ne!(first_peer, second_peer);
        responder_task.await.unwrap();
    }

    #[tokio::test]
    async fn handles_bursts_over_128_concurrent_udp_requests() {
        const REQUEST_COUNT: usize = 130;
        let responder = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let responder_addr = responder.local_addr().unwrap();
        let responder_task = tokio::spawn(async move {
            let mut replies = Vec::with_capacity(REQUEST_COUNT);
            let mut buf = vec![0u8; UDP_RECEIVE_BUFFER_SIZE];
            for _ in 0..REQUEST_COUNT {
                let (len, peer) = responder.recv_from(&mut buf).await.unwrap();
                replies.push((peer, buf[..len].to_vec()));
            }

            for (peer, payload) in replies.into_iter().rev() {
                responder.send_to(&payload, peer).await.unwrap();
            }
        });

        let session = UdpSession::with_reassembly_limits(
            1024,
            Duration::from_secs(30),
            Duration::from_secs(3),
        );
        let mut requests = Vec::with_capacity(REQUEST_COUNT);
        for value in 0..REQUEST_COUNT {
            let session = session.clone();
            requests.push(tokio::spawn(async move {
                let request = (value as u16).to_be_bytes();
                assert_eq!(
                    session
                        .send_and_recv(responder_addr, &request)
                        .await
                        .unwrap(),
                    request
                );
            }));
        }

        for request in requests {
            request.await.unwrap();
        }

        responder_task.await.unwrap();
    }

    #[tokio::test]
    async fn times_out_when_udp_peer_does_not_respond() {
        let responder = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let session = UdpSession::with_reassembly_limits(
            DEFAULT_MAX_REASSEMBLY_BYTES_PER_SESSION,
            DEFAULT_REASSEMBLY_TIMEOUT,
            Duration::from_millis(20),
        );

        let error = session
            .send_and_recv(responder.local_addr().unwrap(), b"request")
            .await
            .unwrap_err();

        assert!(error.to_string().contains("timed out"));
    }

    #[test]
    fn udp_session_weak_does_not_pin_active_metrics_after_drop() {
        let metrics = Arc::new(ServerMetrics::new());
        let session = UdpSession::with_metrics(
            DEFAULT_MAX_REASSEMBLY_BYTES_PER_SESSION,
            DEFAULT_REASSEMBLY_TIMEOUT,
            DEFAULT_SOCKET_TIMEOUT,
            Some(Arc::clone(&metrics)),
            42,
            None,
        );
        let weak = session.downgrade();
        assert_eq!(metrics.tuic.active_udp_sessions.load(Ordering::Relaxed), 1);
        assert!(weak.upgrade().is_some());

        drop(session);
        assert!(weak.upgrade().is_none());
        assert_eq!(metrics.tuic.active_udp_sessions.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn closed_udp_session_rejects_global_permit_acquisition() {
        let global = Arc::new(tokio::sync::Semaphore::new(1));
        let session = UdpSession::new().with_global_semaphore(Arc::clone(&global));
        session.close();
        assert!(session.is_closed());
        assert!(session.try_acquire_global_permit().is_err());
        assert_eq!(global.available_permits(), 1);
    }
}
