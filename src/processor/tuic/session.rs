use std::{
    collections::HashMap,
    net::{SocketAddr, SocketAddrV6},
    sync::{
        Arc, Weak,
        atomic::{AtomicU16, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::{Bytes, BytesMut};
use dashmap::DashMap;
use parking_lot::RwLock;
use quinn::Connection;
use tokio::net::UdpSocket;
use tokio::sync::OnceCell;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::config::DEFAULT_MAX_REASSEMBLY_BYTES_PER_SESSION;
use crate::metrics::{ActiveGuard, IncomingConnEntry, OutgoingConnGuard, ServerMetrics};
use crate::net::udp_batch::{UDP_BATCH_SIZE, UdpRecvBatch};
use crate::net::util::{FxBuildHasher, ProxyUdpSockets, bind_proxy_udp_sockets, unmap_ipv4_mapped};
use crate::protocol::tuic::{
    address::Address,
    command::packet::{MAX_UDP_PACKET_SIZE, Packet},
};

const DEFAULT_REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_SOCKET_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_INCOMPLETE_PACKETS_PER_SESSION: usize = 64;
#[cfg(test)]
const UDP_RECEIVE_BUFFER_SIZE: usize = u16::MAX as usize;
const UDP_PROXY_SOCKET_BUF_BYTES: usize = 4 * 1024 * 1024;
const MAX_SESSION_TOUCH_INTERVAL_NANOS: u64 = 100_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpRelayMode {
    Native,
    Quic,
}

fn duration_nanos(duration: Duration) -> u64 {
    duration.as_nanos().min(u64::MAX as u128) as u64
}

fn session_touch_interval_nanos(timeout: Duration) -> u64 {
    (duration_nanos(timeout) / 4).min(MAX_SESSION_TOUCH_INTERVAL_NANOS)
}

struct PersistentSockets {
    dual: Option<Arc<UdpSocket>>,
    v4: Option<Arc<UdpSocket>>,
    v6: Option<Arc<UdpSocket>>,
}

#[derive(Clone)]
pub struct UdpSession {
    inner: Arc<UdpSessionInner>,
}

pub struct UdpSessionInner {
    fragments: RwLock<FragmentStore>,
    max_reassembly_bytes: usize,
    reassembly_timeout: Duration,
    #[cfg(test)]
    socket_timeout: Duration,
    created_at: Instant,
    last_used: AtomicU64,
    next_pkt_id: AtomicU16,
    cancel: CancellationToken,
    sockets: OnceCell<PersistentSockets>,
    assoc_id: u16,
    registry: Option<Weak<DashMap<u16, UdpSession>>>,
    metrics: Option<Arc<ServerMetrics>>,
    outgoing: Option<OutgoingConnGuard>,
    _session_guard: Option<ActiveGuard>,
}

const MAX_TOTAL_FRAGMENTS_PER_SESSION: usize = 512;

struct FragmentStore {
    packets: HashMap<u16, FragmentedPacket, FxBuildHasher>,
    bytes: usize,
    total_fragments: usize,
    oldest_created_at: Option<Instant>,
}

impl Default for FragmentStore {
    fn default() -> Self {
        Self {
            packets: HashMap::with_hasher(FxBuildHasher),
            bytes: 0,
            total_fragments: 0,
            oldest_created_at: None,
        }
    }
}

const INLINE_FRAGMENT_SLOTS: usize = 8;

#[allow(clippy::large_enum_variant)]
enum FragmentSlots {
    Inline([Option<Bytes>; INLINE_FRAGMENT_SLOTS]),
    Spill(Vec<Option<Bytes>>),
}

impl FragmentSlots {
    #[inline]
    fn with_count(count: usize) -> Self {
        if count <= INLINE_FRAGMENT_SLOTS {
            Self::Inline([const { None }; INLINE_FRAGMENT_SLOTS])
        } else {
            Self::Spill(vec![None; count])
        }
    }

    #[inline]
    fn as_slice(&self, count: usize) -> &[Option<Bytes>] {
        match self {
            Self::Inline(arr) => &arr[..count],
            Self::Spill(vec) => vec.as_slice(),
        }
    }

    #[inline]
    fn as_mut_slice(&mut self, count: usize) -> &mut [Option<Bytes>] {
        match self {
            Self::Inline(arr) => &mut arr[..count],
            Self::Spill(vec) => vec.as_mut_slice(),
        }
    }
}

pub struct FragmentedPacket {
    fragment_count: u8,
    received_bitmap: u128,
    received: FragmentSlots,
    received_bytes: usize,
    created_at: Instant,
    address: Option<Address>,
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
        let now = Instant::now();
        let session_guard = metrics.as_ref().map(|m| m.tuic.track_udp_session());
        let outgoing = metrics.as_ref().map(|m| {
            let client_addr: Arc<str> = incoming
                .as_ref()
                .map(|i| Arc::clone(&i.peer_addr))
                .unwrap_or_else(|| Arc::from("unknown"));
            m.track_outgoing(
                "TUIC UDP",
                client_addr,
                format!("UDP Assoc #{assoc_id}"),
                "Active",
                incoming,
            )
        });
        Self {
            inner: Arc::new(UdpSessionInner {
                fragments: RwLock::new(FragmentStore::default()),
                max_reassembly_bytes,
                reassembly_timeout,
                #[cfg(test)]
                socket_timeout,
                created_at: now,
                last_used: AtomicU64::new(0),
                next_pkt_id: AtomicU16::new(0),
                cancel: CancellationToken::new(),
                sockets: OnceCell::new(),
                assoc_id,
                registry: None,
                metrics,
                outgoing,
                _session_guard: session_guard,
            }),
        }
    }

    pub fn with_registry(mut self, registry: Weak<DashMap<u16, UdpSession>>) -> Self {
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

    pub fn close(&self) {
        self.inner.cancel.cancel();
    }

    pub fn set_last_target_resolved(&self, address: &Address, resolved: SocketAddr) {
        let Some(outgoing) = &self.inner.outgoing else {
            return;
        };
        if outgoing.resolved_addr_matches(resolved) {
            return;
        }
        outgoing.set_target(address.to_string());
    }

    pub fn set_last_target_if_changed(
        &self,
        resolved: SocketAddr,
        make_target: impl FnOnce() -> String,
    ) {
        let Some(outgoing) = &self.inner.outgoing else {
            return;
        };
        if outgoing.resolved_addr_matches(resolved) {
            return;
        }
        outgoing.set_target(make_target());
    }

    fn record_tx(&self, remote_addr: SocketAddr, bytes: u64) {
        if let Some(metrics) = &self.inner.metrics {
            metrics.tuic.udp_packets_tx.fetch_add(1, Ordering::Relaxed);
            metrics.tuic.bytes_tx.fetch_add(bytes, Ordering::Relaxed);
        }
        if let Some(outgoing) = &self.inner.outgoing {
            outgoing.set_resolved_addr(remote_addr);
            outgoing.add_tx(bytes);
        }
    }

    /// Attempts a non-blocking, zero-spawn send on an already-initialized persistent UDP socket.
    /// Returns `Ok(true)` if sent immediately, or `Ok(false)` when the caller should fall back
    /// to the async `send_packet` path (first packet socket init or `WouldBlock`).
    pub fn try_send_packet_fast(
        &self,
        remote_addr: SocketAddr,
        data: &[u8],
    ) -> anyhow::Result<bool> {
        if self.inner.cancel.is_cancelled() {
            anyhow::bail!("TUIC UDP association {} is closed", self.inner.assoc_id);
        }
        let Some(sockets) = self.inner.sockets.get() else {
            return Ok(false);
        };

        let send_result = if let Some(dual) = sockets.dual.as_ref() {
            let destination = match remote_addr {
                SocketAddr::V4(v4) => {
                    SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
                }
                SocketAddr::V6(_) => remote_addr,
            };
            dual.try_send_to(data, destination)
        } else {
            match remote_addr {
                SocketAddr::V4(_) => {
                    let socket = sockets.v4.as_ref().ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::NetworkUnreachable,
                            "IPv4 UDP socket unavailable",
                        )
                    })?;
                    socket.try_send_to(data, remote_addr)
                }
                SocketAddr::V6(_) => {
                    let socket = sockets.v6.as_ref().ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::NetworkUnreachable,
                            "IPv6 UDP socket unavailable",
                        )
                    })?;
                    socket.try_send_to(data, remote_addr)
                }
            }
        };

        match send_result {
            Ok(sent) => {
                self.touch_if_active(Instant::now(), self.inner.reassembly_timeout);
                self.record_tx(remote_addr, sent as u64);
                Ok(true)
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => Ok(false),
            Err(err) => Err(err.into()),
        }
    }

    pub fn touch_if_active(&self, now: Instant, timeout: Duration) -> bool {
        if self.inner.cancel.is_cancelled() {
            return false;
        }
        let now = self.elapsed_nanos(now);
        let last_used = self.inner.last_used.load(Ordering::Relaxed);
        let age = now.saturating_sub(last_used);
        let timeout_nanos = duration_nanos(timeout);
        let touch_interval = session_touch_interval_nanos(timeout);
        if age >= timeout_nanos.saturating_add(touch_interval) {
            return false;
        }

        if age >= touch_interval {
            self.inner.last_used.fetch_max(now, Ordering::Relaxed);
        }
        true
    }

    pub fn is_expired(&self, now: Instant, timeout: Duration) -> bool {
        if self.inner.cancel.is_cancelled() {
            return true;
        }
        let age = self
            .elapsed_nanos(now)
            .saturating_sub(self.inner.last_used.load(Ordering::Relaxed));
        age >= duration_nanos(timeout).saturating_add(session_touch_interval_nanos(timeout))
    }

    fn remaining_idle(&self, now: Instant, timeout: Duration) -> Duration {
        let age = self
            .elapsed_nanos(now)
            .saturating_sub(self.inner.last_used.load(Ordering::Relaxed));
        let deadline =
            duration_nanos(timeout).saturating_add(session_touch_interval_nanos(timeout));
        Duration::from_nanos(deadline.saturating_sub(age).max(1_000_000))
    }

    fn elapsed_nanos(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.inner.created_at)
            .as_nanos()
            .min(u64::MAX as u128) as u64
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
        if self.inner.cancel.is_cancelled() {
            anyhow::bail!("TUIC UDP association {assoc_id} is closed");
        }
        let sockets = self
            .inner
            .sockets
            .get_or_try_init(|| async {
                init_persistent_sockets(self.clone(), assoc_id, relay_mode, connection).await
            })
            .await?;

        self.touch_if_active(Instant::now(), self.inner.reassembly_timeout);

        if let Some(dual) = sockets.dual.as_ref() {
            let destination = match remote_addr {
                SocketAddr::V4(v4) => {
                    SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
                }
                SocketAddr::V6(_) => remote_addr,
            };
            let sent = dual.send_to(data, destination).await?;
            self.record_tx(remote_addr, sent as u64);
            return Ok(());
        }

        let sent = match remote_addr {
            SocketAddr::V4(_) => {
                let socket = sockets.v4.as_ref().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::NetworkUnreachable,
                        "IPv4 UDP socket unavailable",
                    )
                })?;
                socket.send_to(data, remote_addr).await?
            }
            SocketAddr::V6(_) => {
                let socket = sockets.v6.as_ref().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::NetworkUnreachable,
                        "IPv6 UDP socket unavailable",
                    )
                })?;
                socket.send_to(data, remote_addr).await?
            }
        };
        self.record_tx(remote_addr, sent as u64);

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
        let mut fragments = self.inner.fragments.write();
        if let Some(oldest) = fragments.oldest_created_at
            && now.saturating_duration_since(oldest) >= self.inner.reassembly_timeout
        {
            fragments.expire(now, self.inner.reassembly_timeout);
        }
    }

    /// Inserts a fragment and, if this completes the packet, extracts and reassembles it
    /// atomically under the same write lock so no concurrent packet or expiration sweep can
    /// race between completion and extraction.
    pub fn accept_and_take(
        &self,
        packet: Packet,
    ) -> anyhow::Result<Option<(Bytes, Option<Address>)>> {
        let mut fragments = self.inner.fragments.write();
        let Some(completed_id) = accept_locked(
            &mut fragments,
            packet,
            self.inner.max_reassembly_bytes,
            self.inner.reassembly_timeout,
        )?
        else {
            return Ok(None);
        };
        Ok(take_locked(&mut fragments, completed_id))
    }

    pub fn accept(&self, packet: Packet) -> anyhow::Result<Option<u16>> {
        let mut fragments = self.inner.fragments.write();
        accept_locked(
            &mut fragments,
            packet,
            self.inner.max_reassembly_bytes,
            self.inner.reassembly_timeout,
        )
    }

    pub fn take_fragmented_packet(&self, pkt_id: u16) -> Option<(Bytes, Option<Address>)> {
        let mut fragments = self.inner.fragments.write();
        take_locked(&mut fragments, pkt_id)
    }
}

fn remove_packet_locked(fragments: &mut FragmentStore, packet_id: u16) -> Option<FragmentedPacket> {
    let removed = fragments.packets.remove(&packet_id)?;
    fragments.bytes -= removed.received_bytes;
    fragments.total_fragments = fragments
        .total_fragments
        .saturating_sub(removed.received_bitmap.count_ones() as usize);
    if fragments.packets.is_empty() {
        fragments.oldest_created_at = None;
    } else if fragments.oldest_created_at == Some(removed.created_at) {
        fragments.oldest_created_at = fragments.packets.values().map(|p| p.created_at).min();
    }
    Some(removed)
}

fn accept_locked(
    fragments: &mut FragmentStore,
    packet: Packet,
    max_reassembly_bytes: usize,
    reassembly_timeout: Duration,
) -> anyhow::Result<Option<u16>> {
    packet.validate_fragmentation()?;
    if packet.frag_total == 1 {
        anyhow::bail!("Single-fragment packets do not need reassembly");
    }
    // Per TUIC v5 spec, only fragment 0 carries the destination address; non-zero fragments
    // must use `Address::None` and cannot overwrite or hijack the packet destination.
    if packet.frag_id > 0 && !matches!(packet.address, Address::None) {
        anyhow::bail!("Non-zero TUIC fragment must not carry a destination address");
    }
    let packet_address =
        (packet.frag_id == 0 && !matches!(packet.address, Address::None)).then_some(packet.address);

    let now = Instant::now();
    if let Some(oldest) = fragments.oldest_created_at
        && now.saturating_duration_since(oldest) >= reassembly_timeout
    {
        fragments.expire(now, reassembly_timeout);
    }
    let packet_id = packet.pkt_id;
    let fragment_index = packet.frag_id as usize;
    let payload_size = packet.payload.len();
    // Detach the stored payload from the incoming QUIC/GRO `Bytes` receive buffer so
    // tiny fragments cannot pin megabytes of underlying receive buffers across the session.
    let detached_payload = if packet.payload.is_empty() {
        Bytes::new()
    } else {
        Bytes::copy_from_slice(&packet.payload)
    };

    if let Some(existing) = fragments.packets.get(&packet_id) {
        let frag_count = existing.fragment_count as usize;
        if existing.fragment_count != packet.frag_total {
            remove_packet_locked(fragments, packet_id);
            anyhow::bail!("Inconsistent fragment count for TUIC packet {packet_id}");
        }
        let address_missing = existing.address.is_none();
        let duplicate = existing.received.as_slice(frag_count)[fragment_index].is_some();
        let received_bytes = existing.received_bytes;
        let is_complete = existing.received_bitmap.count_ones() as u8 == existing.fragment_count;

        if address_missing && let Some(address) = packet_address {
            fragments
                .packets
                .get_mut(&packet_id)
                .expect("entry exists")
                .address = Some(address);
        }
        if duplicate {
            return Ok(is_complete.then_some(packet_id));
        }

        if received_bytes.saturating_add(payload_size) > MAX_UDP_PACKET_SIZE {
            remove_packet_locked(fragments, packet_id);
            anyhow::bail!("Reassembled TUIC UDP payload exceeds the maximum size");
        }

        if fragments.bytes.saturating_add(payload_size) > max_reassembly_bytes {
            remove_packet_locked(fragments, packet_id);
            anyhow::bail!("TUIC reassembly byte limit exceeded");
        }
        if fragments.total_fragments >= MAX_TOTAL_FRAGMENTS_PER_SESSION {
            remove_packet_locked(fragments, packet_id);
            anyhow::bail!("TUIC reassembly fragment count limit exceeded");
        }

        let completed = {
            let fragment = fragments
                .packets
                .get_mut(&packet_id)
                .expect("entry checked above");
            fragment.received.as_mut_slice(frag_count)[fragment_index] = Some(detached_payload);
            fragment.received_bitmap |= 1u128 << packet.frag_id;
            fragment.received_bytes += payload_size;
            fragment.received_bitmap.count_ones() as u8 == fragment.fragment_count
        };
        fragments.bytes += payload_size;
        fragments.total_fragments += 1;

        return Ok(completed.then_some(packet_id));
    }

    if fragments.packets.len() >= MAX_INCOMPLETE_PACKETS_PER_SESSION {
        anyhow::bail!("Too many incomplete TUIC packets in one session");
    }
    if fragments.bytes.saturating_add(payload_size) > max_reassembly_bytes {
        anyhow::bail!("TUIC reassembly byte limit exceeded");
    }
    if fragments.total_fragments >= MAX_TOTAL_FRAGMENTS_PER_SESSION {
        anyhow::bail!("TUIC reassembly fragment count limit exceeded");
    }

    let frag_count = packet.frag_total as usize;
    let mut received = FragmentSlots::with_count(frag_count);
    received.as_mut_slice(frag_count)[fragment_index] = Some(detached_payload);
    let bit = 1u128 << packet.frag_id;
    fragments.bytes += payload_size;
    fragments.total_fragments += 1;
    if fragments.oldest_created_at.is_none() {
        fragments.oldest_created_at = Some(now);
    }
    fragments.packets.insert(
        packet_id,
        FragmentedPacket {
            fragment_count: packet.frag_total,
            received_bitmap: bit,
            received,
            received_bytes: payload_size,
            created_at: now,
            address: packet_address,
        },
    );

    Ok(None)
}

fn take_locked(fragments: &mut FragmentStore, pkt_id: u16) -> Option<(Bytes, Option<Address>)> {
    let mut frag_pkt = remove_packet_locked(fragments, pkt_id)?;
    let address = frag_pkt.address;
    let count = frag_pkt.fragment_count as usize;
    if count == 0 {
        return None;
    }

    if count == 1 {
        let slot = frag_pkt.received.as_mut_slice(1)[0].take();
        return slot.map(|bytes| (bytes, address));
    }

    let mut assembled = BytesMut::with_capacity(frag_pkt.received_bytes);
    for slot in frag_pkt.received.as_mut_slice(count) {
        if let Some(bytes) = slot.take() {
            assembled.extend_from_slice(&bytes);
        }
    }
    Some((assembled.freeze(), address))
}

async fn init_persistent_sockets(
    session: UdpSession,
    assoc_id: u16,
    relay_mode: UdpRelayMode,
    connection: Arc<Connection>,
) -> anyhow::Result<PersistentSockets> {
    match bind_proxy_udp_sockets(UDP_PROXY_SOCKET_BUF_BYTES)? {
        ProxyUdpSockets::Dual(dual_sock) => {
            tokio::spawn(run_udp_recv_loop(
                Arc::clone(&dual_sock),
                session,
                assoc_id,
                relay_mode,
                connection,
            ));
            Ok(PersistentSockets {
                dual: Some(dual_sock),
                v4: None,
                v6: None,
            })
        }
        ProxyUdpSockets::Split { v4, v6 } => {
            if let Some(socket) = &v4 {
                tokio::spawn(run_udp_recv_loop(
                    Arc::clone(socket),
                    session.clone(),
                    assoc_id,
                    relay_mode,
                    Arc::clone(&connection),
                ));
            }
            if let Some(socket) = &v6 {
                tokio::spawn(run_udp_recv_loop(
                    Arc::clone(socket),
                    session,
                    assoc_id,
                    relay_mode,
                    connection,
                ));
            }
            Ok(PersistentSockets { dual: None, v4, v6 })
        }
    }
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
    tokio::pin!(idle_sleep);

    loop {
        tokio::select! {
            biased;
            _ = session.inner.cancel.cancelled() => break,
            _ = connection.closed() => break,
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

        let mut batch = UdpRecvBatch::acquire();
        let mut burst_packets = 0u64;
        let mut burst_bytes = 0u64;
        let mut fatal = false;
        quic_frames.clear();

        let max_batches = if relay_mode == UdpRelayMode::Native {
            UDP_RECV_MAX_BATCHES_PER_WAKE
        } else {
            1
        };
        let native_max_datagram_size = (relay_mode == UdpRelayMode::Native)
            .then(|| connection.max_datagram_size().unwrap_or(1200));

        for _ in 0..max_batches {
            if session.inner.cancel.is_cancelled() {
                break;
            }
            let recv_res = batch.recv_batch(&socket, UDP_BATCH_SIZE, |src, payload| {
                burst_packets += 1;
                burst_bytes += payload.len() as u64;
                let unmapped_src = unmap_ipv4_mapped(src);
                let pkt_id = session.inner.next_pkt_id.fetch_add(1, Ordering::Relaxed);

                match relay_mode {
                    UdpRelayMode::Native => {
                        let mut send_error: Option<anyhow::Error> = None;
                        if let Err(error) = Packet::encode_socket_packets_into(
                            payload,
                            assoc_id,
                            pkt_id,
                            unmapped_src,
                            native_max_datagram_size,
                            &mut encode_slab,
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
                            if connection.close_reason().is_some() {
                                fatal = true;
                                return false;
                            }
                        }
                    }
                    UdpRelayMode::Quic => {
                        if let Err(error) = Packet::encode_socket_packets_into(
                            payload,
                            assoc_id,
                            pkt_id,
                            unmapped_src,
                            None,
                            &mut encode_slab,
                            |encoded| quic_frames.push(encoded),
                        ) {
                            debug!(
                                "Failed to encode TUIC QUIC UDP response for assoc_id={assoc_id} from {unmapped_src}: {error}"
                            );
                        }
                    }
                }
                !session.inner.cancel.is_cancelled()
            });

            match recv_res {
                #[cfg(not(target_os = "linux"))]
                Ok(n) if n < UDP_BATCH_SIZE || fatal => break,
                #[cfg(target_os = "linux")]
                Ok(_) if fatal => break,
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => {
                    debug!("TUIC UDP socket recv error for assoc_id={assoc_id}: {error}");
                    fatal = true;
                    break;
                }
            }
        }
        // Return the pooled batch buffer before any async QUIC stream writes.
        drop(batch);

        if relay_mode == UdpRelayMode::Quic && !quic_frames.is_empty() {
            for encoded in quic_frames.drain(..) {
                if session.inner.cancel.is_cancelled() || connection.close_reason().is_some() {
                    fatal = true;
                    break;
                }
                let write_fut = async {
                    let mut stream = connection.open_uni().await?;
                    stream.write_chunk(encoded).await?;
                    stream.finish()?;
                    Ok::<_, anyhow::Error>(())
                };
                let outcome = tokio::select! {
                    biased;
                    _ = session.inner.cancel.cancelled() => {
                        fatal = true;
                        break;
                    }
                    _ = connection.closed() => {
                        fatal = true;
                        break;
                    }
                    res = tokio::time::timeout(idle_timeout, write_fut) => res,
                };
                match outcome {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => {
                        debug!(
                            "Failed to write TUIC QUIC UDP stream for assoc_id={assoc_id}: {error}"
                        );
                        if connection.close_reason().is_some() {
                            fatal = true;
                            break;
                        }
                    }
                    Err(_) => {
                        debug!(
                            "Timed out writing TUIC QUIC UDP stream for assoc_id={assoc_id} after {:?}",
                            idle_timeout
                        );
                        fatal = true;
                        break;
                    }
                }
            }
        }

        if burst_packets > 0 {
            session.touch_if_active(Instant::now(), idle_timeout);
            if let Some(metrics) = &session.inner.metrics {
                metrics
                    .tuic
                    .udp_packets_rx
                    .fetch_add(burst_packets, Ordering::Relaxed);
                metrics
                    .tuic
                    .bytes_rx
                    .fetch_add(burst_bytes, Ordering::Relaxed);
            }
            if let Some(outgoing) = &session.inner.outgoing {
                outgoing.add_rx(burst_bytes);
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

impl FragmentStore {
    fn expire(&mut self, now: Instant, timeout: Duration) {
        let mut expired_bytes = 0;
        let mut expired_fragments = 0;
        let mut oldest: Option<Instant> = None;
        self.packets.retain(|_, packet| {
            if now.saturating_duration_since(packet.created_at) >= timeout {
                expired_bytes += packet.received_bytes;
                expired_fragments += packet.received_bitmap.count_ones() as usize;
                false
            } else {
                oldest = Some(match oldest {
                    Some(prev) => prev.min(packet.created_at),
                    None => packet.created_at,
                });
                true
            }
        });
        self.bytes -= expired_bytes;
        self.total_fragments = self.total_fragments.saturating_sub(expired_fragments);
        self.oldest_created_at = oldest;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::tuic::{command::CommandType, header::Header};
    use std::net::SocketAddr;

    fn packet(pkt_id: u16, frag_total: u8, frag_id: u8, payload: &[u8]) -> Packet {
        packet_with_address(pkt_id, frag_total, frag_id, payload, Address::None)
    }

    fn packet_with_address(
        pkt_id: u16,
        frag_total: u8,
        frag_id: u8,
        payload: &[u8],
        address: Address,
    ) -> Packet {
        Packet {
            header: Header::new(CommandType::Packet),
            assoc_id: 1,
            pkt_id,
            frag_total,
            frag_id,
            size: payload.len() as u16,
            address,
            payload: Bytes::copy_from_slice(payload),
        }
    }

    #[test]
    fn rejects_fragment_index_out_of_range() {
        let session = UdpSession::new();

        assert!(session.accept(packet(1, 2, 2, b"x")).is_err());
        assert!(
            packet(
                1,
                crate::protocol::tuic::command::packet::MAX_FRAGMENT_COUNT + 1,
                0,
                b"x"
            )
            .validate_fragmentation()
            .is_err()
        );
        assert!(session.inner.fragments.read().packets.is_empty());
    }

    #[test]
    fn enforces_session_reassembly_byte_limit_across_multiple_packets() {
        let session =
            UdpSession::with_reassembly_limits(5, Duration::from_secs(30), DEFAULT_SOCKET_TIMEOUT);

        assert_eq!(session.accept(packet(10, 2, 0, b"abc")).unwrap(), None);
        assert!(session.accept(packet(11, 2, 0, b"def")).is_err());
        assert_eq!(session.inner.fragments.read().packets.len(), 1);
        assert_eq!(session.inner.fragments.read().bytes, 3);
    }

    #[test]
    fn reassembles_fragments_and_releases_capacity() {
        let session =
            UdpSession::with_reassembly_limits(16, Duration::from_secs(30), DEFAULT_SOCKET_TIMEOUT);

        assert_eq!(session.accept(packet(2, 2, 1, b"world")).unwrap(), None);
        assert_eq!(session.accept(packet(2, 2, 0, b"hello ")).unwrap(), Some(2));
        assert_eq!(
            session.take_fragmented_packet(2).unwrap().0.as_ref(),
            b"hello world"
        );
        assert_eq!(session.inner.fragments.read().bytes, 0);
    }

    #[test]
    fn interleaved_fragment_packets_keep_their_own_destination() {
        let session = UdpSession::new();
        let first_address = SocketAddr::from(([192, 0, 2, 1], 53));
        let second_address = SocketAddr::from(([192, 0, 2, 2], 53));

        assert_eq!(
            session
                .accept(packet_with_address(
                    10,
                    2,
                    0,
                    b"first ",
                    Address::Socket(first_address)
                ))
                .unwrap(),
            None
        );
        assert_eq!(
            session
                .accept(packet_with_address(
                    11,
                    2,
                    0,
                    b"second ",
                    Address::Socket(second_address)
                ))
                .unwrap(),
            None
        );
        assert_eq!(
            session
                .accept(packet_with_address(10, 2, 1, b"packet", Address::None))
                .unwrap(),
            Some(10)
        );

        let (payload, address) = session.take_fragmented_packet(10).unwrap();
        assert_eq!(payload.as_ref(), b"first packet");
        assert!(matches!(
            address,
            Some(Address::Socket(addr)) if addr == first_address
        ));
    }

    #[test]
    fn drops_assembly_that_exceeds_byte_limit() {
        let session =
            UdpSession::with_reassembly_limits(2, Duration::from_secs(30), DEFAULT_SOCKET_TIMEOUT);

        assert_eq!(session.accept(packet(3, 2, 0, b"ab")).unwrap(), None);
        assert!(session.accept(packet(3, 2, 1, b"c")).is_err());
        assert!(session.inner.fragments.read().packets.is_empty());
        assert_eq!(session.inner.fragments.read().bytes, 0);
    }

    #[test]
    fn drops_assembly_that_exceeds_udp_payload_limit() {
        let session = UdpSession::with_reassembly_limits(
            100_000,
            Duration::from_secs(30),
            DEFAULT_SOCKET_TIMEOUT,
        );
        let payload = vec![0; 40_000];

        assert_eq!(session.accept(packet(5, 2, 0, &payload)).unwrap(), None);
        assert!(session.accept(packet(5, 2, 1, &payload)).is_err());
        assert!(session.inner.fragments.read().packets.is_empty());
        assert_eq!(session.inner.fragments.read().bytes, 0);
    }

    #[test]
    fn drops_assembly_with_inconsistent_fragment_count() {
        let session = UdpSession::new();

        assert_eq!(session.accept(packet(6, 2, 0, b"a")).unwrap(), None);
        assert!(session.accept(packet(6, 3, 1, b"b")).is_err());
        assert!(session.inner.fragments.read().packets.is_empty());
        assert_eq!(session.inner.fragments.read().bytes, 0);
    }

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
        let latest = session.inner.last_used.load(Ordering::Relaxed);
        assert!(session.touch_if_active(start + Duration::from_millis(1), Duration::from_secs(1)));
        assert_eq!(session.inner.last_used.load(Ordering::Relaxed), latest);
    }

    #[test]
    fn coalesces_session_timestamp_updates() {
        let session = UdpSession::new();
        let timeout = Duration::from_secs(30);
        let start = Instant::now();

        assert!(session.touch_if_active(start + Duration::from_secs(1), timeout));
        let first_update = session.inner.last_used.load(Ordering::Relaxed);

        assert!(session.touch_if_active(start + Duration::from_millis(1_050), timeout));
        assert_eq!(
            session.inner.last_used.load(Ordering::Relaxed),
            first_update
        );

        assert!(session.touch_if_active(start + Duration::from_millis(1_150), timeout));
        assert!(session.inner.last_used.load(Ordering::Relaxed) > first_update);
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
    async fn expires_incomplete_assemblies() {
        let session = UdpSession::with_reassembly_limits(
            16,
            Duration::from_millis(1),
            DEFAULT_SOCKET_TIMEOUT,
        );

        assert_eq!(session.accept(packet(4, 2, 0, b"a")).unwrap(), None);
        tokio::time::sleep(Duration::from_millis(5)).await;

        assert_eq!(session.accept(packet(4, 3, 0, b"b")).unwrap(), None);
        assert_eq!(session.inner.fragments.read().packets.len(), 1);
        assert_eq!(session.inner.fragments.read().bytes, 1);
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
}
