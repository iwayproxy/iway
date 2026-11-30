use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::{Bytes, BytesMut};
use parking_lot::RwLock;
use tokio::net::UdpSocket;

use crate::config::DEFAULT_MAX_REASSEMBLY_BYTES_PER_SESSION;
use crate::protocol::tuic::{
    address::Address,
    command::packet::{MAX_UDP_PACKET_SIZE, Packet},
};

const DEFAULT_REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_SOCKET_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_INCOMPLETE_PACKETS_PER_SESSION: usize = 64;
const UDP_RECEIVE_BUFFER_SIZE: usize = u16::MAX as usize;
const MAX_SESSION_TOUCH_INTERVAL_NANOS: u64 = 100_000_000;

fn duration_nanos(duration: Duration) -> u64 {
    duration.as_nanos().min(u64::MAX as u128) as u64
}

fn session_touch_interval_nanos(timeout: Duration) -> u64 {
    (duration_nanos(timeout) / 4).min(MAX_SESSION_TOUCH_INTERVAL_NANOS)
}

#[derive(Clone)]
pub struct UdpSession {
    inner: Arc<UdpSessionInner>,
}

pub struct UdpSessionInner {
    fragments: RwLock<FragmentStore>,
    max_reassembly_bytes: usize,
    reassembly_timeout: Duration,
    socket_timeout: Duration,
    created_at: Instant,
    last_used: AtomicU64,
}

#[derive(Default)]
struct FragmentStore {
    packets: HashMap<u16, FragmentedPacket>,
    bytes: usize,
}

pub struct FragmentedPacket {
    fragment_count: u8,
    received_bitmap: u128,
    received: Vec<Option<Bytes>>,
    received_bytes: usize,
    created_at: Instant,
    address: Option<Arc<Address>>,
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
        let now = Instant::now();
        Self {
            inner: Arc::new(UdpSessionInner {
                fragments: RwLock::new(FragmentStore::default()),
                max_reassembly_bytes,
                reassembly_timeout,
                socket_timeout,
                created_at: now,
                last_used: AtomicU64::new(0),
            }),
        }
    }

    pub fn touch_if_active(&self, now: Instant, timeout: Duration) -> bool {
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
        let age = self
            .elapsed_nanos(now)
            .saturating_sub(self.inner.last_used.load(Ordering::Relaxed));
        age >= duration_nanos(timeout).saturating_add(session_touch_interval_nanos(timeout))
    }

    fn elapsed_nanos(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.inner.created_at)
            .as_nanos()
            .min(u64::MAX as u128) as u64
    }

    pub async fn send_and_recv(
        &self,
        remote_addr: std::net::SocketAddr,
        data: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        let deadline = tokio::time::Instant::now() + self.inner.socket_timeout;
        let bind_addr = match remote_addr {
            std::net::SocketAddr::V4(_) => "0.0.0.0:0",
            std::net::SocketAddr::V6(_) => "[::]:0",
        };

        tokio::time::timeout_at(deadline, async {
            let socket = UdpSocket::bind(bind_addr).await?;
            socket.send_to(data, remote_addr).await?;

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

    pub fn accept(&self, packet: Packet) -> anyhow::Result<Option<u16>> {
        packet.validate_fragmentation()?;
        if packet.frag_total == 1 {
            anyhow::bail!("Single-fragment packets do not need reassembly");
        }

        let packet_address =
            (!matches!(*packet.address, Address::None)).then(|| Arc::clone(&packet.address));

        let now = Instant::now();
        let mut fragments = self.inner.fragments.write();
        fragments.expire(now, self.inner.reassembly_timeout);
        let packet_id = packet.pkt_id;
        let fragment_index = packet.frag_id as usize;
        let payload_size = packet.payload.len();

        if let Some(existing) = fragments.packets.get(&packet_id) {
            if existing.fragment_count != packet.frag_total {
                let removed = fragments.packets.remove(&packet_id).expect("entry exists");
                fragments.bytes -= removed.received_bytes;
                anyhow::bail!("Inconsistent fragment count for TUIC packet {packet_id}");
            }
            let address_missing = existing.address.is_none();
            let duplicate = existing.received[fragment_index].is_some();
            let received_bytes = existing.received_bytes;
            let is_complete =
                existing.received_bitmap.count_ones() as u8 == existing.fragment_count;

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
                let removed = fragments.packets.remove(&packet_id).expect("entry exists");
                fragments.bytes -= removed.received_bytes;
                anyhow::bail!("Reassembled TUIC UDP payload exceeds the maximum size");
            }

            if fragments.bytes.saturating_add(payload_size) > self.inner.max_reassembly_bytes {
                let removed = fragments.packets.remove(&packet_id).expect("entry exists");
                fragments.bytes -= removed.received_bytes;
                anyhow::bail!("TUIC reassembly byte limit exceeded");
            }

            let completed = {
                let fragment = fragments
                    .packets
                    .get_mut(&packet_id)
                    .expect("entry checked above");
                fragment.received[fragment_index] = Some(packet.payload);
                fragment.received_bitmap |= 1u128 << packet.frag_id;
                fragment.received_bytes += payload_size;
                fragment.received_bitmap.count_ones() as u8 == fragment.fragment_count
            };
            fragments.bytes += payload_size;

            return Ok(completed.then_some(packet_id));
        }

        if fragments.packets.len() >= MAX_INCOMPLETE_PACKETS_PER_SESSION {
            anyhow::bail!("Too many incomplete TUIC packets in one session");
        }
        if payload_size > self.inner.max_reassembly_bytes {
            anyhow::bail!("TUIC reassembly byte limit exceeded");
        }

        let mut received = vec![None; packet.frag_total as usize];
        received[fragment_index] = Some(packet.payload);
        let bit = 1u128 << packet.frag_id;
        fragments.bytes += payload_size;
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

    pub fn take_fragmented_packet(&self, pkt_id: u16) -> Option<(Bytes, Option<Arc<Address>>)> {
        let mut fragments = self.inner.fragments.write();

        if let Some(frag_pkt) = fragments.packets.remove(&pkt_id) {
            fragments.bytes -= frag_pkt.received_bytes;
            let address = frag_pkt.address;
            if frag_pkt.received.is_empty() {
                return None;
            }

            if frag_pkt.received.len() == 1 {
                if let Some(Some(bytes)) = frag_pkt.received.into_iter().next() {
                    return Some((bytes, address));
                }
                return None;
            }

            let total_size: usize = frag_pkt
                .received
                .iter()
                .filter_map(|b| b.as_ref().map(|x| x.len()))
                .sum();

            let mut assembled = BytesMut::with_capacity(total_size);
            for bytes in frag_pkt.received.into_iter().flatten() {
                assembled.extend_from_slice(&bytes);
            }
            Some((assembled.freeze(), address))
        } else {
            None
        }
    }
}

impl FragmentStore {
    fn expire(&mut self, now: Instant, timeout: Duration) {
        let mut expired_bytes = 0;
        self.packets.retain(|_, packet| {
            if now.duration_since(packet.created_at) >= timeout {
                expired_bytes += packet.received_bytes;
                false
            } else {
                true
            }
        });
        self.bytes -= expired_bytes;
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
            address: Arc::new(address),
            payload: Bytes::copy_from_slice(payload),
        }
    }

    #[test]
    fn rejects_fragment_index_out_of_range() {
        let session = UdpSession::new();

        assert!(session.accept(packet(1, 2, 2, b"x")).is_err());
        assert!(packet(1, 56, 0, b"x").validate_fragmentation().is_err());
        assert!(session.inner.fragments.read().packets.is_empty());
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
            address.as_deref(),
            Some(Address::Socket(addr)) if *addr == first_address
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
