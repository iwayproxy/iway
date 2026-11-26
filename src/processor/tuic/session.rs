use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::{Bytes, BytesMut};
use parking_lot::{Mutex as ParkingMutex, RwLock};
use tokio::net::UdpSocket;
use tokio::sync::Mutex as AsyncMutex;

use crate::config::DEFAULT_MAX_REASSEMBLY_BYTES_PER_SESSION;
use crate::protocol::tuic::{
    address::Address,
    command::packet::{MAX_UDP_PACKET_SIZE, Packet},
};

const DEFAULT_REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_SOCKET_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_INCOMPLETE_PACKETS_PER_SESSION: usize = 64;
const UDP_SOCKET_POOL_SIZE: usize = 4;
const UDP_RECEIVE_BUFFER_SIZE: usize = u16::MAX as usize;

#[derive(Clone)]
pub struct UdpSession {
    inner: Arc<UdpSessionInner>,
}

pub struct UdpSessionInner {
    fragments: RwLock<FragmentStore>,
    address: RwLock<Option<Arc<Address>>>,
    max_reassembly_bytes: usize,
    reassembly_timeout: Duration,
    socket_timeout: Duration,
    last_used: ParkingMutex<Instant>,
    udp_sockets: [UdpSocketSlot; UDP_SOCKET_POOL_SIZE],
    next_udp_socket: AtomicUsize,
}

struct UdpSocketSlot {
    ipv4: AsyncMutex<UdpSocketState>,
    ipv6: AsyncMutex<UdpSocketState>,
}

#[derive(Default)]
struct UdpSocketState {
    socket: Option<UdpSocket>,
    receive_buffer: Vec<u8>,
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
                address: RwLock::new(None),
                max_reassembly_bytes,
                reassembly_timeout,
                socket_timeout,
                last_used: ParkingMutex::new(now),
                udp_sockets: std::array::from_fn(|_| UdpSocketSlot::default()),
                next_udp_socket: AtomicUsize::new(0),
            }),
        }
    }

    pub fn touch(&self, now: Instant) {
        *self.inner.last_used.lock() = now;
    }

    pub fn is_expired(&self, now: Instant, timeout: Duration) -> bool {
        now.duration_since(*self.inner.last_used.lock()) >= timeout
    }

    pub fn get_address(&self) -> Option<Arc<Address>> {
        self.inner.address.read().as_ref().map(Arc::clone)
    }

    pub fn set_address(&self, addr: Arc<Address>) {
        *self.inner.address.write() = Some(addr);
    }

    pub async fn send_and_recv(
        &self,
        remote_addr: std::net::SocketAddr,
        data: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        let slot_index =
            self.inner.next_udp_socket.fetch_add(1, Ordering::Relaxed) % UDP_SOCKET_POOL_SIZE;
        let slot = &self.inner.udp_sockets[slot_index];
        let (socket, bind_addr) = match remote_addr {
            std::net::SocketAddr::V4(_) => (&slot.ipv4, "0.0.0.0:0"),
            std::net::SocketAddr::V6(_) => (&slot.ipv6, "[::]:0"),
        };

        send_and_recv_on_socket(
            socket,
            bind_addr,
            remote_addr,
            data,
            self.inner.socket_timeout,
        )
        .await
    }

    pub async fn close_socket(&self) {
        for slot in &self.inner.udp_sockets {
            slot.ipv4.lock().await.socket = None;
            slot.ipv6.lock().await.socket = None;
        }
    }

    pub fn accept(&self, packet: Packet) -> anyhow::Result<Option<u16>> {
        packet.validate_fragmentation()?;
        if packet.frag_total == 1 {
            anyhow::bail!("Single-fragment packets do not need reassembly");
        }

        if !matches!(*packet.address, Address::None) {
            self.set_address(Arc::clone(&packet.address));
        }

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
            if existing.received[fragment_index].is_some() {
                return Ok((existing.received_bitmap.count_ones() as u8
                    == existing.fragment_count)
                    .then_some(packet_id));
            }

            if existing.received_bytes.saturating_add(payload_size) > MAX_UDP_PACKET_SIZE {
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
            },
        );

        Ok(None)
    }

    pub fn take_fragmented_packet(&self, pkt_id: u16) -> Option<Bytes> {
        let mut fragments = self.inner.fragments.write();

        if let Some(frag_pkt) = fragments.packets.remove(&pkt_id) {
            fragments.bytes -= frag_pkt.received_bytes;
            if frag_pkt.received.is_empty() {
                return None;
            }

            if frag_pkt.received.len() == 1 {
                if let Some(Some(bytes)) = frag_pkt.received.into_iter().next() {
                    return Some(bytes);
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
            Some(assembled.freeze())
        } else {
            None
        }
    }
}

impl FragmentStore {
    fn expire(&mut self, now: Instant, timeout: Duration) {
        let expired_ids: Vec<_> = self
            .packets
            .iter()
            .filter_map(|(id, packet)| {
                (now.duration_since(packet.created_at) >= timeout).then_some(*id)
            })
            .collect();

        for id in expired_ids {
            if let Some(packet) = self.packets.remove(&id) {
                self.bytes -= packet.received_bytes;
            }
        }
    }
}

impl Default for UdpSocketSlot {
    fn default() -> Self {
        Self {
            ipv4: AsyncMutex::new(UdpSocketState::default()),
            ipv6: AsyncMutex::new(UdpSocketState::default()),
        }
    }
}

async fn send_and_recv_on_socket(
    socket_state: &AsyncMutex<UdpSocketState>,
    bind_addr: &str,
    remote_addr: std::net::SocketAddr,
    data: &[u8],
    socket_timeout: Duration,
) -> anyhow::Result<Vec<u8>> {
    let mut state = socket_state.lock().await;
    if state.socket.is_none() {
        state.socket = Some(UdpSocket::bind(bind_addr).await?);
        state.receive_buffer.resize(UDP_RECEIVE_BUFFER_SIZE, 0);
    }

    let UdpSocketState {
        socket,
        receive_buffer,
    } = &mut *state;
    let socket = socket
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("UDP socket was not initialized"))?;
    let result = tokio::time::timeout(socket_timeout, async {
        socket.connect(remote_addr).await?;
        socket.send(data).await?;
        let len = socket.recv(receive_buffer).await?;
        Ok::<_, std::io::Error>(receive_buffer[..len].to_vec())
    })
    .await;
    let result = match result {
        Ok(result) => result.map_err(anyhow::Error::from),
        Err(error) => Err(anyhow::anyhow!(
            "UDP socket operation timed out after {socket_timeout:?}: {error}"
        )),
    };

    if result.is_err() {
        state.socket = None;
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::tuic::{command::CommandType, header::Header};

    fn packet(pkt_id: u16, frag_total: u8, frag_id: u8, payload: &[u8]) -> Packet {
        Packet {
            header: Header::new(CommandType::Packet),
            assoc_id: 1,
            pkt_id,
            frag_total,
            frag_id,
            size: payload.len() as u16,
            address: Arc::new(Address::None),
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
            session.take_fragmented_packet(2).unwrap().as_ref(),
            b"hello world"
        );
        assert_eq!(session.inner.fragments.read().bytes, 0);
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
    async fn reuses_udp_sockets_and_receives_large_responses() {
        let responder = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let responder_addr = responder.local_addr().unwrap();
        let (peer_tx, mut peer_rx) = tokio::sync::mpsc::channel(5);
        let responder_task = tokio::spawn(async move {
            let mut buf = vec![0u8; UDP_RECEIVE_BUFFER_SIZE];
            for _ in 0..5 {
                let (len, peer) = responder.recv_from(&mut buf).await.unwrap();
                peer_tx.send(peer).await.unwrap();
                responder.send_to(&buf[..len], peer).await.unwrap();
            }
        });

        let session = UdpSession::new();
        let payload = vec![0x5a; 8_192];
        let mut peers = Vec::new();
        for _ in 0..5 {
            let response = session
                .send_and_recv(responder_addr, &payload)
                .await
                .unwrap();
            assert_eq!(response, payload);
            peers.push(peer_rx.recv().await.unwrap());
        }

        assert_eq!(peers[0], peers[4]);
        responder_task.await.unwrap();
    }

    #[tokio::test]
    async fn discards_udp_socket_after_configured_timeout() {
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
        assert!(
            session.inner.udp_sockets[0]
                .ipv4
                .lock()
                .await
                .socket
                .is_none()
        );
    }
}
