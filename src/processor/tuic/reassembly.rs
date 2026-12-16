use std::{
    collections::{HashMap, hash_map::Entry},
    time::{Duration, Instant},
};

use bytes::{Bytes, BytesMut};

use crate::common::FxBuildHasher;
use crate::protocol::tuic::{
    address::Address,
    command::packet::{MAX_UDP_PACKET_SIZE, Packet},
};

const MAX_INCOMPLETE_PACKETS_PER_SESSION: usize = 64;
const MAX_TOTAL_FRAGMENTS_PER_SESSION: usize = 512;
const INLINE_FRAGMENT_SLOTS: usize = 8;

pub(super) struct FragmentStore {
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
    fn as_mut_slice(&mut self, count: usize) -> &mut [Option<Bytes>] {
        match self {
            Self::Inline(arr) => &mut arr[..count],
            Self::Spill(vec) => vec.as_mut_slice(),
        }
    }
}

struct FragmentedPacket {
    fragment_count: u8,
    received_bitmap: u128,
    /// Contiguous in-order prefix (`0..in_order_next`) accumulated directly into one `BytesMut`
    /// so the 99% in-order arrival path does 1 allocation + 1 copy total (zero copy on `take()`).
    in_order_buf: BytesMut,
    in_order_next: u8,
    /// Lazily populated only when an out-of-order fragment arrives ahead of `in_order_next`.
    out_of_order: Option<FragmentSlots>,
    received_bytes: usize,
    created_at: Instant,
    address: Option<Address>,
}

impl FragmentedPacket {
    #[inline]
    fn is_complete(&self) -> bool {
        self.received_bitmap.count_ones() as u8 == self.fragment_count
    }

    #[inline]
    fn has_fragment(&self, frag_id: u8) -> bool {
        (self.received_bitmap & (1u128 << frag_id)) != 0
    }

    fn insert_fragment(&mut self, frag_id: u8, payload: &[u8]) {
        let frag_count = self.fragment_count as usize;
        if frag_id == self.in_order_next {
            self.in_order_buf.extend_from_slice(payload);
            self.in_order_next += 1;
            // Drain any contiguous out-of-order fragments that are now ready in order.
            if let Some(slots) = &mut self.out_of_order {
                let slice = slots.as_mut_slice(frag_count);
                while (self.in_order_next as usize) < frag_count {
                    if let Some(next_bytes) = slice[self.in_order_next as usize].take() {
                        self.in_order_buf.extend_from_slice(&next_bytes);
                        self.in_order_next += 1;
                    } else {
                        break;
                    }
                }
            }
        } else {
            let detached = if payload.is_empty() {
                Bytes::new()
            } else {
                Bytes::copy_from_slice(payload)
            };
            let slots = self
                .out_of_order
                .get_or_insert_with(|| FragmentSlots::with_count(frag_count));
            slots.as_mut_slice(frag_count)[frag_id as usize] = Some(detached);
        }
        self.received_bitmap |= 1u128 << frag_id;
        self.received_bytes += payload.len();
    }
}

impl FragmentStore {
    pub(super) fn expire_if_needed(&mut self, now: Instant, timeout: Duration) {
        if let Some(oldest) = self.oldest_created_at
            && now.saturating_duration_since(oldest) >= timeout
        {
            self.expire(now, timeout);
        }
    }

    fn remove_packet(&mut self, packet_id: u16) -> Option<FragmentedPacket> {
        let removed = self.packets.remove(&packet_id)?;
        self.on_removed(&removed);
        Some(removed)
    }

    fn on_removed(&mut self, removed: &FragmentedPacket) {
        self.bytes -= removed.received_bytes;
        self.total_fragments = self
            .total_fragments
            .saturating_sub(removed.received_bitmap.count_ones() as usize);
        if self.packets.is_empty() {
            self.oldest_created_at = None;
        } else if self.oldest_created_at == Some(removed.created_at) {
            self.oldest_created_at = self.packets.values().map(|p| p.created_at).min();
        }
    }

    pub(super) fn accept(
        &mut self,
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
        let packet_address = (packet.frag_id == 0 && !matches!(packet.address, Address::None))
            .then_some(packet.address);

        let now = Instant::now();
        self.expire_if_needed(now, reassembly_timeout);

        let packet_id = packet.pkt_id;
        let payload_size = packet.payload.len();

        let existing_len = self.packets.len();
        let current_bytes = self.bytes;
        let current_total_frags = self.total_fragments;

        match self.packets.entry(packet_id) {
            Entry::Occupied(mut occupied) => {
                let existing = occupied.get_mut();
                let mismatch_err = if existing.fragment_count != packet.frag_total {
                    Some(format!(
                        "Inconsistent fragment count for TUIC packet {packet_id}"
                    ))
                } else {
                    if existing.address.is_none()
                        && let Some(address) = packet_address
                    {
                        existing.address = Some(address);
                    }
                    if existing.has_fragment(packet.frag_id) {
                        return Ok(existing.is_complete().then_some(packet_id));
                    }
                    if existing.received_bytes.saturating_add(payload_size) > MAX_UDP_PACKET_SIZE {
                        Some("Reassembled TUIC UDP payload exceeds the maximum size".into())
                    } else if current_bytes.saturating_add(payload_size) > max_reassembly_bytes {
                        Some("TUIC reassembly byte limit exceeded".into())
                    } else if current_total_frags >= MAX_TOTAL_FRAGMENTS_PER_SESSION {
                        Some("TUIC reassembly fragment count limit exceeded".into())
                    } else {
                        None
                    }
                };
                if let Some(reason) = mismatch_err {
                    let removed = occupied.remove();
                    self.on_removed(&removed);
                    anyhow::bail!("{reason}");
                }

                existing.insert_fragment(packet.frag_id, &packet.payload);
                let completed = existing.is_complete();
                self.bytes += payload_size;
                self.total_fragments += 1;
                Ok(completed.then_some(packet_id))
            }
            Entry::Vacant(vacant) => {
                if existing_len >= MAX_INCOMPLETE_PACKETS_PER_SESSION {
                    anyhow::bail!("Too many incomplete TUIC packets in one session");
                }
                if current_bytes.saturating_add(payload_size) > max_reassembly_bytes {
                    anyhow::bail!("TUIC reassembly byte limit exceeded");
                }
                if current_total_frags >= MAX_TOTAL_FRAGMENTS_PER_SESSION {
                    anyhow::bail!("TUIC reassembly fragment count limit exceeded");
                }

                let initial_cap = if packet.frag_id == 0 {
                    payload_size
                        .saturating_mul(packet.frag_total as usize)
                        .min(MAX_UDP_PACKET_SIZE)
                } else {
                    0
                };
                let mut frag_pkt = FragmentedPacket {
                    fragment_count: packet.frag_total,
                    received_bitmap: 0,
                    in_order_buf: BytesMut::with_capacity(initial_cap),
                    in_order_next: 0,
                    out_of_order: None,
                    received_bytes: 0,
                    created_at: now,
                    address: packet_address,
                };
                frag_pkt.insert_fragment(packet.frag_id, &packet.payload);
                vacant.insert(frag_pkt);
                self.bytes += payload_size;
                self.total_fragments += 1;
                if self.oldest_created_at.is_none() {
                    self.oldest_created_at = Some(now);
                }
                Ok(None)
            }
        }
    }

    pub(super) fn take(&mut self, pkt_id: u16) -> Option<(Bytes, Option<Address>)> {
        let mut frag_pkt = self.remove_packet(pkt_id)?;
        // Fast path: all fragments were assembled in order into `in_order_buf` (zero copy!).
        if frag_pkt.in_order_next == frag_pkt.fragment_count {
            return Some((frag_pkt.in_order_buf.freeze(), frag_pkt.address));
        }
        let count = frag_pkt.fragment_count as usize;
        let mut assembled = frag_pkt.in_order_buf;
        if let Some(slots) = &mut frag_pkt.out_of_order {
            for slot in slots.as_mut_slice(count) {
                if let Some(bytes) = slot.take() {
                    assembled.extend_from_slice(&bytes);
                }
            }
        }
        Some((assembled.freeze(), frag_pkt.address))
    }

    pub(super) fn expire(&mut self, now: Instant, timeout: Duration) {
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
        let mut store = FragmentStore::default();

        assert!(
            store
                .accept(packet(1, 2, 2, b"x"), 1024 * 1024, Duration::from_secs(30))
                .is_err()
        );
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
        assert!(store.packets.is_empty());
    }

    #[test]
    fn enforces_session_reassembly_byte_limit_across_multiple_packets() {
        let mut store = FragmentStore::default();
        let timeout = Duration::from_secs(30);

        assert_eq!(
            store.accept(packet(10, 2, 0, b"abc"), 5, timeout).unwrap(),
            None
        );
        assert!(store.accept(packet(11, 2, 0, b"def"), 5, timeout).is_err());
        assert_eq!(store.packets.len(), 1);
        assert_eq!(store.bytes, 3);
    }

    #[test]
    fn reassembles_fragments_and_releases_capacity() {
        let mut store = FragmentStore::default();
        let timeout = Duration::from_secs(30);

        assert_eq!(
            store
                .accept(packet(2, 2, 1, b"world"), 16, timeout)
                .unwrap(),
            None
        );
        assert_eq!(
            store
                .accept(packet(2, 2, 0, b"hello "), 16, timeout)
                .unwrap(),
            Some(2)
        );
        assert_eq!(store.take(2).unwrap().0.as_ref(), b"hello world");
        assert_eq!(store.bytes, 0);
    }

    #[test]
    fn interleaved_fragment_packets_keep_their_own_destination() {
        let mut store = FragmentStore::default();
        let timeout = Duration::from_secs(30);
        let first_address = SocketAddr::from(([192, 0, 2, 1], 53));
        let second_address = SocketAddr::from(([192, 0, 2, 2], 53));

        assert_eq!(
            store
                .accept(
                    packet_with_address(10, 2, 0, b"first ", Address::Socket(first_address)),
                    1024 * 1024,
                    timeout,
                )
                .unwrap(),
            None
        );
        assert_eq!(
            store
                .accept(
                    packet_with_address(11, 2, 0, b"second ", Address::Socket(second_address)),
                    1024 * 1024,
                    timeout,
                )
                .unwrap(),
            None
        );
        assert_eq!(
            store
                .accept(
                    packet_with_address(10, 2, 1, b"packet", Address::None),
                    1024 * 1024,
                    timeout,
                )
                .unwrap(),
            Some(10)
        );

        let (payload, address) = store.take(10).unwrap();
        assert_eq!(payload.as_ref(), b"first packet");
        assert!(matches!(
            address,
            Some(Address::Socket(addr)) if addr == first_address
        ));
    }

    #[test]
    fn drops_assembly_that_exceeds_byte_limit() {
        let mut store = FragmentStore::default();
        let timeout = Duration::from_secs(30);

        assert_eq!(
            store.accept(packet(3, 2, 0, b"ab"), 2, timeout).unwrap(),
            None
        );
        assert!(store.accept(packet(3, 2, 1, b"c"), 2, timeout).is_err());
        assert!(store.packets.is_empty());
        assert_eq!(store.bytes, 0);
    }

    #[test]
    fn drops_assembly_that_exceeds_udp_payload_limit() {
        let mut store = FragmentStore::default();
        let timeout = Duration::from_secs(30);
        let payload = vec![0; 40_000];

        assert_eq!(
            store
                .accept(packet(5, 2, 0, &payload), 100_000, timeout)
                .unwrap(),
            None
        );
        assert!(
            store
                .accept(packet(5, 2, 1, &payload), 100_000, timeout)
                .is_err()
        );
        assert!(store.packets.is_empty());
        assert_eq!(store.bytes, 0);
    }

    #[test]
    fn drops_assembly_with_inconsistent_fragment_count() {
        let mut store = FragmentStore::default();
        let timeout = Duration::from_secs(30);

        assert_eq!(
            store
                .accept(packet(6, 2, 0, b"a"), 1024 * 1024, timeout)
                .unwrap(),
            None
        );
        assert!(
            store
                .accept(packet(6, 3, 1, b"b"), 1024 * 1024, timeout)
                .is_err()
        );
        assert!(store.packets.is_empty());
        assert_eq!(store.bytes, 0);
    }

    #[tokio::test]
    async fn expires_incomplete_assemblies() {
        let mut store = FragmentStore::default();
        let timeout = Duration::from_millis(1);

        assert_eq!(
            store.accept(packet(4, 2, 0, b"a"), 16, timeout).unwrap(),
            None
        );
        tokio::time::sleep(Duration::from_millis(5)).await;

        assert_eq!(
            store.accept(packet(4, 3, 0, b"b"), 16, timeout).unwrap(),
            None
        );
        assert_eq!(store.packets.len(), 1);
        assert_eq!(store.bytes, 1);
    }
}
