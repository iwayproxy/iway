use std::{
    collections::{HashMap, hash_map::Entry},
    time::{Duration, Instant},
};

use bytes::{Bytes, BytesMut};

use crate::common::{FxBuildHasher, coarse_now_ns};
use crate::protocol::tuic::{
    address::Address,
    command::packet::{MAX_UDP_PACKET_SIZE, Packet},
};

const MAX_INCOMPLETE_PACKETS_PER_SESSION: usize = 64;
const MAX_TOTAL_FRAGMENTS_PER_SESSION: usize = 512;
const REASSEMBLY_SLAB_CAP: usize = 64 * 1024;
const OOO_SLOT_BYTES: usize = std::mem::size_of::<(u8, Box<[u8]>)>();

pub(super) struct FragmentStore {
    /// Inline 1-slot cache for the active packet so 99% sequential fragment arrivals
    /// bypass `HashMap` hashing/probing completely.
    active: Option<(u16, FragmentedPacket)>,
    /// Reusable slab backing `active`'s contiguous `in_order_buf` so sequential UDP
    /// reassembly amortizes heap allocation to ~0 once warmed up.
    slab: BytesMut,
    packets: HashMap<u16, FragmentedPacket, FxBuildHasher>,
    bytes: usize,
    /// Total speculative spare capacity (`capacity - len`) currently reserved across
    /// `self.packets` so many small incomplete packets cannot amplify memory beyond cap.
    spilled_reserved_slack: usize,
    /// Total heap capacity reserved across sparse out-of-order vectors in both `active`
    /// and `packets` so out-of-order floods cannot amplify memory past `max_reassembly_bytes`.
    ooo_reserved_bytes: usize,
    total_fragments: usize,
    oldest_created_at_ns: Option<u64>,
}

impl Default for FragmentStore {
    fn default() -> Self {
        Self {
            active: None,
            slab: BytesMut::new(),
            packets: HashMap::with_hasher(FxBuildHasher),
            bytes: 0,
            spilled_reserved_slack: 0,
            ooo_reserved_bytes: 0,
            total_fragments: 0,
            oldest_created_at_ns: None,
        }
    }
}

/// Heap-allocated out-of-order fragment storage created lazily only when a fragment arrives
/// ahead of `in_order_next`, keeping `FragmentedPacket` compact on the 99% in-order path.
struct OooFragments {
    /// Inline slot for the first out-of-order fragment so common 2-fragment adjacent
    /// reordering avoids any `Vec` allocation.
    first: Option<(u8, Box<[u8]>)>,
    /// Additional sparse out-of-order fragments populated only when 2+ fragments arrive ahead
    /// of `in_order_next` (O(received) instead of pre-allocating 128 slots on high `frag_total`).
    extra: Vec<(u8, Box<[u8]>)>,
}

struct FragmentedPacket {
    fragment_count: u8,
    in_order_next: u8,
    received_bitmap: u128,
    /// Contiguous in-order prefix (`0..in_order_next`) accumulated directly into one `BytesMut`
    /// so the 99% in-order arrival path does 1 allocation + 1 copy total (zero copy on `take()`).
    in_order_buf: BytesMut,
    /// Lazily allocated out-of-order storage (8 B inline `None` on the in-order hot path).
    out_of_order: Option<Box<OooFragments>>,
    received_bytes: usize,
    created_at_ns: u64,
    expires_at_ns: u64,
    address: Option<Address>,
}

impl FragmentedPacket {
    #[inline(always)]
    fn is_complete(&self) -> bool {
        self.received_bitmap.count_ones() as u8 == self.fragment_count
    }

    #[inline(always)]
    fn has_fragment(&self, frag_id: u8) -> bool {
        (self.received_bitmap & (1u128 << frag_id)) != 0
    }

    #[inline(always)]
    fn ooo_reserved_bytes(&self) -> usize {
        self.out_of_order
            .as_deref()
            .map_or(0, |ooo| ooo.extra.capacity().saturating_mul(OOO_SLOT_BYTES))
    }

    #[inline(always)]
    fn insert_fragment(&mut self, frag_id: u8, payload: &[u8]) {
        if frag_id == self.in_order_next {
            self.in_order_buf.extend_from_slice(payload);
            self.in_order_next += 1;
            if self.out_of_order.is_some() {
                self.drain_ready_ooo();
            }
        } else {
            self.insert_ooo_fragment(frag_id, payload);
        }
        self.received_bitmap |= 1u128 << frag_id;
        self.received_bytes += payload.len();
    }

    #[cold]
    fn drain_ready_ooo(&mut self) {
        let Some(ooo) = self.out_of_order.as_deref_mut() else {
            return;
        };
        loop {
            if let Some((id, _)) = ooo.first.as_ref()
                && *id == self.in_order_next
            {
                let (_, next_bytes) = ooo.first.take().expect("checked above");
                self.in_order_buf.extend_from_slice(&next_bytes);
                self.in_order_next += 1;
                continue;
            }
            if let Some(pos) = ooo
                .extra
                .iter()
                .position(|(id, _)| *id == self.in_order_next)
            {
                let (_, next_bytes) = ooo.extra.swap_remove(pos);
                self.in_order_buf.extend_from_slice(&next_bytes);
                self.in_order_next += 1;
                continue;
            }
            break;
        }
    }

    #[cold]
    fn insert_ooo_fragment(&mut self, frag_id: u8, payload: &[u8]) {
        let detached: Box<[u8]> = payload.into();
        let ooo = self.out_of_order.get_or_insert_with(|| {
            Box::new(OooFragments {
                first: None,
                extra: Vec::new(),
            })
        });
        if ooo.first.is_none() {
            ooo.first = Some((frag_id, detached));
        } else {
            if ooo.extra.len() == ooo.extra.capacity() {
                ooo.extra.reserve_exact(1);
            }
            ooo.extra.push((frag_id, detached));
        }
    }
}

/// Bounds upfront slab pre-allocation for `frag_id == 0` so an attacker sending
/// `frag_total = 128` with tiny first fragments cannot amplify memory ~128x beyond
/// `max_reassembly_bytes` (common 2–4 fragment packets still pre-allocate with 0 reallocs).
#[inline]
fn initial_reassembly_cap(
    frag_id: u8,
    frag_total: u8,
    payload_size: usize,
    remaining_budget: usize,
) -> usize {
    const MAX_PREALLOC_FRAGS: usize = 4;
    const MAX_INITIAL_REASSEMBLY_CAP: usize = 8 * 1024;
    if frag_id != 0 {
        return 0;
    }
    let est = payload_size
        .saturating_mul((frag_total as usize).min(MAX_PREALLOC_FRAGS))
        .min(MAX_UDP_PACKET_SIZE);
    est.min(remaining_budget.min(MAX_INITIAL_REASSEMBLY_CAP))
        .max(payload_size)
}

impl FragmentStore {
    #[inline]
    #[cfg(test)]
    fn packet_count(&self) -> usize {
        self.packets.len() + usize::from(self.active.is_some())
    }

    #[inline]
    pub(super) fn expire_if_needed(&mut self, _now: Instant, timeout: Duration) {
        self.expire_if_needed_ns(coarse_now_ns(), timeout);
    }

    #[inline]
    fn expire_if_needed_ns(&mut self, now_ns: u64, timeout: Duration) {
        let timeout_ns = timeout.as_nanos().min(u64::MAX as u128) as u64;
        if let Some(oldest_ns) = self.oldest_created_at_ns
            && now_ns.saturating_sub(oldest_ns) >= timeout_ns
        {
            self.expire_ns(now_ns, timeout_ns);
        }
    }

    /// Reserves a scratch slice of `self.slab` (reclaiming the existing allocation in place
    /// whenever previously frozen `Bytes` have already been dropped) for a new `active` packet,
    /// bounded by `max_reassembly_bytes.min(REASSEMBLY_SLAB_CAP)`.
    #[inline]
    fn acquire_slab(&mut self, needed: usize, max_reassembly_bytes: usize) -> BytesMut {
        let cap_ceiling = max_reassembly_bytes.min(REASSEMBLY_SLAB_CAP);
        let reserve = needed.max(cap_ceiling);
        if self.slab.capacity() < needed {
            self.slab.reserve(reserve);
        }
        // Detach `self.slab` into `active` so `active` appends in place; on `take()` or drop
        // we reclaim the remaining spare capacity back into `self.slab` with zero malloc/free!
        std::mem::take(&mut self.slab)
    }

    #[inline]
    fn reclaim_slab(&mut self, mut buf: BytesMut) {
        buf.clear();
        if buf.capacity() > self.slab.capacity() {
            self.slab = buf;
        }
    }

    #[inline]
    fn packet_slack(pkt: &FragmentedPacket) -> usize {
        pkt.in_order_buf
            .capacity()
            .saturating_sub(pkt.in_order_buf.len())
    }

    #[inline]
    fn remove_packet(&mut self, packet_id: u16) -> Option<FragmentedPacket> {
        if self.active.as_ref().is_some_and(|(id, _)| *id == packet_id)
            && let Some((_, removed)) = self.active.take()
        {
            self.on_removed(&removed);
            return Some(removed);
        }
        let removed = self.packets.remove(&packet_id)?;
        self.spilled_reserved_slack = self
            .spilled_reserved_slack
            .saturating_sub(Self::packet_slack(&removed));
        self.on_removed(&removed);
        Some(removed)
    }

    #[inline]
    fn on_removed(&mut self, removed: &FragmentedPacket) {
        self.bytes -= removed.received_bytes;
        self.ooo_reserved_bytes = self
            .ooo_reserved_bytes
            .saturating_sub(removed.ooo_reserved_bytes());
        self.total_fragments = self
            .total_fragments
            .saturating_sub(removed.received_bitmap.count_ones() as usize);
        if self.active.is_none() && self.packets.is_empty() {
            self.oldest_created_at_ns = None;
        } else if self.oldest_created_at_ns == Some(removed.created_at_ns) {
            let mut oldest = self.active.as_ref().map(|(_, p)| p.created_at_ns);
            for p in self.packets.values() {
                oldest = Some(match oldest {
                    Some(prev) => prev.min(p.created_at_ns),
                    None => p.created_at_ns,
                });
            }
            self.oldest_created_at_ns = oldest;
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[inline]
    fn accept_into_existing(
        existing: &mut FragmentedPacket,
        packet_id: u16,
        frag_total: u8,
        frag_id: u8,
        payload: &[u8],
        packet_address: Option<Address>,
        current_bytes: usize,
        current_ooo_bytes: usize,
        current_total_frags: usize,
        max_reassembly_bytes: usize,
    ) -> std::result::Result<Option<bool>, String> {
        if existing.fragment_count != frag_total {
            return Err(format!(
                "Inconsistent fragment count for TUIC packet {packet_id}"
            ));
        }
        if existing.address.is_none()
            && let Some(address) = packet_address
        {
            existing.address = Some(address);
        }
        if existing.has_fragment(frag_id) {
            return Ok(None); // duplicate fragment
        }
        let payload_size = payload.len();
        if existing.received_bytes.saturating_add(payload_size) > MAX_UDP_PACKET_SIZE {
            return Err("Reassembled TUIC UDP payload exceeds the maximum size".into());
        }
        let extra_ooo = if frag_id != existing.in_order_next {
            existing.out_of_order.as_deref().map_or(0, |ooo| {
                if ooo.first.is_some() && ooo.extra.len() == ooo.extra.capacity() {
                    OOO_SLOT_BYTES
                } else {
                    0
                }
            })
        } else {
            0
        };
        if current_bytes
            .saturating_add(current_ooo_bytes)
            .saturating_add(payload_size)
            .saturating_add(extra_ooo)
            > max_reassembly_bytes
        {
            return Err("TUIC reassembly byte limit exceeded".into());
        }
        if current_total_frags >= MAX_TOTAL_FRAGMENTS_PER_SESSION {
            return Err("TUIC reassembly fragment count limit exceeded".into());
        }
        existing.insert_fragment(frag_id, payload);
        Ok(Some(existing.is_complete()))
    }

    pub(super) fn accept(
        &mut self,
        packet: Packet,
        max_reassembly_bytes: usize,
        reassembly_timeout: Duration,
    ) -> anyhow::Result<Option<u16>> {
        packet.validate_fragmentation()?;
        let address = (!matches!(packet.address, Address::None)).then_some(packet.address);
        self.accept_parts(
            packet.pkt_id,
            packet.frag_total,
            packet.frag_id,
            &packet.payload,
            address,
            max_reassembly_bytes,
            reassembly_timeout,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn accept_parts(
        &mut self,
        packet_id: u16,
        frag_total: u8,
        frag_id: u8,
        payload: &[u8],
        address: Option<Address>,
        max_reassembly_bytes: usize,
        reassembly_timeout: Duration,
    ) -> anyhow::Result<Option<u16>> {
        if frag_total == 0
            || frag_total > crate::protocol::tuic::command::packet::MAX_FRAGMENT_COUNT
            || frag_id >= frag_total
        {
            anyhow::bail!(
                "Invalid TUIC UDP fragmentation metadata (frag_id={frag_id}, frag_total={frag_total})"
            );
        }
        if frag_total == 1 {
            anyhow::bail!("Single-fragment packets do not need reassembly");
        }
        if payload.len() > MAX_UDP_PACKET_SIZE {
            anyhow::bail!("TUIC UDP fragment exceeds the maximum payload size");
        }
        // Per TUIC v5 spec, only fragment 0 carries the destination address; non-zero fragments
        // must use `Address::None` and cannot overwrite or hijack the packet destination.
        if frag_id > 0 && address.is_some() {
            anyhow::bail!("Non-zero TUIC fragment must not carry a destination address");
        }
        let packet_address = if frag_id == 0 { address } else { None };
        let payload_size = payload.len();

        let now_ns = coarse_now_ns();

        // Fast path: non-expired continuation fragment (frag_id > 0) for the inline active packet
        // with matching fragment count — skips HashMap probing while enforcing reassembly_timeout.
        if frag_id > 0
            && let Some((active_id, existing)) = &mut self.active
            && *active_id == packet_id
            && existing.fragment_count == frag_total
            && now_ns < existing.expires_at_ns
        {
            // Ultra-fast in-order continuation branch: avoids OOO capacity accounting entirely.
            if frag_id == existing.in_order_next && existing.out_of_order.is_none() {
                if existing.received_bytes.saturating_add(payload_size) > MAX_UDP_PACKET_SIZE {
                    if let Some((_, removed)) = self.active.take() {
                        self.on_removed(&removed);
                    }
                    anyhow::bail!("Reassembled TUIC UDP payload exceeds the maximum size");
                }
                if self
                    .bytes
                    .saturating_add(self.ooo_reserved_bytes)
                    .saturating_add(payload_size)
                    > max_reassembly_bytes
                {
                    if let Some((_, removed)) = self.active.take() {
                        self.on_removed(&removed);
                    }
                    anyhow::bail!("TUIC reassembly byte limit exceeded");
                }
                if self.total_fragments >= MAX_TOTAL_FRAGMENTS_PER_SESSION {
                    if let Some((_, removed)) = self.active.take() {
                        self.on_removed(&removed);
                    }
                    anyhow::bail!("TUIC reassembly fragment count limit exceeded");
                }
                existing.in_order_buf.extend_from_slice(payload);
                existing.in_order_next += 1;
                existing.received_bitmap |= 1u128 << frag_id;
                existing.received_bytes += payload_size;
                self.bytes += payload_size;
                self.total_fragments += 1;
                return Ok((existing.in_order_next == existing.fragment_count).then_some(packet_id));
            }
            let old_ooo = existing.ooo_reserved_bytes();
            match Self::accept_into_existing(
                existing,
                packet_id,
                frag_total,
                frag_id,
                payload,
                packet_address,
                self.bytes,
                self.ooo_reserved_bytes,
                self.total_fragments,
                max_reassembly_bytes,
            ) {
                Ok(None) => return Ok(existing.is_complete().then_some(packet_id)),
                Ok(Some(completed)) => {
                    let new_ooo = existing.ooo_reserved_bytes();
                    self.ooo_reserved_bytes = self
                        .ooo_reserved_bytes
                        .saturating_sub(old_ooo)
                        .saturating_add(new_ooo);
                    self.bytes += payload_size;
                    self.total_fragments += 1;
                    return Ok(completed.then_some(packet_id));
                }
                Err(reason) => {
                    if let Some((_, removed)) = self.active.take() {
                        self.on_removed(&removed);
                    }
                    anyhow::bail!("{reason}");
                }
            }
        }

        let timeout_ns = reassembly_timeout.as_nanos().min(u64::MAX as u128) as u64;
        self.expire_if_needed_ns(now_ns, reassembly_timeout);

        // Check inline active slot after expiry sweep.
        if let Some((active_id, existing)) = &mut self.active
            && *active_id == packet_id
        {
            let old_ooo = existing.ooo_reserved_bytes();
            match Self::accept_into_existing(
                existing,
                packet_id,
                frag_total,
                frag_id,
                payload,
                packet_address,
                self.bytes,
                self.ooo_reserved_bytes,
                self.total_fragments,
                max_reassembly_bytes,
            ) {
                Ok(None) => return Ok(existing.is_complete().then_some(packet_id)),
                Ok(Some(completed)) => {
                    let new_ooo = existing.ooo_reserved_bytes();
                    self.ooo_reserved_bytes = self
                        .ooo_reserved_bytes
                        .saturating_sub(old_ooo)
                        .saturating_add(new_ooo);
                    self.bytes += payload_size;
                    self.total_fragments += 1;
                    return Ok(completed.then_some(packet_id));
                }
                Err(reason) => {
                    if let Some((_, removed)) = self.active.take() {
                        self.on_removed(&removed);
                    }
                    anyhow::bail!("{reason}");
                }
            }
        }

        // Fast path: new packet when inline slot is vacant and HashMap has no matching entry.
        if self.active.is_none()
            && (self.packets.is_empty() || !self.packets.contains_key(&packet_id))
        {
            if self.packets.len() >= MAX_INCOMPLETE_PACKETS_PER_SESSION {
                anyhow::bail!("Too many incomplete TUIC packets in one session");
            }
            if self
                .bytes
                .saturating_add(self.ooo_reserved_bytes)
                .saturating_add(payload_size)
                > max_reassembly_bytes
            {
                anyhow::bail!("TUIC reassembly byte limit exceeded");
            }
            if self.total_fragments >= MAX_TOTAL_FRAGMENTS_PER_SESSION {
                anyhow::bail!("TUIC reassembly fragment count limit exceeded");
            }
            let initial_cap = initial_reassembly_cap(
                frag_id,
                frag_total,
                payload_size,
                max_reassembly_bytes
                    .saturating_sub(self.bytes.saturating_add(self.ooo_reserved_bytes)),
            );
            let in_order_buf = if initial_cap > 0 {
                self.acquire_slab(initial_cap, max_reassembly_bytes)
            } else {
                BytesMut::new()
            };
            let mut frag_pkt = FragmentedPacket {
                fragment_count: frag_total,
                in_order_next: 0,
                received_bitmap: 0,
                in_order_buf,
                out_of_order: None,
                received_bytes: 0,
                created_at_ns: now_ns,
                expires_at_ns: now_ns.saturating_add(timeout_ns),
                address: packet_address,
            };
            frag_pkt.insert_fragment(frag_id, payload);
            self.ooo_reserved_bytes = self
                .ooo_reserved_bytes
                .saturating_add(frag_pkt.ooo_reserved_bytes());
            self.active = Some((packet_id, frag_pkt));
            self.bytes += payload_size;
            self.total_fragments += 1;
            if self.oldest_created_at_ns.is_none() {
                self.oldest_created_at_ns = Some(now_ns);
            }
            return Ok(None);
        }

        let existing_len = self.packets.len() + usize::from(self.active.is_some());
        let current_bytes = self.bytes;
        let current_ooo_bytes = self.ooo_reserved_bytes;
        let current_total_frags = self.total_fragments;

        match self.packets.entry(packet_id) {
            Entry::Occupied(mut occupied) => {
                let existing = occupied.get_mut();
                let old_slack = Self::packet_slack(existing);
                let old_ooo = existing.ooo_reserved_bytes();
                match Self::accept_into_existing(
                    existing,
                    packet_id,
                    frag_total,
                    frag_id,
                    payload,
                    packet_address,
                    current_bytes,
                    current_ooo_bytes,
                    current_total_frags,
                    max_reassembly_bytes,
                ) {
                    Ok(None) => Ok(existing.is_complete().then_some(packet_id)),
                    Ok(Some(completed)) => {
                        let new_slack = Self::packet_slack(existing);
                        let new_ooo = existing.ooo_reserved_bytes();
                        self.spilled_reserved_slack = self
                            .spilled_reserved_slack
                            .saturating_sub(old_slack)
                            .saturating_add(new_slack);
                        self.ooo_reserved_bytes = self
                            .ooo_reserved_bytes
                            .saturating_sub(old_ooo)
                            .saturating_add(new_ooo);
                        self.bytes += payload_size;
                        self.total_fragments += 1;
                        Ok(completed.then_some(packet_id))
                    }
                    Err(reason) => {
                        let removed = occupied.remove();
                        self.spilled_reserved_slack =
                            self.spilled_reserved_slack.saturating_sub(old_slack);
                        self.on_removed(&removed);
                        anyhow::bail!("{reason}");
                    }
                }
            }
            Entry::Vacant(vacant) => {
                if existing_len >= MAX_INCOMPLETE_PACKETS_PER_SESSION {
                    anyhow::bail!("Too many incomplete TUIC packets in one session");
                }
                if current_bytes
                    .saturating_add(current_ooo_bytes)
                    .saturating_add(payload_size)
                    > max_reassembly_bytes
                {
                    anyhow::bail!("TUIC reassembly byte limit exceeded");
                }
                if current_total_frags >= MAX_TOTAL_FRAGMENTS_PER_SESSION {
                    anyhow::bail!("TUIC reassembly fragment count limit exceeded");
                }

                // Cap cumulative speculative pre-allocation slack across all HashMap-spilled
                // incomplete packets so a flood of small `frag_id == 0` packets cannot amplify
                // allocated buffer capacity beyond `max_reassembly_bytes`.
                let max_spilled_slack = (max_reassembly_bytes / 4).min(32 * 1024);
                let remaining_slack = max_spilled_slack.saturating_sub(self.spilled_reserved_slack);
                let prealloc_budget = max_reassembly_bytes
                    .saturating_sub(current_bytes.saturating_add(current_ooo_bytes))
                    .min(payload_size.saturating_add(remaining_slack));
                let initial_cap =
                    initial_reassembly_cap(frag_id, frag_total, payload_size, prealloc_budget);
                let mut frag_pkt = FragmentedPacket {
                    fragment_count: frag_total,
                    in_order_next: 0,
                    received_bitmap: 0,
                    in_order_buf: BytesMut::with_capacity(initial_cap),
                    out_of_order: None,
                    received_bytes: 0,
                    created_at_ns: now_ns,
                    expires_at_ns: now_ns.saturating_add(timeout_ns),
                    address: packet_address,
                };
                frag_pkt.insert_fragment(frag_id, payload);
                self.spilled_reserved_slack = self
                    .spilled_reserved_slack
                    .saturating_add(Self::packet_slack(&frag_pkt));
                self.ooo_reserved_bytes = self
                    .ooo_reserved_bytes
                    .saturating_add(frag_pkt.ooo_reserved_bytes());
                vacant.insert(frag_pkt);
                self.bytes += payload_size;
                self.total_fragments += 1;
                if self.oldest_created_at_ns.is_none() {
                    self.oldest_created_at_ns = Some(now_ns);
                }
                Ok(None)
            }
        }
    }

    #[inline]
    pub(super) fn take(&mut self, pkt_id: u16) -> Option<(Bytes, Option<Address>)> {
        let mut frag_pkt = self.remove_packet(pkt_id)?;
        // Fast path: all fragments were assembled in order into `in_order_buf` (zero copy!).
        // Split out just the assembled bytes and keep the remaining slab capacity in `self.slab`
        // so consecutive packets allocate zero times!
        if frag_pkt.in_order_next == frag_pkt.fragment_count {
            let bytes = frag_pkt.in_order_buf.split().freeze();
            self.reclaim_slab(frag_pkt.in_order_buf);
            return Some((bytes, frag_pkt.address));
        }
        let mut assembled = frag_pkt.in_order_buf;
        if let Some(mut ooo) = frag_pkt.out_of_order.take() {
            if let Some(first) = ooo.first.take() {
                if ooo.extra.is_empty() {
                    assembled.extend_from_slice(&first.1);
                } else {
                    ooo.extra.push(first);
                    ooo.extra.sort_unstable_by_key(|(id, _)| *id);
                    for (_, bytes) in ooo.extra.drain(..) {
                        assembled.extend_from_slice(&bytes);
                    }
                }
            } else if !ooo.extra.is_empty() {
                ooo.extra.sort_unstable_by_key(|(id, _)| *id);
                for (_, bytes) in ooo.extra.drain(..) {
                    assembled.extend_from_slice(&bytes);
                }
            }
        }
        let bytes = assembled.split().freeze();
        self.reclaim_slab(assembled);
        Some((bytes, frag_pkt.address))
    }

    fn expire_ns(&mut self, now_ns: u64, timeout_ns: u64) {
        let mut expired_bytes = 0;
        let mut expired_ooo = 0;
        let mut expired_fragments = 0;
        let mut oldest: Option<u64> = None;
        if let Some((_, packet)) = &self.active {
            if now_ns.saturating_sub(packet.created_at_ns) >= timeout_ns {
                expired_bytes += packet.received_bytes;
                expired_ooo += packet.ooo_reserved_bytes();
                expired_fragments += packet.received_bitmap.count_ones() as usize;
                self.active = None;
            } else {
                oldest = Some(packet.created_at_ns);
            }
        }
        let mut expired_spilled_slack = 0;
        self.packets.retain(|_, packet| {
            if now_ns.saturating_sub(packet.created_at_ns) >= timeout_ns {
                expired_bytes += packet.received_bytes;
                expired_spilled_slack += Self::packet_slack(packet);
                expired_ooo += packet.ooo_reserved_bytes();
                expired_fragments += packet.received_bitmap.count_ones() as usize;
                false
            } else {
                oldest = Some(match oldest {
                    Some(prev) => prev.min(packet.created_at_ns),
                    None => packet.created_at_ns,
                });
                true
            }
        });
        self.bytes -= expired_bytes;
        self.spilled_reserved_slack = self
            .spilled_reserved_slack
            .saturating_sub(expired_spilled_slack);
        self.ooo_reserved_bytes = self.ooo_reserved_bytes.saturating_sub(expired_ooo);
        self.total_fragments = self.total_fragments.saturating_sub(expired_fragments);
        self.oldest_created_at_ns = oldest;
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
        assert_eq!(store.packet_count(), 0);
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
        assert_eq!(store.packet_count(), 1);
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
        assert_eq!(store.packet_count(), 0);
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
        assert_eq!(store.packet_count(), 0);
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
        assert_eq!(store.packet_count(), 0);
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
        tokio::time::sleep(Duration::from_millis(20)).await;

        assert_eq!(
            store.accept(packet(4, 3, 0, b"b"), 16, timeout).unwrap(),
            None
        );
        assert_eq!(store.packet_count(), 1);
        assert_eq!(store.bytes, 1);
    }

    #[test]
    fn caps_initial_preallocation_against_amplification() {
        assert_eq!(initial_reassembly_cap(0, 128, 512, 32 * 1024), 2048);
        assert_eq!(initial_reassembly_cap(0, 2, 1200, 32 * 1024), 2400);
        assert_eq!(initial_reassembly_cap(1, 128, 512, 32 * 1024), 0);

        let mut store = FragmentStore::default();
        let timeout = Duration::from_secs(30);
        let payload = vec![0x5Au8; 512];
        for pkt_id in 0..64u16 {
            assert_eq!(
                store
                    .accept(packet(pkt_id, 128, 0, &payload), 64 * 1024, timeout)
                    .unwrap(),
                None
            );
        }
        let total_cap: usize = store
            .active
            .as_ref()
            .map(|(_, p)| p.in_order_buf.capacity())
            .unwrap_or(0)
            + store
                .packets
                .values()
                .map(|p| p.in_order_buf.capacity())
                .sum::<usize>();
        // `self.active` reuses one scratch slab (bounded by `max_reassembly_bytes.min(64 KiB)`);
        // cumulative speculative slack across all 63 HashMap entries is bounded by
        // `(max_reassembly_bytes / 4).min(32 KiB)`.
        assert!(
            total_cap <= REASSEMBLY_SLAB_CAP + 64 * 512 + (64 * 1024 / 4),
            "pre-allocated capacity {total_cap} exceeded bounded ceiling"
        );
        assert!(
            store.spilled_reserved_slack <= 64 * 1024 / 4,
            "spilled speculative slack {} exceeded 25% cap",
            store.spilled_reserved_slack
        );

        // Small `max_reassembly_bytes` must NOT allocate a 64 KiB active slab.
        let mut small_store = FragmentStore::default();
        assert_eq!(
            small_store
                .accept(packet(1, 2, 0, &[0xAB; 256]), 4096, timeout)
                .unwrap(),
            None
        );
        let active_cap = small_store
            .active
            .as_ref()
            .unwrap()
            .1
            .in_order_buf
            .capacity();
        assert!(
            active_cap <= 8192,
            "small-cap active slab over-allocated to {active_cap} bytes"
        );
    }

    #[test]
    fn active_fast_path_expires_stale_fragment_past_timeout() {
        let mut store = FragmentStore::default();
        let timeout = Duration::from_millis(20);
        let addr = Address::Socket("198.51.100.1:53".parse().unwrap());
        assert_eq!(
            store
                .accept_parts(7, 2, 0, b"stale-", Some(addr), 64 * 1024, timeout)
                .unwrap(),
            None
        );
        std::thread::sleep(Duration::from_millis(80));
        assert_eq!(
            store
                .accept_parts(7, 2, 1, b"fresh", None, 64 * 1024, timeout)
                .unwrap(),
            None,
            "expired active packet must not splice with late continuation fragment"
        );
    }

    #[test]
    fn out_of_order_fragments_cannot_amplify_heap_past_byte_cap() {
        let mut store = FragmentStore::default();
        let timeout = Duration::from_secs(30);
        let cap = 256usize;
        let mut accepted = 0usize;
        // Send high-`frag_total` out-of-order fragments across multiple packets; previously
        // `FragmentSlots::Spill` allocated 4 KiB per packet (256 KiB total) regardless of cap.
        for pkt_id in 0..32u16 {
            for frag_id in 1..=8u8 {
                if store
                    .accept_parts(pkt_id, 128, frag_id, b"x", None, cap, timeout)
                    .is_ok()
                {
                    accepted += 1;
                }
            }
        }
        let total_ooo_heap: usize = store
            .active
            .as_ref()
            .map(|(_, p)| p.ooo_reserved_bytes())
            .unwrap_or(0)
            + store
                .packets
                .values()
                .map(FragmentedPacket::ooo_reserved_bytes)
                .sum::<usize>();
        assert!(
            store.bytes + total_ooo_heap <= cap,
            "out-of-order reserved heap ({total_ooo_heap} B) + payload ({} B) exceeded cap {cap} B (accepted={accepted})",
            store.bytes
        );
        assert!(
            accepted < 32 * 8,
            "cap must reject excess out-of-order fragments once reserved slot bytes fill budget"
        );
    }
}
