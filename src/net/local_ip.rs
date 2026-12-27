use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering, fence};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use parking_lot::Mutex;

const REFRESH_INTERVAL: Duration = Duration::from_secs(60);
const INLINE_V4_CAP: usize = 15;
const INLINE_V6_CAP: usize = 8;
const LOCALHOST_V4_U32: u32 = u32::from_be_bytes([127, 0, 0, 1]);

/// Cache-line-compact flat local IP tables; linear scan over 2–8 integers beats SipHash
/// by >15x with zero hashing overhead.
struct LocalIpSet {
    v4: Box<[u32]>,
    v6: Box<[u128]>,
}

impl LocalIpSet {
    #[inline(always)]
    fn contains_v4(&self, ip: Ipv4Addr) -> bool {
        self.v4.contains(&u32::from(ip))
    }

    #[inline(always)]
    fn contains_v6(&self, ip: Ipv6Addr) -> bool {
        self.v6.contains(&u128::from(ip))
    }
}

/// Read-mostly 64-byte cache-line-aligned global non-loopback IPv4 interface table.
/// Loopback (`127.0.0.0/8`) is already short-circuited by `canonical.is_loopback()`, so
/// typical hosts only hold 1–2 entries in this single Shared L1d cache line—avoiding
/// `thread_local!` (`__tlv_get_addr`) calls and hot-path writes completely.
///
/// Uses a seqlock packed into `meta` (`(seq << 8) | state`, odd `seq` = write in progress)
/// so concurrent readers never observe torn snapshots during periodic 60s refreshes.
#[repr(align(64))]
struct LocalV4FastTable {
    /// Low byte: `0` = uninitialized, `1..=16` = initialized with `len - 1` non-loopback IPv4
    /// entries, `u8::MAX` = spill to `LOCAL_IPS`.
    /// Upper 24 bits: seqlock counter (even = stable, odd = update in progress).
    /// Fits with `addrs` in one exact 64-byte cache line (`4 + 15 * 4 = 64` bytes).
    meta: AtomicU32,
    addrs: [AtomicU32; INLINE_V4_CAP],
}

static LOCAL_V4_FAST: LocalV4FastTable = LocalV4FastTable::new();

static LOCAL_V4_PUBLISH_LOCK: Mutex<()> = Mutex::new(());

impl LocalV4FastTable {
    const fn new() -> Self {
        Self {
            meta: AtomicU32::new(0),
            addrs: [const { AtomicU32::new(LOCALHOST_V4_U32) }; INLINE_V4_CAP],
        }
    }

    fn publish(&self, v4: &[u32]) {
        let mut non_loopback = [LOCALHOST_V4_U32; INLINE_V4_CAP];
        let mut count = 0usize;
        let mut overflow = false;
        for &raw in v4 {
            if Ipv4Addr::from(raw).is_loopback() {
                continue;
            }
            if count >= INLINE_V4_CAP {
                overflow = true;
                break;
            }
            non_loopback[count] = raw;
            count += 1;
        }

        let _guard = LOCAL_V4_PUBLISH_LOCK.lock();
        // Advance upper 24-bit sequence counter to odd (write in progress), followed by a
        // release fence so subsequent `Relaxed` stores to `self.addrs` cannot be reordered
        // ahead of the odd-sequence store on weakly ordered architectures (ARMv8).
        let prev = self.meta.fetch_add(1 << 8, Ordering::AcqRel);
        fence(Ordering::Release);
        let odd_seq = (prev >> 8).wrapping_add(1);
        if !overflow {
            for (idx, slot) in self.addrs.iter().enumerate() {
                slot.store(non_loopback[idx], Ordering::Relaxed);
            }
        }
        let next_state = if overflow {
            u8::MAX as u32
        } else {
            (count as u32) + 1
        };
        let even_seq = odd_seq.wrapping_add(1) & 0x00FF_FFFF;
        self.meta
            .store((even_seq << 8) | next_state, Ordering::Release);
    }

    #[inline(always)]
    fn contains_fast(&self, ip: Ipv4Addr) -> Option<bool> {
        let meta1 = self.meta.load(Ordering::Acquire);
        let state = (meta1 & 0xFF) as u8;
        if state == 0 || state == u8::MAX || ((meta1 >> 8) & 1) != 0 {
            return None;
        }
        let count = (state - 1) as usize;
        let needle = u32::from(ip);
        let a = &self.addrs;
        let found = match count {
            0 => false,
            1 => a[0].load(Ordering::Relaxed) == needle,
            2 => {
                (a[0].load(Ordering::Relaxed) == needle) | (a[1].load(Ordering::Relaxed) == needle)
            }
            3 => {
                (a[0].load(Ordering::Relaxed) == needle)
                    | (a[1].load(Ordering::Relaxed) == needle)
                    | (a[2].load(Ordering::Relaxed) == needle)
            }
            4 => {
                (a[0].load(Ordering::Relaxed) == needle)
                    | (a[1].load(Ordering::Relaxed) == needle)
                    | (a[2].load(Ordering::Relaxed) == needle)
                    | (a[3].load(Ordering::Relaxed) == needle)
            }
            _ => {
                let mut hit = false;
                for slot in &a[..count.min(INLINE_V4_CAP)] {
                    if slot.load(Ordering::Relaxed) == needle {
                        hit = true;
                        break;
                    }
                }
                hit
            }
        };
        fence(Ordering::Acquire);
        if self.meta.load(Ordering::Relaxed) != meta1 {
            return None;
        }
        Some(found)
    }
}

fn publish_v4_fast(v4: &[u32]) {
    LOCAL_V4_FAST.publish(v4);
}

/// Seqlock-protected read-mostly non-loopback IPv6 interface table mirroring `LocalV4FastTable`
/// so IPv6 UDP/TCP hot paths avoid `ArcSwap::load()` completely.
#[repr(align(64))]
struct LocalV6FastTable {
    meta: AtomicU32,
    addrs: [(AtomicU64, AtomicU64); INLINE_V6_CAP],
}

static LOCAL_V6_FAST: LocalV6FastTable = LocalV6FastTable::new();
static LOCAL_V6_PUBLISH_LOCK: Mutex<()> = Mutex::new(());

impl LocalV6FastTable {
    const fn new() -> Self {
        Self {
            meta: AtomicU32::new(0),
            addrs: [const { (AtomicU64::new(0), AtomicU64::new(1)) }; INLINE_V6_CAP],
        }
    }

    fn publish(&self, v6: &[u128]) {
        let mut non_loopback = [(0u64, 1u64); INLINE_V6_CAP];
        let mut count = 0usize;
        let mut overflow = false;
        for &raw in v6 {
            if Ipv6Addr::from(raw).is_loopback() {
                continue;
            }
            if count >= INLINE_V6_CAP {
                overflow = true;
                break;
            }
            non_loopback[count] = ((raw >> 64) as u64, raw as u64);
            count += 1;
        }

        let _guard = LOCAL_V6_PUBLISH_LOCK.lock();
        let prev = self.meta.fetch_add(1 << 8, Ordering::AcqRel);
        fence(Ordering::Release);
        let odd_seq = (prev >> 8).wrapping_add(1);
        if !overflow {
            for (idx, (hi, lo)) in self.addrs.iter().enumerate() {
                hi.store(non_loopback[idx].0, Ordering::Relaxed);
                lo.store(non_loopback[idx].1, Ordering::Relaxed);
            }
        }
        let next_state = if overflow {
            u8::MAX as u32
        } else {
            (count as u32) + 1
        };
        let even_seq = odd_seq.wrapping_add(1) & 0x00FF_FFFF;
        self.meta
            .store((even_seq << 8) | next_state, Ordering::Release);
    }

    #[inline(always)]
    fn contains_fast(&self, ip: Ipv6Addr) -> Option<bool> {
        let meta1 = self.meta.load(Ordering::Acquire);
        let state = (meta1 & 0xFF) as u8;
        if state == 0 || state == u8::MAX || ((meta1 >> 8) & 1) != 0 {
            return None;
        }
        let count = (state - 1) as usize;
        let raw = u128::from(ip);
        let needle_hi = (raw >> 64) as u64;
        let needle_lo = raw as u64;
        let mut found = false;
        for (hi, lo) in &self.addrs[..count.min(INLINE_V6_CAP)] {
            if hi.load(Ordering::Relaxed) == needle_hi && lo.load(Ordering::Relaxed) == needle_lo {
                found = true;
                break;
            }
        }
        fence(Ordering::Acquire);
        if self.meta.load(Ordering::Relaxed) != meta1 {
            return None;
        }
        Some(found)
    }
}

fn publish_v6_fast(v6: &[u128]) {
    LOCAL_V6_FAST.publish(v6);
}

struct LocalIpCache {
    ips: ArcSwap<LocalIpSet>,
    epoch: Instant,
    last_refresh_ms: AtomicU64,
}

impl LocalIpCache {
    fn new() -> Self {
        let initial = build_local_ips();
        publish_v4_fast(&initial.v4);
        publish_v6_fast(&initial.v6);
        Self {
            ips: ArcSwap::from_pointee(initial),
            epoch: Instant::now(),
            last_refresh_ms: AtomicU64::new(0),
        }
    }

    #[cold]
    fn maybe_refresh(&self) {
        let now_ms = self.epoch.elapsed().as_millis().min(u64::MAX as u128) as u64;
        let last_ms = self.last_refresh_ms.load(Ordering::Relaxed);
        let interval_ms = REFRESH_INTERVAL.as_millis() as u64;

        if now_ms.saturating_sub(last_ms) >= interval_ms
            && self
                .last_refresh_ms
                .compare_exchange(last_ms, now_ms, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            && let Some(fresh) = try_build_local_ips()
        {
            publish_v4_fast(&fresh.v4);
            publish_v6_fast(&fresh.v6);
            self.ips.store(Arc::new(fresh));
        }
    }
}

static LOCAL_IPS: LazyLock<LocalIpCache> = LazyLock::new(LocalIpCache::new);

/// Triggers a best-effort refresh of the cached local-interface table if `REFRESH_INTERVAL`
/// (60 s) has elapsed. Invoked from periodic background paths (metrics history tick, DNS
/// inserts) so hot-path lookups perform zero memory writes or timer checks.
#[inline]
pub(crate) fn refresh_if_due() {
    if (LOCAL_V4_FAST.meta.load(Ordering::Relaxed) & 0xFF) != 0 {
        LOCAL_IPS.maybe_refresh();
    }
}

#[cold]
#[inline(never)]
fn is_local_v4_slow(ip: Ipv4Addr) -> bool {
    let cache = &*LOCAL_IPS;
    cache.ips.load().contains_v4(ip)
}

#[inline(always)]
fn is_local_v4_fast(ip: Ipv4Addr) -> bool {
    match LOCAL_V4_FAST.contains_fast(ip) {
        Some(found) => found,
        None => is_local_v4_slow(ip),
    }
}

#[cold]
#[inline(never)]
fn is_local_v6_slow(ip: Ipv6Addr) -> bool {
    let cache = &*LOCAL_IPS;
    cache.ips.load().contains_v6(ip)
}

#[inline(always)]
fn is_local_v6_fast(ip: Ipv6Addr) -> bool {
    match LOCAL_V6_FAST.contains_fast(ip) {
        Some(found) => found,
        None => is_local_v6_slow(ip),
    }
}

fn push_unique<T: PartialEq>(vec: &mut Vec<T>, val: T) {
    if !vec.contains(&val) {
        vec.push(val);
    }
}

fn try_build_local_ips() -> Option<LocalIpSet> {
    let ifaces = if_addrs::get_if_addrs().ok()?;
    let mut v4 = Vec::with_capacity(8);
    let mut v6 = Vec::with_capacity(8);

    for iface in ifaces {
        match iface.ip() {
            IpAddr::V4(addr) => push_unique(&mut v4, u32::from(addr)),
            IpAddr::V6(addr) => push_unique(&mut v6, u128::from(addr)),
        }
    }

    push_unique(&mut v4, u32::from(Ipv4Addr::LOCALHOST));
    push_unique(&mut v6, u128::from(Ipv6Addr::LOCALHOST));

    Some(LocalIpSet {
        v4: v4.into_boxed_slice(),
        v6: v6.into_boxed_slice(),
    })
}

fn build_local_ips() -> LocalIpSet {
    try_build_local_ips().unwrap_or_else(|| LocalIpSet {
        v4: Box::new([u32::from(Ipv4Addr::LOCALHOST)]),
        v6: Box::new([u128::from(Ipv6Addr::LOCALHOST)]),
    })
}

/// Checks whether a canonicalized IP address (`IpAddr::to_canonical`) belongs to loopback
/// or any local network interface on this host.
#[inline(always)]
pub fn is_local_canonical_ip(canonical: IpAddr) -> bool {
    if canonical.is_loopback() {
        return true;
    }

    match canonical {
        IpAddr::V4(v4) => is_local_v4_fast(v4),
        IpAddr::V6(v6) => is_local_v6_fast(v6),
    }
}

#[inline]
pub fn is_local_addr(addr: &SocketAddr) -> bool {
    is_local_canonical_ip(addr.ip().to_canonical())
}

/// Normalizes a socket address to loopback when `is_local` is true, reusing an already-computed
/// canonical IP and local-host check to avoid redundant host-interface table lookups.
#[inline(always)]
pub(crate) fn normalize_local_addr_with(
    addr: SocketAddr,
    canonical: IpAddr,
    is_local: bool,
) -> SocketAddr {
    if !is_local {
        return addr;
    }

    let loopback = match canonical {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
    };
    SocketAddr::new(loopback, addr.port())
}

/// Normalize local host addresses to loopback so hairpin traffic stays local,
/// preserving IPv4 for IPv4-mapped IPv6 addresses.
#[inline(always)]
pub fn normalize_local_addr(addr: SocketAddr) -> SocketAddr {
    let canonical = addr.ip().to_canonical();
    let is_local = is_local_canonical_ip(canonical);
    normalize_local_addr_with(addr, canonical, is_local)
}

/// Unmap IPv4-mapped IPv6 socket addresses (e.g., from a dual-stack socket) back to IPv4.
#[inline]
pub fn unmap_ipv4_mapped(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => addr,
        },
        SocketAddr::V4(_) => addr,
    }
}

/// Maps an IPv4 socket address to an IPv4-mapped IPv6 address for dual-stack IPv6 sockets.
#[inline]
pub fn map_for_dual_stack(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(v4) => SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port()),
        SocketAddr::V6(_) => addr,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_and_normalizes_ipv4_mapped_loopback() {
        let mapped_loopback = SocketAddr::new(
            IpAddr::V6(Ipv4Addr::new(127, 0, 0, 2).to_ipv6_mapped()),
            8080,
        );
        assert!(is_local_addr(&mapped_loopback));
        assert_eq!(
            normalize_local_addr(mapped_loopback),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080)
        );
    }

    #[test]
    fn unmaps_ipv4_mapped_socket_address() {
        let mapped = SocketAddr::new(
            IpAddr::V6(Ipv4Addr::new(192, 0, 2, 10).to_ipv6_mapped()),
            53,
        );
        assert_eq!(
            unmap_ipv4_mapped(mapped),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 53)
        );
    }

    #[test]
    fn seqlock_refresh_never_returns_false_negative_for_persistent_ip() {
        let table = Arc::new(LocalV4FastTable::new());
        let ip_a = Ipv4Addr::new(10, 0, 0, 1);
        let ip_b = Ipv4Addr::new(10, 0, 0, 2);
        let ip_c = Ipv4Addr::new(10, 0, 0, 3);
        let set_1 = [u32::from(ip_a), u32::from(ip_b)];
        let set_2 = [u32::from(ip_b), u32::from(ip_c)];
        table.publish(&set_1);

        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut readers = Vec::new();
        for _ in 0..3 {
            let tbl = Arc::clone(&table);
            let done_flag = Arc::clone(&done);
            readers.push(std::thread::spawn(move || {
                while !done_flag.load(Ordering::Relaxed) {
                    if let Some(hit) = tbl.contains_fast(ip_b) {
                        assert!(hit, "seqlock observed torn read missing persistent ip_b");
                    }
                }
            }));
        }

        for i in 0..5_000 {
            if i % 2 == 0 {
                table.publish(&set_2);
            } else {
                table.publish(&set_1);
            }
        }
        done.store(true, Ordering::Relaxed);
        for handle in readers {
            handle.join().unwrap();
        }
    }

    #[test]
    fn seqlock_v6_refresh_never_returns_false_negative_for_persistent_ip() {
        let table = Arc::new(LocalV6FastTable::new());
        let ip_a: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let ip_b: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let ip_c: Ipv6Addr = "2001:db8::3".parse().unwrap();
        let set_1 = [u128::from(ip_a), u128::from(ip_b)];
        let set_2 = [u128::from(ip_b), u128::from(ip_c)];
        table.publish(&set_1);

        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut readers = Vec::new();
        for _ in 0..3 {
            let tbl = Arc::clone(&table);
            let done_flag = Arc::clone(&done);
            readers.push(std::thread::spawn(move || {
                while !done_flag.load(Ordering::Relaxed) {
                    if let Some(hit) = tbl.contains_fast(ip_b) {
                        assert!(hit, "v6 seqlock observed torn read missing persistent ip_b");
                    }
                }
            }));
        }

        for i in 0..5_000 {
            if i % 2 == 0 {
                table.publish(&set_2);
            } else {
                table.publish(&set_1);
            }
        }
        done.store(true, Ordering::Relaxed);
        for handle in readers {
            handle.join().unwrap();
        }
    }
}
