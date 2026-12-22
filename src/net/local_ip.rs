use std::cell::UnsafeCell;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;

const REFRESH_INTERVAL: Duration = Duration::from_secs(60);
const INLINE_V4_CAP: usize = 8;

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

/// Top-level generation counter so the hot path avoids `LazyLock` initialization checks
/// once a thread has populated its inline local-IP cache.
static LOCAL_IPS_GEN: AtomicU64 = AtomicU64::new(0);

struct LocalIpCache {
    ips: ArcSwap<LocalIpSet>,
    epoch: Instant,
    last_refresh_ms: AtomicU64,
}

impl LocalIpCache {
    fn new() -> Self {
        let cache = Self {
            ips: ArcSwap::from_pointee(build_local_ips()),
            epoch: Instant::now(),
            last_refresh_ms: AtomicU64::new(0),
        };
        LOCAL_IPS_GEN.store(1, Ordering::Release);
        cache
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
            self.ips.store(Arc::new(fresh));
            LOCAL_IPS_GEN.fetch_add(1, Ordering::Release);
        }
    }
}

const LOCALHOST_V4_U32: u32 = u32::from_be_bytes([127, 0, 0, 1]);

/// Pure-`Copy` (no `Drop`) thread-local IPv4 cache so Rust emits direct zero-overhead
/// `const` TLS (`%gs:` / `tp` access) without `LocalKey` destructor-registration guards.
/// Unused lanes are padded with `127.0.0.1` (already matched by `canonical.is_loopback()`
/// before this cache is consulted), enabling a branchless 8-lane SIMD equality scan.
#[derive(Clone, Copy)]
struct LocalIpV4FastTls {
    ticks: u32,
    generation: u64,
    inline_len: u8,
    addrs: [u32; INLINE_V4_CAP],
}

impl LocalIpV4FastTls {
    const EMPTY: Self = Self {
        ticks: 0,
        generation: 0,
        inline_len: 0,
        addrs: [LOCALHOST_V4_U32; INLINE_V4_CAP],
    };
}

struct LocalIpSpillTls {
    generation: u64,
    ips: Option<Arc<LocalIpSet>>,
}

thread_local! {
    static LOCAL_IP_V4_TLS: UnsafeCell<LocalIpV4FastTls> =
        const { UnsafeCell::new(LocalIpV4FastTls::EMPTY) };
    static LOCAL_IP_SPILL_TLS: UnsafeCell<LocalIpSpillTls> = const {
        UnsafeCell::new(LocalIpSpillTls {
            generation: 0,
            ips: None,
        })
    };
}

static LOCAL_IPS: LazyLock<LocalIpCache> = LazyLock::new(LocalIpCache::new);

#[cold]
#[inline(never)]
fn refresh_v4_tls(cell: &UnsafeCell<LocalIpV4FastTls>, force_probe: bool) {
    let cache = &*LOCAL_IPS;
    if force_probe {
        cache.maybe_refresh();
    }
    let current_gen = LOCAL_IPS_GEN.load(Ordering::Acquire);
    // SAFETY: `cell` is thread-local and `refresh_v4_tls` is never re-entered.
    let st = unsafe { &mut *cell.get() };
    if st.generation == current_gen {
        return;
    }
    let fresh = cache.ips.load_full();
    st.addrs = [LOCALHOST_V4_U32; INLINE_V4_CAP];
    if fresh.v4.len() <= INLINE_V4_CAP {
        st.inline_len = fresh.v4.len() as u8;
        st.addrs[..fresh.v4.len()].copy_from_slice(&fresh.v4);
    } else {
        st.inline_len = u8::MAX;
        let _ = LOCAL_IP_SPILL_TLS.try_with(|spill| {
            // SAFETY: Leaf thread-local mutation; no re-entrancy.
            let sp = unsafe { &mut *spill.get() };
            sp.generation = current_gen;
            sp.ips = Some(Arc::clone(&fresh));
        });
    }
    st.generation = current_gen;
}

#[cold]
#[inline(never)]
fn is_local_v4_spill(ip: Ipv4Addr) -> bool {
    LOCAL_IP_SPILL_TLS.with(|spill| {
        let cur_gen = LOCAL_IPS_GEN.load(Ordering::Acquire);
        // SAFETY: Leaf thread-local access; no re-entrancy.
        let sp = unsafe { &mut *spill.get() };
        if sp.generation != cur_gen || sp.ips.is_none() {
            let cache = &*LOCAL_IPS;
            sp.ips = Some(cache.ips.load_full());
            sp.generation = LOCAL_IPS_GEN.load(Ordering::Acquire);
        }
        sp.ips.as_deref().is_some_and(|ips| ips.contains_v4(ip))
    })
}

#[inline(always)]
fn is_local_v4_fast(ip: Ipv4Addr) -> bool {
    let needle = u32::from(ip);
    LOCAL_IP_V4_TLS.with(|cell| {
        // SAFETY: `cell` is thread-local and only accessed as a pure leaf check here.
        let st = unsafe { &mut *cell.get() };
        let next = st.ticks.wrapping_add(1);
        st.ticks = next;
        let cur_gen = LOCAL_IPS_GEN.load(Ordering::Acquire);
        if cur_gen == 0 || st.generation != cur_gen || (next & 0xFFF) == 0 {
            refresh_v4_tls(cell, (next & 0xFFF) == 0);
        }
        // SAFETY: `cell` is initialized above; no re-entrancy possible.
        let st = unsafe { &*cell.get() };
        if st.inline_len <= INLINE_V4_CAP as u8 {
            let a = st.addrs;
            (a[0] == needle)
                | (a[1] == needle)
                | (a[2] == needle)
                | (a[3] == needle)
                | (a[4] == needle)
                | (a[5] == needle)
                | (a[6] == needle)
                | (a[7] == needle)
        } else {
            is_local_v4_spill(ip)
        }
    })
}

#[cold]
#[inline(never)]
fn refresh_v6_spill(spill: &UnsafeCell<LocalIpSpillTls>, force_probe: bool) {
    let cache = &*LOCAL_IPS;
    if force_probe {
        cache.maybe_refresh();
    }
    let current_gen = LOCAL_IPS_GEN.load(Ordering::Acquire);
    // SAFETY: Leaf thread-local mutation; no re-entrancy.
    let sp = unsafe { &mut *spill.get() };
    if sp.generation == current_gen && sp.ips.is_some() {
        return;
    }
    sp.ips = Some(cache.ips.load_full());
    sp.generation = current_gen;
}

#[inline(always)]
fn is_local_v6_fast(ip: Ipv6Addr) -> bool {
    let force_probe = LOCAL_IP_V4_TLS.with(|cell| {
        // SAFETY: Leaf thread-local tick update.
        let st = unsafe { &mut *cell.get() };
        let next = st.ticks.wrapping_add(1);
        st.ticks = next;
        (next & 0xFFF) == 0
    });
    LOCAL_IP_SPILL_TLS.with(|spill| {
        let cur_gen = LOCAL_IPS_GEN.load(Ordering::Acquire);
        // SAFETY: Leaf thread-local read.
        let cached_gen = unsafe { (*spill.get()).generation };
        if cur_gen == 0 || cached_gen != cur_gen || force_probe {
            refresh_v6_spill(spill, force_probe);
        }
        // SAFETY: Initialized above; no re-entrancy.
        let sp = unsafe { &*spill.get() };
        sp.ips.as_deref().is_some_and(|ips| ips.contains_v6(ip))
    })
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
/// canonical IP and local-host check to avoid redundant TLS table lookups.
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
}
