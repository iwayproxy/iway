use std::cell::{Cell, RefCell};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;

const REFRESH_INTERVAL: Duration = Duration::from_secs(60);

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

struct LocalIpCache {
    ips: ArcSwap<LocalIpSet>,
    generation: AtomicU64,
    epoch: Instant,
    last_refresh_ms: AtomicU64,
}

impl LocalIpCache {
    fn new() -> Self {
        Self {
            ips: ArcSwap::from_pointee(build_local_ips()),
            generation: AtomicU64::new(1),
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
            self.ips.store(Arc::new(fresh));
            self.generation.fetch_add(1, Ordering::Release);
        }
    }
}

struct ThreadLocalIps {
    generation: u64,
    ips: Arc<LocalIpSet>,
}

struct LocalIpThreadCache {
    ticks: Cell<u32>,
    cached: RefCell<Option<ThreadLocalIps>>,
}

thread_local! {
    static LOCAL_IP_CACHE: LocalIpThreadCache = const {
        LocalIpThreadCache {
            ticks: Cell::new(0),
            cached: RefCell::new(None),
        }
    };
}

static LOCAL_IPS: LazyLock<LocalIpCache> = LazyLock::new(LocalIpCache::new);

#[inline(always)]
fn with_local_ips<R>(f: impl FnOnce(&LocalIpSet) -> R) -> R {
    LOCAL_IP_CACHE.with(|tls| {
        let next = tls.ticks.get().wrapping_add(1);
        tls.ticks.set(next);
        if (next & 0xFF) == 0 || next == 1 {
            LOCAL_IPS.maybe_refresh();
        }
        let current_gen = LOCAL_IPS.generation.load(Ordering::Acquire);
        {
            let slot = tls.cached.borrow();
            if let Some(cached) = slot.as_ref()
                && cached.generation == current_gen
            {
                return f(&cached.ips);
            }
        }
        let fresh = LOCAL_IPS.ips.load_full();
        let result = f(&fresh);
        *tls.cached.borrow_mut() = Some(ThreadLocalIps {
            generation: current_gen,
            ips: fresh,
        });
        result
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
#[inline]
pub fn is_local_canonical_ip(canonical: IpAddr) -> bool {
    if canonical.is_loopback() {
        return true;
    }

    match canonical {
        IpAddr::V4(v4) => with_local_ips(|ips| ips.contains_v4(v4)),
        IpAddr::V6(v6) => with_local_ips(|ips| ips.contains_v6(v6)),
    }
}

#[inline]
pub fn is_local_addr(addr: &SocketAddr) -> bool {
    is_local_canonical_ip(addr.ip().to_canonical())
}

/// Normalizes a socket address to loopback when `is_local` is true, reusing an already-computed
/// canonical IP and local-host check to avoid redundant TLS table lookups.
#[inline]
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
#[inline]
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
