mod cache;
mod parse;

use std::cell::UnsafeCell;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use anyhow::Result;

use crate::common::{ShardedCounter, coarse_now_ns, current_counter_shard};

use cache::{
    CacheLookup, DEFAULT_DNS_CACHE_TTL, DEFAULT_DNS_NEGATIVE_TTL, DEFAULT_DNS_STALE_TTL, DnsCache,
    MAX_DNS_CACHE_ENTRIES, MAX_DNS_NEGATIVE_ENTRIES,
};
use parse::{hash_host_ci, normalize_host_key, parse_ip_literal_fast, reorder_ips_by_family};

#[derive(Debug, Clone, Copy, Default, serde::Serialize)]
pub struct DnsCacheStats {
    pub hits: u64,
    pub stale_hits: u64,
    pub misses: u64,
    pub negative_hits: u64,
    pub entries: usize,
    pub negative_entries: usize,
}

static NEXT_DNS_RESOLVER_ID: AtomicU64 = AtomicU64::new(1);

/// Per-instance DNS resolver with bounded in-memory positive/negative cache,
/// stale-while-revalidate refresh, singleflight deduplication, and instance-isolated
/// thread-local L1 cache slots.
pub struct DnsResolver {
    instance_id: u64,
    cache: Arc<DnsCache>,
    tls_hits: ShardedCounter,
}

impl Default for DnsResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsResolver {
    pub fn new() -> Self {
        Self::with_options(
            DEFAULT_DNS_CACHE_TTL,
            DEFAULT_DNS_STALE_TTL,
            DEFAULT_DNS_NEGATIVE_TTL,
            MAX_DNS_CACHE_ENTRIES,
            MAX_DNS_NEGATIVE_ENTRIES,
        )
    }

    pub fn with_options(
        ttl: Duration,
        stale_ttl: Duration,
        negative_ttl: Duration,
        max_entries: usize,
        max_negative_entries: usize,
    ) -> Self {
        Self {
            instance_id: NEXT_DNS_RESOLVER_ID.fetch_add(1, Ordering::Relaxed),
            cache: Arc::new(DnsCache::with_options(
                ttl,
                stale_ttl,
                negative_ttl,
                max_entries,
                max_negative_entries,
            )),
            tls_hits: ShardedCounter::new(),
        }
    }

    /// Returns the shared process-default resolver used by standalone free functions.
    pub fn global() -> &'static Self {
        static GLOBAL_RESOLVER: LazyLock<DnsResolver> = LazyLock::new(DnsResolver::new);
        &GLOBAL_RESOLVER
    }

    #[inline(always)]
    fn bump_gen(&self) {
        self.cache.generation.fetch_add(1, Ordering::Release);
    }

    fn spawn_refresh(&self, host: &str, key: String, port: u16) {
        let host_owned = host.to_owned();
        self.cache.try_spawn_refresh(key, move || async move {
            let resolved = tokio::net::lookup_host((host_owned.as_str(), port)).await?;
            Ok(resolved.map(|addr| addr.ip()).collect())
        });
    }

    /// Returns current DNS cache hit/miss/entry counters for this resolver instance.
    pub fn stats(&self) -> DnsCacheStats {
        let mut stats = self.cache.stats();
        stats.hits = stats.hits.saturating_add(self.tls_hits.load());
        stats
    }

    /// Evicts a hostname from both the positive and negative DNS caches.
    pub fn invalidate_host(&self, host: &str) {
        if parse_ip_literal_fast(host).is_some() {
            return;
        }
        let key = normalize_host_key(host);
        self.cache.remove_entry(key.as_ref());
        self.cache.remove_negative(key.as_ref());
        self.bump_gen();
    }

    /// Seeds a positive cache entry directly (for deterministic offline tests/benchmarks).
    #[doc(hidden)]
    pub fn seed_cached_ips(&self, host: &str, ips: &[IpAddr]) {
        if ips.is_empty() || parse_ip_literal_fast(host).is_some() {
            return;
        }
        let key = normalize_host_key(host).into_owned();
        self.cache.insert(key, Arc::from(ips), Instant::now());
    }

    /// Promotes `winning_ip` and its address family to the front for the remainder of the entry's TTL.
    #[inline]
    pub fn record_tcp_winner(&self, host: &str, winning_ip: IpAddr) {
        if parse_ip_literal_fast(host).is_some() {
            return;
        }
        let key = normalize_host_key(host);
        {
            let Some(entry) = self.cache.entries.get(key.as_ref()) else {
                return;
            };
            if entry.ips.len() <= 1 || entry.ips.first() == Some(&winning_ip) {
                return;
            }
            if !entry.ips.contains(&winning_ip)
                && entry
                    .ips
                    .first()
                    .is_some_and(|first| first.is_ipv4() == winning_ip.is_ipv4())
            {
                return;
            }
        }
        let Some(mut entry) = self.cache.entries.get_mut(key.as_ref()) else {
            return;
        };
        if entry.ips.len() <= 1 || entry.ips.first() == Some(&winning_ip) {
            return;
        }
        let reordered = reorder_ips_by_family(&entry.ips, Some(winning_ip), winning_ip.is_ipv4());
        if reordered.as_slice() != entry.ips.as_ref() {
            entry.ips = Arc::from(reordered.as_slice());
            self.bump_gen();
        }
    }

    /// Returns the first cached address of the requested address family (`want_v4`), promoting
    /// that family ahead of the other when dual-stack entries exist.
    #[inline]
    pub fn lookup_cached_alternate_family(
        &self,
        host: &str,
        port: u16,
        want_v4: bool,
    ) -> Option<SocketAddr> {
        let key = normalize_host_key(host);
        let now = Instant::now();
        let needs_promote = {
            let entry = self.cache.entries.get(key.as_ref())?;
            if now >= entry.stale_until {
                return None;
            }
            let matching_ip = entry
                .ips
                .iter()
                .copied()
                .find(|ip| ip.is_ipv4() == want_v4)?;
            if entry
                .ips
                .first()
                .is_some_and(|first| first.is_ipv4() == want_v4)
            {
                return Some(SocketAddr::new(matching_ip, port));
            }
            matching_ip
        };
        if let Some(mut entry) = self.cache.entries.get_mut(key.as_ref())
            && now < entry.stale_until
            && entry
                .ips
                .first()
                .is_some_and(|first| first.is_ipv4() != want_v4)
        {
            let reordered = reorder_ips_by_family(&entry.ips, None, want_v4);
            entry.ips = Arc::from(reordered.as_slice());
            self.bump_gen();
        }
        Some(SocketAddr::new(needs_promote, port))
    }

    /// Returns the first cached IPv4 address for `host` (if any), promoting IPv4 ahead of IPv6.
    #[inline]
    pub fn lookup_cached_v4(&self, host: &str, port: u16) -> Option<SocketAddr> {
        self.lookup_cached_alternate_family(host, port, true)
    }

    /// Zero-allocation synchronous lookup for IP literals and cached hostnames.
    #[inline(always)]
    pub fn lookup_cached(&self, host: &str, port: u16) -> Option<SocketAddr> {
        if let Some(ip) = parse_ip_literal_fast(host) {
            return Some(SocketAddr::new(ip, port));
        }
        self.lookup_cached_domain(host, port)
    }

    #[inline(always)]
    fn lookup_cached_domain(&self, host: &str, port: u16) -> Option<SocketAddr> {
        let hash = hash_host_ci(host);
        let slot_idx = (hash as usize) & (TLS_DNS_SLOTS - 1);
        let cur_gen = self.cache.generation.load(Ordering::Acquire);
        let instance_id = self.instance_id;
        let now_ns = coarse_now_ns();

        // Copy only the primary `IpAddr` (20 B instead of the full 160 B `[IpAddr; 8]` array)
        // with no user callback inside `try_with` so `&TlsDnsState` never spans a callback.
        let tls_hit = TLS_DNS_CACHE
            .try_with(|cell| {
                // SAFETY: Leaf thread-local read; returns a plain `Copy` `(IpAddr, usize)` with
                // no callback or re-entrancy inside this block.
                let state = unsafe { &*cell.get() };
                let slot = &state.slots[slot_idx];
                if slot.instance_id == instance_id
                    && slot.generation == cur_gen
                    && slot.hash == hash
                    && now_ns < slot.fresh_until_ns
                    && slot.ips_len > 0
                    && slot.key_matches(host)
                {
                    Some((slot.ips_inline[0], state.counter_shard))
                } else {
                    None
                }
            })
            .ok()
            .flatten();
        if let Some((ip, shard)) = tls_hit {
            self.tls_hits.add_at_shard(shard, 1);
            return Some(SocketAddr::new(ip, port));
        }

        self.lookup_cached_slow_with(host, port, hash, cur_gen, now_ns, |ips| {
            ips.first().copied().map(|ip| SocketAddr::new(ip, port))
        })
    }

    /// Synchronous lookup returning all cached pre-normalized `SocketAddr`s.
    #[inline(always)]
    pub fn lookup_cached_all(&self, host: &str, port: u16) -> Option<Vec<SocketAddr>> {
        if let Some(ip) = parse_ip_literal_fast(host) {
            return Some(vec![SocketAddr::new(ip, port)]);
        }
        self.lookup_cached_all_domain(host, port)
    }

    #[inline(always)]
    fn lookup_cached_all_domain(&self, host: &str, port: u16) -> Option<Vec<SocketAddr>> {
        let hash = hash_host_ci(host);
        let slot_idx = (hash as usize) & (TLS_DNS_SLOTS - 1);
        let cur_gen = self.cache.generation.load(Ordering::Acquire);
        let instance_id = self.instance_id;
        let now_ns = coarse_now_ns();

        let tls_hit = TLS_DNS_CACHE
            .try_with(|cell| {
                // SAFETY: Leaf thread-local read; builds `Vec<SocketAddr>` directly from the
                // inline IP slice with no user callback or re-entrancy inside this block.
                let state = unsafe { &*cell.get() };
                let slot = &state.slots[slot_idx];
                if slot.instance_id == instance_id
                    && slot.generation == cur_gen
                    && slot.hash == hash
                    && now_ns < slot.fresh_until_ns
                    && slot.key_matches(host)
                {
                    let len = slot.ips_len as usize;
                    let mut addrs = Vec::with_capacity(len);
                    for &ip in &slot.ips_inline[..len] {
                        addrs.push(SocketAddr::new(ip, port));
                    }
                    Some((addrs, state.counter_shard))
                } else {
                    None
                }
            })
            .ok()
            .flatten();
        if let Some((addrs, shard)) = tls_hit {
            self.tls_hits.add_at_shard(shard, 1);
            return Some(addrs);
        }

        self.lookup_cached_slow_with(host, port, hash, cur_gen, now_ns, |ips| {
            let mut addrs = Vec::with_capacity(ips.len());
            for &ip in ips {
                addrs.push(SocketAddr::new(ip, port));
            }
            Some(addrs)
        })
    }

    #[cold]
    fn lookup_cached_slow_with<T>(
        &self,
        host: &str,
        port: u16,
        hash: u64,
        cur_gen: u64,
        now_ns: u64,
        project: impl Fn(&[IpAddr]) -> Option<T>,
    ) -> Option<T> {
        let now = Instant::now();
        let key = normalize_host_key(host);
        let (res, populate) = {
            let entry = self.cache.entries.get(key.as_ref())?;
            if now < entry.fresh_until {
                let projected = project(&entry.ips)?;
                self.cache.hits.inc();
                let rem_ns = entry
                    .fresh_until
                    .saturating_duration_since(now)
                    .as_nanos()
                    .min(u64::MAX as u128) as u64;
                // Copy up to `TLS_DNS_INLINE_IPS` onto the stack inside the read guard so
                // populating L1 avoids `Arc::clone` + `Arc::drop` atomic RMWs.
                let inline_ips = if key.len() <= TLS_DNS_INLINE_KEY_LEN
                    && !entry.ips.is_empty()
                    && entry.ips.len() <= TLS_DNS_INLINE_IPS
                {
                    let mut buf = [EMPTY_IP; TLS_DNS_INLINE_IPS];
                    let len = entry.ips.len();
                    buf[..len].copy_from_slice(&entry.ips);
                    Some((buf, len, now_ns.saturating_add(rem_ns)))
                } else {
                    None
                };
                (CacheLookup::Fresh(projected), inline_ips)
            } else if now < entry.stale_until {
                let projected = project(&entry.ips)?;
                self.cache.stale_hits.fetch_add(1, Ordering::Relaxed);
                let lookup = if now >= entry.next_refresh_at {
                    CacheLookup::Stale(projected)
                } else {
                    CacheLookup::Fresh(projected)
                };
                (lookup, None)
            } else {
                drop(entry);
                self.cache.remove_entry_if_stale(key.as_ref(), now);
                return None;
            }
        };
        if let Some((ips_buf, ips_len, fresh_until_ns)) = populate {
            tls_dns_insert(
                self.instance_id,
                hash,
                key.as_ref(),
                &ips_buf[..ips_len],
                fresh_until_ns,
                cur_gen,
            );
        }
        match res {
            CacheLookup::Fresh(val) => Some(val),
            CacheLookup::Stale(val) => {
                self.spawn_refresh(host, key.into_owned(), port);
                Some(val)
            }
            CacheLookup::Miss => None,
        }
    }

    #[cold]
    async fn resolve_host_slow(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        crate::net::local_ip::refresh_if_due();
        let host_owned = host.to_owned();
        let ips = self
            .cache
            .resolve_blocking_dedup(host, port, move || async move {
                let resolved = tokio::net::lookup_host((host_owned.as_str(), port)).await?;
                Ok(resolved.map(|addr| addr.ip()).collect())
            })
            .await?;

        Ok(ips.iter().map(|&ip| SocketAddr::new(ip, port)).collect())
    }

    /// Resolves a hostname and port using this resolver's bounded in-memory cache.
    #[inline(always)]
    pub fn resolve_host<'a>(&'a self, host: &'a str, port: u16) -> ResolveHostFuture<'a> {
        if let Some(addrs) = self.lookup_cached_all(host, port) {
            return ResolveHostFuture::Ready(Some(addrs));
        }
        ResolveHostFuture::Pending(Box::pin(self.resolve_host_slow(host, port)))
    }
}

const TLS_DNS_SLOTS: usize = 64;
const TLS_DNS_INLINE_KEY_LEN: usize = 64;
const TLS_DNS_INLINE_IPS: usize = 8;
const EMPTY_IP: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);

/// Pure-`Copy` (no `Drop`) thread-local L1 DNS slot so Rust emits direct zero-overhead
/// `const` TLS access without `LocalKey` destructor-guard overhead. Domains > 64 bytes or
/// with > 8 resolved IPs transparently fall back to the owning `DnsResolver`.
#[derive(Clone, Copy)]
struct TlsDnsSlot {
    instance_id: u64,
    generation: u64,
    hash: u64,
    fresh_until_ns: u64,
    key_len: u8,
    ips_len: u8,
    key_inline: [u8; TLS_DNS_INLINE_KEY_LEN],
    ips_inline: [IpAddr; TLS_DNS_INLINE_IPS],
}

impl TlsDnsSlot {
    const EMPTY: Self = Self {
        instance_id: 0,
        generation: 0,
        hash: 0,
        fresh_until_ns: 0,
        key_len: 0,
        ips_len: 0,
        key_inline: [0u8; TLS_DNS_INLINE_KEY_LEN],
        ips_inline: [EMPTY_IP; TLS_DNS_INLINE_IPS],
    };

    #[inline(always)]
    fn key_matches(&self, host: &str) -> bool {
        let len = self.key_len as usize;
        let host_bytes = host.as_bytes();
        let stored = &self.key_inline[..len];
        stored == host_bytes || stored.eq_ignore_ascii_case(host_bytes)
    }
}

struct TlsDnsState {
    slots: [TlsDnsSlot; TLS_DNS_SLOTS],
    counter_shard: usize,
}

impl TlsDnsState {
    const EMPTY: Self = Self {
        slots: [const { TlsDnsSlot::EMPTY }; TLS_DNS_SLOTS],
        counter_shard: usize::MAX,
    };
}

thread_local! {
    static TLS_DNS_CACHE: UnsafeCell<TlsDnsState> =
        const { UnsafeCell::new(TlsDnsState::EMPTY) };
}

#[cold]
fn tls_dns_insert(
    instance_id: u64,
    hash: u64,
    key: &str,
    ips: &[IpAddr],
    fresh_until_ns: u64,
    generation: u64,
) {
    let key_bytes = key.as_bytes();
    if ips.is_empty() || key_bytes.len() > TLS_DNS_INLINE_KEY_LEN || ips.len() > TLS_DNS_INLINE_IPS
    {
        return;
    }
    let slot_idx = (hash as usize) & (TLS_DNS_SLOTS - 1);
    let shard = current_counter_shard();
    let _ = TLS_DNS_CACHE.try_with(|cell| {
        // SAFETY: Leaf thread-local access; no re-entrancy into `TLS_DNS_CACHE` inside this block.
        let state = unsafe { &mut *cell.get() };
        state.counter_shard = shard;
        let slot = &mut state.slots[slot_idx];
        slot.instance_id = instance_id;
        slot.generation = generation;
        slot.hash = hash;
        slot.fresh_until_ns = fresh_until_ns;
        slot.key_len = key_bytes.len() as u8;
        slot.key_inline[..key_bytes.len()].copy_from_slice(key_bytes);
        slot.ips_len = ips.len() as u8;
        slot.ips_inline[..ips.len()].copy_from_slice(ips);
    });
}

/// Returns current process-default DNS cache hit/miss/entry counters.
pub fn cache_stats() -> DnsCacheStats {
    DnsResolver::global().stats()
}

/// Evicts a hostname from the process-default DNS cache.
pub fn invalidate_host(host: &str) {
    DnsResolver::global().invalidate_host(host);
}

/// Records which resolved IP won a TCP Happy Eyeballs dial on the process-default resolver.
#[inline]
pub fn record_tcp_winner(host: &str, winning_ip: IpAddr) {
    DnsResolver::global().record_tcp_winner(host, winning_ip);
}

/// Returns the first cached IPv4 address for `host` on the process-default resolver.
#[inline]
pub fn lookup_cached_v4(host: &str, port: u16) -> Option<SocketAddr> {
    DnsResolver::global().lookup_cached_v4(host, port)
}

/// Zero-allocation synchronous lookup on the process-default resolver.
#[inline(always)]
pub fn lookup_cached(host: &str, port: u16) -> Option<SocketAddr> {
    if let Some(ip) = parse_ip_literal_fast(host) {
        return Some(SocketAddr::new(ip, port));
    }
    DnsResolver::global().lookup_cached_domain(host, port)
}

/// Synchronous lookup returning all cached addresses on the process-default resolver.
#[inline(always)]
pub fn lookup_cached_all(host: &str, port: u16) -> Option<Vec<SocketAddr>> {
    if let Some(ip) = parse_ip_literal_fast(host) {
        return Some(vec![SocketAddr::new(ip, port)]);
    }
    DnsResolver::global().lookup_cached_all_domain(host, port)
}

/// Future returned by [`resolve_host`] and [`DnsResolver::resolve_host`] that completes in-place
/// on cache hits without initializing the heavy async DNS lookup state machine.
pub enum ResolveHostFuture<'a> {
    Ready(Option<Vec<SocketAddr>>),
    Pending(Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>>> + Send + 'a>>),
}

impl Future for ResolveHostFuture<'_> {
    type Output = Result<Vec<SocketAddr>>;

    #[inline(always)]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.get_mut() {
            Self::Ready(addrs) => Poll::Ready(Ok(addrs.take().unwrap_or_default())),
            Self::Pending(fut) => fut.as_mut().poll(cx),
        }
    }
}

/// Resolves a hostname and port on the process-default resolver.
#[inline(always)]
pub fn resolve_host<'a>(host: &'a str, port: u16) -> ResolveHostFuture<'a> {
    if let Some(ip) = parse_ip_literal_fast(host) {
        return ResolveHostFuture::Ready(Some(vec![SocketAddr::new(ip, port)]));
    }
    let resolver = DnsResolver::global();
    if let Some(addrs) = resolver.lookup_cached_all_domain(host, port) {
        return ResolveHostFuture::Ready(Some(addrs));
    }
    ResolveHostFuture::Pending(Box::pin(resolver.resolve_host_slow(host, port)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::anyhow;
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn cache_stores_expires_and_evicts_entries() {
        let cache = DnsCache::new(Duration::from_secs(30), 2);
        let t0 = Instant::now();
        let ip1: Arc<[IpAddr]> = Arc::from([IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))]);
        let ip2: Arc<[IpAddr]> = Arc::from([IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))]);
        let ip3: Arc<[IpAddr]> = Arc::from([IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3))]);

        cache.insert("a.example".to_string(), Arc::clone(&ip1), t0);
        cache.insert(
            "b.example".to_string(),
            Arc::clone(&ip2),
            t0 + Duration::from_secs(5),
        );

        assert_eq!(
            cache.get("a.example", t0 + Duration::from_secs(10)),
            Some(ip1)
        );
        assert_eq!(
            cache.get_first_ip("a.example", t0 + Duration::from_secs(10)),
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
        );

        // Capacity is 2; inserting a 3rd evicts the soonest-expiring entry ("a.example").
        cache.insert(
            "c.example".to_string(),
            Arc::clone(&ip3),
            t0 + Duration::from_secs(10),
        );
        assert!(
            cache
                .get("a.example", t0 + Duration::from_secs(10))
                .is_none()
        );
        assert_eq!(
            cache.get("b.example", t0 + Duration::from_secs(10)),
            Some(ip2)
        );
        assert_eq!(
            cache.get("c.example", t0 + Duration::from_secs(10)),
            Some(Arc::clone(&ip3))
        );

        // After fresh TTL (30s) but within stale window (30s+30s=60s), lookup returns Stale.
        assert!(matches!(
            cache.lookup("c.example", t0 + Duration::from_secs(45)),
            CacheLookup::Stale(ref ips) if ips == &ip3
        ));

        // After fresh TTL + stale window (10s insert + 60s = 70s), entries expire completely.
        assert!(
            cache
                .get("c.example", t0 + Duration::from_secs(71))
                .is_none()
        );
    }

    #[tokio::test]
    async fn negative_cache_deduplicates_repeated_failures_and_expires() {
        let cache = Arc::new(DnsCache::with_options(
            Duration::from_secs(30),
            Duration::from_secs(30),
            Duration::from_millis(80),
            8,
            2,
        ));
        let calls = Arc::new(AtomicUsize::new(0));

        for _ in 0..3 {
            let calls_ref = Arc::clone(&calls);
            let err = cache
                .resolve_blocking_dedup("nxdomain.invalid", 443, move || async move {
                    calls_ref.fetch_add(1, Ordering::SeqCst);
                    Err(anyhow!("no such host"))
                })
                .await
                .unwrap_err();
            assert!(err.to_string().contains("no such host"));
        }
        // Only the first lookup should have hit the resolver; next 2 served from negative cache.
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(cache.stats().negative_hits, 2);

        // Once negative TTL elapses, a subsequent lookup retries and succeeds, clearing the negative entry.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let ips = cache
            .resolve_blocking_dedup("nxdomain.invalid", 443, || async {
                Ok(vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))])
            })
            .await
            .unwrap();
        assert_eq!(ips.as_ref(), &[IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))]);
        assert_eq!(cache.stats().negative_entries, 0);
        assert_eq!(cache.stats().entries, 1);
    }

    #[tokio::test]
    async fn background_refresh_updates_stale_entry_without_blocking() {
        // Use a TTL comfortably above Windows' 15.6ms timer granularity so a freshly refreshed
        // entry never expires back to Stale before the polling loop wakes up.
        let test_cache = Arc::new(DnsCache::with_options(
            Duration::from_millis(200),
            Duration::from_secs(5),
            Duration::from_secs(5),
            16,
            16,
        ));
        let old_ip: Arc<[IpAddr]> = Arc::from([IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))]);
        let new_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
        test_cache.insert(
            "swr.example".to_string(),
            Arc::clone(&old_ip),
            Instant::now(),
        );

        tokio::time::sleep(Duration::from_millis(240)).await;
        assert!(matches!(
            test_cache.lookup("swr.example", Instant::now()),
            CacheLookup::Stale(ref ips) if ips == &old_ip
        ));

        assert!(
            test_cache.try_spawn_refresh("swr.example".to_string(), move || async move {
                Ok(vec![new_ip])
            })
        );

        // Yield first so the background task can complete immediately before sleeping.
        for _ in 0..40 {
            tokio::task::yield_now().await;
            if let CacheLookup::Fresh(ips) = test_cache.lookup("swr.example", Instant::now()) {
                assert_eq!(ips.as_ref(), &[new_ip]);
                assert!(test_cache.generation.load(Ordering::Acquire) > 1);
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("expected background refresh to update stale DNS entry");
    }

    #[tokio::test]
    async fn resolve_host_handles_ip_literals_without_dns() {
        let addrs = resolve_host("203.0.113.9", 8443).await.unwrap();
        assert_eq!(addrs, vec!["203.0.113.9:8443".parse().unwrap()]);
        assert_eq!(
            lookup_cached("203.0.113.9", 8443),
            Some("203.0.113.9:8443".parse().unwrap())
        );
        assert_eq!(
            parse_ip_literal_fast("2001:db8::1"),
            Some("2001:db8::1".parse().unwrap())
        );
        assert_eq!(parse_ip_literal_fast("01.2.3.4"), None);
        assert_eq!(parse_ip_literal_fast("256.0.0.1"), None);
        assert_eq!(parse_ip_literal_fast("api.example.com"), None);
        assert_eq!(parse_ip_literal_fast("1e2.example.com"), None);
    }

    #[tokio::test]
    async fn singleflight_coalesces_concurrent_misses_for_same_host() {
        let cache = Arc::new(DnsCache::new(Duration::from_secs(30), 64));
        let calls = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(tokio::sync::Notify::new());

        let mut handles = Vec::new();
        for _ in 0..8 {
            let cache = Arc::clone(&cache);
            let calls = Arc::clone(&calls);
            let gate = Arc::clone(&gate);
            handles.push(tokio::spawn(async move {
                cache
                    .resolve_blocking_dedup("Coalesce.Example", 443, move || async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        gate.notified().await;
                        Ok(vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))])
                    })
                    .await
                    .unwrap()
            }));
        }

        tokio::time::sleep(Duration::from_millis(20)).await;
        gate.notify_waiters();

        for handle in handles {
            let ips = handle.await.unwrap();
            assert_eq!(ips.as_ref(), &[IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))]);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn singleflight_timeout_fails_waiter_fast_without_retry_stampede() {
        let cache = Arc::new(DnsCache::new(Duration::from_secs(30), 64));
        let started = Arc::new(tokio::sync::Notify::new());
        let waiter_called = Arc::new(AtomicUsize::new(0));

        let leader_cache = Arc::clone(&cache);
        let leader_started = Arc::clone(&started);
        let leader = tokio::spawn(async move {
            leader_cache
                .resolve_blocking_dedup_with_timeout(
                    "timeout.example",
                    443,
                    Duration::from_millis(60),
                    move || async move {
                        leader_started.notify_one();
                        std::future::pending::<Result<Vec<IpAddr>>>().await
                    },
                )
                .await
        });

        started.notified().await;

        let waiter_cache = Arc::clone(&cache);
        let waiter_called_bg = Arc::clone(&waiter_called);
        let waiter = tokio::spawn(async move {
            waiter_cache
                .resolve_blocking_dedup("timeout.example", 443, move || async move {
                    waiter_called_bg.fetch_add(1, Ordering::SeqCst);
                    Ok(vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))])
                })
                .await
        });

        let leader_res = tokio::time::timeout(Duration::from_secs(2), leader)
            .await
            .unwrap()
            .unwrap();
        let waiter_res = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .unwrap()
            .unwrap();
        assert!(leader_res.is_err(), "leader must time out");
        assert!(
            waiter_res.is_err(),
            "coalesced waiter must fail fast on shared upstream timeout"
        );
        assert_eq!(
            waiter_called.load(Ordering::SeqCst),
            0,
            "waiter must not trigger a retry stampede after upstream DNS timeout"
        );
    }

    #[test]
    fn batch_eviction_keeps_cache_bounded_under_churn() {
        let cache = DnsCache::new(Duration::from_secs(60), 64);
        let t0 = Instant::now();
        let ip: Arc<[IpAddr]> = Arc::from([IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))]);
        for i in 0..300u64 {
            cache.insert(
                format!("host-{i}.example"),
                Arc::clone(&ip),
                t0 + Duration::from_millis(i),
            );
            assert!(
                cache.entries.len() <= 64,
                "cache exceeded capacity at i={i}: {}",
                cache.entries.len()
            );
        }
        // Most recently inserted entries must be retained while oldest entries were evicted.
        assert!(
            cache
                .get("host-299.example", t0 + Duration::from_millis(300))
                .is_some()
        );
        assert!(
            cache
                .get("host-0.example", t0 + Duration::from_millis(300))
                .is_none()
        );
    }

    #[test]
    fn invalidate_host_evicts_cached_and_lookup_v4_finds_ipv4_fallback() {
        let resolver = DnsResolver::new();
        let now = Instant::now();
        let ips: Arc<[IpAddr]> = Arc::from([
            IpAddr::V6("2001:db8::1".parse().unwrap()),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 55)),
        ]);
        resolver
            .cache
            .insert("dualstack-test.example".to_string(), ips, now);

        assert_eq!(
            resolver.lookup_cached_v4("dualstack-test.example", 443),
            Some("198.51.100.55:443".parse().unwrap())
        );
        // IPv4 should now be promoted ahead of IPv6 while retaining both addresses.
        assert_eq!(
            resolver.lookup_cached("dualstack-test.example", 443),
            Some("198.51.100.55:443".parse().unwrap())
        );
        let all = resolver
            .lookup_cached_all("dualstack-test.example", 443)
            .unwrap();
        assert_eq!(all.len(), 2);
        assert!(all[0].is_ipv4());
        assert!(all[1].is_ipv6());

        resolver.invalidate_host("dualstack-test.example");
        assert!(
            resolver
                .lookup_cached("dualstack-test.example", 443)
                .is_none()
        );
        assert!(
            resolver
                .lookup_cached_v4("dualstack-test.example", 443)
                .is_none()
        );
    }

    #[test]
    fn separate_dns_resolvers_isolate_tls_l1_and_cache_entries() {
        let r1 = DnsResolver::new();
        let r2 = DnsResolver::new();
        let now = Instant::now();
        r1.cache.insert(
            "isolated.example".to_string(),
            Arc::from([IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))]),
            now,
        );
        r2.cache.insert(
            "isolated.example".to_string(),
            Arc::from([IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))]),
            now,
        );

        assert_eq!(
            r1.lookup_cached("isolated.example", 443),
            Some("198.51.100.1:443".parse().unwrap())
        );
        // Second lookup hits TLS L1 for r1, then r2 must NOT see r1's TLS slot.
        assert_eq!(
            r1.lookup_cached("isolated.example", 443),
            Some("198.51.100.1:443".parse().unwrap())
        );
        assert_eq!(
            r2.lookup_cached("isolated.example", 443),
            Some("198.51.100.2:443".parse().unwrap())
        );
        assert_eq!(r1.stats().entries, 1);
        assert_eq!(r2.stats().entries, 1);
    }

    #[test]
    fn record_tcp_winner_promotes_winning_ip_and_family_without_losing_failover() {
        let resolver = DnsResolver::new();
        let host = "happy-eyeballs-winner.example";
        let v6_a: IpAddr = "2001:db8::10".parse().unwrap();
        let v6_b: IpAddr = "2001:db8::11".parse().unwrap();
        let v4_a: IpAddr = "198.51.100.10".parse().unwrap();
        let v4_b: IpAddr = "198.51.100.11".parse().unwrap();

        resolver.cache.insert(
            host.to_string(),
            Arc::from([v6_a, v6_b, v4_a, v4_b]),
            Instant::now(),
        );

        // When IPv4 #2 wins the TCP race, it should lead with IPv4 #1 next, keeping IPv6 intact.
        resolver.record_tcp_winner(host, v4_b);
        let ordered = resolver.lookup_cached_all(host, 443).unwrap();
        let ips: Vec<IpAddr> = ordered.into_iter().map(|a| a.ip()).collect();
        assert_eq!(ips, vec![v4_b, v4_a, v6_a, v6_b]);

        // Recording an IP not present in the refreshed list must not inject stale IPs,
        // while still honoring the winning address family.
        let uncached_v6: IpAddr = "2001:db8::99".parse().unwrap();
        resolver.record_tcp_winner(host, uncached_v6);
        let reordered = resolver.lookup_cached_all(host, 443).unwrap();
        let reordered_ips: Vec<IpAddr> = reordered.into_iter().map(|a| a.ip()).collect();
        assert_eq!(reordered_ips, vec![v6_a, v6_b, v4_b, v4_a]);

        resolver.invalidate_host(host);
    }

    #[tokio::test]
    async fn empty_dns_resolution_returns_error_and_failed_swr_backs_off() {
        let cache = Arc::new(DnsCache::with_options(
            Duration::from_millis(20),
            Duration::from_secs(5),
            Duration::from_secs(2),
            16,
            16,
        ));
        let err = cache
            .resolve_blocking_dedup("empty.example", 443, || async { Ok(vec![]) })
            .await;
        assert!(err.is_err());

        let t0 = Instant::now();
        cache.insert(
            "stale-fail.example".into(),
            Arc::from([IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))]),
            t0,
        );
        let stale_now = t0 + Duration::from_millis(30);
        assert!(matches!(
            cache.lookup("stale-fail.example", stale_now),
            CacheLookup::Stale(_)
        ));
        cache.backoff_stale_refresh("stale-fail.example", stale_now);
        // Immediately after a failed SWR refresh, subsequent hits must not trigger a storm.
        assert!(matches!(
            cache.lookup("stale-fail.example", stale_now + Duration::from_millis(50)),
            CacheLookup::Fresh(_)
        ));
    }

    #[test]
    fn identical_ip_refresh_preserves_l1_generation_and_tracks_entry_count() {
        let cache = DnsCache::new(Duration::from_secs(60), 16);
        let t0 = Instant::now();
        let ips_1: Arc<[IpAddr]> = Arc::from([
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 4)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 6)),
        ]);
        cache.insert("cdn.example".into(), Arc::clone(&ips_1), t0);
        assert_eq!(cache.stats().entries, 1);
        let gen_before = cache.generation.load(Ordering::Acquire);

        // Re-inserting identical IPs (routine SWR refresh) must NOT bump generation.
        cache.insert(
            "cdn.example".into(),
            Arc::clone(&ips_1),
            t0 + Duration::from_secs(10),
        );
        assert_eq!(cache.generation.load(Ordering::Acquire), gen_before);
        assert_eq!(cache.stats().entries, 1);

        // Inserting changed IPs MUST bump generation so workers refresh L1 slots.
        let ips_2: Arc<[IpAddr]> = Arc::from([IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99))]);
        cache.insert("cdn.example".into(), ips_2, t0 + Duration::from_secs(20));
        assert!(cache.generation.load(Ordering::Acquire) > gen_before);
        assert_eq!(cache.stats().entries, 1);

        cache.remove_entry("cdn.example");
        assert_eq!(cache.stats().entries, 0);
    }
}
