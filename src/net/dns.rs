use std::borrow::Cow;
use std::cell::UnsafeCell;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use tokio::sync::watch;

use crate::common::{FxBuildHasher, ShardedCounter, evict_batch_by_key};

const DEFAULT_DNS_CACHE_TTL: Duration = Duration::from_secs(60);
const DEFAULT_DNS_STALE_TTL: Duration = Duration::from_secs(30);
const DEFAULT_DNS_NEGATIVE_TTL: Duration = Duration::from_secs(5);
const BACKGROUND_REFRESH_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_DNS_CACHE_ENTRIES: usize = 2048;
const MAX_DNS_NEGATIVE_ENTRIES: usize = 512;

#[derive(Debug, Clone, Copy, Default, serde::Serialize)]
pub struct DnsCacheStats {
    pub hits: u64,
    pub stale_hits: u64,
    pub misses: u64,
    pub negative_hits: u64,
    pub entries: usize,
    pub negative_entries: usize,
}

#[derive(Clone)]
struct CacheEntry {
    /// Pre-normalized IP addresses (local host IPs mapped to loopback).
    ips: Arc<[IpAddr]>,
    fresh_until: Instant,
    stale_until: Instant,
    /// Earliest instant at which a failed stale-while-revalidate refresh may be retried.
    next_refresh_at: Instant,
}

#[derive(Clone)]
struct NegativeEntry {
    error: Arc<str>,
    expires_at: Instant,
}

enum CacheLookup<T> {
    Fresh(T),
    Stale(T),
    Miss,
}

type InFlightOutcome = Option<std::result::Result<Arc<[IpAddr]>, String>>;

struct DnsCache {
    entries: DashMap<String, CacheEntry, FxBuildHasher>,
    negative_entries: DashMap<String, NegativeEntry, FxBuildHasher>,
    negative_count: AtomicUsize,
    in_flight: DashMap<String, watch::Receiver<InFlightOutcome>, FxBuildHasher>,
    ttl: Duration,
    stale_ttl: Duration,
    negative_ttl: Duration,
    max_entries: usize,
    max_negative_entries: usize,
    hits: ShardedCounter,
    stale_hits: ShardedCounter,
    misses: ShardedCounter,
    negative_hits: ShardedCounter,
}

struct InFlightGuard<'a> {
    cache: &'a DnsCache,
    key: String,
    tx: watch::Sender<InFlightOutcome>,
    completed: bool,
}

impl InFlightGuard<'_> {
    fn complete(mut self, outcome: std::result::Result<Arc<[IpAddr]>, String>) {
        self.completed = true;
        self.cache.in_flight.remove(&self.key);
        let _ = self.tx.send(Some(outcome));
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            // Leader was cancelled before completing; remove entry so a waiting task can retry.
            self.cache.in_flight.remove(&self.key);
        }
    }
}

/// Fast IPv4/IPv6 literal parser that rejects normal domain names on the first byte
/// without invoking `std::net::IpAddr::from_str`.
#[inline]
fn parse_ip_literal_fast(host: &str) -> Option<IpAddr> {
    let bytes = host.as_bytes();
    let &first = bytes.first()?;
    if first.is_ascii_digit() {
        if let Some(v4) = parse_ipv4_fast(bytes) {
            return Some(IpAddr::V4(v4));
        }
        if bytes.contains(&b':') {
            return host.parse::<Ipv6Addr>().ok().map(IpAddr::V6);
        }
        return None;
    }
    if (first == b':' || first.is_ascii_hexdigit()) && bytes.contains(&b':') {
        return host.parse::<Ipv6Addr>().ok().map(IpAddr::V6);
    }
    None
}

#[inline(always)]
fn parse_ipv4_octet(bytes: &[u8], i: &mut usize, expect_dot: bool) -> Option<u8> {
    let b0 = *bytes.get(*i)?;
    let d0 = b0.wrapping_sub(b'0');
    if d0 > 9 {
        return None;
    }
    let mut val = d0 as u16;
    *i += 1;

    if let Some(&b1) = bytes.get(*i) {
        if expect_dot && b1 == b'.' {
            *i += 1;
            return Some(val as u8);
        }
        let d1 = b1.wrapping_sub(b'0');
        if d1 > 9 || val == 0 {
            return None;
        }
        val = val * 10 + d1 as u16;
        *i += 1;

        if let Some(&b2) = bytes.get(*i) {
            if expect_dot && b2 == b'.' {
                *i += 1;
                return Some(val as u8);
            }
            let d2 = b2.wrapping_sub(b'0');
            if d2 > 9 {
                return None;
            }
            val = val * 10 + d2 as u16;
            if val > 255 {
                return None;
            }
            *i += 1;
        }
    }

    if expect_dot {
        if *bytes.get(*i)? != b'.' {
            return None;
        }
        *i += 1;
    }
    Some(val as u8)
}

#[inline(always)]
fn parse_ipv4_fast(bytes: &[u8]) -> Option<Ipv4Addr> {
    if bytes.len() < 7 || bytes.len() > 15 {
        return None;
    }
    let mut i = 0usize;
    let a = parse_ipv4_octet(bytes, &mut i, true)?;
    let b = parse_ipv4_octet(bytes, &mut i, true)?;
    let c = parse_ipv4_octet(bytes, &mut i, true)?;
    let d = parse_ipv4_octet(bytes, &mut i, false)?;
    if i != bytes.len() {
        return None;
    }
    Some(Ipv4Addr::new(a, b, c, d))
}

#[inline]
fn normalize_host_key(host: &str) -> Cow<'_, str> {
    if host.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(host.to_ascii_lowercase())
    } else {
        Cow::Borrowed(host)
    }
}

fn dedup_ips(raw_ips: Vec<IpAddr>) -> Arc<[IpAddr]> {
    let mut deduped = Vec::with_capacity(raw_ips.len());
    for ip in raw_ips {
        if !deduped.contains(&ip) {
            deduped.push(ip);
        }
    }
    Arc::from(deduped)
}

fn evict_if_full<V>(
    map: &DashMap<String, V, FxBuildHasher>,
    key: &str,
    max_entries: usize,
    now: Instant,
    expires_at: impl Fn(&V) -> Instant,
) {
    if map.len() >= max_entries && !map.contains_key(key) {
        map.retain(|_, entry| now < expires_at(entry));
        if map.len() >= max_entries {
            // Amortized O(1) batch eviction: remove the soonest-expiring ~5% (at least 1)
            // so unique-domain churn doesn't pay O(N) full scans on every insert.
            evict_batch_by_key(map, max_entries, &expires_at);
        }
    }
}

fn reorder_ips_by_family(ips: &[IpAddr], preferred: Option<IpAddr>, want_v4: bool) -> Vec<IpAddr> {
    let mut reordered = Vec::with_capacity(ips.len());
    if let Some(pref) = preferred
        && ips.contains(&pref)
    {
        reordered.push(pref);
    }
    reordered.extend(
        ips.iter()
            .copied()
            .filter(|ip| Some(*ip) != preferred && ip.is_ipv4() == want_v4),
    );
    reordered.extend(ips.iter().copied().filter(|ip| ip.is_ipv4() != want_v4));
    reordered
}

impl DnsCache {
    fn new(ttl: Duration, max_entries: usize) -> Self {
        Self::with_options(
            ttl,
            DEFAULT_DNS_STALE_TTL,
            DEFAULT_DNS_NEGATIVE_TTL,
            max_entries,
            MAX_DNS_NEGATIVE_ENTRIES,
        )
    }

    fn with_options(
        ttl: Duration,
        stale_ttl: Duration,
        negative_ttl: Duration,
        max_entries: usize,
        max_negative_entries: usize,
    ) -> Self {
        Self {
            entries: DashMap::with_hasher(FxBuildHasher),
            negative_entries: DashMap::with_hasher(FxBuildHasher),
            negative_count: AtomicUsize::new(0),
            in_flight: DashMap::with_hasher(FxBuildHasher),
            ttl,
            stale_ttl,
            negative_ttl,
            max_entries: max_entries.max(1),
            max_negative_entries: max_negative_entries.max(1),
            hits: ShardedCounter::new(),
            stale_hits: ShardedCounter::new(),
            misses: ShardedCounter::new(),
            negative_hits: ShardedCounter::new(),
        }
    }

    fn stats(&self) -> DnsCacheStats {
        DnsCacheStats {
            hits: self.hits.load(),
            stale_hits: self.stale_hits.load(),
            misses: self.misses.load(),
            negative_hits: self.negative_hits.load(),
            entries: self.entries.len(),
            negative_entries: self.negative_count.load(Ordering::Acquire),
        }
    }

    #[inline]
    fn lookup_with<T>(
        &self,
        key: &str,
        now: Instant,
        map_ips: impl FnOnce(&Arc<[IpAddr]>) -> Option<T>,
    ) -> CacheLookup<T> {
        let Some(entry) = self.entries.get(key) else {
            return CacheLookup::Miss;
        };
        if now < entry.fresh_until {
            let Some(val) = map_ips(&entry.ips) else {
                return CacheLookup::Miss;
            };
            self.hits.inc();
            return CacheLookup::Fresh(val);
        }
        if now < entry.stale_until {
            let Some(val) = map_ips(&entry.ips) else {
                return CacheLookup::Miss;
            };
            self.stale_hits.inc();
            return if now >= entry.next_refresh_at {
                CacheLookup::Stale(val)
            } else {
                CacheLookup::Fresh(val)
            };
        }
        drop(entry);
        self.entries.remove_if(key, |_, e| now >= e.stale_until);
        CacheLookup::Miss
    }

    #[inline]
    fn lookup(&self, key: &str, now: Instant) -> CacheLookup<Arc<[IpAddr]>> {
        self.lookup_with(key, now, |ips| Some(Arc::clone(ips)))
    }

    #[cfg(test)]
    fn lookup_first_ip(&self, key: &str, now: Instant) -> CacheLookup<IpAddr> {
        self.lookup_with(key, now, |ips| ips.first().copied())
    }

    #[cfg(test)]
    fn get(&self, key: &str, now: Instant) -> Option<Arc<[IpAddr]>> {
        match self.lookup(key, now) {
            CacheLookup::Fresh(ips) | CacheLookup::Stale(ips) => Some(ips),
            CacheLookup::Miss => None,
        }
    }

    #[cfg(test)]
    fn get_first_ip(&self, key: &str, now: Instant) -> Option<IpAddr> {
        match self.lookup_first_ip(key, now) {
            CacheLookup::Fresh(ip) | CacheLookup::Stale(ip) => Some(ip),
            CacheLookup::Miss => None,
        }
    }

    #[inline]
    fn remove_negative(&self, key: &str) {
        if self.negative_count.load(Ordering::Acquire) > 0
            && self.negative_entries.remove(key).is_some()
        {
            self.negative_count.fetch_sub(1, Ordering::AcqRel);
        }
    }

    fn get_negative(&self, key: &str, now: Instant) -> Option<Arc<str>> {
        if self.negative_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        let entry = self.negative_entries.get(key)?;
        if now < entry.expires_at {
            self.negative_hits.inc();
            return Some(Arc::clone(&entry.error));
        }
        drop(entry);
        if self
            .negative_entries
            .remove_if(key, |_, e| now >= e.expires_at)
            .is_some()
        {
            self.negative_count.fetch_sub(1, Ordering::AcqRel);
        }
        None
    }

    fn insert(&self, key: String, ips: Arc<[IpAddr]>, now: Instant) {
        self.remove_negative(&key);
        evict_if_full(&self.entries, &key, self.max_entries, now, |entry| {
            entry.stale_until
        });
        let fresh_until = now + self.ttl;
        let stale_until = fresh_until + self.stale_ttl;
        self.entries.insert(
            key,
            CacheEntry {
                ips,
                fresh_until,
                stale_until,
                next_refresh_at: fresh_until,
            },
        );
    }

    fn backoff_stale_refresh(&self, key: &str, now: Instant) {
        if let Some(mut entry) = self.entries.get_mut(key) {
            let backoff = self.negative_ttl.max(Duration::from_millis(50));
            entry.next_refresh_at = (now + backoff).min(entry.stale_until);
        }
    }

    fn insert_negative(&self, key: String, error: String, now: Instant) {
        if self.negative_ttl.is_zero() {
            return;
        }
        // Never shadow an active positive entry with a transient negative error.
        if let Some(existing) = self.entries.get(&key)
            && now < existing.stale_until
        {
            return;
        }
        if self.negative_count.load(Ordering::Acquire) >= self.max_negative_entries
            && !self.negative_entries.contains_key(&key)
        {
            self.negative_entries.retain(|_, entry| {
                if now < entry.expires_at {
                    true
                } else {
                    self.negative_count.fetch_sub(1, Ordering::AcqRel);
                    false
                }
            });
            if self.negative_count.load(Ordering::Acquire) >= self.max_negative_entries {
                let evicted =
                    evict_batch_by_key(&self.negative_entries, self.max_negative_entries, |e| {
                        e.expires_at
                    });
                if evicted > 0 {
                    self.negative_count.fetch_sub(evicted, Ordering::AcqRel);
                }
            }
        }
        let new_entry = NegativeEntry {
            error: Arc::from(error),
            expires_at: now + self.negative_ttl,
        };
        match self.negative_entries.entry(key) {
            Entry::Occupied(mut slot) => {
                slot.insert(new_entry);
            }
            Entry::Vacant(slot) => {
                self.negative_count.fetch_add(1, Ordering::AcqRel);
                slot.insert(new_entry);
            }
        }
    }

    fn claim_in_flight(
        &self,
        key: &str,
    ) -> std::result::Result<InFlightGuard<'_>, watch::Receiver<InFlightOutcome>> {
        if let Some(existing) = self.in_flight.get(key) {
            return Err(existing.value().clone());
        }
        let owned = key.to_owned();
        match self.in_flight.entry(owned.clone()) {
            Entry::Occupied(entry) => Err(entry.get().clone()),
            Entry::Vacant(slot) => {
                let (tx, rx) = watch::channel(None);
                slot.insert(rx);
                Ok(InFlightGuard {
                    cache: self,
                    key: owned,
                    tx,
                    completed: false,
                })
            }
        }
    }

    /// Spawns a deduplicated background refresh for a stale entry if none is already in flight.
    fn try_spawn_refresh<F, Fut>(&'static self, key: String, lookup: F) -> bool
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<Vec<IpAddr>>> + Send + 'static,
    {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return false;
        };
        let Ok(guard) = self.claim_in_flight(&key) else {
            return false;
        };
        handle.spawn(async move {
            match tokio::time::timeout(BACKGROUND_REFRESH_TIMEOUT, lookup()).await {
                Ok(Ok(raw_ips)) => {
                    let cached = dedup_ips(raw_ips);
                    if !cached.is_empty() {
                        self.insert(guard.key.clone(), Arc::clone(&cached), Instant::now());
                        guard.complete(Ok(cached));
                    } else {
                        self.backoff_stale_refresh(&guard.key, Instant::now());
                        guard.complete(Err("background DNS refresh returned no addresses".into()));
                    }
                }
                Ok(Err(err)) => {
                    self.backoff_stale_refresh(&guard.key, Instant::now());
                    guard.complete(Err(err.to_string()));
                }
                Err(_) => {
                    self.backoff_stale_refresh(&guard.key, Instant::now());
                    guard.complete(Err("background DNS refresh timed out".to_string()));
                }
            }
        });
        true
    }

    /// Resolves `host` through the cache with stale-while-revalidate, bounded negative caching,
    /// and cancellation-safe singleflight deduplication.
    async fn resolve_with<F, Fut>(&self, host: &str, port: u16, lookup: F) -> Result<Arc<[IpAddr]>>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<Vec<IpAddr>>>,
    {
        let key = normalize_host_key(host);

        loop {
            let now = Instant::now();
            match self.lookup(key.as_ref(), now) {
                CacheLookup::Fresh(ips) | CacheLookup::Stale(ips) => return Ok(ips),
                CacheLookup::Miss => {}
            }
            if let Some(neg_err) = self.get_negative(key.as_ref(), now) {
                return Err(anyhow!("Failed to resolve {host}:{port}: {neg_err}"));
            }

            match self.claim_in_flight(key.as_ref()) {
                Ok(guard) => {
                    self.misses.inc();
                    match lookup().await {
                        Ok(raw_ips) => {
                            let cached = dedup_ips(raw_ips);
                            if cached.is_empty() {
                                let msg =
                                    format!("DNS lookup returned no addresses for {host}:{port}");
                                self.insert_negative(
                                    guard.key.clone(),
                                    msg.clone(),
                                    Instant::now(),
                                );
                                guard.complete(Err(msg.clone()));
                                return Err(anyhow!(msg));
                            }
                            self.insert(guard.key.clone(), Arc::clone(&cached), Instant::now());
                            guard.complete(Ok(Arc::clone(&cached)));
                            return Ok(cached);
                        }
                        Err(err) => {
                            let msg = err.to_string();
                            self.insert_negative(guard.key.clone(), msg.clone(), Instant::now());
                            guard.complete(Err(msg));
                            return Err(err);
                        }
                    }
                }
                Err(mut rx) => {
                    // Wait for the in-flight leader; if the leader is cancelled before sending,
                    // `wait_for` returns Err and we loop to retry or elect a new leader.
                    let _ = rx.wait_for(|v| v.is_some()).await;
                    let outcome = rx.borrow().clone();
                    match outcome {
                        Some(Ok(ips)) => return Ok(ips),
                        Some(Err(msg)) => {
                            return Err(anyhow!("Failed to resolve {host}:{port}: {msg}"));
                        }
                        None => continue,
                    }
                }
            }
        }
    }
}

static GLOBAL_DNS_CACHE: LazyLock<DnsCache> =
    LazyLock::new(|| DnsCache::new(DEFAULT_DNS_CACHE_TTL, MAX_DNS_CACHE_ENTRIES));

/// Direct const-initialized hit counter for the thread-local L1 DNS fast path, avoiding
/// `LazyLock` dereferencing on every cache hit while still aggregating into `cache_stats()`.
static GLOBAL_DNS_TLS_HITS: ShardedCounter = ShardedCounter::new();

/// Monotonic generation bumped on every mutation to `GLOBAL_DNS_CACHE` so thread-local
/// L1 DNS slots never observe stale/invalidated entries after `invalidate_host`,
/// `record_tcp_winner`, `lookup_cached_v4` promotion, or fresh DNS inserts.
static GLOBAL_DNS_GEN: AtomicU64 = AtomicU64::new(1);

#[inline(always)]
fn bump_global_dns_gen() {
    GLOBAL_DNS_GEN.fetch_add(1, Ordering::Release);
}

const TLS_DNS_SLOTS: usize = 16;
const TLS_DNS_INLINE_KEY_LEN: usize = 64;
const TLS_DNS_INLINE_IPS: usize = 4;
const EMPTY_IP: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);

/// Pure-`Copy` (no `Drop`) thread-local L1 DNS slot so Rust emits direct zero-overhead
/// `const` TLS access without `LocalKey` destructor-guard overhead. Domains > 64 bytes or
/// with > 4 resolved IPs transparently fall back to `GLOBAL_DNS_CACHE`.
#[derive(Clone, Copy)]
struct TlsDnsSlot {
    generation: u64,
    hash: u64,
    key_len: u8,
    ips_len: u8,
    key_inline: [u8; TLS_DNS_INLINE_KEY_LEN],
    ips_inline: [IpAddr; TLS_DNS_INLINE_IPS],
    fresh_until: Option<Instant>,
}

impl TlsDnsSlot {
    const EMPTY: Self = Self {
        generation: 0,
        hash: 0,
        key_len: 0,
        ips_len: 0,
        key_inline: [0u8; TLS_DNS_INLINE_KEY_LEN],
        ips_inline: [EMPTY_IP; TLS_DNS_INLINE_IPS],
        fresh_until: None,
    };

    #[inline(always)]
    fn key_matches(&self, host: &str) -> bool {
        let len = self.key_len as usize;
        let host_bytes = host.as_bytes();
        let stored = &self.key_inline[..len];
        stored == host_bytes || stored.eq_ignore_ascii_case(host_bytes)
    }

    #[inline(always)]
    fn ips_slice(&self) -> &[IpAddr] {
        &self.ips_inline[..self.ips_len as usize]
    }
}

thread_local! {
    static TLS_DNS_CACHE: UnsafeCell<[TlsDnsSlot; TLS_DNS_SLOTS]> =
        const { UnsafeCell::new([const { TlsDnsSlot::EMPTY }; TLS_DNS_SLOTS]) };
}

/// Word-at-a-time case-insensitive FxHash for ASCII hostnames: setting bit 5 (`0x20`)
/// collapses `'A'..='Z'` and `'a'..='z'` to identical hash inputs in 1 cycle per 8 bytes,
/// while exact ASCII case-insensitive equality is always verified by `TlsDnsSlot::key_matches`.
#[inline(always)]
fn hash_host_ci(host: &str) -> u64 {
    const K: u64 = 0x517c_c1b7_2722_0a95;
    let mut bytes = host.as_bytes();
    let mut h = bytes.len() as u64;
    while bytes.len() >= 8 {
        let chunk: [u8; 8] = bytes[..8].try_into().unwrap();
        let word = u64::from_ne_bytes(chunk) | 0x2020_2020_2020_2020;
        h = (h.rotate_left(5) ^ word).wrapping_mul(K);
        bytes = &bytes[8..];
    }
    if bytes.len() >= 4 {
        let chunk: [u8; 4] = bytes[..4].try_into().unwrap();
        let word = u64::from(u32::from_ne_bytes(chunk) | 0x2020_2020);
        h = (h.rotate_left(5) ^ word).wrapping_mul(K);
        bytes = &bytes[4..];
    }
    if bytes.len() >= 2 {
        let chunk: [u8; 2] = bytes[..2].try_into().unwrap();
        let word = u64::from(u16::from_ne_bytes(chunk) | 0x2020);
        h = (h.rotate_left(5) ^ word).wrapping_mul(K);
        bytes = &bytes[2..];
    }
    if let Some(&b) = bytes.first() {
        h = (h.rotate_left(5) ^ u64::from(b | 0x20)).wrapping_mul(K);
    }
    h ^ (h >> 32)
}

#[cold]
fn tls_dns_insert(hash: u64, key: &str, ips: &[IpAddr], fresh_until: Instant, generation: u64) {
    let key_bytes = key.as_bytes();
    if ips.is_empty() || key_bytes.len() > TLS_DNS_INLINE_KEY_LEN || ips.len() > TLS_DNS_INLINE_IPS
    {
        return;
    }
    let slot_idx = (hash as usize) & (TLS_DNS_SLOTS - 1);
    let _ = TLS_DNS_CACHE.try_with(|cell| {
        // SAFETY: Leaf thread-local access; no re-entrancy into `TLS_DNS_CACHE` inside this block.
        let slot = unsafe { &mut (&mut *cell.get())[slot_idx] };
        slot.generation = generation;
        slot.hash = hash;
        slot.fresh_until = Some(fresh_until);
        slot.key_len = key_bytes.len() as u8;
        slot.key_inline[..key_bytes.len()].copy_from_slice(key_bytes);
        slot.ips_len = ips.len() as u8;
        slot.ips_inline[..ips.len()].copy_from_slice(ips);
    });
}

fn spawn_global_refresh(host: &str, key: String, port: u16) {
    let host_owned = host.to_owned();
    GLOBAL_DNS_CACHE.try_spawn_refresh(key, move || async move {
        let resolved = tokio::net::lookup_host((host_owned.as_str(), port)).await?;
        let ips: Vec<IpAddr> = resolved.map(|addr| addr.ip()).collect();
        bump_global_dns_gen();
        Ok(ips)
    });
}

/// Returns current global DNS cache hit/miss/entry counters for observability.
pub fn cache_stats() -> DnsCacheStats {
    let mut stats = GLOBAL_DNS_CACHE.stats();
    stats.hits = stats.hits.saturating_add(GLOBAL_DNS_TLS_HITS.load());
    stats
}

/// Evicts a hostname from both the positive and negative DNS caches (e.g. after an outbound
/// TCP dial to cached edge IPs fails) so the next attempt resolves fresh addresses immediately.
pub fn invalidate_host(host: &str) {
    if parse_ip_literal_fast(host).is_some() {
        return;
    }
    let key = normalize_host_key(host);
    GLOBAL_DNS_CACHE.entries.remove(key.as_ref());
    GLOBAL_DNS_CACHE.remove_negative(key.as_ref());
    bump_global_dns_gen();
}

/// Records which resolved IP won a TCP Happy Eyeballs dial for `host`.
///
/// When the cached DNS entry leads with a different IP or address family than `winning_ip`
/// (e.g. an IPv4-only host where DNS returns `[AAAA, A]`), promotes `winning_ip` and its
/// address family to the front for the remainder of the entry's TTL while keeping all
/// resolved addresses intact so Happy Eyeballs can still fail over if needed.
#[inline]
pub fn record_tcp_winner(host: &str, winning_ip: IpAddr) {
    if parse_ip_literal_fast(host).is_some() {
        return;
    }
    let key = normalize_host_key(host);
    // Shared-read fast path: avoid taking a shard write lock once the winning IP leads.
    {
        let Some(entry) = GLOBAL_DNS_CACHE.entries.get(key.as_ref()) else {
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
    let Some(mut entry) = GLOBAL_DNS_CACHE.entries.get_mut(key.as_ref()) else {
        return;
    };
    if entry.ips.len() <= 1 || entry.ips.first() == Some(&winning_ip) {
        return;
    }
    let reordered = reorder_ips_by_family(&entry.ips, Some(winning_ip), winning_ip.is_ipv4());
    if reordered.as_slice() != entry.ips.as_ref() {
        entry.ips = Arc::from(reordered.as_slice());
        bump_global_dns_gen();
    }
}

/// Returns the first cached IPv4 address for `host` (if any), used as an automatic UDP
/// fallback when a dual-stack host's leading IPv6 address is unreachable.
///
/// When the cached entry currently leads with IPv6, IPv4 addresses are promoted to the front
/// for the remainder of the entry's TTL so subsequent fast-path and batched UDP datagrams
/// avoid repeatedly hitting unreachable IPv6 routes.
#[inline]
pub fn lookup_cached_v4(host: &str, port: u16) -> Option<SocketAddr> {
    let key = normalize_host_key(host);
    let now = Instant::now();
    // Shared-read fast path: avoid taking an exclusive shard write lock when IPv4 already
    // leads (or when the entry is missing, expired, or has no IPv4 address).
    let needs_promote = {
        let entry = GLOBAL_DNS_CACHE.entries.get(key.as_ref())?;
        if now >= entry.stale_until {
            return None;
        }
        let v4_ip = entry.ips.iter().copied().find(IpAddr::is_ipv4)?;
        if !entry.ips.first().is_some_and(IpAddr::is_ipv6) {
            return Some(SocketAddr::new(v4_ip, port));
        }
        v4_ip
    };
    if let Some(mut entry) = GLOBAL_DNS_CACHE.entries.get_mut(key.as_ref())
        && now < entry.stale_until
        && entry.ips.first().is_some_and(IpAddr::is_ipv6)
    {
        let reordered = reorder_ips_by_family(&entry.ips, None, true);
        entry.ips = Arc::from(reordered.as_slice());
        bump_global_dns_gen();
    }
    Some(SocketAddr::new(needs_promote, port))
}

/// Zero-allocation synchronous lookup for IP literals and cached hostnames.
/// Returns the first pre-normalized `SocketAddr` if immediately available (serving stale
/// entries within the SWR window while triggering a background refresh).
#[inline(always)]
pub fn lookup_cached(host: &str, port: u16) -> Option<SocketAddr> {
    if let Some(ip) = parse_ip_literal_fast(host) {
        return Some(SocketAddr::new(ip, port));
    }
    let hash = hash_host_ci(host);
    let slot_idx = (hash as usize) & (TLS_DNS_SLOTS - 1);
    let cur_gen = GLOBAL_DNS_GEN.load(Ordering::Acquire);
    let now = Instant::now();

    let tls_hit = TLS_DNS_CACHE.with(|cell| {
        // SAFETY: Leaf thread-local read; no mutable borrow or re-entrancy can occur.
        let slot = unsafe { &(&*cell.get())[slot_idx] };
        if slot.generation == cur_gen
            && slot.hash == hash
            && slot.fresh_until.is_some_and(|exp| now < exp)
            && slot.key_matches(host)
        {
            slot.ips_slice().first().copied()
        } else {
            None
        }
    });
    if let Some(ip) = tls_hit {
        GLOBAL_DNS_TLS_HITS.inc();
        return Some(SocketAddr::new(ip, port));
    }

    lookup_cached_slow(host, port, hash, cur_gen, now)
}

#[cold]
fn lookup_cached_slow(
    host: &str,
    port: u16,
    hash: u64,
    cur_gen: u64,
    now: Instant,
) -> Option<SocketAddr> {
    let key = normalize_host_key(host);
    let (res, populate) = {
        let entry = GLOBAL_DNS_CACHE.entries.get(key.as_ref())?;
        if now < entry.fresh_until {
            let first = *entry.ips.first()?;
            GLOBAL_DNS_CACHE.hits.inc();
            (
                CacheLookup::Fresh(first),
                Some((Arc::clone(&entry.ips), entry.fresh_until)),
            )
        } else if now < entry.stale_until {
            let first = *entry.ips.first()?;
            GLOBAL_DNS_CACHE.stale_hits.inc();
            let lookup = if now >= entry.next_refresh_at {
                CacheLookup::Stale(first)
            } else {
                CacheLookup::Fresh(first)
            };
            (lookup, None)
        } else {
            drop(entry);
            GLOBAL_DNS_CACHE
                .entries
                .remove_if(key.as_ref(), |_, e| now >= e.stale_until);
            return None;
        }
    };
    if let Some((ips, fresh_until)) = populate {
        tls_dns_insert(hash, key.as_ref(), &ips, fresh_until, cur_gen);
    }
    match res {
        CacheLookup::Fresh(ip) => Some(SocketAddr::new(ip, port)),
        CacheLookup::Stale(ip) => {
            spawn_global_refresh(host, key.into_owned(), port);
            Some(SocketAddr::new(ip, port))
        }
        CacheLookup::Miss => None,
    }
}

/// Synchronous lookup returning all cached pre-normalized `SocketAddr`s for Happy Eyeballs
/// dialing without registering a timeout future on cache hits.
#[inline(always)]
pub fn lookup_cached_all(host: &str, port: u16) -> Option<Vec<SocketAddr>> {
    if let Some(ip) = parse_ip_literal_fast(host) {
        return Some(vec![SocketAddr::new(ip, port)]);
    }
    let hash = hash_host_ci(host);
    let slot_idx = (hash as usize) & (TLS_DNS_SLOTS - 1);
    let cur_gen = GLOBAL_DNS_GEN.load(Ordering::Acquire);
    let now = Instant::now();

    let tls_hit = TLS_DNS_CACHE.with(|cell| {
        // SAFETY: Leaf thread-local read; no mutable borrow or re-entrancy can occur.
        let slot = unsafe { &(&*cell.get())[slot_idx] };
        if slot.generation == cur_gen
            && slot.hash == hash
            && slot.fresh_until.is_some_and(|exp| now < exp)
            && slot.key_matches(host)
        {
            let ips = slot.ips_slice();
            let mut addrs = Vec::with_capacity(ips.len());
            for &ip in ips {
                addrs.push(SocketAddr::new(ip, port));
            }
            Some(addrs)
        } else {
            None
        }
    });
    if let Some(addrs) = tls_hit {
        GLOBAL_DNS_TLS_HITS.inc();
        return Some(addrs);
    }

    lookup_cached_all_slow(host, port, hash, cur_gen, now)
}

#[cold]
fn lookup_cached_all_slow(
    host: &str,
    port: u16,
    hash: u64,
    cur_gen: u64,
    now: Instant,
) -> Option<Vec<SocketAddr>> {
    let key = normalize_host_key(host);
    let (res, populate) = {
        let entry = GLOBAL_DNS_CACHE.entries.get(key.as_ref())?;
        if now < entry.fresh_until {
            let addrs: Vec<SocketAddr> = entry
                .ips
                .iter()
                .map(|&ip| SocketAddr::new(ip, port))
                .collect();
            GLOBAL_DNS_CACHE.hits.inc();
            (
                CacheLookup::Fresh(addrs),
                Some((Arc::clone(&entry.ips), entry.fresh_until)),
            )
        } else if now < entry.stale_until {
            let addrs: Vec<SocketAddr> = entry
                .ips
                .iter()
                .map(|&ip| SocketAddr::new(ip, port))
                .collect();
            GLOBAL_DNS_CACHE.stale_hits.inc();
            let lookup = if now >= entry.next_refresh_at {
                CacheLookup::Stale(addrs)
            } else {
                CacheLookup::Fresh(addrs)
            };
            (lookup, None)
        } else {
            drop(entry);
            GLOBAL_DNS_CACHE
                .entries
                .remove_if(key.as_ref(), |_, e| now >= e.stale_until);
            return None;
        }
    };
    if let Some((ips, fresh_until)) = populate {
        tls_dns_insert(hash, key.as_ref(), &ips, fresh_until, cur_gen);
    }
    match res {
        CacheLookup::Fresh(addrs) => Some(addrs),
        CacheLookup::Stale(addrs) => {
            spawn_global_refresh(host, key.into_owned(), port);
            Some(addrs)
        }
        CacheLookup::Miss => None,
    }
}

/// Future returned by [`resolve_host`] that completes in-place on cache hits without
/// initializing the heavy async DNS lookup state machine.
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

#[cold]
async fn resolve_host_slow(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    crate::net::local_ip::refresh_if_due();
    let ips = GLOBAL_DNS_CACHE
        .resolve_with(host, port, || async move {
            let resolved = tokio::net::lookup_host((host, port)).await?;
            Ok(resolved.map(|addr| addr.ip()).collect())
        })
        .await?;
    bump_global_dns_gen();

    Ok(ips.iter().map(|&ip| SocketAddr::new(ip, port)).collect())
}

/// Resolves a hostname and port using a short-TTL bounded in-memory DNS cache
/// with stale-while-revalidate, negative caching, and singleflight deduplication,
/// normalizing local host addresses to loopback.
#[inline(always)]
pub fn resolve_host<'a>(host: &'a str, port: u16) -> ResolveHostFuture<'a> {
    if let Some(addrs) = lookup_cached_all(host, port) {
        return ResolveHostFuture::Ready(Some(addrs));
    }
    ResolveHostFuture::Pending(Box::pin(resolve_host_slow(host, port)))
}

#[cfg(test)]
mod tests {
    use super::*;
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
        let cache = DnsCache::with_options(
            Duration::from_secs(30),
            Duration::from_secs(30),
            Duration::from_millis(80),
            8,
            2,
        );
        let calls = Arc::new(AtomicUsize::new(0));

        for _ in 0..3 {
            let calls_ref = Arc::clone(&calls);
            let err = cache
                .resolve_with("nxdomain.invalid", 443, || {
                    let calls_ref = Arc::clone(&calls_ref);
                    async move {
                        calls_ref.fetch_add(1, Ordering::SeqCst);
                        Err(anyhow!("no such host"))
                    }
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
            .resolve_with("nxdomain.invalid", 443, || async {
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
        static TEST_CACHE: LazyLock<DnsCache> = LazyLock::new(|| {
            DnsCache::with_options(
                Duration::from_millis(200),
                Duration::from_secs(5),
                Duration::from_secs(5),
                16,
                16,
            )
        });
        let old_ip: Arc<[IpAddr]> = Arc::from([IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))]);
        let new_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
        TEST_CACHE.insert(
            "swr.example".to_string(),
            Arc::clone(&old_ip),
            Instant::now(),
        );

        tokio::time::sleep(Duration::from_millis(240)).await;
        assert!(matches!(
            TEST_CACHE.lookup("swr.example", Instant::now()),
            CacheLookup::Stale(ref ips) if ips == &old_ip
        ));

        assert!(
            TEST_CACHE.try_spawn_refresh("swr.example".to_string(), move || async move {
                Ok(vec![new_ip])
            })
        );

        // Yield first so the background task can complete immediately before sleeping.
        for _ in 0..40 {
            tokio::task::yield_now().await;
            if let CacheLookup::Fresh(ips) = TEST_CACHE.lookup("swr.example", Instant::now()) {
                assert_eq!(ips.as_ref(), &[new_ip]);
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
                    .resolve_with("Coalesce.Example", 443, || {
                        let calls = Arc::clone(&calls);
                        let gate = Arc::clone(&gate);
                        async move {
                            calls.fetch_add(1, Ordering::SeqCst);
                            gate.notified().await;
                            Ok(vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))])
                        }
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
    async fn cancelled_singleflight_leader_allows_waiter_to_recover() {
        let cache = Arc::new(DnsCache::new(Duration::from_secs(30), 64));
        let started = Arc::new(tokio::sync::Notify::new());

        let leader_cache = Arc::clone(&cache);
        let leader_started = Arc::clone(&started);
        let leader = tokio::spawn(async move {
            let _ = leader_cache
                .resolve_with("recover.example", 443, || {
                    let started = Arc::clone(&leader_started);
                    async move {
                        started.notify_one();
                        std::future::pending::<Result<Vec<IpAddr>>>().await
                    }
                })
                .await;
        });

        started.notified().await;

        let waiter_cache = Arc::clone(&cache);
        let waiter = tokio::spawn(async move {
            waiter_cache
                .resolve_with("recover.example", 443, || async {
                    Ok(vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))])
                })
                .await
                .unwrap()
        });

        tokio::time::sleep(Duration::from_millis(15)).await;
        leader.abort();
        let _ = leader.await;

        let ips = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ips.as_ref(), &[IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))]);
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
        let now = Instant::now();
        let ips: Arc<[IpAddr]> = Arc::from([
            IpAddr::V6("2001:db8::1".parse().unwrap()),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 55)),
        ]);
        GLOBAL_DNS_CACHE.insert("dualstack-test.example".to_string(), ips, now);

        assert_eq!(
            lookup_cached_v4("dualstack-test.example", 443),
            Some("198.51.100.55:443".parse().unwrap())
        );
        // IPv4 should now be promoted ahead of IPv6 while retaining both addresses.
        assert_eq!(
            lookup_cached("dualstack-test.example", 443),
            Some("198.51.100.55:443".parse().unwrap())
        );
        let all = lookup_cached_all("dualstack-test.example", 443).unwrap();
        assert_eq!(all.len(), 2);
        assert!(all[0].is_ipv4());
        assert!(all[1].is_ipv6());

        invalidate_host("dualstack-test.example");
        assert!(lookup_cached("dualstack-test.example", 443).is_none());
        assert!(lookup_cached_v4("dualstack-test.example", 443).is_none());
    }

    #[test]
    fn record_tcp_winner_promotes_winning_ip_and_family_without_losing_failover() {
        let host = "happy-eyeballs-winner.example";
        let v6_a: IpAddr = "2001:db8::10".parse().unwrap();
        let v6_b: IpAddr = "2001:db8::11".parse().unwrap();
        let v4_a: IpAddr = "198.51.100.10".parse().unwrap();
        let v4_b: IpAddr = "198.51.100.11".parse().unwrap();

        GLOBAL_DNS_CACHE.insert(
            host.to_string(),
            Arc::from([v6_a, v6_b, v4_a, v4_b]),
            Instant::now(),
        );

        // When IPv4 #2 wins the TCP race, it should lead with IPv4 #1 next, keeping IPv6 intact.
        record_tcp_winner(host, v4_b);
        let ordered = lookup_cached_all(host, 443).unwrap();
        let ips: Vec<IpAddr> = ordered.into_iter().map(|a| a.ip()).collect();
        assert_eq!(ips, vec![v4_b, v4_a, v6_a, v6_b]);

        // Recording an IP not present in the refreshed list must not inject stale IPs,
        // while still honoring the winning address family.
        let uncached_v6: IpAddr = "2001:db8::99".parse().unwrap();
        record_tcp_winner(host, uncached_v6);
        let reordered = lookup_cached_all(host, 443).unwrap();
        let reordered_ips: Vec<IpAddr> = reordered.into_iter().map(|a| a.ip()).collect();
        assert_eq!(reordered_ips, vec![v6_a, v6_b, v4_b, v4_a]);

        invalidate_host(host);
    }

    #[tokio::test]
    async fn empty_dns_resolution_returns_error_and_failed_swr_backs_off() {
        let cache = DnsCache::with_options(
            Duration::from_millis(20),
            Duration::from_secs(5),
            Duration::from_secs(2),
            16,
            16,
        );
        let err = cache
            .resolve_with("empty.example", 443, || async { Ok(vec![]) })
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
}
