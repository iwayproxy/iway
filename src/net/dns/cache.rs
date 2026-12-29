use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use tokio::sync::{Semaphore, watch};

use crate::common::{FxBuildHasher, ShardedCounter, evict_batch_by_key};

use super::DnsCacheStats;
use super::parse::{dedup_ips, normalize_host_key};

pub(super) const DEFAULT_DNS_CACHE_TTL: Duration = Duration::from_secs(60);
pub(super) const DEFAULT_DNS_STALE_TTL: Duration = Duration::from_secs(30);
pub(super) const DEFAULT_DNS_NEGATIVE_TTL: Duration = Duration::from_secs(5);
const BACKGROUND_REFRESH_TIMEOUT: Duration = Duration::from_secs(10);
pub(super) const MAX_DNS_CACHE_ENTRIES: usize = 2048;
pub(super) const MAX_DNS_NEGATIVE_ENTRIES: usize = 512;
/// Caps concurrent blocking OS `getaddrinfo` threads from foreground DNS misses so a DNS
/// outage cannot exhaust Tokio's 512-thread blocking pool (freezing SIGHUP/cert-reload/shutdown).
const MAX_CONCURRENT_DNS_LOOKUPS: usize = 64;
/// Caps concurrent background stale-while-revalidate refreshes (shed cleanly when saturated).
const MAX_CONCURRENT_SWR_REFRESHES: usize = 16;

#[derive(Clone)]
pub(super) struct CacheEntry {
    /// Pre-normalized IP addresses (local host IPs mapped to loopback).
    pub(super) ips: Arc<[IpAddr]>,
    pub(super) fresh_until: Instant,
    pub(super) stale_until: Instant,
    /// Earliest instant at which a failed stale-while-revalidate refresh may be retried.
    pub(super) next_refresh_at: Instant,
}

#[derive(Clone)]
struct NegativeEntry {
    error: Arc<str>,
    expires_at: Instant,
}

pub(super) enum CacheLookup<T> {
    Fresh(T),
    Stale(T),
    Miss,
}

type InFlightOutcome = Option<std::result::Result<Arc<[IpAddr]>, String>>;

pub(super) struct DnsCache {
    pub(super) generation: crate::common::CachePadded<AtomicU64>,
    pub(super) entries: DashMap<String, CacheEntry, FxBuildHasher>,
    entry_count: AtomicUsize,
    negative_entries: DashMap<String, NegativeEntry, FxBuildHasher>,
    negative_count: AtomicUsize,
    in_flight: DashMap<String, watch::Receiver<InFlightOutcome>, FxBuildHasher>,
    fg_lookup_slots: Arc<Semaphore>,
    swr_refresh_slots: Arc<Semaphore>,
    ttl: Duration,
    stale_ttl: Duration,
    negative_ttl: Duration,
    max_entries: usize,
    max_negative_entries: usize,
    pub(super) hits: ShardedCounter,
    pub(super) stale_hits: ShardedCounter,
    misses: ShardedCounter,
    negative_hits: ShardedCounter,
}

#[cfg(test)]
struct InFlightGuard<'a> {
    cache: &'a DnsCache,
    key: String,
    tx: watch::Sender<InFlightOutcome>,
    completed: bool,
}

#[cfg(test)]
impl InFlightGuard<'_> {
    fn complete(mut self, outcome: std::result::Result<Arc<[IpAddr]>, String>) {
        self.completed = true;
        self.cache.in_flight.remove(&self.key);
        let _ = self.tx.send(Some(outcome));
    }
}

#[cfg(test)]
impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            // Leader was cancelled before completing; remove entry so a waiting task can retry.
            self.cache.in_flight.remove(&self.key);
        }
    }
}

struct OwnedInFlightGuard {
    cache: Arc<DnsCache>,
    key: String,
    tx: watch::Sender<InFlightOutcome>,
    completed: bool,
}

impl OwnedInFlightGuard {
    fn complete(mut self, outcome: std::result::Result<Arc<[IpAddr]>, String>) {
        self.completed = true;
        self.cache.in_flight.remove(&self.key);
        let _ = self.tx.send(Some(outcome));
    }
}

impl Drop for OwnedInFlightGuard {
    fn drop(&mut self) {
        if !self.completed {
            self.cache.in_flight.remove(&self.key);
        }
    }
}

fn evict_if_full<V>(
    map: &DashMap<String, V, FxBuildHasher>,
    count: &AtomicUsize,
    key: &str,
    max_entries: usize,
    now: Instant,
    expires_at: impl Fn(&V) -> Instant,
) -> bool {
    if count.load(Ordering::Acquire) < max_entries || map.contains_key(key) {
        return false;
    }
    let mut removed = 0usize;
    map.retain(|_, entry| {
        if now < expires_at(entry) {
            true
        } else {
            removed += 1;
            false
        }
    });
    if removed > 0 {
        count.fetch_sub(removed, Ordering::AcqRel);
    }
    if count.load(Ordering::Acquire) >= max_entries {
        // Amortized O(1) batch eviction: remove the soonest-expiring ~5% (at least 1)
        // so unique-domain churn doesn't pay O(N) full scans on every insert.
        let batch_evicted = evict_batch_by_key(map, max_entries, &expires_at);
        if batch_evicted > 0 {
            count.fetch_sub(batch_evicted, Ordering::AcqRel);
            removed += batch_evicted;
        }
    }
    removed > 0
}

impl DnsCache {
    #[cfg(test)]
    pub(super) fn new(ttl: Duration, max_entries: usize) -> Self {
        Self::with_options(
            ttl,
            DEFAULT_DNS_STALE_TTL,
            DEFAULT_DNS_NEGATIVE_TTL,
            max_entries,
            MAX_DNS_NEGATIVE_ENTRIES,
        )
    }

    pub(super) fn with_options(
        ttl: Duration,
        stale_ttl: Duration,
        negative_ttl: Duration,
        max_entries: usize,
        max_negative_entries: usize,
    ) -> Self {
        Self {
            generation: crate::common::CachePadded::new(AtomicU64::new(1)),
            entries: DashMap::with_hasher(FxBuildHasher),
            entry_count: AtomicUsize::new(0),
            negative_entries: DashMap::with_hasher(FxBuildHasher),
            negative_count: AtomicUsize::new(0),
            in_flight: DashMap::with_hasher(FxBuildHasher),
            fg_lookup_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_DNS_LOOKUPS)),
            swr_refresh_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_SWR_REFRESHES)),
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

    pub(super) fn stats(&self) -> DnsCacheStats {
        DnsCacheStats {
            hits: self.hits.load(),
            stale_hits: self.stale_hits.load(),
            misses: self.misses.load(),
            negative_hits: self.negative_hits.load(),
            entries: self.entry_count.load(Ordering::Acquire),
            negative_entries: self.negative_count.load(Ordering::Acquire),
        }
    }

    #[inline]
    pub(super) fn remove_entry(&self, key: &str) {
        if self.entries.remove(key).is_some() {
            self.entry_count.fetch_sub(1, Ordering::AcqRel);
        }
    }

    #[inline]
    pub(super) fn remove_entry_if_stale(&self, key: &str, now: Instant) {
        if self
            .entries
            .remove_if(key, |_, e| now >= e.stale_until)
            .is_some()
        {
            self.entry_count.fetch_sub(1, Ordering::AcqRel);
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
        self.remove_entry_if_stale(key, now);
        CacheLookup::Miss
    }

    #[inline]
    pub(super) fn lookup(&self, key: &str, now: Instant) -> CacheLookup<Arc<[IpAddr]>> {
        self.lookup_with(key, now, |ips| Some(Arc::clone(ips)))
    }

    #[cfg(test)]
    fn lookup_first_ip(&self, key: &str, now: Instant) -> CacheLookup<IpAddr> {
        self.lookup_with(key, now, |ips| ips.first().copied())
    }

    #[cfg(test)]
    pub(super) fn get(&self, key: &str, now: Instant) -> Option<Arc<[IpAddr]>> {
        match self.lookup(key, now) {
            CacheLookup::Fresh(ips) | CacheLookup::Stale(ips) => Some(ips),
            CacheLookup::Miss => None,
        }
    }

    #[cfg(test)]
    pub(super) fn get_first_ip(&self, key: &str, now: Instant) -> Option<IpAddr> {
        match self.lookup_first_ip(key, now) {
            CacheLookup::Fresh(ip) | CacheLookup::Stale(ip) => Some(ip),
            CacheLookup::Miss => None,
        }
    }

    #[inline]
    pub(super) fn remove_negative(&self, key: &str) {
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

    pub(super) fn insert(&self, key: String, ips: Arc<[IpAddr]>, now: Instant) {
        self.remove_negative(&key);
        let evicted = evict_if_full(
            &self.entries,
            &self.entry_count,
            &key,
            self.max_entries,
            now,
            |entry| entry.stale_until,
        );
        let fresh_until = now + self.ttl;
        let stale_until = fresh_until + self.stale_ttl;
        let new_entry = CacheEntry {
            ips,
            fresh_until,
            stale_until,
            next_refresh_at: fresh_until,
        };
        let ips_changed = match self.entries.entry(key) {
            Entry::Occupied(mut slot) => {
                let changed = slot.get().ips.as_ref() != new_entry.ips.as_ref();
                slot.insert(new_entry);
                changed
            }
            Entry::Vacant(slot) => {
                self.entry_count.fetch_add(1, Ordering::AcqRel);
                slot.insert(new_entry);
                false
            }
        };
        // Only invalidate worker thread-local L1 caches when an entry was evicted or an existing
        // host's IP list actually changed; routine identical-IP refreshes keep L1 warm.
        if ips_changed || evicted {
            self.generation.fetch_add(1, Ordering::Release);
        }
    }

    pub(super) fn backoff_stale_refresh(&self, key: &str, now: Instant) {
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

    #[cfg(test)]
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

    fn claim_in_flight_owned(
        self: &Arc<Self>,
        key: &str,
    ) -> std::result::Result<OwnedInFlightGuard, watch::Receiver<InFlightOutcome>> {
        if let Some(existing) = self.in_flight.get(key) {
            return Err(existing.value().clone());
        }
        let owned = key.to_owned();
        match self.in_flight.entry(owned.clone()) {
            Entry::Occupied(entry) => Err(entry.get().clone()),
            Entry::Vacant(slot) => {
                let (tx, rx) = watch::channel(None);
                slot.insert(rx);
                Ok(OwnedInFlightGuard {
                    cache: Arc::clone(self),
                    key: owned,
                    tx,
                    completed: false,
                })
            }
        }
    }

    /// Spawns a deduplicated background refresh for a stale entry if none is already in flight.
    pub(super) fn try_spawn_refresh<F, Fut>(self: &Arc<Self>, key: String, lookup: F) -> bool
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<Vec<IpAddr>>> + Send + 'static,
    {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return false;
        };
        let Ok(swr_permit) = Arc::clone(&self.swr_refresh_slots).try_acquire_owned() else {
            return false;
        };
        let Ok(guard) = self.claim_in_flight_owned(&key) else {
            return false;
        };
        let cache = Arc::clone(self);
        handle.spawn(async move {
            let _swr_permit = swr_permit;
            match tokio::time::timeout(BACKGROUND_REFRESH_TIMEOUT, lookup()).await {
                Ok(Ok(raw_ips)) => {
                    let cached = dedup_ips(raw_ips);
                    if !cached.is_empty() {
                        cache.insert(guard.key.clone(), Arc::clone(&cached), Instant::now());
                        guard.complete(Ok(cached));
                    } else {
                        cache.backoff_stale_refresh(&guard.key, Instant::now());
                        guard.complete(Err("background DNS refresh returned no addresses".into()));
                    }
                }
                Ok(Err(err)) => {
                    cache.backoff_stale_refresh(&guard.key, Instant::now());
                    guard.complete(Err(err.to_string()));
                }
                Err(_) => {
                    cache.backoff_stale_refresh(&guard.key, Instant::now());
                    guard.complete(Err("background DNS refresh timed out".to_string()));
                }
            }
        });
        true
    }

    /// Resolves `host` via a non-cancellable OS blocking lookup (`getaddrinfo`), detaching the
    /// leader task so it retains `in_flight` and its `fg_lookup_slots` permit until the OS call
    /// actually returns. This prevents timed-out callers from spawning duplicate stuck blocking
    /// threads for the same domain and bounds total blocking-pool usage under DNS outages.
    pub(super) async fn resolve_blocking_dedup<F, Fut>(
        self: &Arc<Self>,
        host: &str,
        port: u16,
        lookup: F,
    ) -> Result<Arc<[IpAddr]>>
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<Vec<IpAddr>>> + Send + 'static,
    {
        let key = normalize_host_key(host);
        let mut lookup = Some(lookup);

        loop {
            let now = Instant::now();
            match self.lookup(key.as_ref(), now) {
                CacheLookup::Fresh(ips) | CacheLookup::Stale(ips) => return Ok(ips),
                CacheLookup::Miss => {}
            }
            if let Some(neg_err) = self.get_negative(key.as_ref(), now) {
                return Err(anyhow!("Failed to resolve {host}:{port}: {neg_err}"));
            }

            match self.claim_in_flight_owned(key.as_ref()) {
                Ok(guard) => {
                    let Some(lookup_fn) = lookup.take() else {
                        return Err(anyhow!(
                            "DNS singleflight lookup already consumed for {host}:{port}"
                        ));
                    };
                    let fg_permit = Arc::clone(&self.fg_lookup_slots)
                        .acquire_owned()
                        .await
                        .map_err(|_| anyhow!("DNS resolver concurrency limiter closed"))?;
                    self.misses.inc();
                    let mut rx = guard.tx.subscribe();
                    let cache = Arc::clone(self);
                    let host_owned = host.to_owned();
                    tokio::spawn(async move {
                        let _fg_permit = fg_permit;
                        match lookup_fn().await {
                            Ok(raw_ips) => {
                                let cached = dedup_ips(raw_ips);
                                if cached.is_empty() {
                                    let msg = format!(
                                        "DNS lookup returned no addresses for {host_owned}:{port}"
                                    );
                                    cache.insert_negative(
                                        guard.key.clone(),
                                        msg.clone(),
                                        Instant::now(),
                                    );
                                    guard.complete(Err(msg));
                                } else {
                                    cache.insert(
                                        guard.key.clone(),
                                        Arc::clone(&cached),
                                        Instant::now(),
                                    );
                                    guard.complete(Ok(cached));
                                }
                            }
                            Err(err) => {
                                let msg = err.to_string();
                                cache.insert_negative(
                                    guard.key.clone(),
                                    msg.clone(),
                                    Instant::now(),
                                );
                                guard.complete(Err(msg));
                            }
                        }
                    });
                    let _ = rx.wait_for(|v| v.is_some()).await;
                    let outcome = rx.borrow().clone();
                    return match outcome {
                        Some(Ok(ips)) => Ok(ips),
                        Some(Err(msg)) => Err(anyhow!("Failed to resolve {host}:{port}: {msg}")),
                        None => Err(anyhow!("DNS lookup task aborted for {host}:{port}")),
                    };
                }
                Err(mut rx) => {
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

    /// Resolves `host` through the cache with stale-while-revalidate, bounded negative caching,
    /// and cancellation-safe singleflight deduplication.
    #[cfg(test)]
    pub(super) async fn resolve_with<F, Fut>(
        &self,
        host: &str,
        port: u16,
        lookup: F,
    ) -> Result<Arc<[IpAddr]>>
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
                    let _fg_permit = Arc::clone(&self.fg_lookup_slots)
                        .acquire_owned()
                        .await
                        .map_err(|_| anyhow!("DNS resolver concurrency limiter closed"))?;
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
