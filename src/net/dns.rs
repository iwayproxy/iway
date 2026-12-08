use std::borrow::Cow;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use tokio::sync::watch;

use crate::net::util::normalize_local_addr;

const DEFAULT_DNS_CACHE_TTL: Duration = Duration::from_secs(60);
const MAX_DNS_CACHE_ENTRIES: usize = 2048;

#[derive(Clone)]
struct CacheEntry {
    /// Pre-normalized IP addresses (local host IPs mapped to loopback).
    ips: Arc<[IpAddr]>,
    expires_at: Instant,
}

type InFlightOutcome = Option<std::result::Result<Arc<[IpAddr]>, String>>;

struct InFlightEntry {
    rx: watch::Receiver<InFlightOutcome>,
}

struct DnsCache {
    entries: DashMap<String, CacheEntry>,
    in_flight: DashMap<String, InFlightEntry>,
    ttl: Duration,
    max_entries: usize,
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

fn normalize_host_key(host: &str) -> Cow<'_, str> {
    if host.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(host.to_ascii_lowercase())
    } else {
        Cow::Borrowed(host)
    }
}

fn normalize_local_ip(ip: IpAddr) -> IpAddr {
    normalize_local_addr(SocketAddr::new(ip, 0)).ip()
}

impl DnsCache {
    fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            entries: DashMap::new(),
            in_flight: DashMap::new(),
            ttl,
            max_entries: max_entries.max(1),
        }
    }

    fn get(&self, key: &str, now: Instant) -> Option<Arc<[IpAddr]>> {
        let entry = self.entries.get(key)?;
        if now < entry.expires_at {
            return Some(Arc::clone(&entry.ips));
        }
        drop(entry);
        self.entries.remove_if(key, |_, e| now >= e.expires_at);
        None
    }

    fn get_first_ip(&self, key: &str, now: Instant) -> Option<IpAddr> {
        let entry = self.entries.get(key)?;
        if now < entry.expires_at {
            return entry.ips.first().copied();
        }
        drop(entry);
        self.entries.remove_if(key, |_, e| now >= e.expires_at);
        None
    }

    fn insert(&self, key: String, ips: Arc<[IpAddr]>, now: Instant) {
        if self.entries.len() >= self.max_entries && !self.entries.contains_key(&key) {
            self.entries.retain(|_, entry| now < entry.expires_at);
            if self.entries.len() >= self.max_entries
                && let Some(evict_key) = self
                    .entries
                    .iter()
                    .min_by_key(|entry| entry.value().expires_at)
                    .map(|entry| entry.key().clone())
            {
                self.entries.remove(&evict_key);
            }
        }
        self.entries.insert(
            key,
            CacheEntry {
                ips,
                expires_at: now + self.ttl,
            },
        );
    }

    /// Resolves `host` through the cache with cancellation-safe singleflight deduplication.
    async fn resolve_with<F, Fut>(&self, host: &str, port: u16, lookup: F) -> Result<Arc<[IpAddr]>>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<Vec<IpAddr>>>,
    {
        let key = normalize_host_key(host);

        loop {
            let now = Instant::now();
            if let Some(ips) = self.get(key.as_ref(), now) {
                return Ok(ips);
            }

            let key_owned = key.as_ref().to_owned();
            let leader_or_waiter = match self.in_flight.entry(key_owned.clone()) {
                Entry::Occupied(entry) => Err(entry.get().rx.clone()),
                Entry::Vacant(slot) => {
                    let (tx, rx) = watch::channel(None);
                    slot.insert(InFlightEntry { rx });
                    Ok(InFlightGuard {
                        cache: self,
                        key: key_owned,
                        tx,
                        completed: false,
                    })
                }
            };

            match leader_or_waiter {
                Ok(guard) => {
                    let result = lookup().await;
                    match result {
                        Ok(raw_ips) => {
                            let mut normalized = Vec::with_capacity(raw_ips.len());
                            for ip in raw_ips {
                                let ip = normalize_local_ip(ip);
                                if !normalized.contains(&ip) {
                                    normalized.push(ip);
                                }
                            }
                            let cached: Arc<[IpAddr]> = Arc::from(normalized.as_slice());
                            if !cached.is_empty() {
                                self.insert(guard.key.clone(), Arc::clone(&cached), Instant::now());
                            }
                            guard.complete(Ok(Arc::clone(&cached)));
                            return Ok(cached);
                        }
                        Err(err) => {
                            let msg = err.to_string();
                            guard.complete(Err(msg));
                            return Err(err);
                        }
                    }
                }
                Err(mut rx) => {
                    // Wait for the in-flight leader; if the leader is cancelled before sending,
                    // `changed()` returns Err and we loop to retry or elect a new leader.
                    let outcome = loop {
                        if let Some(outcome) = rx.borrow().clone() {
                            break Some(outcome);
                        }
                        if rx.changed().await.is_err() {
                            break rx.borrow().clone();
                        }
                    };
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

/// Zero-allocation synchronous lookup for IP literals and cached hostnames.
/// Returns the first pre-normalized `SocketAddr` if immediately available.
pub fn lookup_cached(host: &str, port: u16) -> Option<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(normalize_local_addr(SocketAddr::new(ip, port)));
    }
    let key = normalize_host_key(host);
    GLOBAL_DNS_CACHE
        .get_first_ip(key.as_ref(), Instant::now())
        .map(|ip| SocketAddr::new(ip, port))
}

/// Synchronous lookup returning all cached pre-normalized `SocketAddr`s for Happy Eyeballs
/// dialing without registering a timeout future on cache hits.
pub fn lookup_cached_all(host: &str, port: u16) -> Option<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(vec![normalize_local_addr(SocketAddr::new(ip, port))]);
    }
    let key = normalize_host_key(host);
    GLOBAL_DNS_CACHE
        .get(key.as_ref(), Instant::now())
        .map(|ips| ips.iter().map(|&ip| SocketAddr::new(ip, port)).collect())
}

/// Resolves a hostname and port using a short-TTL bounded in-memory DNS cache
/// with singleflight deduplication, normalizing local host addresses to loopback.
pub async fn resolve_host(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![normalize_local_addr(SocketAddr::new(ip, port))]);
    }

    let ips = GLOBAL_DNS_CACHE
        .resolve_with(host, port, || async move {
            let resolved = tokio::net::lookup_host((host, port)).await?;
            Ok(resolved.map(|addr| addr.ip()).collect())
        })
        .await?;

    Ok(ips.iter().map(|&ip| SocketAddr::new(ip, port)).collect())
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
            Some(ip3)
        );

        // After TTL, entries expire and are removed on lookup.
        assert!(
            cache
                .get("c.example", t0 + Duration::from_secs(41))
                .is_none()
        );
    }

    #[tokio::test]
    async fn resolve_host_handles_ip_literals_without_dns() {
        let addrs = resolve_host("203.0.113.9", 8443).await.unwrap();
        assert_eq!(addrs, vec!["203.0.113.9:8443".parse().unwrap()]);
        assert_eq!(
            lookup_cached("203.0.113.9", 8443),
            Some("203.0.113.9:8443".parse().unwrap())
        );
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
}
