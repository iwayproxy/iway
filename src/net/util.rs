use crate::protocol::anytls::error::AnyTlsError;
use arc_swap::ArcSwap;
use dashmap::DashMap;
use once_cell::sync::Lazy;
use parking_lot::Mutex;
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::result;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::lookup_host;

const DNS_CACHE_TTL: Duration = Duration::from_secs(60);
const MAX_DNS_CACHE_ENTRIES: usize = 4096;

type DnsCacheKey = (String, u16);

struct DnsCacheEntry {
    address: SocketAddr,
    expires_at: Instant,
}

struct DnsCache {
    entries: DashMap<DnsCacheKey, DnsCacheEntry>,
    insert_lock: Mutex<()>,
    ttl: Duration,
    max_entries: usize,
}

impl DnsCache {
    fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            entries: DashMap::new(),
            insert_lock: Mutex::new(()),
            ttl,
            max_entries,
        }
    }

    fn get(&self, key: &DnsCacheKey) -> Option<SocketAddr> {
        self.entries
            .get(key)
            .and_then(|entry| (entry.expires_at > Instant::now()).then_some(entry.address))
    }

    fn insert(&self, key: DnsCacheKey, address: SocketAddr) {
        if self.max_entries == 0 {
            return;
        }

        let _guard = self.insert_lock.lock();
        let now = Instant::now();
        self.entries.retain(|_, entry| entry.expires_at > now);

        if self.entries.len() >= self.max_entries && !self.entries.contains_key(&key) {
            return;
        }

        self.entries.insert(
            key,
            DnsCacheEntry {
                address,
                expires_at: now + self.ttl,
            },
        );
    }
}

static DNS_CACHE: Lazy<DnsCache> =
    Lazy::new(|| DnsCache::new(DNS_CACHE_TTL, MAX_DNS_CACHE_ENTRIES));

fn build_local_ips() -> HashSet<IpAddr> {
    let mut set = HashSet::new();

    if let result::Result::Ok(ifaces) = if_addrs::get_if_addrs() {
        for iface in ifaces {
            set.insert(iface.ip());
        }
    }

    set.insert(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    set.insert(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST));

    set
}

static LOCAL_IPS: Lazy<Arc<ArcSwap<HashSet<IpAddr>>>> = Lazy::new(|| {
    let swap = Arc::new(ArcSwap::from_pointee(build_local_ips()));
    let thread_swap = Arc::clone(&swap);

    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_secs(5));
            (*thread_swap).store(Arc::new(build_local_ips()));
        }
    });

    swap
});

pub fn is_local_addr(addr: &SocketAddr) -> bool {
    let ip = addr.ip();

    if ip.is_loopback() {
        return true;
    }

    match ip {
        IpAddr::V4(_) => {
            let ips = LOCAL_IPS.load();
            ips.contains(&ip)
        }
        IpAddr::V6(v6) => {
            let ips = LOCAL_IPS.load();

            // Direct IPv6 match
            if ips.contains(&IpAddr::V6(v6)) {
                return true;
            }

            // If this is an IPv4-mapped IPv6 address, check the mapped IPv4
            if let Some(v4) = v6.to_ipv4() {
                return ips.contains(&IpAddr::V4(v4));
            }

            false
        }
    }
}

/// Resolve host with a simple caching/resolution fallback.
/// Returns the first resolved `SocketAddr` for given domain and port.
pub async fn resolve_host_with_cache(
    domain: &str,
    port: u16,
) -> std::result::Result<SocketAddr, AnyTlsError> {
    let normalized_domain = domain.trim_end_matches('.').to_ascii_lowercase();
    let key = (normalized_domain, port);
    if let Some(address) = DNS_CACHE.get(&key) {
        return Ok(address);
    }

    let lookup = format!("{}:{}", domain, port);
    match lookup_host(lookup).await {
        Ok(mut iter) => {
            if let Some(addr) = iter.next() {
                DNS_CACHE.insert(key, addr);
                Ok(addr)
            } else {
                Err(AnyTlsError::Protocol(format!(
                    "No addresses found for {}",
                    domain
                )))
            }
        }
        Err(e) => Err(AnyTlsError::Io(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_cache_expires_entries() {
        let cache = DnsCache::new(Duration::from_secs(60), 4);
        let key = ("example.com".to_string(), 443);
        let address = SocketAddr::from(([192, 0, 2, 1], 443));

        cache.insert(key.clone(), address);
        assert_eq!(cache.get(&key), Some(address));

        cache.entries.insert(
            key.clone(),
            DnsCacheEntry {
                address,
                expires_at: Instant::now() - Duration::from_secs(1),
            },
        );
        assert_eq!(cache.get(&key), None);

        let next_key = ("example.net".to_string(), 443);
        cache.insert(next_key.clone(), address);
        assert!(!cache.entries.contains_key(&key));
        assert_eq!(cache.get(&next_key), Some(address));
    }

    #[test]
    fn dns_cache_stays_within_capacity() {
        let cache = DnsCache::new(Duration::from_secs(60), 2);

        for port in 1..=3 {
            cache.insert(
                ("example.com".to_string(), port),
                SocketAddr::from(([192, 0, 2, 1], port)),
            );
        }

        assert_eq!(cache.entries.len(), 2);
    }
}
