use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use dashmap::DashMap;
use serde::Serialize;

use crate::common::{FxBuildHasher, coarse_now_ns};

const PROTO_TUIC: u8 = 1 << 0;
const PROTO_TROJAN: u8 = 1 << 1;

/// Burst allowance (1 second of traffic) for the lock-free GCRA per-user bandwidth limiter.
const RATE_LIMIT_BURST_NS: u64 = 1_000_000_000;
/// Cap single-sleep wait so a huge burst or hot-reloaded rate never stalls a connection forever.
const RATE_LIMIT_MAX_SLEEP: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UserLimits {
    pub max_connections: Option<usize>,
    pub max_bytes_per_sec: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UserSnapshot {
    pub uuid: String,
    pub protocols: Vec<&'static str>,
    pub active_connections: usize,
    pub total_connections: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub max_connections: Option<usize>,
    pub max_bytes_per_sec: Option<u64>,
    pub last_seen_secs: u64,
}

/// Per-user runtime telemetry, connection-limit gate, and lock-free GCRA bandwidth limiter.
pub struct UserStats {
    uuid: Arc<str>,
    protocols: AtomicU8,
    active_connections: AtomicUsize,
    total_connections: AtomicU64,
    bytes_tx: AtomicU64,
    bytes_rx: AtomicU64,
    max_connections: AtomicUsize,
    max_bytes_per_sec: AtomicU64,
    next_allowed_ns: AtomicU64,
    last_seen_secs: AtomicU64,
}

impl UserStats {
    fn new(uuid: Arc<str>, limits: UserLimits) -> Self {
        Self {
            uuid,
            protocols: AtomicU8::new(0),
            active_connections: AtomicUsize::new(0),
            total_connections: AtomicU64::new(0),
            bytes_tx: AtomicU64::new(0),
            bytes_rx: AtomicU64::new(0),
            max_connections: AtomicUsize::new(limits.max_connections.unwrap_or(0)),
            max_bytes_per_sec: AtomicU64::new(limits.max_bytes_per_sec.unwrap_or(0)),
            next_allowed_ns: AtomicU64::new(0),
            last_seen_secs: AtomicU64::new(0),
        }
    }

    pub fn uuid(&self) -> &str {
        &self.uuid
    }

    fn apply_limits(&self, limits: UserLimits) {
        self.max_connections
            .store(limits.max_connections.unwrap_or(0), Ordering::Release);
        self.max_bytes_per_sec
            .store(limits.max_bytes_per_sec.unwrap_or(0), Ordering::Release);
    }

    #[inline(always)]
    pub fn add_tx(&self, bytes: u64) {
        if bytes > 0 {
            self.bytes_tx.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    #[inline(always)]
    pub fn add_rx(&self, bytes: u64) {
        if bytes > 0 {
            self.bytes_rx.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    #[inline(always)]
    pub fn has_rate_limit(&self) -> bool {
        self.max_bytes_per_sec.load(Ordering::Relaxed) != 0
    }

    /// Consumes `bytes` from this user's lock-free GCRA token bucket and returns how long
    /// the caller should sleep to honor `max_bytes_per_sec` (`Duration::ZERO` when unlimited
    /// or within the 1-second burst window).
    #[inline]
    pub fn consume_delay(&self, bytes: u64) -> Duration {
        let rate = self.max_bytes_per_sec.load(Ordering::Relaxed);
        if rate == 0 || bytes == 0 {
            return Duration::ZERO;
        }
        let cost_ns = ((bytes as u128).saturating_mul(1_000_000_000) / (rate as u128))
            .clamp(1, u64::MAX as u128) as u64;
        let now = coarse_now_ns();
        let floor = now.saturating_sub(RATE_LIMIT_BURST_NS);

        let mut cur = self.next_allowed_ns.load(Ordering::Relaxed);
        loop {
            let base = cur.max(floor);
            let next = base.saturating_add(cost_ns);
            match self.next_allowed_ns.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    if next > now {
                        return Duration::from_nanos(next - now).min(RATE_LIMIT_MAX_SLEEP);
                    }
                    return Duration::ZERO;
                }
                Err(actual) => cur = actual,
            }
        }
    }

    /// Asynchronously paces `bytes` when `max_bytes_per_sec` is configured; zero-cost fast
    /// return when unlimited.
    #[inline]
    pub async fn pace(&self, bytes: u64) {
        let delay = self.consume_delay(bytes);
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
    }

    fn try_acquire(self: &Arc<Self>, protocol: &str, now_secs: u64) -> Option<UserConnGuard> {
        let limit = self.max_connections.load(Ordering::Acquire);
        if limit > 0 {
            let mut cur = self.active_connections.load(Ordering::Relaxed);
            loop {
                if cur >= limit {
                    return None;
                }
                match self.active_connections.compare_exchange_weak(
                    cur,
                    cur + 1,
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => break,
                    Err(actual) => cur = actual,
                }
            }
        } else {
            self.active_connections.fetch_add(1, Ordering::Relaxed);
        }

        self.total_connections.fetch_add(1, Ordering::Relaxed);
        self.last_seen_secs.store(now_secs, Ordering::Relaxed);
        let bit = match protocol {
            "TUIC v5" => PROTO_TUIC,
            "Trojan" => PROTO_TROJAN,
            _ => 0,
        };
        if bit != 0 {
            self.protocols.fetch_or(bit, Ordering::Relaxed);
        }

        Some(UserConnGuard {
            stats: Arc::clone(self),
        })
    }

    fn snapshot(&self) -> UserSnapshot {
        let proto_bits = self.protocols.load(Ordering::Relaxed);
        let mut protocols = Vec::with_capacity(2);
        if proto_bits & PROTO_TUIC != 0 {
            protocols.push("TUIC v5");
        }
        if proto_bits & PROTO_TROJAN != 0 {
            protocols.push("Trojan");
        }
        let max_conns = self.max_connections.load(Ordering::Relaxed);
        let max_bps = self.max_bytes_per_sec.load(Ordering::Relaxed);
        UserSnapshot {
            uuid: self.uuid.to_string(),
            protocols,
            active_connections: self.active_connections.load(Ordering::Relaxed),
            total_connections: self.total_connections.load(Ordering::Relaxed),
            bytes_tx: self.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.bytes_rx.load(Ordering::Relaxed),
            max_connections: (max_conns > 0).then_some(max_conns),
            max_bytes_per_sec: (max_bps > 0).then_some(max_bps),
            last_seen_secs: self.last_seen_secs.load(Ordering::Relaxed),
        }
    }
}

/// RAII guard decrementing a user's active connection count when the session closes.
pub struct UserConnGuard {
    stats: Arc<UserStats>,
}

impl UserConnGuard {
    #[inline]
    pub fn stats(&self) -> &Arc<UserStats> {
        &self.stats
    }
}

impl Drop for UserConnGuard {
    fn drop(&mut self) {
        self.stats.active_connections.fetch_sub(1, Ordering::AcqRel);
    }
}

pub struct UserRegistry {
    users: DashMap<Arc<str>, Arc<UserStats>, FxBuildHasher>,
}

impl Default for UserRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl UserRegistry {
    pub fn new() -> Self {
        Self {
            users: DashMap::with_hasher(FxBuildHasher),
        }
    }

    /// Configures or hot-reloads per-user limits while preserving accumulated counters.
    pub fn configure_limits(&self, entries: impl IntoIterator<Item = (String, UserLimits)>) {
        let mut configured = std::collections::HashMap::new();
        for (uuid, limits) in entries {
            let entry = configured.entry(uuid).or_insert(limits);
            // If the same UUID is enabled in both TUIC and Trojan, apply the stricter cap.
            entry.max_connections = match (entry.max_connections, limits.max_connections) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            entry.max_bytes_per_sec = match (entry.max_bytes_per_sec, limits.max_bytes_per_sec) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
        }

        // Clear limits on any previously tracked user no longer present in the new config.
        for item in self.users.iter() {
            if !configured.contains_key(item.key().as_ref()) {
                item.value().apply_limits(UserLimits::default());
            }
        }

        for (uuid, limits) in configured {
            if let Some(existing) = self.users.get(uuid.as_str()) {
                existing.apply_limits(limits);
            } else {
                let key: Arc<str> = Arc::from(uuid);
                self.users
                    .insert(Arc::clone(&key), Arc::new(UserStats::new(key, limits)));
            }
        }
    }

    /// Attempts to register an active connection for `uuid`, returning `None` if the user's
    /// configured `max_connections` limit has been reached.
    pub fn try_acquire_connection(
        &self,
        uuid: &str,
        protocol: &str,
        now_secs: u64,
    ) -> Option<UserConnGuard> {
        let stats = if let Some(existing) = self.users.get(uuid) {
            Arc::clone(existing.value())
        } else {
            let key: Arc<str> = Arc::from(uuid);
            Arc::clone(
                self.users
                    .entry(Arc::clone(&key))
                    .or_insert_with(|| Arc::new(UserStats::new(key, UserLimits::default())))
                    .value(),
            )
        };
        stats.try_acquire(protocol, now_secs)
    }

    pub fn snapshots(&self) -> Vec<UserSnapshot> {
        let mut out: Vec<UserSnapshot> = self
            .users
            .iter()
            .map(|entry| entry.value().snapshot())
            .collect();
        out.sort_unstable_by(|a, b| {
            let a_bytes = a.bytes_tx.saturating_add(a.bytes_rx);
            let b_bytes = b.bytes_tx.saturating_add(b.bytes_rx);
            b_bytes
                .cmp(&a_bytes)
                .then_with(|| b.active_connections.cmp(&a.active_connections))
                .then_with(|| a.uuid.cmp(&b.uuid))
        });
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_registry_enforces_max_connections_and_tracks_traffic() {
        let reg = UserRegistry::new();
        reg.configure_limits([(
            "user-a".to_string(),
            UserLimits {
                max_connections: Some(2),
                max_bytes_per_sec: None,
            },
        )]);

        let g1 = reg
            .try_acquire_connection("user-a", "TUIC v5", 100)
            .unwrap();
        let g2 = reg.try_acquire_connection("user-a", "Trojan", 101).unwrap();
        assert!(
            reg.try_acquire_connection("user-a", "Trojan", 102)
                .is_none()
        );

        g1.stats().add_tx(1024);
        g2.stats().add_rx(2048);

        let snap = reg.snapshots();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].active_connections, 2);
        assert_eq!(snap[0].total_connections, 2);
        assert_eq!(snap[0].bytes_tx, 1024);
        assert_eq!(snap[0].bytes_rx, 2048);
        assert_eq!(snap[0].protocols, vec!["TUIC v5", "Trojan"]);

        drop(g1);
        assert!(
            reg.try_acquire_connection("user-a", "TUIC v5", 103)
                .is_some()
        );
    }

    #[test]
    fn user_token_bucket_is_zero_cost_when_unlimited_and_paces_when_capped() {
        let unlimited = UserStats::new(Arc::from("u0"), UserLimits::default());
        assert!(!unlimited.has_rate_limit());
        assert_eq!(unlimited.consume_delay(10 * 1024 * 1024), Duration::ZERO);

        let capped = UserStats::new(
            Arc::from("u1"),
            UserLimits {
                max_connections: None,
                max_bytes_per_sec: Some(100_000), // 100 KB/s
            },
        );
        assert!(capped.has_rate_limit());
        // Consuming 200 KB against 100 KB/s with 1s burst requires ~1s delay.
        let delay = capped.consume_delay(200_000);
        assert!(
            delay >= Duration::from_millis(800) && delay <= Duration::from_secs(2),
            "expected ~1s delay, got {delay:?}"
        );
    }
}
