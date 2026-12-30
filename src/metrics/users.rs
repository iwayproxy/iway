use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use dashmap::DashMap;
use serde::Serialize;

use crate::common::{CachePadded, FxBuildHasher, coarse_now_ns};

const PROTO_TUIC: u8 = 1 << 0;
const PROTO_TROJAN: u8 = 1 << 1;

/// Burst allowance (1 second of traffic) for the lock-free GCRA per-user bandwidth limiter.
const RATE_LIMIT_BURST_NS: u64 = 1_000_000_000;
/// Cap single-sleep wait so a huge burst or hot-reloaded rate never stalls a connection forever.
const RATE_LIMIT_MAX_SLEEP: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UserLimits {
    pub tuic_admin: bool,
    pub trojan_admin: bool,
    pub max_connections: Option<usize>,
    pub max_bytes_per_sec: Option<u64>,
}

impl UserLimits {
    #[inline]
    fn admin_mask(self) -> u8 {
        (if self.tuic_admin { PROTO_TUIC } else { 0 })
            | (if self.trojan_admin { PROTO_TROJAN } else { 0 })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct UserSnapshot {
    pub uuid: String,
    pub admin_protocols: Vec<&'static str>,
    pub protocols: Vec<&'static str>,
    pub active_connections: usize,
    pub total_connections: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub max_connections: Option<usize>,
    pub max_bytes_per_sec: Option<u64>,
    pub last_seen_secs: u64,
}

type UserMap = DashMap<Arc<str>, Arc<UserStats>, FxBuildHasher>;

#[cfg(feature = "monitor")]
const USER_BYTE_COUNTER_SHARDS: usize = 16;

/// Compact 16-shard cache-line-isolated byte counter (~1 KiB) for per-user traffic telemetry
/// so multi-core flows belonging to the same user do not bounce a single shared `AtomicU64`
/// cache line. Collapses to a zero-sized no-op when `monitor` is disabled.
struct UserByteCounter {
    #[cfg(feature = "monitor")]
    shards: [CachePadded<AtomicU64>; USER_BYTE_COUNTER_SHARDS],
}

impl UserByteCounter {
    fn new() -> Self {
        Self {
            #[cfg(feature = "monitor")]
            shards: std::array::from_fn(|_| CachePadded::new(AtomicU64::new(0))),
        }
    }

    #[inline(always)]
    fn add(&self, bytes: u64) {
        #[cfg(feature = "monitor")]
        if bytes > 0 {
            let idx = crate::common::current_counter_shard() & (USER_BYTE_COUNTER_SHARDS - 1);
            self.shards[idx].fetch_add(bytes, Ordering::Relaxed);
        }
        #[cfg(not(feature = "monitor"))]
        let _ = bytes;
    }

    fn load(&self) -> u64 {
        #[cfg(feature = "monitor")]
        {
            let mut total = 0u64;
            for shard in &self.shards {
                total = total.wrapping_add(shard.load(Ordering::Relaxed));
            }
            total
        }
        #[cfg(not(feature = "monitor"))]
        {
            0
        }
    }
}

/// Per-user runtime telemetry, connection-limit gate, and lock-free GCRA bandwidth limiter.
///
/// Read-mostly limits (`max_connections`, `max_bytes_per_sec`) are isolated on separate cache
/// lines from hot-written traffic counters (`bytes_tx`, `bytes_rx`, `next_allowed_ns`) so
/// `CountingStream` / UDP limit checks never suffer MESI false-sharing invalidations across cores.
pub struct UserStats {
    uuid: Arc<str>,
    admin_protocols: AtomicU8,
    max_connections: AtomicUsize,
    max_bytes_per_sec: AtomicU64,
    deconfigured: AtomicBool,
    protocols: AtomicU8,
    active_connections: CachePadded<AtomicUsize>,
    total_connections: AtomicU64,
    last_seen_secs: AtomicU64,
    bytes_tx: UserByteCounter,
    bytes_rx: UserByteCounter,
    next_allowed_ns: CachePadded<AtomicU64>,
    registry: Option<Weak<UserMap>>,
}

impl UserStats {
    fn new(uuid: Arc<str>, limits: UserLimits, registry: Option<Weak<UserMap>>) -> Self {
        Self {
            uuid,
            admin_protocols: AtomicU8::new(limits.admin_mask()),
            max_connections: AtomicUsize::new(limits.max_connections.unwrap_or(0)),
            max_bytes_per_sec: AtomicU64::new(limits.max_bytes_per_sec.unwrap_or(0)),
            deconfigured: AtomicBool::new(false),
            protocols: AtomicU8::new(0),
            active_connections: CachePadded::new(AtomicUsize::new(0)),
            total_connections: AtomicU64::new(0),
            last_seen_secs: AtomicU64::new(0),
            bytes_tx: UserByteCounter::new(),
            bytes_rx: UserByteCounter::new(),
            next_allowed_ns: CachePadded::new(AtomicU64::new(0)),
            registry,
        }
    }

    pub fn uuid(&self) -> &str {
        &self.uuid
    }

    /// Returns whether this user has `admin = true` specifically under `[[tuic.users]]`.
    #[inline(always)]
    pub fn is_tuic_admin(&self) -> bool {
        (self.admin_protocols.load(Ordering::Acquire) & PROTO_TUIC) != 0
    }

    /// Returns whether this user has `admin = true` specifically under `[[trojan.users]]`.
    #[inline(always)]
    pub fn is_trojan_admin(&self) -> bool {
        (self.admin_protocols.load(Ordering::Acquire) & PROTO_TROJAN) != 0
    }

    fn apply_limits(&self, limits: UserLimits) {
        self.admin_protocols
            .store(limits.admin_mask(), Ordering::Release);
        self.max_connections
            .store(limits.max_connections.unwrap_or(0), Ordering::Release);
        self.max_bytes_per_sec
            .store(limits.max_bytes_per_sec.unwrap_or(0), Ordering::Release);
        // Reset accumulated GCRA debt on hot-reload so newly tightened/loosened limits apply immediately.
        self.next_allowed_ns
            .store(coarse_now_ns(), Ordering::Release);
    }

    #[inline(always)]
    pub fn add_tx(&self, bytes: u64) {
        self.bytes_tx.add(bytes);
    }

    #[inline(always)]
    pub fn add_rx(&self, bytes: u64) {
        self.bytes_rx.add(bytes);
    }

    #[inline(always)]
    pub fn has_rate_limit(&self) -> bool {
        self.max_bytes_per_sec.load(Ordering::Relaxed) != 0
    }

    /// Returns `(chunk_cap, is_rate_limited)` in a single `max_bytes_per_sec` load so
    /// `CountingStream` skips redundant pacing checks on unlimited users.
    #[inline(always)]
    pub fn max_paced_chunk_with_flag(&self, default_max: usize) -> (usize, bool) {
        let rate = self.max_bytes_per_sec.load(Ordering::Relaxed);
        if rate == 0 {
            return (default_max, false);
        }
        ((rate / 4).max(1024).min(default_max as u64) as usize, true)
    }

    /// Returns a pacing-friendly per-I/O chunk cap (~250ms of quota, floored at 1 KiB when
    /// `default_max >= 1024`) when rate-limited, or `default_max` unchanged when unlimited.
    #[inline(always)]
    pub fn max_paced_chunk(&self, default_max: usize) -> usize {
        self.max_paced_chunk_with_flag(default_max).0
    }

    /// Advances this user's lock-free GCRA token bucket by `bytes` and returns the exact
    /// monotonic deadline (`coarse_now_ns`) when the caller may proceed (`None` when unlimited
    /// or within the 1-second burst allowance).
    #[inline]
    pub fn consume_deadline_ns(&self, bytes: u64) -> Option<u64> {
        let rate = self.max_bytes_per_sec.load(Ordering::Relaxed);
        if rate == 0 || bytes == 0 {
            return None;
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
                Ok(_) => return (next > now).then_some(next),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Returns the next bounded sleep increment (`<= RATE_LIMIT_MAX_SLEEP`) remaining until
    /// `deadline_ns` is reached, or `Duration::ZERO` once ready or if the rate limit is removed.
    #[inline]
    pub fn remaining_delay(&self, deadline_ns: u64) -> Duration {
        if !self.has_rate_limit() {
            return Duration::ZERO;
        }
        let now = coarse_now_ns();
        if deadline_ns > now {
            Duration::from_nanos(deadline_ns - now).min(RATE_LIMIT_MAX_SLEEP)
        } else {
            Duration::ZERO
        }
    }

    /// Consumes `bytes` from this user's lock-free GCRA token bucket and returns how long
    /// the caller should sleep on the next step (`Duration::ZERO` when unlimited or within burst).
    #[inline]
    pub fn consume_delay(&self, bytes: u64) -> Duration {
        match self.consume_deadline_ns(bytes) {
            Some(deadline_ns) => self.remaining_delay(deadline_ns),
            None => Duration::ZERO,
        }
    }

    /// Sleeps in bounded increments until `deadline_ns` is reached or rate limiting is removed.
    #[inline]
    pub async fn pace_until(&self, deadline_ns: u64) {
        loop {
            let delay = self.remaining_delay(deadline_ns);
            if delay.is_zero() {
                break;
            }
            tokio::time::sleep(delay).await;
        }
    }

    /// Asynchronously paces `bytes` in bounded increments until the exact GCRA deadline is
    /// satisfied (preventing multi-stream or large-chunk `RATE_LIMIT_MAX_SLEEP` bypasses while
    /// still reacting promptly to hot-reloaded rate removals); zero-cost when unlimited.
    #[inline]
    pub async fn pace(&self, bytes: u64) {
        if let Some(deadline_ns) = self.consume_deadline_ns(bytes) {
            self.pace_until(deadline_ns).await;
        }
    }

    fn try_acquire(self: Arc<Self>, protocol: &str, now_secs: u64) -> Option<UserConnGuard> {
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
        if self.last_seen_secs.load(Ordering::Relaxed) < now_secs {
            self.last_seen_secs.store(now_secs, Ordering::Relaxed);
        }
        let bit = match protocol {
            "TUIC v5" => PROTO_TUIC,
            "Trojan" => PROTO_TROJAN,
            _ => 0,
        };
        if bit != 0 && (self.protocols.load(Ordering::Relaxed) & bit) == 0 {
            self.protocols.fetch_or(bit, Ordering::Relaxed);
        }

        Some(UserConnGuard { stats: self })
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
        let admin_bits = self.admin_protocols.load(Ordering::Acquire);
        let mut admin_protocols = Vec::with_capacity(2);
        if admin_bits & PROTO_TUIC != 0 {
            admin_protocols.push("TUIC v5");
        }
        if admin_bits & PROTO_TROJAN != 0 {
            admin_protocols.push("Trojan");
        }
        let max_conns = self.max_connections.load(Ordering::Relaxed);
        let max_bps = self.max_bytes_per_sec.load(Ordering::Relaxed);
        UserSnapshot {
            uuid: self.uuid.to_string(),
            admin_protocols,
            protocols,
            active_connections: self.active_connections.load(Ordering::Relaxed),
            total_connections: self.total_connections.load(Ordering::Relaxed),
            bytes_tx: self.bytes_tx.load(),
            bytes_rx: self.bytes_rx.load(),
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
        let prev = self.stats.active_connections.fetch_sub(1, Ordering::AcqRel);
        // If this user was removed via SIGHUP hot-reload and this was their final active
        // session, prune them from the registry to prevent unbounded Prometheus cardinality.
        if prev == 1
            && self.stats.deconfigured.load(Ordering::Acquire)
            && let Some(reg) = self.stats.registry.as_ref().and_then(Weak::upgrade)
        {
            reg.remove_if(self.stats.uuid.as_ref(), |_, stats| {
                stats.deconfigured.load(Ordering::Acquire)
                    && stats.active_connections.load(Ordering::Acquire) == 0
            });
        }
    }
}

pub struct UserRegistry {
    users: Arc<UserMap>,
}

impl Default for UserRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl UserRegistry {
    pub fn new() -> Self {
        Self {
            users: Arc::new(DashMap::with_hasher(FxBuildHasher)),
        }
    }

    /// Configures or hot-reloads per-user limits while preserving accumulated counters for
    /// still-configured users and pruning removed users once their active sessions drain.
    pub fn configure_limits(&self, entries: impl IntoIterator<Item = (String, UserLimits)>) {
        let mut configured = std::collections::HashMap::new();
        for (uuid, limits) in entries {
            let entry = configured.entry(uuid).or_insert(limits);
            // Keep TUIC and Trojan admin privileges strictly isolated even when both protocols
            // share the same user UUID.
            entry.tuic_admin |= limits.tuic_admin;
            entry.trojan_admin |= limits.trojan_admin;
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

        // For users removed from the reloaded config: mark as deconfigured and prune immediately
        // if idle (`active_connections == 0`), while preserving bandwidth caps on active sessions
        // until their last `UserConnGuard` drops and prunes the entry.
        let mut to_remove = Vec::new();
        for item in self.users.iter() {
            if !configured.contains_key(item.key().as_ref()) {
                let stats = item.value();
                stats.deconfigured.store(true, Ordering::Release);
                if stats.active_connections.load(Ordering::Acquire) == 0 {
                    to_remove.push(Arc::clone(item.key()));
                } else {
                    let prev_rate = stats.max_bytes_per_sec.load(Ordering::Acquire);
                    stats.apply_limits(UserLimits {
                        tuic_admin: false,
                        trojan_admin: false,
                        max_connections: None,
                        max_bytes_per_sec: (prev_rate > 0).then_some(prev_rate),
                    });
                }
            }
        }
        for key in to_remove {
            self.users.remove_if(key.as_ref(), |_, stats| {
                stats.deconfigured.load(Ordering::Acquire)
                    && stats.active_connections.load(Ordering::Acquire) == 0
            });
        }

        for (uuid, limits) in configured {
            if let Some(existing) = self.users.get(uuid.as_str()) {
                existing.deconfigured.store(false, Ordering::Release);
                existing.apply_limits(limits);
            } else {
                let key: Arc<str> = Arc::from(uuid);
                self.users.insert(
                    Arc::clone(&key),
                    Arc::new(UserStats::new(
                        key,
                        limits,
                        Some(Arc::downgrade(&self.users)),
                    )),
                );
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
                    .or_insert_with(|| {
                        Arc::new(UserStats::new(
                            key,
                            UserLimits::default(),
                            Some(Arc::downgrade(&self.users)),
                        ))
                    })
                    .value(),
            )
        };
        stats.try_acquire(protocol, now_secs)
    }

    #[cfg(feature = "monitor")]
    pub(super) fn export_handoff_with_active(&self) -> Vec<(super::handoff::UserHandoff, usize)> {
        self.users
            .iter()
            .map(|entry| {
                let s = entry.value();
                (
                    super::handoff::UserHandoff {
                        uuid: s.uuid.to_string(),
                        protocols: s.protocols.load(Ordering::Relaxed),
                        total_connections: s.total_connections.load(Ordering::Relaxed),
                        bytes_tx: s.bytes_tx.load(),
                        bytes_rx: s.bytes_rx.load(),
                        last_seen_secs: s.last_seen_secs.load(Ordering::Relaxed),
                    },
                    s.active_connections.load(Ordering::Relaxed),
                )
            })
            .collect()
    }

    #[cfg(feature = "monitor")]
    pub(super) fn import_handoff_user(&self, u: super::handoff::UserHandoff) {
        let stats = if let Some(existing) = self.users.get(u.uuid.as_str()) {
            Arc::clone(existing.value())
        } else {
            let key: Arc<str> = Arc::from(u.uuid.as_str());
            Arc::clone(
                self.users
                    .entry(Arc::clone(&key))
                    .or_insert_with(|| {
                        Arc::new(UserStats::new(
                            key,
                            UserLimits::default(),
                            Some(Arc::downgrade(&self.users)),
                        ))
                    })
                    .value(),
            )
        };
        if u.protocols != 0 {
            stats.protocols.fetch_or(u.protocols, Ordering::Relaxed);
        }
        if u.total_connections > 0 {
            stats
                .total_connections
                .fetch_add(u.total_connections, Ordering::Relaxed);
        }
        if u.bytes_tx > 0 {
            stats.bytes_tx.add(u.bytes_tx);
        }
        if u.bytes_rx > 0 {
            stats.bytes_rx.add(u.bytes_rx);
        }
        stats
            .last_seen_secs
            .fetch_max(u.last_seen_secs, Ordering::Relaxed);
    }

    #[cfg(feature = "monitor")]
    pub(super) fn apply_drain_user_delta(&self, d: super::handoff::UserDelta) {
        let stats = if let Some(existing) = self.users.get(d.uuid.as_str()) {
            Arc::clone(existing.value())
        } else {
            let key: Arc<str> = Arc::from(d.uuid.as_str());
            Arc::clone(
                self.users
                    .entry(Arc::clone(&key))
                    .or_insert_with(|| {
                        Arc::new(UserStats::new(
                            key,
                            UserLimits::default(),
                            Some(Arc::downgrade(&self.users)),
                        ))
                    })
                    .value(),
            )
        };
        if d.protocols != 0 {
            stats.protocols.fetch_or(d.protocols, Ordering::Relaxed);
        }
        if d.delta_total_connections > 0 {
            stats
                .total_connections
                .fetch_add(d.delta_total_connections, Ordering::Relaxed);
        }
        if d.delta_bytes_tx > 0 {
            stats.bytes_tx.add(d.delta_bytes_tx);
        }
        if d.delta_bytes_rx > 0 {
            stats.bytes_rx.add(d.delta_bytes_rx);
        }
        stats
            .last_seen_secs
            .fetch_max(d.last_seen_secs, Ordering::Relaxed);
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
                tuic_admin: false,
                trojan_admin: false,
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
        #[cfg(feature = "monitor")]
        {
            assert_eq!(snap[0].bytes_tx, 1024);
            assert_eq!(snap[0].bytes_rx, 2048);
        }
        #[cfg(not(feature = "monitor"))]
        {
            assert_eq!(snap[0].bytes_tx, 0);
            assert_eq!(snap[0].bytes_rx, 0);
        }
        assert_eq!(snap[0].protocols, vec!["TUIC v5", "Trojan"]);

        drop(g1);
        assert!(
            reg.try_acquire_connection("user-a", "TUIC v5", 103)
                .is_some()
        );
    }

    #[test]
    fn user_token_bucket_is_zero_cost_when_unlimited_and_paces_when_capped() {
        let unlimited = UserStats::new(Arc::from("u0"), UserLimits::default(), None);
        assert!(!unlimited.has_rate_limit());
        assert_eq!(unlimited.consume_delay(10 * 1024 * 1024), Duration::ZERO);

        let capped = UserStats::new(
            Arc::from("u1"),
            UserLimits {
                tuic_admin: false,
                trojan_admin: false,
                max_connections: None,
                max_bytes_per_sec: Some(100_000), // 100 KB/s
            },
            None,
        );
        assert!(capped.has_rate_limit());
        // Consuming 200 KB against 100 KB/s with 1s burst requires ~1s delay.
        let delay = capped.consume_delay(200_000);
        assert!(
            delay >= Duration::from_millis(800) && delay <= Duration::from_secs(2),
            "expected ~1s delay, got {delay:?}"
        );

        // Large-chunk / multi-stream bursts must accumulate exact deadline > RATE_LIMIT_MAX_SLEEP
        // rather than silently dropping excess debt on a single clamped sleep.
        let big_deadline = capped.consume_deadline_ns(600_000).unwrap();
        let now = coarse_now_ns();
        assert!(
            big_deadline.saturating_sub(now) > RATE_LIMIT_MAX_SLEEP.as_nanos() as u64,
            "deadline must preserve full debt beyond RATE_LIMIT_MAX_SLEEP"
        );
        assert_eq!(capped.max_paced_chunk(0), 0);
        assert_eq!(capped.max_paced_chunk(1), 1);
        assert_eq!(capped.max_paced_chunk(512), 512);
        assert_eq!(capped.max_paced_chunk(1024), 1024);
        assert_eq!(capped.max_paced_chunk(256 * 1024), 25_000);

        // Removing a user on hot-reload must preserve their existing bandwidth cap on active sessions.
        let reg = UserRegistry::new();
        reg.configure_limits([(
            "revoked-user".to_string(),
            UserLimits {
                tuic_admin: false,
                trojan_admin: false,
                max_connections: Some(2),
                max_bytes_per_sec: Some(50_000),
            },
        )]);
        let guard = reg
            .try_acquire_connection("revoked-user", "Trojan", 1)
            .unwrap();
        reg.configure_limits(std::iter::empty());
        assert!(
            guard.stats().has_rate_limit(),
            "hot-reload user removal must not lift max_bytes_per_sec on active sessions"
        );
        assert_eq!(reg.snapshots().len(), 1);
        drop(guard);
        assert!(
            reg.snapshots().is_empty(),
            "deconfigured user must be pruned once their final active session closes"
        );
    }

    #[test]
    fn admin_flags_stay_isolated_per_protocol_for_shared_uuid() {
        let reg = UserRegistry::new();
        reg.configure_limits([
            (
                "shared-uuid".to_string(),
                UserLimits {
                    tuic_admin: false,
                    trojan_admin: false,
                    max_connections: None,
                    max_bytes_per_sec: None,
                },
            ),
            (
                "shared-uuid".to_string(),
                UserLimits {
                    tuic_admin: false,
                    trojan_admin: true,
                    max_connections: None,
                    max_bytes_per_sec: None,
                },
            ),
        ]);
        let g = reg
            .try_acquire_connection("shared-uuid", "TUIC v5", 10)
            .unwrap();
        assert!(!g.stats().is_tuic_admin());
        assert!(g.stats().is_trojan_admin());
        let snap = reg.snapshots();
        assert_eq!(snap[0].admin_protocols, vec!["Trojan"]);

        // Flip via hot-reload: TUIC admin true, Trojan admin false.
        reg.configure_limits([
            (
                "shared-uuid".to_string(),
                UserLimits {
                    tuic_admin: true,
                    trojan_admin: false,
                    max_connections: None,
                    max_bytes_per_sec: None,
                },
            ),
            (
                "shared-uuid".to_string(),
                UserLimits {
                    tuic_admin: false,
                    trojan_admin: false,
                    max_connections: None,
                    max_bytes_per_sec: None,
                },
            ),
        ]);
        assert!(g.stats().is_tuic_admin());
        assert!(!g.stats().is_trojan_admin());
        let snap = reg.snapshots();
        assert_eq!(snap[0].admin_protocols, vec!["TUIC v5"]);
    }
}
