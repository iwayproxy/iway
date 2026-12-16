use std::hash::{BuildHasher, Hasher};
use std::ops::{Deref, DerefMut};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

pub use crate::net::local_ip::{
    is_local_addr, map_for_dual_stack, normalize_local_addr, unmap_ipv4_mapped,
};
pub use crate::net::udp::{
    ProxyUdpSockets, UDP_PROXY_SOCKET_BUF_BYTES, bind_proxy_udp_sockets, bind_tuned_udp_socket,
    bind_tuned_udp_socket_with_reuse_port, is_transient_udp_recv_error, is_udp_unreachable_error,
    is_udp_unreachable_io_error, tune_udp_socket_buffers,
};

/// Cache-line-aligned wrapper (64 bytes) to eliminate false sharing between hot atomics.
#[repr(align(64))]
#[derive(Debug, Default)]
pub struct CachePadded<T>(pub T);

impl<T> CachePadded<T> {
    #[inline(always)]
    pub const fn new(value: T) -> Self {
        Self(value)
    }
}

impl<T> Deref for CachePadded<T> {
    type Target = T;

    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> DerefMut for CachePadded<T> {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

const COUNTER_SHARDS: usize = 8;

static NEXT_COUNTER_SHARD: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static THREAD_COUNTER_SHARD: usize =
        NEXT_COUNTER_SHARD.fetch_add(1, Ordering::Relaxed) & (COUNTER_SHARDS - 1);
}

/// Cache-line-sharded monotonic counter that eliminates cross-core MESI cache-line bouncing
/// on hot increment paths (e.g., DNS cache hits, global TX/RX byte and packet counters)
/// while aggregating exact totals on read.
#[derive(Debug)]
pub struct ShardedCounter {
    shards: [CachePadded<AtomicU64>; COUNTER_SHARDS],
}

impl Default for ShardedCounter {
    fn default() -> Self {
        Self::new()
    }
}

impl ShardedCounter {
    pub const fn new() -> Self {
        Self {
            shards: [const { CachePadded::new(AtomicU64::new(0)) }; COUNTER_SHARDS],
        }
    }

    #[inline(always)]
    pub fn inc(&self) {
        self.add(1);
    }

    #[inline(always)]
    pub fn add(&self, delta: u64) {
        let idx = THREAD_COUNTER_SHARD.with(|&i| i);
        self.shards[idx].fetch_add(delta, Ordering::Relaxed);
    }

    #[inline(always)]
    pub fn fetch_add(&self, delta: u64, _order: Ordering) -> u64 {
        let idx = THREAD_COUNTER_SHARD.with(|&i| i);
        self.shards[idx].fetch_add(delta, Ordering::Relaxed)
    }

    #[inline]
    pub fn load(&self) -> u64 {
        let mut sum = 0u64;
        for shard in &self.shards {
            sum = sum.wrapping_add(shard.load(Ordering::Relaxed));
        }
        sum
    }
}

/// Per-process randomized initial state for `FxBuildHasher` to prevent HashDoS on
/// attacker-controlled keys (such as DNS hostnames).
static FX_HASH_SEED: LazyLock<u64> = LazyLock::new(|| {
    std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish()
});

/// Compact, zero-dependency fast hasher (FxHash-style) with per-process random seeding
/// for internal fixed/bounded maps (UUID auth table, bounded DNS cache, per-session UDP maps).
#[derive(Default, Clone, Copy)]
pub(crate) struct FxBuildHasher;

pub(crate) struct FxHasher {
    state: u64,
}

impl FxHasher {
    const K: u64 = 0x517c_c1b7_2722_0a95;

    #[inline(always)]
    fn mix(&mut self, word: u64) {
        self.state = (self.state.rotate_left(5) ^ word).wrapping_mul(Self::K);
    }
}

impl Hasher for FxHasher {
    #[inline(always)]
    fn write(&mut self, mut bytes: &[u8]) {
        while bytes.len() >= 8 {
            let chunk: [u8; 8] = bytes[..8].try_into().unwrap();
            self.mix(u64::from_ne_bytes(chunk));
            bytes = &bytes[8..];
        }
        if bytes.len() >= 4 {
            let chunk: [u8; 4] = bytes[..4].try_into().unwrap();
            self.mix(u32::from_ne_bytes(chunk) as u64);
            bytes = &bytes[4..];
        }
        if bytes.len() >= 2 {
            let chunk: [u8; 2] = bytes[..2].try_into().unwrap();
            self.mix(u16::from_ne_bytes(chunk) as u64);
            bytes = &bytes[2..];
        }
        if let Some(&b) = bytes.first() {
            self.mix(b as u64);
        }
    }

    #[inline(always)]
    fn write_u16(&mut self, i: u16) {
        self.mix(i as u64);
    }

    #[inline(always)]
    fn write_u32(&mut self, i: u32) {
        self.mix(i as u64);
    }

    #[inline(always)]
    fn write_u64(&mut self, i: u64) {
        self.mix(i);
    }

    #[inline(always)]
    fn write_u128(&mut self, i: u128) {
        self.mix(i as u64);
        self.mix((i >> 64) as u64);
    }

    #[inline(always)]
    fn write_usize(&mut self, i: usize) {
        self.mix(i as u64);
    }

    #[inline(always)]
    fn finish(&self) -> u64 {
        self.state
    }
}

impl BuildHasher for FxBuildHasher {
    type Hasher = FxHasher;

    #[inline(always)]
    fn build_hasher(&self) -> Self::Hasher {
        FxHasher {
            state: *FX_HASH_SEED,
        }
    }
}

/// Linux `setsockopt(2)` wrapper for typed plain-old-data option values.
#[cfg(target_os = "linux")]
#[inline]
pub(crate) fn setsockopt_val<T>(
    fd: std::os::fd::RawFd,
    level: libc::c_int,
    optname: libc::c_int,
    val: &T,
) -> std::io::Result<()> {
    // SAFETY: Caller passes a valid socket fd and a properly typed option value `val`.
    let ret = unsafe {
        libc::setsockopt(
            fd,
            level,
            optname,
            (val as *const T).cast(),
            std::mem::size_of::<T>() as libc::socklen_t,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Linux `setsockopt(2)` wrapper for raw byte-slice options (e.g., `TCP_CONGESTION`, `TCP_ULP`,
/// `SOL_TLS` crypto info structs).
#[cfg(target_os = "linux")]
#[inline]
pub(crate) fn setsockopt_bytes(
    fd: std::os::fd::RawFd,
    level: libc::c_int,
    optname: libc::c_int,
    bytes: &[u8],
) -> std::io::Result<()> {
    // SAFETY: Caller passes a valid socket fd and a byte slice matching the option's ABI layout.
    let ret = unsafe {
        libc::setsockopt(
            fd,
            level,
            optname,
            bytes.as_ptr().cast(),
            bytes.len() as libc::socklen_t,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Retries a POSIX syscall returning `< 0` on error while `errno == EINTR`.
#[cfg(target_os = "linux")]
#[inline]
pub(crate) fn retry_eintr(mut f: impl FnMut() -> isize) -> std::io::Result<usize> {
    loop {
        let ret = f();
        if ret < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Ok(ret as usize);
    }
}

/// Lock-free monotonic idle-activity tracker used to expire idle UDP associations.
#[derive(Debug)]
pub struct ActivityTracker {
    epoch: Instant,
    last_active_nanos: AtomicU64,
}

impl Default for ActivityTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl ActivityTracker {
    const MAX_COALESCE_NANOS: u64 = 100_000_000;

    #[inline]
    pub fn new() -> Self {
        Self {
            epoch: Instant::now(),
            last_active_nanos: AtomicU64::new(0),
        }
    }

    #[inline]
    fn duration_nanos(duration: Duration) -> u64 {
        duration.as_nanos().min(u64::MAX as u128) as u64
    }

    #[inline]
    fn coalesce_nanos(timeout: Duration) -> u64 {
        (Self::duration_nanos(timeout) / 4).min(Self::MAX_COALESCE_NANOS)
    }

    #[inline]
    fn deadline_nanos(timeout: Duration) -> u64 {
        Self::duration_nanos(timeout).saturating_add(Self::coalesce_nanos(timeout))
    }

    #[inline]
    fn elapsed_nanos(&self, now: Instant) -> u64 {
        Self::duration_nanos(now.saturating_duration_since(self.epoch))
    }

    #[inline]
    fn age_nanos(&self, now: Instant) -> (u64, u64) {
        let now_ns = self.elapsed_nanos(now);
        let age = now_ns.saturating_sub(self.last_active_nanos.load(Ordering::Relaxed));
        (now_ns, age)
    }

    /// Coalesced hot-path activity update that avoids atomic RMW traffic on bursts
    /// while remaining accurate within `min(idle_timeout / 4, 100ms)`.
    #[inline]
    pub fn touch_coalesced(&self, idle_timeout: Duration) {
        let (now_ns, age) = self.age_nanos(Instant::now());
        if age >= Self::coalesce_nanos(idle_timeout) {
            self.last_active_nanos.fetch_max(now_ns, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn remaining(&self, idle_timeout: Duration) -> Option<Duration> {
        let (_, age) = self.age_nanos(Instant::now());
        idle_timeout
            .checked_sub(Duration::from_nanos(age))
            .filter(|d| !d.is_zero())
    }

    /// Touches the tracker (coalesced) and returns `true` if the session had not yet expired
    /// at `now` (including the coalescing slack `min(timeout / 4, 100ms)`).
    #[inline]
    pub fn touch_if_active_with_slack(&self, now: Instant, timeout: Duration) -> bool {
        let (now_ns, age) = self.age_nanos(now);
        if age >= Self::deadline_nanos(timeout) {
            return false;
        }
        if age >= Self::coalesce_nanos(timeout) {
            self.last_active_nanos.fetch_max(now_ns, Ordering::Relaxed);
        }
        true
    }

    #[inline]
    pub fn is_expired_with_slack(&self, now: Instant, timeout: Duration) -> bool {
        self.age_nanos(now).1 >= Self::deadline_nanos(timeout)
    }

    #[inline]
    pub fn remaining_with_slack(&self, now: Instant, timeout: Duration) -> Duration {
        let (_, age) = self.age_nanos(now);
        Duration::from_nanos(
            Self::deadline_nanos(timeout)
                .saturating_sub(age)
                .max(1_000_000),
        )
    }

    #[cfg(test)]
    pub fn last_active_nanos(&self) -> u64 {
        self.last_active_nanos.load(Ordering::Relaxed)
    }
}

/// Evicts the oldest/lowest-priority ~5% batch of entries (at least 1) from a bounded
/// `DashMap` when inserting a new key would exceed `max_entries`.
pub fn evict_batch_by_key<K, V, S, O, F>(
    map: &dashmap::DashMap<K, V, S>,
    max_entries: usize,
    mut score: F,
) where
    K: Eq + std::hash::Hash + Clone,
    S: BuildHasher + Clone,
    O: Ord,
    F: FnMut(&V) -> O,
{
    let evict_count = (max_entries / 20).max(1);
    let mut entries: Vec<(K, O)> = map
        .iter()
        .map(|entry| (entry.key().clone(), score(entry.value())))
        .collect();
    if entries.len() > evict_count {
        entries.select_nth_unstable_by(evict_count, |a, b| a.1.cmp(&b.1));
        entries.truncate(evict_count);
    }
    for (key, _) in entries {
        map.remove(&key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn sharded_counter_aggregates_across_threads() {
        let counter = Arc::new(ShardedCounter::new());
        let mut threads = Vec::new();
        for _ in 0..4 {
            let c = Arc::clone(&counter);
            threads.push(std::thread::spawn(move || {
                for _ in 0..1000 {
                    c.inc();
                }
            }));
        }
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(counter.load(), 4000);
        assert_eq!(std::mem::align_of::<CachePadded<AtomicU64>>(), 64);
    }
}
