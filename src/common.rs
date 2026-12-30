use std::cell::Cell;
use std::fmt;
use std::hash::{BuildHasher, Hasher};
use std::ops::{Deref, DerefMut};
#[cfg(feature = "monitor")]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use zeroize::Zeroize;

/// Heap-allocated secret byte buffer that redacts `Debug` output and zeroizes memory on drop.
pub struct SecretBytes(Box<[u8]>);

impl SecretBytes {
    pub fn from_slice(bytes: &[u8]) -> Self {
        Self(bytes.to_vec().into_boxed_slice())
    }
}

impl Deref for SecretBytes {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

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

const COUNTER_SHARDS: usize = 64;
const SHARED_OVERFLOW_SHARD: usize = COUNTER_SHARDS - 1;
const EXCLUSIVE_SHARD_MASK: u64 = (1u64 << SHARED_OVERFLOW_SHARD) - 1;

static COUNTER_SHARD_BITMAP: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "monitor")]
static COUNTER_SHARD_HIGH_WATER: AtomicUsize = AtomicUsize::new(0);

struct ThreadShardSlot {
    idx: Cell<usize>,
}

impl Drop for ThreadShardSlot {
    fn drop(&mut self) {
        let idx = self.idx.get();
        if idx < SHARED_OVERFLOW_SHARD {
            // Release synchronizes-with the next thread's Acquire CAS claiming `idx`,
            // ensuring all prior relaxed writes to shard `idx` happen-before reuse.
            COUNTER_SHARD_BITMAP.fetch_and(!(1u64 << idx), Ordering::Release);
        }
    }
}

thread_local! {
    static THREAD_COUNTER_SHARD: ThreadShardSlot = const {
        ThreadShardSlot {
            idx: Cell::new(usize::MAX),
        }
    };
}

#[cold]
#[inline(never)]
fn init_thread_counter_shard() -> usize {
    let mut cur = COUNTER_SHARD_BITMAP.load(Ordering::Acquire);
    let idx = loop {
        let free = (!cur) & EXCLUSIVE_SHARD_MASK;
        if free == 0 {
            break SHARED_OVERFLOW_SHARD;
        }
        let candidate = free.trailing_zeros() as usize;
        let bit = 1u64 << candidate;
        match COUNTER_SHARD_BITMAP.compare_exchange_weak(
            cur,
            cur | bit,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => break candidate,
            Err(actual) => cur = actual,
        }
    };
    #[cfg(feature = "monitor")]
    COUNTER_SHARD_HIGH_WATER.fetch_max(idx + 1, Ordering::Release);
    let _ = THREAD_COUNTER_SHARD.try_with(|slot| slot.idx.set(idx));
    idx
}

#[inline(always)]
fn thread_counter_shard() -> usize {
    THREAD_COUNTER_SHARD
        .try_with(|slot| {
            let idx = slot.idx.get();
            if idx < COUNTER_SHARDS {
                idx
            } else {
                init_thread_counter_shard()
            }
        })
        .unwrap_or(SHARED_OVERFLOW_SHARD)
}

#[inline(always)]
pub(crate) fn current_counter_shard() -> usize {
    thread_counter_shard()
}

/// Cache-line-sharded monotonic counter that eliminates cross-core MESI cache-line bouncing
/// and `lock xadd` RMW overhead on hot increment paths: up to 63 live threads each own an
/// exclusive cache-padded shard updated via relaxed load+store (1–2 cycles on x86_64/ARM64)
/// and automatically recycle their slot on thread exit, while any additional concurrent
/// threads share the overflow shard via atomic `fetch_add`.
///
/// In headless builds (`--no-default-features`), collapses to a single 8-byte `AtomicU64`
/// to avoid 4 KiB per-counter memory overhead when Monitor is compiled out.
#[derive(Debug)]
pub struct ShardedCounter {
    #[cfg(feature = "monitor")]
    shards: [CachePadded<AtomicU64>; COUNTER_SHARDS],
    #[cfg(not(feature = "monitor"))]
    value: AtomicU64,
}

impl Default for ShardedCounter {
    fn default() -> Self {
        Self::new()
    }
}

impl ShardedCounter {
    pub const fn new() -> Self {
        Self {
            #[cfg(feature = "monitor")]
            shards: [const { CachePadded::new(AtomicU64::new(0)) }; COUNTER_SHARDS],
            #[cfg(not(feature = "monitor"))]
            value: AtomicU64::new(0),
        }
    }

    #[inline(always)]
    pub fn inc(&self) {
        self.add(1);
    }

    #[inline(always)]
    pub fn add(&self, delta: u64) {
        #[cfg(feature = "monitor")]
        {
            self.add_at_shard(thread_counter_shard(), delta);
        }
        #[cfg(not(feature = "monitor"))]
        {
            self.value.fetch_add(delta, Ordering::Relaxed);
        }
    }

    #[inline(always)]
    #[allow(unused_variables)]
    pub(crate) fn add_at_shard(&self, idx: usize, delta: u64) {
        #[cfg(feature = "monitor")]
        {
            let idx = idx.min(SHARED_OVERFLOW_SHARD);
            // SAFETY: `idx <= SHARED_OVERFLOW_SHARD < COUNTER_SHARDS`.
            let shard = unsafe { self.shards.get_unchecked(idx) };
            if idx < SHARED_OVERFLOW_SHARD {
                // Exclusive single-writer shard: relaxed load+store is data-race-free and
                // avoids an ~15 ns `lock xadd` atomic RMW on x86_64.
                let prev = shard.load(Ordering::Relaxed);
                shard.store(prev.wrapping_add(delta), Ordering::Relaxed);
            } else {
                shard.fetch_add(delta, Ordering::Relaxed);
            }
        }
        #[cfg(not(feature = "monitor"))]
        {
            self.value.fetch_add(delta, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn load(&self) -> u64 {
        #[cfg(feature = "monitor")]
        {
            let active = COUNTER_SHARD_HIGH_WATER
                .load(Ordering::Acquire)
                .min(COUNTER_SHARDS);
            let mut sum = 0u64;
            for shard in &self.shards[..active] {
                sum = sum.wrapping_add(shard.load(Ordering::Relaxed));
            }
            // Thread-teardown fallback (`thread_counter_shard`) writes directly to
            // `SHARED_OVERFLOW_SHARD` without bumping `COUNTER_SHARD_HIGH_WATER`.
            if active < COUNTER_SHARDS {
                sum = sum.wrapping_add(self.shards[SHARED_OVERFLOW_SHARD].load(Ordering::Relaxed));
            }
            sum
        }
        #[cfg(not(feature = "monitor"))]
        {
            self.value.load(Ordering::Relaxed)
        }
    }
}

/// Per-process randomized initial state for `FxBuildHasher` to prevent HashDoS on
/// attacker-controlled keys (such as DNS hostnames). Stored as a plain `AtomicU64`
/// (with `0` = uninitialized, initialized values always odd) so `build_hasher()` pays
/// a single relaxed load instead of a `LazyLock` state check on every `DashMap` op.
static FX_HASH_SEED: AtomicU64 = AtomicU64::new(0);

#[cold]
#[inline(never)]
fn init_fx_hash_seed() -> u64 {
    let candidate = std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish()
        | 1;
    match FX_HASH_SEED.compare_exchange(0, candidate, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => candidate,
        Err(existing) => existing,
    }
}

#[inline(always)]
fn fx_hash_seed() -> u64 {
    let seed = FX_HASH_SEED.load(Ordering::Relaxed);
    if seed != 0 { seed } else { init_fx_hash_seed() }
}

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
        while let Some((&chunk, rest)) = bytes.split_first_chunk::<8>() {
            self.mix(u64::from_ne_bytes(chunk));
            bytes = rest;
        }
        if let Some((&chunk, rest)) = bytes.split_first_chunk::<4>() {
            self.mix(u32::from_ne_bytes(chunk) as u64);
            bytes = rest;
        }
        if let Some((&chunk, rest)) = bytes.split_first_chunk::<2>() {
            self.mix(u16::from_ne_bytes(chunk) as u64);
            bytes = rest;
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
        // Avalanche finalizer ensures every output bit (including low bucket-index bits)
        // depends on all 64 state bits and the per-process seed, preventing low-bit
        // congruence collisions (e.g. across /16 IPv4 subnets).
        let mut h = self.state;
        h ^= h >> 33;
        h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
        h ^ (h >> 33)
    }
}

impl BuildHasher for FxBuildHasher {
    type Hasher = FxHasher;

    #[inline(always)]
    fn build_hasher(&self) -> Self::Hasher {
        FxHasher {
            state: fx_hash_seed(),
        }
    }
}

/// Lock-free monotonic idle-activity tracker used to expire idle UDP associations.
#[derive(Debug)]
pub struct ActivityTracker {
    epoch: Instant,
    epoch_ns: u64,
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
            epoch_ns: coarse_now_ns(),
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

    #[inline]
    fn coarse_age_nanos(&self) -> (u64, u64) {
        let now_ns = coarse_now_ns().saturating_sub(self.epoch_ns);
        let age = now_ns.saturating_sub(self.last_active_nanos.load(Ordering::Relaxed));
        (now_ns, age)
    }

    /// Coalesced hot-path activity update using `coarse_now_ns()` (~2 ns) to avoid per-packet
    /// `Instant::now()` overhead while remaining accurate within `min(idle_timeout / 4, 100ms)`.
    #[inline]
    pub fn touch_coalesced(&self, idle_timeout: Duration) {
        let (now_ns, age) = self.coarse_age_nanos();
        if age >= Self::coalesce_nanos(idle_timeout) {
            self.last_active_nanos.fetch_max(now_ns, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn remaining(&self, idle_timeout: Duration) -> Option<Duration> {
        let (_, age) = self.coarse_age_nanos();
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

/// Thread-local `Vec<u8>` buffer pool helpers that reuse heap allocations across tasks
/// on the same worker thread with zero locking and zero `memset(0)` on pool hits.
pub(crate) mod buf_pool {
    use std::cell::RefCell;
    use std::thread::LocalKey;

    pub(crate) type LocalBufPool = LocalKey<RefCell<Vec<Vec<u8>>>>;

    /// Acquires a cleared buffer with `capacity() >= min_cap` without zero-filling memory.
    #[inline]
    pub(crate) fn acquire_cap(pool: &'static LocalBufPool, min_cap: usize) -> Vec<u8> {
        pool.try_with(|p| {
            let Ok(mut p) = p.try_borrow_mut() else {
                return Vec::with_capacity(min_cap);
            };
            if let Some(idx) = p.iter().position(|b| b.capacity() >= min_cap) {
                let mut buf = p.swap_remove(idx);
                buf.clear();
                return buf;
            }
            if let Some(mut buf) = p.pop() {
                buf.clear();
                buf.reserve(min_cap);
                return buf;
            }
            Vec::with_capacity(min_cap)
        })
        .unwrap_or_else(|_| Vec::with_capacity(min_cap))
    }

    /// Acquires an initialized buffer with `len() >= min_len`, avoiding `memset(0)` on pool hits.
    #[inline]
    pub(crate) fn acquire_len(pool: &'static LocalBufPool, min_len: usize) -> Vec<u8> {
        pool.try_with(|p| {
            let Ok(mut p) = p.try_borrow_mut() else {
                return vec![0u8; min_len];
            };
            if let Some(idx) = p.iter().position(|b| b.len() >= min_len) {
                return p.swap_remove(idx);
            }
            if let Some(mut buf) = p.pop() {
                if buf.len() < min_len {
                    buf.resize(min_len, 0);
                }
                return buf;
            }
            vec![0u8; min_len]
        })
        .unwrap_or_else(|_| vec![0u8; min_len])
    }

    /// Returns a capacity-mode buffer to `pool` if its capacity is within `[min_cap, max_cap]`.
    #[inline]
    pub(crate) fn release_cap(
        pool: &'static LocalBufPool,
        mut buf: Vec<u8>,
        min_cap: usize,
        max_cap: usize,
        max_pooled: usize,
    ) {
        if buf.capacity() < min_cap || buf.capacity() > max_cap {
            return;
        }
        buf.clear();
        let _ = pool.try_with(|p| {
            if let Ok(mut p) = p.try_borrow_mut()
                && p.len() < max_pooled
            {
                p.push(buf);
            }
        });
    }

    /// Returns an initialized-length buffer to `pool` if `len() >= min_len` and `capacity() <= max_cap`.
    #[inline]
    pub(crate) fn release_len(
        pool: &'static LocalBufPool,
        buf: Vec<u8>,
        min_len: usize,
        max_cap: usize,
        max_pooled: usize,
    ) {
        if buf.len() < min_len || buf.capacity() > max_cap {
            return;
        }
        let _ = pool.try_with(|p| {
            if let Ok(mut p) = p.try_borrow_mut()
                && p.len() < max_pooled
            {
                p.push(buf);
            }
        });
    }
}

/// Evicts the oldest/lowest-priority ~5% batch of entries (at least 1) from a bounded
/// `DashMap` when inserting a new key would exceed `max_entries`, returning how many entries
/// were actually removed.
pub fn evict_batch_by_key<K, V, S, O, F>(
    map: &dashmap::DashMap<K, V, S>,
    max_entries: usize,
    mut score: F,
) -> usize
where
    K: Eq + std::hash::Hash + Clone,
    S: BuildHasher + Clone,
    O: Ord,
    F: FnMut(&V) -> O,
{
    let excess = map.len().saturating_sub(max_entries);
    let evict_count = ((max_entries / 20).max(1)).saturating_add(excess);
    let mut entries: Vec<(K, O)> = map
        .iter()
        .map(|entry| (entry.key().clone(), score(entry.value())))
        .collect();
    if entries.len() > evict_count {
        entries.select_nth_unstable_by(evict_count, |a, b| a.1.cmp(&b.1));
        entries.truncate(evict_count);
    }
    let mut removed = 0usize;
    for (key, _) in entries {
        if map.remove(&key).is_some() {
            removed += 1;
        }
    }
    removed
}

/// Creates a `tokio::time::Interval` with `MissedTickBehavior::Skip` that fires after `period`
/// rather than immediately on creation. Clamps extreme durations to avoid `Instant` overflow.
pub fn make_skip_interval(period: Duration) -> tokio::time::Interval {
    const MAX_INTERVAL: Duration = Duration::from_secs(365 * 86_400);
    let period = period.clamp(Duration::from_millis(1), MAX_INTERVAL);
    let now = tokio::time::Instant::now();
    let start = now
        .checked_add(period)
        .unwrap_or_else(|| now + Duration::from_secs(86_400));
    let mut ticker = tokio::time::interval_at(start, period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    ticker
}

/// Runs a periodic async task whose interval can change dynamically via a `watch::Receiver<Duration>`,
/// exiting cleanly when `shutdown` is cancelled.
pub async fn run_dynamic_interval<F, Fut>(
    mut period_rx: tokio::sync::watch::Receiver<Duration>,
    shutdown: tokio_util::sync::CancellationToken,
    mut on_tick: F,
) where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let mut current_period = *period_rx.borrow();
    let mut ticker = make_skip_interval(current_period);
    loop {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => break,
            changed = period_rx.changed() => {
                if changed.is_err() {
                    break;
                }
                let next_period = *period_rx.borrow_and_update();
                if next_period != current_period {
                    current_period = next_period;
                    ticker = make_skip_interval(current_period);
                }
            }
            _ = ticker.tick() => {
                on_tick().await;
            }
        }
    }
}

/// Fast, zero-syscall, OS-maintained monotonic coarse timestamp in nanoseconds (~1–4 ms
/// tick resolution, ~2 ns read latency via macOS commpage or Linux vDSO).
/// Always monotonic and never stale even across arbitrarily long thread sleeps.
#[inline(always)]
pub(crate) fn coarse_now_ns() -> u64 {
    #[cfg(target_os = "macos")]
    {
        // Reads macOS `_COMM_PAGE_APPROX_TIME` directly in userspace (~2 ns vs ~30-35 ns for
        // `Instant::now()` / `mach_absolute_time`), using `libc::clockid_t` and
        // `libc::CLOCK_UPTIME_RAW_APPROX` rather than hardcoded constants.
        unsafe extern "C" {
            fn clock_gettime_nsec_np(clock_id: libc::clockid_t) -> u64;
        }
        // SAFETY: Pure read of the macOS commpage approximate monotonic uptime clock.
        unsafe { clock_gettime_nsec_np(libc::CLOCK_UPTIME_RAW_APPROX) }
    }
    #[cfg(target_os = "linux")]
    {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: Valid pointer to initialized `libc::timespec`; `CLOCK_MONOTONIC_COARSE` is a
        // lock-free vDSO read on Linux 2.6.32+.
        unsafe {
            libc::clock_gettime(libc::CLOCK_MONOTONIC_COARSE, &mut ts);
        }
        (ts.tv_sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec as u64)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        static EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        let epoch = *EPOCH.get_or_init(Instant::now);
        epoch.elapsed().as_nanos().min(u64::MAX as u128) as u64
    }
}

#[inline(always)]
pub(crate) fn coarse_elapsed_ms(start_ns: u64, now_ns: u64) -> u64 {
    now_ns.saturating_sub(start_ns) / 1_000_000
}

#[inline(always)]
pub(crate) fn coarse_elapsed_secs(start_ns: u64, now_ns: u64) -> u64 {
    now_ns.saturating_sub(start_ns) / 1_000_000_000
}

pub(crate) fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn truncate_detail(mut msg: String, max_len: usize) -> String {
    if let Some((cut, _)) = msg.char_indices().nth(max_len) {
        if max_len <= 3 {
            msg.truncate(cut);
        } else {
            let body_cut = msg.char_indices().nth(max_len - 3).map_or(0, |(i, _)| i);
            msg.truncate(body_cut);
            msg.push_str("...");
        }
    }
    msg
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

    #[test]
    fn secret_bytes_redacts_debug() {
        let secret = SecretBytes::from_slice(b"super-secret");
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        assert_eq!(&*secret, b"super-secret");
    }

    #[test]
    fn coarse_clock_is_monotonic_and_advances() {
        let t0 = coarse_now_ns();
        std::thread::sleep(Duration::from_millis(25));
        let t1 = coarse_now_ns();
        assert!(t1 >= t0, "coarse clock must be monotonic: {t0} -> {t1}");
        assert!(
            coarse_elapsed_ms(t0, t1) >= 5,
            "coarse clock should advance over 25ms sleep (got {}ms)",
            coarse_elapsed_ms(t0, t1)
        );
    }

    #[test]
    fn sharded_counter_recycles_shards_after_thread_exit() {
        for _ in 0..80 {
            std::thread::spawn(|| {
                let _ = current_counter_shard();
            })
            .join()
            .unwrap();
        }
        let assigned = std::thread::spawn(current_counter_shard).join().unwrap();
        assert!(
            assigned < SHARED_OVERFLOW_SHARD,
            "exited threads must recycle exclusive shards instead of pinning new threads to overflow shard {SHARED_OVERFLOW_SHARD} (got {assigned})"
        );
    }
}
