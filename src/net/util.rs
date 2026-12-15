use arc_swap::ArcSwap;
use parking_lot::Mutex;
use std::cell::{Cell, RefCell};
use std::hash::{BuildHasher, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

const REFRESH_INTERVAL: Duration = Duration::from_secs(60);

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

const UDP_BUF_POOL_MAX_BUFFERS: usize = 64;
const UDP_RECV_BUF_SIZE: usize = u16::MAX as usize;

/// Bounded pool of reusable 64 KiB UDP receive buffers so idle UDP associations hold
/// 0 bytes of receive buffer memory while active bursts reuse hot L2/L3 cache lines.
pub struct PooledUdpBuf {
    buf: Vec<u8>,
}

impl PooledUdpBuf {
    #[inline]
    pub fn acquire() -> Self {
        if let Some(buf) = GLOBAL_UDP_BUF_POOL.lock().pop() {
            Self { buf }
        } else {
            Self {
                buf: vec![0u8; UDP_RECV_BUF_SIZE],
            }
        }
    }
}

impl Deref for PooledUdpBuf {
    type Target = [u8];

    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        &self.buf
    }
}

impl DerefMut for PooledUdpBuf {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.buf
    }
}

impl Drop for PooledUdpBuf {
    fn drop(&mut self) {
        if self.buf.len() == UDP_RECV_BUF_SIZE {
            let mut pool = GLOBAL_UDP_BUF_POOL.lock();
            if pool.len() < UDP_BUF_POOL_MAX_BUFFERS {
                pool.push(std::mem::take(&mut self.buf));
            }
        }
    }
}

static GLOBAL_UDP_BUF_POOL: LazyLock<Mutex<Vec<Vec<u8>>>> =
    LazyLock::new(|| Mutex::new(Vec::with_capacity(UDP_BUF_POOL_MAX_BUFFERS)));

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

/// Cache-line-compact flat local IP tables; linear scan over 2–8 integers beats SipHash
/// by >15x with zero hashing overhead.
struct LocalIpSet {
    v4: Box<[u32]>,
    v6: Box<[u128]>,
}

impl LocalIpSet {
    #[inline(always)]
    fn contains_v4(&self, ip: Ipv4Addr) -> bool {
        let needle = u32::from(ip);
        self.v4.contains(&needle)
    }

    #[inline(always)]
    fn contains_v6(&self, ip: Ipv6Addr) -> bool {
        let needle = u128::from(ip);
        self.v6.contains(&needle)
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

#[inline(always)]
fn with_local_ips<R>(f: impl FnOnce(&LocalIpSet) -> R) -> R {
    LOCAL_IP_CACHE.with(|tls| {
        let next = tls.ticks.get().wrapping_add(1);
        tls.ticks.set(next);
        if (next & 0x0F) == 0 || next == 1 {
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

fn try_build_local_ips() -> Option<LocalIpSet> {
    let ifaces = if_addrs::get_if_addrs().ok()?;
    let mut v4 = Vec::with_capacity(8);
    let mut v6 = Vec::with_capacity(8);

    for iface in ifaces {
        match iface.ip() {
            IpAddr::V4(addr) => {
                let raw = u32::from(addr);
                if !v4.contains(&raw) {
                    v4.push(raw);
                }
            }
            IpAddr::V6(addr) => {
                let raw = u128::from(addr);
                if !v6.contains(&raw) {
                    v6.push(raw);
                }
            }
        }
    }

    let lo4 = u32::from(Ipv4Addr::LOCALHOST);
    if !v4.contains(&lo4) {
        v4.push(lo4);
    }
    let lo6 = u128::from(Ipv6Addr::LOCALHOST);
    if !v6.contains(&lo6) {
        v6.push(lo6);
    }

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

static LOCAL_IPS: LazyLock<LocalIpCache> = LazyLock::new(LocalIpCache::new);

#[inline]
pub fn is_local_addr(addr: &SocketAddr) -> bool {
    let ip = addr.ip();

    if ip.is_loopback() {
        return true;
    }

    match ip {
        IpAddr::V4(v4) => with_local_ips(|ips| ips.contains_v4(v4)),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.is_loopback() || with_local_ips(|ips| ips.contains_v4(v4));
            }
            with_local_ips(|ips| ips.contains_v6(v6))
        }
    }
}

/// Normalize local host addresses to loopback so hairpin traffic stays local,
/// preserving IPv4 for IPv4-mapped IPv6 addresses.
#[inline]
pub fn normalize_local_addr(addr: SocketAddr) -> SocketAddr {
    if !is_local_addr(&addr) {
        return addr;
    }

    match addr.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port()),
        IpAddr::V6(v6) => {
            if v6.to_ipv4_mapped().is_some() {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port())
            } else {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), addr.port())
            }
        }
    }
}

/// Unmap IPv4-mapped IPv6 socket addresses (e.g., from a dual-stack socket) back to IPv4.
pub fn unmap_ipv4_mapped(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => addr,
        },
        SocketAddr::V4(_) => addr,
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

/// Target kernel send/receive buffer size for outbound proxy UDP sockets.
pub const UDP_PROXY_SOCKET_BUF_BYTES: usize = 4 * 1024 * 1024;

/// Maps an IPv4 socket address to an IPv4-mapped IPv6 address for dual-stack IPv6 sockets.
#[inline]
pub fn map_for_dual_stack(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(v4) => SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port()),
        SocketAddr::V6(_) => addr,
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
    fn elapsed_nanos(&self, now: Instant) -> u64 {
        Self::duration_nanos(now.saturating_duration_since(self.epoch))
    }

    /// Coalesced hot-path activity update that avoids atomic RMW traffic on bursts
    /// while remaining accurate within `min(idle_timeout / 4, 100ms)`.
    #[inline]
    pub fn touch_coalesced(&self, idle_timeout: Duration) {
        let elapsed = self.elapsed_nanos(Instant::now());
        let coalesce = Self::coalesce_nanos(idle_timeout);
        let prev = self.last_active_nanos.load(Ordering::Relaxed);
        if elapsed.saturating_sub(prev) >= coalesce {
            self.last_active_nanos.fetch_max(elapsed, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn remaining(&self, idle_timeout: Duration) -> Option<Duration> {
        let now_ns = self.elapsed_nanos(Instant::now());
        let last_ns = self.last_active_nanos.load(Ordering::Relaxed);
        let idle = Duration::from_nanos(now_ns.saturating_sub(last_ns));
        idle_timeout.checked_sub(idle).filter(|d| !d.is_zero())
    }

    /// Touches the tracker (coalesced) and returns `true` if the session had not yet expired
    /// at `now` (including the coalescing slack `min(timeout / 4, 100ms)`).
    #[inline]
    pub fn touch_if_active_with_slack(&self, now: Instant, timeout: Duration) -> bool {
        let now_ns = self.elapsed_nanos(now);
        let last_ns = self.last_active_nanos.load(Ordering::Relaxed);
        let age = now_ns.saturating_sub(last_ns);
        let coalesce = Self::coalesce_nanos(timeout);
        if age >= Self::duration_nanos(timeout).saturating_add(coalesce) {
            return false;
        }
        if age >= coalesce {
            self.last_active_nanos.fetch_max(now_ns, Ordering::Relaxed);
        }
        true
    }

    #[inline]
    pub fn is_expired_with_slack(&self, now: Instant, timeout: Duration) -> bool {
        let age = self
            .elapsed_nanos(now)
            .saturating_sub(self.last_active_nanos.load(Ordering::Relaxed));
        age >= Self::duration_nanos(timeout).saturating_add(Self::coalesce_nanos(timeout))
    }

    #[inline]
    pub fn remaining_with_slack(&self, now: Instant, timeout: Duration) -> Duration {
        let age = self
            .elapsed_nanos(now)
            .saturating_sub(self.last_active_nanos.load(Ordering::Relaxed));
        let deadline = Self::duration_nanos(timeout).saturating_add(Self::coalesce_nanos(timeout));
        Duration::from_nanos(deadline.saturating_sub(age).max(1_000_000))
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

/// Best-effort tuning of UDP socket kernel send/receive buffers with graceful fallback
/// when OS limits (`net.core.rmem_max` / `net.core.wmem_max` or macOS `maxsockbuf`) are
/// lower than requested. On Linux, attempts `SO_RCVBUFFORCE`/`SO_SNDBUFFORCE` first so
/// `CAP_NET_ADMIN` deployments bypass the default 208 KiB `rmem_max` ceiling.
pub fn tune_udp_socket_buffers(socket: &socket2::Socket, desired_bytes: usize) {
    const FALLBACK_SIZES: [usize; 7] = [
        16 * 1024 * 1024,
        8 * 1024 * 1024,
        4 * 1024 * 1024,
        2 * 1024 * 1024,
        1024 * 1024,
        512 * 1024,
        256 * 1024,
    ];

    fn try_fallback(desired: usize, mut set: impl FnMut(usize) -> std::io::Result<()>) {
        for size in
            std::iter::once(desired).chain(FALLBACK_SIZES.into_iter().filter(|&s| s < desired))
        {
            if set(size).is_ok() {
                break;
            }
        }
    }

    #[cfg(target_os = "linux")]
    let (rcv_forced, snd_forced) = {
        use std::os::fd::AsRawFd;
        let force_bytes = desired_bytes.min(libc::c_int::MAX as usize) as libc::c_int;
        let fd = socket.as_raw_fd();
        (
            setsockopt_val(fd, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, &force_bytes).is_ok(),
            setsockopt_val(fd, libc::SOL_SOCKET, libc::SO_SNDBUFFORCE, &force_bytes).is_ok(),
        )
    };
    #[cfg(not(target_os = "linux"))]
    let (rcv_forced, snd_forced) = (false, false);

    if !rcv_forced {
        try_fallback(desired_bytes, |s| socket.set_recv_buffer_size(s));
    }
    if !snd_forced {
        try_fallback(desired_bytes, |s| socket.set_send_buffer_size(s));
    }
}

/// Bind a non-blocking UDP socket with tuned kernel send/receive buffers.
pub fn bind_tuned_udp_socket(
    addr: SocketAddr,
    desired_buf_bytes: usize,
) -> std::io::Result<std::net::UdpSocket> {
    bind_tuned_udp_socket_with_reuse_port(addr, desired_buf_bytes, false)
}

/// Bind a non-blocking UDP socket with tuned kernel send/receive buffers and optional
/// `SO_REUSEPORT` (Unix) for multi-endpoint QUIC sharding.
pub fn bind_tuned_udp_socket_with_reuse_port(
    addr: SocketAddr,
    desired_buf_bytes: usize,
    reuse_port: bool,
) -> std::io::Result<std::net::UdpSocket> {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    if let SocketAddr::V6(v6) = addr
        && v6.ip().is_unspecified()
    {
        let _ = socket.set_only_v6(false);
    }
    if reuse_port {
        #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
        {
            socket.set_reuse_address(true)?;
            socket.set_reuse_port(true)?;
        }
    }
    tune_udp_socket_buffers(&socket, desired_buf_bytes);
    socket.bind(&socket2::SockAddr::from(addr))?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

/// Outbound proxy UDP socket binding: either a single dual-stack IPv6/IPv4 socket
/// or separate IPv4 / IPv6 sockets when dual-stack is unavailable.
pub enum ProxyUdpSockets {
    Dual(Arc<tokio::net::UdpSocket>),
    Split {
        v4: Option<Arc<tokio::net::UdpSocket>>,
        v6: Option<Arc<tokio::net::UdpSocket>>,
    },
}

impl ProxyUdpSockets {
    /// Returns the socket and target address (IPv4-mapped for dual-stack) for sending to `addr`.
    #[inline]
    pub fn resolve_send_target(
        &self,
        addr: SocketAddr,
    ) -> Option<(&Arc<tokio::net::UdpSocket>, SocketAddr)> {
        match self {
            Self::Dual(sock) => Some((sock, map_for_dual_stack(addr))),
            Self::Split { v4, v6 } => match addr {
                SocketAddr::V4(_) => v4.as_ref().map(|s| (s, addr)),
                SocketAddr::V6(_) => v6.as_ref().map(|s| (s, addr)),
            },
        }
    }

    #[inline]
    pub fn dual_socket(&self) -> Option<&Arc<tokio::net::UdpSocket>> {
        match self {
            Self::Dual(sock) => Some(sock),
            Self::Split { .. } => None,
        }
    }

    #[inline]
    pub fn try_send_to(&self, payload: &[u8], addr: SocketAddr) -> std::io::Result<usize> {
        let Some((sock, target)) = self.resolve_send_target(addr) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                format!("No UDP socket available for destination {addr}"),
            ));
        };
        sock.try_send_to(payload, target)
    }

    pub async fn send_to(&self, payload: &[u8], addr: SocketAddr) -> std::io::Result<usize> {
        let Some((sock, target)) = self.resolve_send_target(addr) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                format!("No UDP socket available for destination {addr}"),
            ));
        };
        sock.send_to(payload, target).await
    }

    pub fn for_each_socket(&self, mut f: impl FnMut(&Arc<tokio::net::UdpSocket>)) {
        match self {
            Self::Dual(sock) => f(sock),
            Self::Split { v4, v6 } => {
                if let Some(s) = v4 {
                    f(s);
                }
                if let Some(s) = v6 {
                    f(s);
                }
            }
        }
    }
}

/// Binds an ephemeral dual-stack UDP socket with tuned kernel buffers, falling back
/// to separate IPv4 and IPv6 sockets if dual-stack is unsupported by the OS.
pub fn bind_proxy_udp_sockets(desired_buf_bytes: usize) -> std::io::Result<ProxyUdpSockets> {
    let bind_tokio = |addr: SocketAddr,
                      require_dual_stack: bool|
     -> std::io::Result<Arc<tokio::net::UdpSocket>> {
        let socket = socket2::Socket::new(
            socket2::Domain::for_address(addr),
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;
        if require_dual_stack {
            socket.set_only_v6(false)?;
        }
        tune_udp_socket_buffers(&socket, desired_buf_bytes);
        socket.bind(&socket2::SockAddr::from(addr))?;
        socket.set_nonblocking(true)?;
        let std_sock: std::net::UdpSocket = socket.into();
        Ok(Arc::new(tokio::net::UdpSocket::from_std(std_sock)?))
    };

    let v6_bind = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
    if let Ok(dual_sock) = bind_tokio(v6_bind, true) {
        return Ok(ProxyUdpSockets::Dual(dual_sock));
    }

    let v4_bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    let v4 = bind_tokio(v4_bind, false).ok();
    let v6 = bind_tokio(v6_bind, false).ok();

    if v4.is_none() && v6.is_none() {
        return Err(std::io::Error::other(
            "Failed to bind any IPv4 or IPv6 UDP socket",
        ));
    }

    Ok(ProxyUdpSockets::Split { v4, v6 })
}

/// Returns `true` if `err` indicates that a UDP send could not reach the destination's
/// address family (for example, sending to IPv6 on an IPv4-only host).
#[inline]
pub fn is_udp_unreachable_io_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::NetworkUnreachable
            | std::io::ErrorKind::HostUnreachable
            | std::io::ErrorKind::AddrNotAvailable
    )
}

/// Returns `true` if any error in `err`'s cause chain is a UDP address-family
/// unreachable I/O error.
#[inline]
pub fn is_udp_unreachable_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(is_udp_unreachable_io_error)
    })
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
    fn pooled_udp_buf_returns_full_64k_buffer_and_reuses_allocation() {
        let ptr1 = {
            let mut b = PooledUdpBuf::acquire();
            assert_eq!(b.len(), u16::MAX as usize);
            b[0] = 0xAA;
            b.as_ptr() as usize
        };
        let b2 = PooledUdpBuf::acquire();
        assert_eq!(b2.len(), u16::MAX as usize);
        assert_eq!(b2.as_ptr() as usize, ptr1);
    }

    #[test]
    fn detects_udp_unreachable_errors_through_anyhow_chain() {
        let unreachable = std::io::Error::from(std::io::ErrorKind::NetworkUnreachable);
        assert!(is_udp_unreachable_io_error(&unreachable));
        let wrapped = anyhow::Error::new(unreachable).context("udp send failed");
        assert!(is_udp_unreachable_error(&wrapped));

        let refused = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
        assert!(!is_udp_unreachable_io_error(&refused));
        assert!(!is_udp_unreachable_error(&anyhow::Error::new(refused)));
    }
}
