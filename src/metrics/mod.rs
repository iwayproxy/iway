mod connections;
mod history;
mod process;
mod security;
mod stream;

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dashmap::DashMap;
use parking_lot::RwLock;
use serde::Serialize;

pub use connections::{
    ClosedConnectionSnapshot, IncomingConnEntry, IncomingConnGuard, IncomingConnectionSnapshot,
    OutgoingConnEntry, OutgoingConnGuard, OutgoingConnectionSnapshot,
};
pub use history::{
    HISTORY_1M_CAPACITY, HISTORY_10S_CAPACITY, HISTORY_15M_CAPACITY, HISTORY_CAPACITY,
    HistoryPayload, HistoryPoint, HistoryRange,
};
pub use process::ProcessHealthSnapshot;
pub use security::{
    BannedIpSnapshot, CertInfoSnapshot, ClientEventKind, ClientEventSnapshot,
    ClientProfileSnapshot, SecuritySnapshot,
};
pub use stream::CountingStream;

use crate::net::util::{FxBuildHasher, ShardedCounter};
use history::HistoryState;
use process::{CachedProcessHealth, collect_process_health};
use security::{BanEntry, CertRecord, ClientProfile, SecurityPolicy};

pub const RECENT_CLOSED_CAPACITY: usize = 100;
pub const RECENT_CLIENT_EVENTS_CAPACITY: usize = 200;
pub const MAX_TRACKED_CLIENTS: usize = 1024;
pub const MAX_SNAPSHOT_CONNECTIONS: usize = 200;

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(super) fn truncate_detail(mut msg: String, max_len: usize) -> String {
    if msg.chars().count() > max_len {
        if max_len <= 3 {
            msg = msg.chars().take(max_len).collect();
        } else {
            let mut truncated: String = msg.chars().take(max_len - 3).collect();
            truncated.push_str("...");
            msg = truncated;
        }
    }
    msg
}

/// RAII guard that increments an active counter on creation and decrements on drop,
/// preventing drift on early returns, cancellations, or panics.
pub struct ActiveGuard {
    counter: Arc<AtomicUsize>,
}

impl ActiveGuard {
    pub fn new(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self {
            counter: Arc::clone(counter),
        }
    }
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ServerStateInfo {
    pub name: String,
    pub status: String,
    pub listen_addr: String,
}

pub struct TrojanMetrics {
    pub active_connections: Arc<AtomicUsize>,
    pub total_connections: AtomicU64,
    pub max_connections: AtomicUsize,
    pub tls_handshake_failures: AtomicU64,
    pub auth_successes: AtomicU64,
    pub plaintext_fallbacks: AtomicU64,
    pub tls_fallbacks: AtomicU64,
    pub active_tcp_relays: Arc<AtomicUsize>,
    pub total_tcp_relays: AtomicU64,
    pub tcp_dial_failures: AtomicU64,
    pub active_udp_sessions: Arc<AtomicUsize>,
    pub total_udp_sessions: AtomicU64,
    pub udp_packets_tx: ShardedCounter,
    pub udp_packets_rx: ShardedCounter,
    pub bytes_tx: Arc<ShardedCounter>,
    pub bytes_rx: Arc<ShardedCounter>,
}

impl Default for TrojanMetrics {
    fn default() -> Self {
        Self {
            active_connections: Arc::new(AtomicUsize::new(0)),
            total_connections: AtomicU64::new(0),
            max_connections: AtomicUsize::new(0),
            tls_handshake_failures: AtomicU64::new(0),
            auth_successes: AtomicU64::new(0),
            plaintext_fallbacks: AtomicU64::new(0),
            tls_fallbacks: AtomicU64::new(0),
            active_tcp_relays: Arc::new(AtomicUsize::new(0)),
            total_tcp_relays: AtomicU64::new(0),
            tcp_dial_failures: AtomicU64::new(0),
            active_udp_sessions: Arc::new(AtomicUsize::new(0)),
            total_udp_sessions: AtomicU64::new(0),
            udp_packets_tx: ShardedCounter::new(),
            udp_packets_rx: ShardedCounter::new(),
            bytes_tx: Arc::new(ShardedCounter::new()),
            bytes_rx: Arc::new(ShardedCounter::new()),
        }
    }
}

impl TrojanMetrics {
    pub fn track_connection(&self) -> ActiveGuard {
        self.total_connections.fetch_add(1, Ordering::Relaxed);
        ActiveGuard::new(&self.active_connections)
    }

    pub fn track_tcp_relay(&self) -> ActiveGuard {
        self.total_tcp_relays.fetch_add(1, Ordering::Relaxed);
        ActiveGuard::new(&self.active_tcp_relays)
    }

    pub fn track_udp_session(&self) -> ActiveGuard {
        self.total_udp_sessions.fetch_add(1, Ordering::Relaxed);
        ActiveGuard::new(&self.active_udp_sessions)
    }

    pub fn snapshot(&self) -> TrojanSnapshot {
        TrojanSnapshot {
            active_connections: self.active_connections.load(Ordering::Relaxed),
            total_connections: self.total_connections.load(Ordering::Relaxed),
            max_connections: self.max_connections.load(Ordering::Relaxed),
            tls_handshake_failures: self.tls_handshake_failures.load(Ordering::Relaxed),
            auth_successes: self.auth_successes.load(Ordering::Relaxed),
            plaintext_fallbacks: self.plaintext_fallbacks.load(Ordering::Relaxed),
            tls_fallbacks: self.tls_fallbacks.load(Ordering::Relaxed),
            active_tcp_relays: self.active_tcp_relays.load(Ordering::Relaxed),
            total_tcp_relays: self.total_tcp_relays.load(Ordering::Relaxed),
            tcp_dial_failures: self.tcp_dial_failures.load(Ordering::Relaxed),
            active_udp_sessions: self.active_udp_sessions.load(Ordering::Relaxed),
            total_udp_sessions: self.total_udp_sessions.load(Ordering::Relaxed),
            udp_packets_tx: self.udp_packets_tx.load(),
            udp_packets_rx: self.udp_packets_rx.load(),
            bytes_tx: self.bytes_tx.load(),
            bytes_rx: self.bytes_rx.load(),
        }
    }
}

pub struct TuicMetrics {
    pub active_connections: Arc<AtomicUsize>,
    pub total_connections: AtomicU64,
    pub max_connections: AtomicUsize,
    pub handshake_failures: AtomicU64,
    pub auth_successes: AtomicU64,
    pub auth_failures: AtomicU64,
    pub active_tcp_relays: Arc<AtomicUsize>,
    pub total_tcp_relays: AtomicU64,
    pub tcp_dial_failures: AtomicU64,
    pub active_udp_sessions: Arc<AtomicUsize>,
    pub total_udp_sessions: AtomicU64,
    pub udp_packets_tx: ShardedCounter,
    pub udp_packets_rx: ShardedCounter,
    pub bytes_tx: Arc<ShardedCounter>,
    pub bytes_rx: Arc<ShardedCounter>,
}

impl Default for TuicMetrics {
    fn default() -> Self {
        Self {
            active_connections: Arc::new(AtomicUsize::new(0)),
            total_connections: AtomicU64::new(0),
            max_connections: AtomicUsize::new(0),
            handshake_failures: AtomicU64::new(0),
            auth_successes: AtomicU64::new(0),
            auth_failures: AtomicU64::new(0),
            active_tcp_relays: Arc::new(AtomicUsize::new(0)),
            total_tcp_relays: AtomicU64::new(0),
            tcp_dial_failures: AtomicU64::new(0),
            active_udp_sessions: Arc::new(AtomicUsize::new(0)),
            total_udp_sessions: AtomicU64::new(0),
            udp_packets_tx: ShardedCounter::new(),
            udp_packets_rx: ShardedCounter::new(),
            bytes_tx: Arc::new(ShardedCounter::new()),
            bytes_rx: Arc::new(ShardedCounter::new()),
        }
    }
}

impl TuicMetrics {
    pub fn track_connection(&self) -> ActiveGuard {
        self.total_connections.fetch_add(1, Ordering::Relaxed);
        ActiveGuard::new(&self.active_connections)
    }

    pub fn track_tcp_relay(&self) -> ActiveGuard {
        self.total_tcp_relays.fetch_add(1, Ordering::Relaxed);
        ActiveGuard::new(&self.active_tcp_relays)
    }

    pub fn track_udp_session(&self) -> ActiveGuard {
        self.total_udp_sessions.fetch_add(1, Ordering::Relaxed);
        ActiveGuard::new(&self.active_udp_sessions)
    }

    pub fn snapshot(&self) -> TuicSnapshot {
        TuicSnapshot {
            active_connections: self.active_connections.load(Ordering::Relaxed),
            total_connections: self.total_connections.load(Ordering::Relaxed),
            max_connections: self.max_connections.load(Ordering::Relaxed),
            handshake_failures: self.handshake_failures.load(Ordering::Relaxed),
            auth_successes: self.auth_successes.load(Ordering::Relaxed),
            auth_failures: self.auth_failures.load(Ordering::Relaxed),
            active_tcp_relays: self.active_tcp_relays.load(Ordering::Relaxed),
            total_tcp_relays: self.total_tcp_relays.load(Ordering::Relaxed),
            tcp_dial_failures: self.tcp_dial_failures.load(Ordering::Relaxed),
            active_udp_sessions: self.active_udp_sessions.load(Ordering::Relaxed),
            total_udp_sessions: self.total_udp_sessions.load(Ordering::Relaxed),
            udp_packets_tx: self.udp_packets_tx.load(),
            udp_packets_rx: self.udp_packets_rx.load(),
            bytes_tx: self.bytes_tx.load(),
            bytes_rx: self.bytes_rx.load(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TrojanSnapshot {
    pub active_connections: usize,
    pub total_connections: u64,
    pub max_connections: usize,
    pub tls_handshake_failures: u64,
    pub auth_successes: u64,
    pub plaintext_fallbacks: u64,
    pub tls_fallbacks: u64,
    pub active_tcp_relays: usize,
    pub total_tcp_relays: u64,
    pub tcp_dial_failures: u64,
    pub active_udp_sessions: usize,
    pub total_udp_sessions: u64,
    pub udp_packets_tx: u64,
    pub udp_packets_rx: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TuicSnapshot {
    pub active_connections: usize,
    pub total_connections: u64,
    pub max_connections: usize,
    pub handshake_failures: u64,
    pub auth_successes: u64,
    pub auth_failures: u64,
    pub active_tcp_relays: usize,
    pub total_tcp_relays: u64,
    pub tcp_dial_failures: u64,
    pub active_udp_sessions: usize,
    pub total_udp_sessions: u64,
    pub udp_packets_tx: u64,
    pub udp_packets_rx: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MetricsSnapshot {
    pub version: &'static str,
    pub git_commit: &'static str,
    pub git_commit_full: &'static str,
    pub uptime_secs: u64,
    pub worker_threads: usize,
    pub servers: Vec<ServerStateInfo>,
    pub process: ProcessHealthSnapshot,
    pub dns: crate::net::dns::DnsCacheStats,
    pub certificates: Vec<CertInfoSnapshot>,
    pub security: SecuritySnapshot,
    pub banned_ips: Vec<BannedIpSnapshot>,
    pub total_active_connections: usize,
    pub total_active_relays: usize,
    pub total_active_udp_sessions: usize,
    pub total_bytes_tx: u64,
    pub total_bytes_rx: u64,
    pub tx_bps: u64,
    pub rx_bps: u64,
    pub trojan: TrojanSnapshot,
    pub tuic: TuicSnapshot,
    pub incoming_connections: Vec<IncomingConnectionSnapshot>,
    pub outgoing_connections: Vec<OutgoingConnectionSnapshot>,
    pub recent_closed: Vec<ClosedConnectionSnapshot>,
    pub clients: Vec<ClientProfileSnapshot>,
    pub recent_client_events: Vec<ClientEventSnapshot>,
}

/// Lightweight scalar-only snapshot for Prometheus `/metrics` scrapes that skips
/// iterating and cloning per-connection / per-client tables.
#[derive(Debug, Clone)]
pub struct PrometheusSnapshot {
    pub version: &'static str,
    pub git_commit: &'static str,
    pub uptime_secs: u64,
    pub worker_threads: usize,
    pub servers: Vec<ServerStateInfo>,
    pub tx_bps: u64,
    pub rx_bps: u64,
    pub active_bans: usize,
    pub banned_rejections: u64,
    pub acl_blocks: u64,
    pub trojan: TrojanSnapshot,
    pub tuic: TuicSnapshot,
    pub process: ProcessHealthSnapshot,
    pub certificates: Vec<CertInfoSnapshot>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatusPayload {
    pub snapshot: MetricsSnapshot,
    pub history: Vec<HistoryPoint>,
}

pub struct ServerMetrics {
    pub(super) started_at: Instant,
    started_unix_secs: u64,
    worker_threads: AtomicUsize,
    next_conn_id: AtomicU64,
    next_event_id: AtomicU64,
    servers: RwLock<BTreeMap<String, ServerStateInfo>>,
    certificates: RwLock<BTreeMap<String, CertRecord>>,
    security_policy: RwLock<SecurityPolicy>,
    failure_windows: DashMap<IpAddr, VecDeque<Instant>, FxBuildHasher>,
    banned_ips: DashMap<IpAddr, BanEntry, FxBuildHasher>,
    active_bans: AtomicUsize,
    banned_rejections: AtomicU64,
    acl_blocks: AtomicU64,
    process_health: RwLock<Option<CachedProcessHealth>>,
    pub(super) incoming_connections: DashMap<u64, Arc<IncomingConnEntry>, FxBuildHasher>,
    pub(super) outgoing_connections: DashMap<u64, Arc<OutgoingConnEntry>, FxBuildHasher>,
    recent_closed: RwLock<VecDeque<ClosedConnectionSnapshot>>,
    clients: DashMap<IpAddr, ClientProfile, FxBuildHasher>,
    recent_client_events: RwLock<VecDeque<ClientEventSnapshot>>,
    pub trojan: TrojanMetrics,
    pub tuic: TuicMetrics,
    history: RwLock<HistoryState>,
}

impl Default for ServerMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerMetrics {
    pub fn new() -> Self {
        let now = Instant::now();
        let default_workers = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1);
        Self {
            started_at: now,
            started_unix_secs: unix_now_secs(),
            worker_threads: AtomicUsize::new(default_workers),
            next_conn_id: AtomicU64::new(1),
            next_event_id: AtomicU64::new(1),
            servers: RwLock::new(BTreeMap::new()),
            certificates: RwLock::new(BTreeMap::new()),
            security_policy: RwLock::new(SecurityPolicy::default()),
            failure_windows: DashMap::with_hasher(FxBuildHasher),
            banned_ips: DashMap::with_hasher(FxBuildHasher),
            active_bans: AtomicUsize::new(0),
            banned_rejections: AtomicU64::new(0),
            acl_blocks: AtomicU64::new(0),
            process_health: RwLock::new(None),
            incoming_connections: DashMap::with_hasher(FxBuildHasher),
            outgoing_connections: DashMap::with_hasher(FxBuildHasher),
            recent_closed: RwLock::new(VecDeque::with_capacity(RECENT_CLOSED_CAPACITY)),
            clients: DashMap::with_hasher(FxBuildHasher),
            recent_client_events: RwLock::new(VecDeque::with_capacity(
                RECENT_CLIENT_EVENTS_CAPACITY,
            )),
            trojan: TrojanMetrics::default(),
            tuic: TuicMetrics::default(),
            history: RwLock::new(HistoryState::new(now)),
        }
    }

    #[inline]
    fn fast_unix_secs(&self) -> u64 {
        self.started_unix_secs
            .saturating_add(self.started_at.elapsed().as_secs())
    }

    pub fn track_incoming(
        self: &Arc<Self>,
        protocol: &'static str,
        peer_addr: SocketAddr,
        initial_state: impl Into<Cow<'static, str>>,
    ) -> IncomingConnGuard {
        let id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let canonical_ip = peer_addr.ip().to_canonical();
        let canonical_addr = SocketAddr::new(canonical_ip, peer_addr.port());
        let entry = Arc::new(IncomingConnEntry {
            id,
            protocol,
            peer_ip: canonical_ip,
            peer_addr: Arc::from(canonical_addr.to_string()),
            started_at: Instant::now(),
            state: RwLock::new(initial_state.into()),
            active_streams: AtomicUsize::new(0),
            bytes_tx: Arc::new(AtomicU64::new(0)),
            bytes_rx: Arc::new(AtomicU64::new(0)),
        });
        self.incoming_connections.insert(id, Arc::clone(&entry));
        IncomingConnGuard {
            metrics: Arc::clone(self),
            entry,
        }
    }

    pub fn track_outgoing(
        self: &Arc<Self>,
        protocol: &'static str,
        client_addr: impl Into<Arc<str>>,
        target: impl Into<Cow<'static, str>>,
        initial_state: impl Into<Cow<'static, str>>,
        parent: Option<Arc<IncomingConnEntry>>,
    ) -> OutgoingConnGuard {
        let id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let incoming_id = parent.as_ref().map(|p| {
            p.active_streams.fetch_add(1, Ordering::Relaxed);
            p.id
        });
        let entry = Arc::new(OutgoingConnEntry {
            id,
            incoming_id,
            protocol,
            client_addr: client_addr.into(),
            started_at: Instant::now(),
            target: RwLock::new(target.into()),
            resolved_addr: RwLock::new(None),
            state: RwLock::new(initial_state.into()),
            failure_reason: RwLock::new(None),
            bytes_tx: Arc::new(AtomicU64::new(0)),
            bytes_rx: Arc::new(AtomicU64::new(0)),
        });
        self.outgoing_connections.insert(id, Arc::clone(&entry));
        OutgoingConnGuard {
            metrics: Arc::clone(self),
            entry,
            parent,
        }
    }

    pub(super) fn push_closed_connection(&self, record: ClosedConnectionSnapshot) {
        let mut closed = self.recent_closed.write();
        if closed.len() == RECENT_CLOSED_CAPACITY {
            closed.pop_back();
        }
        closed.push_front(record);
    }

    fn ensure_client_capacity(&self, ip: IpAddr) {
        if self.clients.len() < MAX_TRACKED_CLIENTS || self.clients.contains_key(&ip) {
            return;
        }
        // Amortized O(1) batch eviction: remove the oldest ~5% (at least 1) so sustained
        // unique-IP churn does not scan all 1,024 entries on every single insert.
        let evict_target = (MAX_TRACKED_CLIENTS / 20).max(1);
        let mut candidates: Vec<(u64, IpAddr)> = self
            .clients
            .iter()
            .map(|entry| {
                (
                    entry.value().last_seen_secs.load(Ordering::Relaxed),
                    *entry.key(),
                )
            })
            .collect();
        if candidates.len() > evict_target {
            candidates.select_nth_unstable_by_key(evict_target, |&(ts, _)| ts);
            candidates.truncate(evict_target);
        }
        for (_, evict_ip) in candidates {
            self.clients.remove(&evict_ip);
        }
    }

    pub(super) fn add_client_closed_bytes(
        &self,
        ip: IpAddr,
        protocol: &'static str,
        tx: u64,
        rx: u64,
    ) {
        let ip = ip.to_canonical();
        if let Some(entry) = self.clients.get(&ip) {
            entry.mark_protocol(protocol);
            entry.closed_bytes_tx.fetch_add(tx, Ordering::Relaxed);
            entry.closed_bytes_rx.fetch_add(rx, Ordering::Relaxed);
            return;
        }
        let now_secs = self.fast_unix_secs();
        self.ensure_client_capacity(ip);
        let entry = self
            .clients
            .entry(ip)
            .or_insert_with(|| ClientProfile::new(now_secs, protocol, "Closed".to_string()));
        entry.mark_protocol(protocol);
        entry.closed_bytes_tx.fetch_add(tx, Ordering::Relaxed);
        entry.closed_bytes_rx.fetch_add(rx, Ordering::Relaxed);
    }

    pub fn configure_security(&self, cfg: &crate::config::SecurityConfig) {
        let whitelist_ips: Vec<IpAddr> = cfg
            .whitelist()
            .iter()
            .filter_map(|raw| raw.parse::<IpAddr>().ok().map(|ip| ip.to_canonical()))
            .collect();
        let whitelist: std::collections::HashSet<IpAddr> = whitelist_ips.iter().copied().collect();
        {
            let mut policy = self.security_policy.write();
            policy.auto_ban_enabled = cfg.auto_ban_enabled();
            policy.max_failures = cfg.max_failures();
            policy.window_secs = cfg.window_secs();
            policy.ban_duration_secs = cfg.ban_duration_secs();
            policy.whitelist = whitelist;
        }
        // Immediately lift any active bans or failure history for newly whitelisted IPs.
        for ip in whitelist_ips {
            self.unban_ip(ip);
        }
    }

    pub fn register_certificate(
        &self,
        protocol: impl Into<String>,
        path: impl Into<String>,
        expires_at_secs: Option<u64>,
    ) {
        let protocol = protocol.into();
        let record = CertRecord {
            protocol: protocol.clone(),
            path: path.into(),
            expires_at_secs,
            last_reloaded_secs: unix_now_secs(),
        };
        self.certificates.write().insert(protocol, record);
    }

    #[inline]
    pub fn is_ip_banned(&self, ip: IpAddr) -> bool {
        if self.active_bans.load(Ordering::Acquire) == 0 {
            return false;
        }
        let ip = ip.to_canonical();
        let now = Instant::now();
        if let Some(entry) = self.banned_ips.get(&ip) {
            if entry.expires_at > now {
                return true;
            }
            drop(entry);
            // Atomic conditional removal prevents deleting a concurrently inserted fresh ban.
            if self
                .banned_ips
                .remove_if(&ip, |_, e| e.expires_at <= now)
                .is_some()
            {
                self.active_bans.fetch_sub(1, Ordering::AcqRel);
            }
        }
        false
    }

    #[inline]
    pub fn check_and_count_banned(&self, ip: IpAddr) -> bool {
        if self.is_ip_banned(ip) {
            self.banned_rejections.fetch_add(1, Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    pub fn ban_ip(&self, ip: IpAddr, duration_secs: u64, reason: impl Into<String>, auto: bool) {
        let ip = ip.to_canonical();
        let now = Instant::now();
        let now_secs = unix_now_secs();
        let duration_secs = duration_secs.max(1);
        let reason = truncate_detail(reason.into(), 140);
        let expires_at = now
            .checked_add(Duration::from_secs(duration_secs))
            .unwrap_or_else(|| now + Duration::from_secs(10 * 365 * 86_400));

        if self.banned_ips.len() >= MAX_TRACKED_CLIENTS && !self.banned_ips.contains_key(&ip) {
            self.banned_ips.retain(|_, entry| {
                if entry.expires_at > now {
                    true
                } else {
                    self.active_bans.fetch_sub(1, Ordering::AcqRel);
                    false
                }
            });
            if self.banned_ips.len() >= MAX_TRACKED_CLIENTS {
                let victim = if auto {
                    // For auto-bans, evict the soonest-expiring existing auto-ban so a full
                    // table never fails open against active attackers.
                    self.banned_ips
                        .iter()
                        .filter(|entry| entry.value().auto)
                        .min_by_key(|entry| entry.value().expires_at)
                        .map(|entry| *entry.key())
                } else {
                    self.banned_ips
                        .iter()
                        .min_by_key(|entry| entry.value().expires_at)
                        .map(|entry| *entry.key())
                };
                if let Some(soonest) = victim {
                    if self.banned_ips.remove(&soonest).is_some() {
                        self.active_bans.fetch_sub(1, Ordering::AcqRel);
                    }
                } else {
                    // Table is 100% full of manual bans; still clear failure_windows so the
                    // per-IP VecDeque cannot grow without bound.
                    self.failure_windows.remove(&ip);
                    return;
                }
            }
        }

        let new_entry = BanEntry {
            banned_at_secs: now_secs,
            expires_at,
            reason: reason.clone(),
            auto,
        };
        // Increment `active_bans` while holding the DashMap shard write lock BEFORE the entry
        // becomes visible so no concurrent `unban_ip`/expiry can `fetch_sub` before `fetch_add`.
        match self.banned_ips.entry(ip) {
            dashmap::mapref::entry::Entry::Occupied(mut slot) => {
                slot.insert(new_entry);
            }
            dashmap::mapref::entry::Entry::Vacant(slot) => {
                self.active_bans.fetch_add(1, Ordering::AcqRel);
                slot.insert(new_entry);
            }
        }
        self.failure_windows.remove(&ip);

        if !auto {
            // Ensure manually banned IPs (even if unseen) appear in the dashboard Clients tab.
            self.ensure_client_capacity(ip);
            let mut entry = self.clients.entry(ip).or_insert_with(|| {
                ClientProfile::new(now_secs, "Security", format!("IP Banned: {reason}"))
            });
            entry.last_seen_secs.fetch_max(now_secs, Ordering::Relaxed);
            entry.last_event = format!("IP Banned: {reason}");
        } else if let Some(mut entry) = self.clients.get_mut(&ip) {
            entry.last_seen_secs.fetch_max(now_secs, Ordering::Relaxed);
            entry.last_event = format!("IP Banned: {reason}");
        }

        let event = ClientEventSnapshot {
            id: self.next_event_id.fetch_add(1, Ordering::Relaxed),
            timestamp_secs: now_secs,
            uptime_secs: self.started_at.elapsed().as_secs(),
            protocol: "Security",
            event_type: ClientEventKind::IpBanned.as_str(),
            client_ip: ip.to_string(),
            client_addr: ip.to_string(),
            detail: format!("{reason} (for {duration_secs}s)"),
        };
        let mut events = self.recent_client_events.write();
        if events.len() == RECENT_CLIENT_EVENTS_CAPACITY {
            events.pop_back();
        }
        events.push_front(event);
    }

    pub fn unban_ip(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.failure_windows.remove(&ip);
        let removed = self.banned_ips.remove(&ip).is_some();
        if removed {
            self.active_bans.fetch_sub(1, Ordering::AcqRel);
            if let Some(mut entry) = self.clients.get_mut(&ip) {
                entry
                    .last_seen_secs
                    .fetch_max(unix_now_secs(), Ordering::Relaxed);
                entry.last_event = "Unbanned".to_string();
            }
        }
        removed
    }

    fn maybe_trigger_auto_ban(&self, ip: IpAddr, now: Instant, protocol: &'static str) {
        let ip = ip.to_canonical();
        if ip.is_loopback() {
            return;
        }
        let (enabled, max_failures, window_secs, ban_duration_secs, whitelisted) = {
            let policy = self.security_policy.read();
            (
                policy.auto_ban_enabled,
                policy.max_failures,
                policy.window_secs,
                policy.ban_duration_secs,
                policy.whitelist.contains(&ip),
            )
        };
        if !enabled || whitelisted || self.is_ip_banned(ip) {
            return;
        }

        let window_dur = Duration::from_secs(window_secs);
        // Prevent unbounded tracking table under DDoS from spoofed/random IPs without failing
        // open: prune expired windows first, then batch-evict the oldest ~5% lowest-count entries.
        if self.failure_windows.len() >= MAX_TRACKED_CLIENTS
            && !self.failure_windows.contains_key(&ip)
        {
            self.failure_windows.retain(|_, q| {
                q.back()
                    .is_some_and(|&ts| now.saturating_duration_since(ts) <= window_dur)
            });
            if self.failure_windows.len() >= MAX_TRACKED_CLIENTS {
                let evict_target = (MAX_TRACKED_CLIENTS / 20).max(1);
                let mut candidates: Vec<(usize, Option<Instant>, IpAddr)> = self
                    .failure_windows
                    .iter()
                    .map(|e| (e.value().len(), e.value().back().copied(), *e.key()))
                    .collect();
                if candidates.len() > evict_target {
                    candidates
                        .select_nth_unstable_by_key(evict_target, |(len, last, _)| (*len, *last));
                    candidates.truncate(evict_target);
                }
                for (_, _, victim) in candidates {
                    self.failure_windows.remove(&victim);
                }
            }
        }

        let cap = (max_failures as usize).max(1);
        let failure_count = {
            let mut window = self.failure_windows.entry(ip).or_default();
            while window
                .front()
                .is_some_and(|&ts| now.saturating_duration_since(ts) > window_dur)
            {
                window.pop_front();
            }
            if window.len() < cap {
                window.push_back(now);
            } else {
                window.pop_front();
                window.push_back(now);
            }
            window.len() as u64
        };

        if failure_count >= max_failures {
            self.ban_ip(
                ip,
                ban_duration_secs,
                format!(
                    "Auto-banned ({protocol}: {failure_count} auth failures in {window_secs}s)"
                ),
                true,
            );
        }
    }

    pub fn record_client_connection(&self, ip: IpAddr, protocol: &'static str) {
        let ip = ip.to_canonical();
        let now_secs = self.fast_unix_secs();
        // Fast path: single shared shard read-lock + atomic increments for repeat clients.
        if let Some(entry) = self.clients.get(&ip) {
            entry.touch_connection(now_secs, protocol);
            return;
        }
        self.ensure_client_capacity(ip);
        let entry = self
            .clients
            .entry(ip)
            .or_insert_with(|| ClientProfile::new(now_secs, protocol, "Connected".to_string()));
        entry.touch_connection(now_secs, protocol);
    }

    pub fn record_client_auth_success(&self, ip: IpAddr, protocol: &'static str) {
        let ip = ip.to_canonical();
        let now_secs = self.fast_unix_secs();
        // Valid authentication proves the client has legitimate credentials; clear any prior auth failure window.
        if !self.failure_windows.is_empty() {
            self.failure_windows.remove(&ip);
        }
        if let Some(mut entry) = self.clients.get_mut(&ip) {
            entry.mark_protocol(protocol);
            entry.last_seen_secs.fetch_max(now_secs, Ordering::Relaxed);
            entry.auth_successes.fetch_add(1, Ordering::Relaxed);
            if entry.last_event != "Authenticated" {
                entry.last_event = "Authenticated".to_string();
            }
            return;
        }
        self.ensure_client_capacity(ip);
        let mut entry = self
            .clients
            .entry(ip)
            .or_insert_with(|| ClientProfile::new(now_secs, protocol, "Authenticated".to_string()));
        entry.mark_protocol(protocol);
        entry.last_seen_secs.fetch_max(now_secs, Ordering::Relaxed);
        entry.auth_successes.fetch_add(1, Ordering::Relaxed);
        entry.last_event = "Authenticated".to_string();
    }

    pub fn record_acl_block(
        &self,
        protocol: &'static str,
        peer_addr: SocketAddr,
        detail: impl Into<String>,
    ) {
        self.acl_blocks.fetch_add(1, Ordering::Relaxed);
        self.record_client_event(protocol, ClientEventKind::AclBlocked, peer_addr, detail);
    }

    pub fn record_client_event(
        &self,
        protocol: &'static str,
        kind: ClientEventKind,
        peer_addr: SocketAddr,
        detail: impl Into<String>,
    ) {
        let now = Instant::now();
        let now_secs = unix_now_secs();
        let uptime_secs = now.saturating_duration_since(self.started_at).as_secs();
        let detail = truncate_detail(detail.into(), 140);
        let event_type = kind.as_str();
        let ip = peer_addr.ip().to_canonical();

        self.ensure_client_capacity(ip);
        {
            let mut entry = self
                .clients
                .entry(ip)
                .or_insert_with(|| ClientProfile::new(now_secs, protocol, event_type.to_string()));
            entry.mark_protocol(protocol);
            entry.last_seen_secs.fetch_max(now_secs, Ordering::Relaxed);
            match kind {
                ClientEventKind::HandshakeFailed => {
                    entry.handshake_failures = entry.handshake_failures.saturating_add(1);
                }
                ClientEventKind::AuthFailed | ClientEventKind::RequestTimeout => {
                    entry.auth_failures = entry.auth_failures.saturating_add(1);
                }
                ClientEventKind::PlaintextProbe | ClientEventKind::TlsFallback => {
                    entry.fallbacks = entry.fallbacks.saturating_add(1);
                }
                ClientEventKind::AclBlocked | ClientEventKind::IpBanned => {}
            }
            entry.last_event = if detail.is_empty() {
                event_type.to_string()
            } else {
                format!("{event_type}: {detail}")
            };
        }

        let event = ClientEventSnapshot {
            id: self.next_event_id.fetch_add(1, Ordering::Relaxed),
            timestamp_secs: now_secs,
            uptime_secs,
            protocol,
            event_type,
            client_ip: ip.to_string(),
            client_addr: peer_addr.to_string(),
            detail,
        };
        {
            let mut events = self.recent_client_events.write();
            if events.len() == RECENT_CLIENT_EVENTS_CAPACITY {
                events.pop_back();
            }
            events.push_front(event);
        }

        // Only repeated authentication failures (invalid password/token/UUID) trigger auto-ban;
        // transient network errors (handshake timeouts/resets, request timeouts) must never ban users.
        if kind == ClientEventKind::AuthFailed {
            self.maybe_trigger_auto_ban(ip, now, protocol);
        }
    }

    fn snapshot_security(
        &self,
        now: Instant,
        now_secs: u64,
    ) -> (SecuritySnapshot, Vec<BannedIpSnapshot>) {
        self.banned_ips.retain(|_, entry| {
            if entry.expires_at > now {
                true
            } else {
                self.active_bans.fetch_sub(1, Ordering::AcqRel);
                false
            }
        });
        let mut banned: Vec<BannedIpSnapshot> = self
            .banned_ips
            .iter()
            .filter(|entry| entry.expires_at > now)
            .map(|entry| {
                let remaining_secs = entry.expires_at.saturating_duration_since(now).as_secs();
                BannedIpSnapshot {
                    ip: entry.key().to_string(),
                    banned_at_secs: entry.banned_at_secs,
                    expires_at_secs: now_secs.saturating_add(remaining_secs),
                    remaining_secs,
                    reason: entry.reason.clone(),
                    auto: entry.auto,
                }
            })
            .collect();
        banned.sort_unstable_by_key(|b| std::cmp::Reverse(b.banned_at_secs));

        let policy = self.security_policy.read();
        let security = SecuritySnapshot {
            auto_ban_enabled: policy.auto_ban_enabled,
            max_failures: policy.max_failures,
            window_secs: policy.window_secs,
            ban_duration_secs: policy.ban_duration_secs,
            banned_rejections: self.banned_rejections.load(Ordering::Relaxed),
            acl_blocks: self.acl_blocks.load(Ordering::Relaxed),
            active_bans: banned.len(),
        };
        (security, banned)
    }

    fn snapshot_certificates(&self, now_secs: u64) -> Vec<CertInfoSnapshot> {
        self.certificates
            .read()
            .values()
            .map(|rec| {
                let days_remaining = rec.expires_at_secs.map(|exp| {
                    let diff = (exp as i128) - (now_secs as i128);
                    // Euclidean division maps `[0, 86399]` -> `0` (<1d left) and
                    // `[-86400, -1]` -> `-1` (expired), avoiding false "Expired" on the final day.
                    diff.div_euclid(86_400) as i64
                });
                CertInfoSnapshot {
                    protocol: rec.protocol.clone(),
                    path: rec.path.clone(),
                    expires_at_secs: rec.expires_at_secs,
                    days_remaining,
                    last_reloaded_secs: rec.last_reloaded_secs,
                }
            })
            .collect()
    }

    fn process_health_snapshot(&self, now: Instant) -> ProcessHealthSnapshot {
        const REFRESH_TTL: Duration = Duration::from_secs(10);
        if let Some(cached) = self.process_health.read().as_ref()
            && now.saturating_duration_since(cached.sampled_at) < REFRESH_TTL
        {
            return cached.snapshot.clone();
        }
        let snapshot = collect_process_health();
        *self.process_health.write() = Some(CachedProcessHealth {
            sampled_at: now,
            snapshot: snapshot.clone(),
        });
        snapshot
    }

    fn snapshot_clients(
        &self,
        now: Instant,
        now_secs: u64,
    ) -> (Vec<ClientProfileSnapshot>, Vec<ClientEventSnapshot>) {
        let mut active_bytes_by_ip: HashMap<IpAddr, (u64, u64)> = HashMap::new();
        for entry in self.incoming_connections.iter() {
            let e = entry.value();
            let tx = e.bytes_tx.load(Ordering::Relaxed);
            let rx = e.bytes_rx.load(Ordering::Relaxed);
            let totals = active_bytes_by_ip.entry(e.peer_ip).or_insert((0, 0));
            totals.0 = totals.0.saturating_add(tx);
            totals.1 = totals.1.saturating_add(rx);
        }

        let mut clients: Vec<_> = self
            .clients
            .iter()
            .map(|entry| {
                let ip = *entry.key();
                let (active_tx, active_rx) = active_bytes_by_ip.get(&ip).copied().unwrap_or((0, 0));
                let ban_expires_secs =
                    self.banned_ips
                        .get(&ip)
                        .filter(|b| b.expires_at > now)
                        .map(|b| {
                            now_secs.saturating_add(
                                b.expires_at.saturating_duration_since(now).as_secs(),
                            )
                        });
                entry
                    .value()
                    .snapshot(ip, active_tx, active_rx, ban_expires_secs)
            })
            .collect();
        clients.sort_unstable_by_key(|c| {
            (
                std::cmp::Reverse(c.is_banned),
                std::cmp::Reverse(c.last_seen_secs),
                std::cmp::Reverse(c.auth_failures + c.handshake_failures),
            )
        });
        clients.truncate(MAX_SNAPSHOT_CONNECTIONS);

        let recent_client_events = self.recent_client_events.read().iter().cloned().collect();
        (clients, recent_client_events)
    }

    fn snapshot_connections(
        &self,
        now: Instant,
    ) -> (
        Vec<IncomingConnectionSnapshot>,
        Vec<OutgoingConnectionSnapshot>,
        Vec<ClosedConnectionSnapshot>,
    ) {
        let mut incoming: Vec<_> = self
            .incoming_connections
            .iter()
            .map(|entry| entry.value().snapshot(now))
            .collect();
        incoming.sort_unstable_by_key(|a| std::cmp::Reverse(a.id));
        incoming.truncate(MAX_SNAPSHOT_CONNECTIONS);

        let mut outgoing: Vec<_> = self
            .outgoing_connections
            .iter()
            .map(|entry| entry.value().snapshot(now))
            .collect();
        outgoing.sort_unstable_by_key(|a| std::cmp::Reverse(a.id));
        outgoing.truncate(MAX_SNAPSHOT_CONNECTIONS);

        let recent_closed = self.recent_closed.read().iter().cloned().collect();
        (incoming, outgoing, recent_closed)
    }

    pub fn set_worker_threads(&self, threads: usize) {
        self.worker_threads.store(threads, Ordering::Relaxed);
    }

    pub fn register_server(&self, name: &str, listen_addr: &str, status: &str) {
        self.servers.write().insert(
            name.to_string(),
            ServerStateInfo {
                name: name.to_string(),
                status: status.to_string(),
                listen_addr: listen_addr.to_string(),
            },
        );
    }

    pub fn set_server_status(&self, name: &str, status: &str) {
        if let Some(entry) = self.servers.write().get_mut(name) {
            entry.status = status.to_string();
        }
    }

    /// Zero-allocation atomic-only history tick for idle background sampling when no
    /// monitor clients are subscribed to SSE broadcasts.
    pub fn record_history_sample(&self) -> (u64, u64) {
        let now = Instant::now();
        let total_tx = self
            .trojan
            .bytes_tx
            .load()
            .saturating_add(self.tuic.bytes_tx.load());
        let total_rx = self
            .trojan
            .bytes_rx
            .load()
            .saturating_add(self.tuic.bytes_rx.load());
        let total_active_connections = self.trojan.active_connections.load(Ordering::Relaxed)
            + self.tuic.active_connections.load(Ordering::Relaxed);
        let total_active_relays = self.trojan.active_tcp_relays.load(Ordering::Relaxed)
            + self.tuic.active_tcp_relays.load(Ordering::Relaxed);
        let total_active_udp_sessions = self.trojan.active_udp_sessions.load(Ordering::Relaxed)
            + self.tuic.active_udp_sessions.load(Ordering::Relaxed);
        let uptime_secs = now.saturating_duration_since(self.started_at).as_secs();

        let mut history = self.history.write();
        let elapsed = now
            .saturating_duration_since(history.last_sampled)
            .as_secs_f64();
        let (tx_bps, rx_bps) = if elapsed > 0.05 {
            let d_tx = total_tx.saturating_sub(history.last_tx);
            let d_rx = total_rx.saturating_sub(history.last_rx);
            let tx_rate = (d_tx as f64 / elapsed).round() as u64;
            let rx_rate = (d_rx as f64 / elapsed).round() as u64;
            history.last_tx = total_tx;
            history.last_rx = total_rx;
            history.last_sampled = now;
            history.last_tx_bps = tx_rate;
            history.last_rx_bps = rx_rate;
            (tx_rate, rx_rate)
        } else {
            (history.last_tx_bps, history.last_rx_bps)
        };

        history.record_point(HistoryPoint {
            timestamp_secs: unix_now_secs(),
            uptime_secs,
            active_connections: total_active_connections,
            active_relays: total_active_relays,
            active_udp_sessions: total_active_udp_sessions,
            tx_bps,
            rx_bps,
            samples: 1,
        });
        (tx_bps, rx_bps)
    }

    /// Samples current counters, updates rolling throughput (`tx_bps` / `rx_bps`),
    /// appends a point to the bounded history buffers, and returns the latest snapshot.
    pub fn sample(&self) -> MetricsSnapshot {
        self.record_history_sample();
        self.snapshot()
    }

    /// Fast scalar-only snapshot for Prometheus `/metrics` scrapes: avoids locking or
    /// cloning `incoming_connections`, `outgoing_connections`, `clients`, and event rings.
    pub fn prometheus_snapshot(&self) -> PrometheusSnapshot {
        let now = Instant::now();
        let now_secs = unix_now_secs();
        if self.active_bans.load(Ordering::Acquire) > 0 {
            self.banned_ips.retain(|_, entry| {
                if entry.expires_at > now {
                    true
                } else {
                    self.active_bans.fetch_sub(1, Ordering::AcqRel);
                    false
                }
            });
        }
        let (tx_bps, rx_bps) = {
            let history = self.history.read();
            (history.last_tx_bps, history.last_rx_bps)
        };
        let servers = self.servers.read().values().cloned().collect();
        PrometheusSnapshot {
            version: crate::VERSION,
            git_commit: crate::GIT_COMMIT,
            uptime_secs: now.saturating_duration_since(self.started_at).as_secs(),
            worker_threads: self.worker_threads.load(Ordering::Relaxed),
            servers,
            tx_bps,
            rx_bps,
            active_bans: self.active_bans.load(Ordering::Acquire),
            banned_rejections: self.banned_rejections.load(Ordering::Relaxed),
            acl_blocks: self.acl_blocks.load(Ordering::Relaxed),
            trojan: self.trojan.snapshot(),
            tuic: self.tuic.snapshot(),
            process: self.process_health_snapshot(now),
            certificates: self.snapshot_certificates(now_secs),
        }
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        let now = Instant::now();
        let now_secs = unix_now_secs();
        let trojan = self.trojan.snapshot();
        let tuic = self.tuic.snapshot();
        let (tx_bps, rx_bps) = {
            let history = self.history.read();
            (history.last_tx_bps, history.last_rx_bps)
        };
        let servers = self.servers.read().values().cloned().collect();
        let process = self.process_health_snapshot(now);
        let certificates = self.snapshot_certificates(now_secs);
        let (security, banned_ips) = self.snapshot_security(now, now_secs);
        let (incoming_connections, outgoing_connections, recent_closed) =
            self.snapshot_connections(now);
        let (clients, recent_client_events) = self.snapshot_clients(now, now_secs);
        MetricsSnapshot {
            version: crate::VERSION,
            git_commit: crate::GIT_COMMIT,
            git_commit_full: crate::GIT_COMMIT_FULL,
            uptime_secs: now.saturating_duration_since(self.started_at).as_secs(),
            worker_threads: self.worker_threads.load(Ordering::Relaxed),
            servers,
            process,
            dns: crate::net::dns::cache_stats(),
            certificates,
            security,
            banned_ips,
            total_active_connections: trojan.active_connections + tuic.active_connections,
            total_active_relays: trojan.active_tcp_relays + tuic.active_tcp_relays,
            total_active_udp_sessions: trojan.active_udp_sessions + tuic.active_udp_sessions,
            total_bytes_tx: trojan.bytes_tx.saturating_add(tuic.bytes_tx),
            total_bytes_rx: trojan.bytes_rx.saturating_add(tuic.bytes_rx),
            tx_bps,
            rx_bps,
            trojan,
            tuic,
            incoming_connections,
            outgoing_connections,
            recent_closed,
            clients,
            recent_client_events,
        }
    }

    pub fn status_payload(&self) -> StatusPayload {
        let snapshot = self.snapshot();
        let history = self.history.read().points.iter().copied().collect();
        StatusPayload { snapshot, history }
    }

    pub fn history_payload(&self, range: HistoryRange) -> HistoryPayload {
        self.history.read().select_range(range)
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    pub fn all_servers_running(&self) -> bool {
        let servers = self.servers.read();
        !servers.is_empty() && servers.values().all(|s| s.status == "Running")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn active_guard_tracks_lifecycle_accurately() {
        let metrics = ServerMetrics::new();
        assert_eq!(metrics.tuic.active_connections.load(Ordering::Relaxed), 0);
        {
            let _g1 = metrics.tuic.track_connection();
            let _g2 = metrics.tuic.track_connection();
            assert_eq!(metrics.tuic.active_connections.load(Ordering::Relaxed), 2);
            assert_eq!(metrics.tuic.total_connections.load(Ordering::Relaxed), 2);
        }
        assert_eq!(metrics.tuic.active_connections.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.tuic.total_connections.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn history_ring_buffer_caps_at_capacity() {
        let metrics = ServerMetrics::new();
        for _ in 0..(HISTORY_CAPACITY + 25) {
            metrics.sample();
        }
        let payload = metrics.status_payload();
        assert_eq!(payload.history.len(), HISTORY_CAPACITY);
    }

    #[test]
    fn tiered_history_aggregates_and_serves_long_ranges() {
        let metrics = ServerMetrics::new();
        {
            let mut h = metrics.history.write();
            // Simulate 8 hours (28_800s) sampled every 10 seconds (2,880 samples).
            let base_ts = 1_700_000_000u64;
            for i in 0..=2_880u64 {
                let uptime_secs = i * 10;
                h.record_point(HistoryPoint {
                    timestamp_secs: base_ts + uptime_secs,
                    uptime_secs,
                    active_connections: (i % 20) as usize,
                    active_relays: (i % 30) as usize,
                    active_udp_sessions: (i % 5) as usize,
                    tx_bps: 1_000 + (i % 500),
                    rx_bps: 2_000 + (i % 700),
                    samples: 1,
                });
            }
        }

        let r5m = metrics.history_payload(HistoryRange::FiveMin);
        assert_eq!(r5m.range, "5m");
        assert_eq!(r5m.bucket_secs, 1);
        assert_eq!(r5m.points.len(), 31); // 0..=300s at 10s step

        let r1h = metrics.history_payload(HistoryRange::OneHour);
        assert_eq!(r1h.range, "1h");
        assert_eq!(r1h.bucket_secs, 10);
        assert_eq!(r1h.points.len(), HISTORY_10S_CAPACITY);

        let r6h = metrics.history_payload(HistoryRange::SixHours);
        assert_eq!(r6h.range, "6h");
        assert_eq!(r6h.bucket_secs, 60);
        assert_eq!(r6h.points.len(), 361); // 360m inclusive window

        let r24h = metrics.history_payload(HistoryRange::TwentyFourHours);
        assert_eq!(r24h.range, "24h");
        assert_eq!(r24h.bucket_secs, 240);
        assert!(r24h.points.len() <= 360);
        assert!(r24h.points.len() >= 100);

        let r7d = metrics.history_payload(HistoryRange::SevenDays);
        assert_eq!(r7d.range, "7d");
        assert_eq!(r7d.bucket_secs, 900);
        assert_eq!(r7d.points.len(), 33); // 8h = 32 intervals + bucket 0
    }

    #[tokio::test]
    async fn counting_stream_tracks_read_and_write_bytes() {
        let (mut peer, local) = tokio::io::duplex(128);
        let read_bytes = Arc::new(AtomicU64::new(0));
        let write_bytes = Arc::new(AtomicU64::new(0));
        let mut counted =
            CountingStream::new(local, Arc::clone(&read_bytes), Arc::clone(&write_bytes));

        peer.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        counted.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");

        counted.write_all(b"world!").await.unwrap();
        let mut reply = [0u8; 6];
        peer.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"world!");

        assert_eq!(read_bytes.load(Ordering::Relaxed), 5);
        assert_eq!(write_bytes.load(Ordering::Relaxed), 6);
    }

    #[test]
    fn incoming_and_outgoing_guards_track_active_and_recent_closed() {
        let metrics = Arc::new(ServerMetrics::new());
        let peer: SocketAddr = "192.0.2.10:51234".parse().unwrap();
        let resolved: SocketAddr = "198.51.100.20:443".parse().unwrap();

        let incoming = metrics.track_incoming("TUIC v5", peer, "Active");
        {
            let outgoing = metrics.track_outgoing(
                "TUIC TCP",
                peer.to_string(),
                "example.com:443",
                "Connecting",
                Some(incoming.entry()),
            );
            outgoing.set_resolved_addr(resolved);
            outgoing.set_state("Relaying");
            outgoing.add_tx(1024);
            outgoing.add_rx(2048);

            let snap = metrics.snapshot();
            assert_eq!(snap.incoming_connections.len(), 1);
            assert_eq!(snap.incoming_connections[0].active_streams, 1);
            assert_eq!(snap.incoming_connections[0].bytes_tx, 1024);
            assert_eq!(snap.incoming_connections[0].bytes_rx, 2048);
            assert_eq!(snap.outgoing_connections.len(), 1);
            assert_eq!(
                snap.outgoing_connections[0].resolved_addr.as_deref(),
                Some("198.51.100.20:443")
            );
        }

        let snap = metrics.snapshot();
        assert_eq!(snap.incoming_connections[0].active_streams, 0);
        assert!(snap.outgoing_connections.is_empty());
        assert_eq!(snap.recent_closed.len(), 1);
        assert_eq!(snap.recent_closed[0].target, "example.com:443");
        assert_eq!(snap.recent_closed[0].outcome, "Closed");
        drop(incoming);
        assert!(metrics.snapshot().incoming_connections.is_empty());
    }

    #[test]
    fn records_client_profiles_and_security_events() {
        let metrics = ServerMetrics::new();
        let attacker: SocketAddr = "203.0.113.42:49152".parse().unwrap();
        let legit: SocketAddr = "198.51.100.7:55000".parse().unwrap();

        metrics.record_client_connection(attacker.ip(), "TUIC v5");
        metrics.record_client_event(
            "TUIC v5",
            ClientEventKind::HandshakeFailed,
            attacker,
            "QUIC handshake timed out",
        );
        metrics.record_client_event(
            "TUIC v5",
            ClientEventKind::AuthFailed,
            attacker,
            "Unknown UUID",
        );
        metrics.record_client_connection(legit.ip(), "Trojan");
        metrics.record_client_auth_success(legit.ip(), "Trojan");

        let snap = metrics.snapshot();
        assert_eq!(snap.clients.len(), 2);
        assert_eq!(snap.recent_client_events.len(), 2);
        assert_eq!(snap.recent_client_events[0].event_type, "Auth Failed");
        assert_eq!(snap.recent_client_events[1].event_type, "Handshake Failed");

        let attacker_profile = snap
            .clients
            .iter()
            .find(|c| c.ip == "203.0.113.42")
            .unwrap();
        assert_eq!(attacker_profile.handshake_failures, 1);
        assert_eq!(attacker_profile.auth_failures, 1);
        assert_eq!(attacker_profile.auth_successes, 0);
        assert_eq!(attacker_profile.protocols, vec!["TUIC v5"]);
    }

    #[test]
    fn auto_ban_triggers_and_manual_unban_clears() {
        let metrics = ServerMetrics::new();
        {
            let mut policy = metrics.security_policy.write();
            policy.auto_ban_enabled = true;
            policy.max_failures = 3;
            policy.window_secs = 60;
            policy.ban_duration_secs = 300;
        }
        let bad_peer: SocketAddr = "203.0.113.77:12345".parse().unwrap();
        for _ in 0..3 {
            metrics.record_client_event(
                "Trojan",
                ClientEventKind::AuthFailed,
                bad_peer,
                "Invalid Trojan password hash",
            );
        }

        assert!(metrics.is_ip_banned(bad_peer.ip()));
        assert!(metrics.check_and_count_banned(bad_peer.ip()));

        let snap = metrics.snapshot();
        assert_eq!(snap.security.active_bans, 1);
        assert_eq!(snap.security.banned_rejections, 1);
        assert_eq!(snap.banned_ips[0].ip, "203.0.113.77");
        assert!(
            snap.clients
                .iter()
                .find(|c| c.ip == "203.0.113.77")
                .unwrap()
                .is_banned
        );

        assert!(metrics.unban_ip(bad_peer.ip()));
        assert!(!metrics.is_ip_banned(bad_peer.ip()));
    }

    #[test]
    fn network_errors_never_trigger_auto_ban_and_auth_success_resets_window() {
        let metrics = ServerMetrics::new();
        {
            let mut policy = metrics.security_policy.write();
            policy.auto_ban_enabled = true;
            policy.max_failures = 3;
            policy.window_secs = 60;
            policy.ban_duration_secs = 300;
        }
        let user_peer: SocketAddr = "198.51.100.55:44000".parse().unwrap();
        for _ in 0..10 {
            metrics.record_client_event(
                "TUIC v5",
                ClientEventKind::HandshakeFailed,
                user_peer,
                "QUIC handshake timed out",
            );
            metrics.record_client_event(
                "Trojan",
                ClientEventKind::RequestTimeout,
                user_peer,
                "Request read timed out",
            );
        }
        assert!(!metrics.is_ip_banned(user_peer.ip()));

        // Two auth failures followed by a valid auth should clear the window.
        for _ in 0..2 {
            metrics.record_client_event(
                "TUIC v5",
                ClientEventKind::AuthFailed,
                user_peer,
                "Invalid authentication token",
            );
        }
        metrics.record_client_auth_success(user_peer.ip(), "TUIC v5");
        metrics.record_client_event(
            "TUIC v5",
            ClientEventKind::AuthFailed,
            user_peer,
            "Invalid authentication token",
        );
        assert!(!metrics.is_ip_banned(user_peer.ip()));
    }

    #[test]
    fn client_profile_tracks_live_and_closed_bandwidth() {
        let metrics = Arc::new(ServerMetrics::new());
        let peer: SocketAddr = "198.51.100.88:44444".parse().unwrap();
        metrics.record_client_connection(peer.ip(), "Trojan");
        {
            let guard = metrics.track_incoming("Trojan", peer, "Active");
            guard.entry().add_tx(1500);
            guard.entry().add_rx(3200);
            let live = metrics.snapshot();
            let cli = live
                .clients
                .iter()
                .find(|c| c.ip == "198.51.100.88")
                .unwrap();
            assert_eq!(cli.bytes_tx, 1500);
            assert_eq!(cli.bytes_rx, 3200);
        }
        let after = metrics.snapshot();
        let cli = after
            .clients
            .iter()
            .find(|c| c.ip == "198.51.100.88")
            .unwrap();
        assert_eq!(cli.bytes_tx, 1500);
        assert_eq!(cli.bytes_rx, 3200);
    }

    #[test]
    fn mark_failed_truncates_multibyte_utf8_safely() {
        let metrics = Arc::new(ServerMetrics::new());
        {
            let outgoing = metrics.track_outgoing(
                "Trojan TCP",
                "192.0.2.1:1234",
                "example.com:443",
                "Connecting",
                None,
            );
            // 100 multi-byte UTF-8 characters would panic with byte-based truncate(93).
            outgoing.mark_failed("连接超时🚀".repeat(25));
        }

        let snap = metrics.snapshot();
        assert_eq!(snap.recent_closed.len(), 1);
        assert!(snap.recent_closed[0].outcome.starts_with("Failed: "));
        assert!(snap.recent_closed[0].outcome.ends_with("..."));

        // Counterexample #7 regression: chars().count() <= max_len must hold even for max_len <= 3.
        for max_len in 0..=32 {
            for sample in [
                "",
                "a",
                "ab",
                "abc",
                "abcd",
                "🔥中文éテスト🚀",
                &"x中".repeat(20),
            ] {
                let out = truncate_detail(sample.to_string(), max_len);
                assert!(
                    out.chars().count() <= max_len,
                    "truncate_detail({sample:?}, {max_len}) -> {out:?} exceeded max_len"
                );
            }
        }
    }

    #[test]
    fn acl_blocks_are_metered_and_never_trigger_auto_ban() {
        let metrics = ServerMetrics::new();
        let cfg: crate::config::Config = toml::from_str(
            r#"
[security]
auto_ban_enabled = true
max_failures = 2
window_secs = 60
ban_duration_secs = 300
"#,
        )
        .unwrap();
        metrics.configure_security(cfg.security());

        let peer: SocketAddr = "198.51.100.77:54321".parse().unwrap();
        for _ in 0..5 {
            metrics.record_acl_block("TUIC v5", peer, "Blocked TCP target 169.254.169.254:80");
        }

        let snap = metrics.snapshot();
        assert_eq!(snap.security.acl_blocks, 5);
        assert!(
            !metrics.is_ip_banned(peer.ip()),
            "ACL blocks must be audit-only and never auto-ban legitimate clients"
        );
        assert_eq!(snap.recent_client_events[0].event_type, "ACL Blocked");
    }

    #[test]
    fn prometheus_snapshot_matches_full_snapshot_and_client_batch_eviction_bounds_size() {
        let metrics = Arc::new(ServerMetrics::new());
        let mut guards = Vec::new();
        for i in 0..32u16 {
            let peer: SocketAddr = format!("198.51.100.{}:{}", (i % 250) + 1, 10000 + i)
                .parse()
                .unwrap();
            metrics.record_client_connection(peer.ip(), "TUIC v5");
            guards.push(metrics.track_incoming("TUIC v5", peer, "Active"));
        }
        metrics.ban_ip("203.0.113.77".parse().unwrap(), 300, "test", false);
        metrics.record_acl_block(
            "Trojan",
            "198.51.100.1:1234".parse().unwrap(),
            "Blocked 10.0.0.1:80",
        );

        let prom = metrics.prometheus_snapshot();
        let full = metrics.snapshot();
        assert_eq!(prom.active_bans, full.banned_ips.len());
        assert_eq!(prom.banned_rejections, full.security.banned_rejections);
        assert_eq!(prom.acl_blocks, full.security.acl_blocks);
        assert_eq!(prom.tuic.active_connections, full.tuic.active_connections);
        assert_eq!(prom.trojan.bytes_tx, full.trojan.bytes_tx);

        // Exceed MAX_TRACKED_CLIENTS to exercise amortized batch eviction.
        for i in 0..(MAX_TRACKED_CLIENTS + 128) {
            let ip = IpAddr::V4(std::net::Ipv4Addr::from(0xC6_33_00_00u32 + i as u32));
            metrics.record_client_connection(ip, "Trojan");
        }
        assert!(
            metrics.clients.len() <= MAX_TRACKED_CLIENTS,
            "clients table must stay bounded at MAX_TRACKED_CLIENTS, got {}",
            metrics.clients.len()
        );
        drop(guards);
    }

    #[test]
    fn whitelist_reload_unbans_and_cert_days_remaining_distinguishes_final_day() {
        let metrics = ServerMetrics::new();
        let ip: IpAddr = "203.0.113.88".parse().unwrap();
        metrics.ban_ip(ip, 600, "manual-unseen", false);
        assert!(metrics.is_ip_banned(ip));
        // Unseen manually banned IP must still appear in dashboard `clients` snapshot.
        let snap = metrics.snapshot();
        assert!(
            snap.clients
                .iter()
                .any(|c| c.ip == "203.0.113.88" && c.is_banned),
            "manually banned unseen IP must be visible in snapshot.clients"
        );

        let cfg: crate::config::Config = toml::from_str(
            r#"
[security]
whitelist = ["203.0.113.88"]
"#,
        )
        .unwrap();
        metrics.configure_security(cfg.security());
        assert!(
            !metrics.is_ip_banned(ip),
            "newly whitelisted IP must be unbanned immediately on reload"
        );

        let now = unix_now_secs();
        metrics.register_certificate("TUIC v5", "/tmp/soon.pem", Some(now + 3_600));
        metrics.register_certificate("Trojan", "/tmp/expired.pem", Some(now - 3_600));
        let certs = metrics.snapshot_certificates(now);
        let soon = certs.iter().find(|c| c.protocol == "TUIC v5").unwrap();
        let expired = certs.iter().find(|c| c.protocol == "Trojan").unwrap();
        assert_eq!(soon.days_remaining, Some(0));
        assert_eq!(expired.days_remaining, Some(-1));
    }

    #[test]
    fn monotonic_ban_expiry_and_failure_window_slide_accurately() {
        let metrics = ServerMetrics::new();
        let ip: IpAddr = "203.0.113.99".parse().unwrap();
        {
            let mut policy = metrics.security_policy.write();
            policy.auto_ban_enabled = true;
            policy.max_failures = 3;
            policy.window_secs = 10;
            policy.ban_duration_secs = 60;
        }

        // Two failures at t0, then a third failure after the 10s monotonic window expires
        // must evict the stale failures and NOT trigger a ban.
        let t0 = Instant::now();
        metrics.maybe_trigger_auto_ban(ip, t0, "TUIC v5");
        metrics.maybe_trigger_auto_ban(ip, t0 + Duration::from_secs(1), "TUIC v5");
        metrics.maybe_trigger_auto_ban(ip, t0 + Duration::from_secs(15), "TUIC v5");
        assert!(!metrics.is_ip_banned(ip));

        // Two more failures within 10s of the third (3 total in window) must trigger the ban.
        metrics.maybe_trigger_auto_ban(ip, t0 + Duration::from_secs(16), "TUIC v5");
        metrics.maybe_trigger_auto_ban(ip, t0 + Duration::from_secs(17), "TUIC v5");
        assert!(metrics.is_ip_banned(ip));
        assert_eq!(metrics.active_bans.load(Ordering::Acquire), 1);

        // Simulate an expired monotonic deadline and verify `is_ip_banned` reaps it and decrements active_bans.
        if let Some(mut entry) = metrics.banned_ips.get_mut(&ip) {
            entry.expires_at = metrics.started_at;
        }
        assert!(!metrics.is_ip_banned(ip));
        assert_eq!(metrics.active_bans.load(Ordering::Acquire), 0);
    }

    #[test]
    fn rollup_grouping_aligns_buckets_and_weights_partial_buckets_by_samples() {
        let metrics = ServerMetrics::new();
        {
            let mut h = metrics.history.write();
            let base_ts = 1_700_000_000u64;
            // Populate 364 1-minute buckets (`bucket_id` 0..364) with 10 samples each at tx=100,
            // then add a single partial-minute bucket (`bucket_id` 364) with 1 sample at tx=1_100
            // and 1 sample in `bucket_id` 365 at tx=100. Wait: buckets 364..368 share aligned 4m
            // group `364 / 4 = 91`. Put 10 samples at tx=100 in bucket 364 and 1 sample at tx=1_200
            // in bucket 365 so exact sample-weighted average is (10*100 + 1*1200) / 11 = 200,
            // whereas naive unweighted average of buckets would be (100 + 1200) / 2 = 650.
            for minute in 0..364u64 {
                for s in 0..10u64 {
                    let uptime_secs = minute * 60 + s;
                    h.record_point(HistoryPoint {
                        timestamp_secs: base_ts + uptime_secs,
                        uptime_secs,
                        active_connections: 1,
                        active_relays: 1,
                        active_udp_sessions: 0,
                        tx_bps: 100,
                        rx_bps: 50,
                        samples: 1,
                    });
                }
            }
            for s in 0..10u64 {
                let uptime_secs = 364 * 60 + s;
                h.record_point(HistoryPoint {
                    timestamp_secs: base_ts + uptime_secs,
                    uptime_secs,
                    active_connections: 2,
                    active_relays: 2,
                    active_udp_sessions: 0,
                    tx_bps: 100,
                    rx_bps: 50,
                    samples: 1,
                });
            }
            let last_uptime = 365 * 60;
            h.record_point(HistoryPoint {
                timestamp_secs: base_ts + last_uptime,
                uptime_secs: last_uptime,
                active_connections: 3,
                active_relays: 4,
                active_udp_sessions: 1,
                tx_bps: 1_200,
                rx_bps: 50,
                samples: 1,
            });
        }

        let r24h = metrics.history_payload(HistoryRange::TwentyFourHours);
        assert_eq!(r24h.bucket_secs, 240);
        // Bucket 364 and 365 both belong to aligned group 91 (`364 / 4 == 365 / 4 == 91`),
        // so the last point combines 10 + 1 = 11 samples with exact weighted tx_bps = 200.
        let last = r24h.points.last().unwrap();
        assert_eq!(last.uptime_secs / r24h.bucket_secs, 91);
        assert_eq!(last.samples, 11);
        assert_eq!(last.tx_bps, 200);
        assert_eq!(last.active_connections, 3);
        assert_eq!(last.active_relays, 4);
        // Every grouped bucket must have strictly increasing aligned bucket indices.
        for pair in r24h.points.windows(2) {
            assert!(
                pair[0].uptime_secs / r24h.bucket_secs < pair[1].uptime_secs / r24h.bucket_secs
            );
        }
    }
}
