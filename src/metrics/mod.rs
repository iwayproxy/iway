mod clients;
mod connections;
mod history;
mod process;
mod protocol;
mod stream;
mod users;

use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

use dashmap::DashMap;
use parking_lot::{Mutex, RwLock};
use serde::Serialize;

pub use crate::security::{BannedIpSnapshot, SecuritySnapshot};
pub use clients::{ClientEventKind, ClientEventSnapshot, ClientProfileSnapshot};
pub use connections::{
    ClosedConnectionSnapshot, IncomingConnEntry, IncomingConnGuard, IncomingConnectionSnapshot,
    OutgoingConnEntry, OutgoingConnGuard, OutgoingConnectionSnapshot,
};
pub use history::{
    HISTORY_1M_CAPACITY, HISTORY_10S_CAPACITY, HISTORY_15M_CAPACITY, HISTORY_CAPACITY,
    HistoryPayload, HistoryPoint, HistoryRange,
};
pub use process::ProcessHealthSnapshot;
pub use protocol::{
    ActiveGuard, ProtocolMetrics, ProtocolSnapshot, TrojanMetrics, TrojanSnapshot, TuicMetrics,
    TuicSnapshot,
};
pub(crate) use stream::BatchedByteCounter;
pub use stream::CountingStream;
pub use users::{UserConnGuard, UserLimits, UserRegistry, UserSnapshot, UserStats};

use crate::common::{
    FxBuildHasher, coarse_elapsed_secs, coarse_now_ns, truncate_detail, unix_now_secs,
};
use crate::net::dns::DnsCacheStats;
use crate::security::SecurityManager;
use clients::ClientProfile;
use connections::ClosedConnectionRecord;
use history::HistoryState;
use process::ProcessHealthCache;

pub const RECENT_CLOSED_CAPACITY: usize = 100;
pub const RECENT_CLIENT_EVENTS_CAPACITY: usize = 200;
pub const MAX_TRACKED_CLIENTS: usize = 1024;
pub const MAX_SNAPSHOT_CONNECTIONS: usize = 200;

pub(super) fn serialize_arc_str<S: serde::Serializer>(
    val: &Arc<str>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(val)
}

pub(super) fn push_bounded_front<T>(ring: &mut VecDeque<T>, capacity: usize, item: T) -> Option<T> {
    let evicted = if ring.len() == capacity {
        ring.pop_back()
    } else {
        None
    };
    ring.push_front(item);
    evicted
}

#[derive(Debug, Clone, Serialize)]
pub struct ServerStateInfo {
    pub name: String,
    pub status: String,
    pub listen_addr: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CertInfoSnapshot {
    pub protocol: String,
    pub path: String,
    pub expires_at_secs: Option<u64>,
    pub days_remaining: Option<i64>,
    pub last_reloaded_secs: u64,
}

struct CertRecord {
    path: String,
    expires_at_secs: Option<u64>,
    last_reloaded_secs: u64,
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
    pub users: Vec<UserSnapshot>,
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
    pub users: Vec<UserSnapshot>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatusPayload {
    pub snapshot: MetricsSnapshot,
    pub history: Vec<HistoryPoint>,
}

pub struct ServerMetrics {
    pub(super) instance_id: u64,
    detailed_tracking: AtomicBool,
    started_at: Instant,
    pub(super) started_coarse_ns: u64,
    wall_clock_anchor_unix_secs: AtomicU64,
    wall_clock_anchor_coarse_ns: AtomicU64,
    worker_threads: AtomicUsize,
    next_conn_id: crate::common::CachePadded<AtomicU64>,
    next_event_id: AtomicU64,
    servers: RwLock<BTreeMap<String, ServerStateInfo>>,
    servers_count: AtomicUsize,
    certificates: RwLock<BTreeMap<String, CertRecord>>,
    certs_count: AtomicUsize,
    last_tx_bps: AtomicU64,
    last_rx_bps: AtomicU64,
    process_health: Arc<ProcessHealthCache>,
    incoming_connections: DashMap<u64, Arc<IncomingConnEntry>, FxBuildHasher>,
    outgoing_connections: DashMap<u64, Arc<OutgoingConnEntry>, FxBuildHasher>,
    recent_closed: Mutex<VecDeque<ClosedConnectionRecord>>,
    recent_closed_count: AtomicUsize,
    clients: DashMap<IpAddr, Arc<ClientProfile>, FxBuildHasher>,
    clients_gen: AtomicU64,
    pub(super) clients_evicting: AtomicBool,
    recent_client_events: Mutex<VecDeque<ClientEventSnapshot>>,
    recent_events_count: AtomicUsize,
    pub trojan: TrojanMetrics,
    pub tuic: TuicMetrics,
    users: UserRegistry,
    history: RwLock<HistoryState>,
}

static NEXT_METRICS_INSTANCE_ID: AtomicU64 = AtomicU64::new(1);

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
        let started_coarse_ns = coarse_now_ns();
        let started_unix_secs = unix_now_secs();
        Self {
            instance_id: NEXT_METRICS_INSTANCE_ID.fetch_add(1, Ordering::Relaxed),
            detailed_tracking: AtomicBool::new(true),
            started_at: now,
            started_coarse_ns,
            wall_clock_anchor_unix_secs: AtomicU64::new(started_unix_secs),
            wall_clock_anchor_coarse_ns: AtomicU64::new(started_coarse_ns),
            worker_threads: AtomicUsize::new(default_workers),
            next_conn_id: crate::common::CachePadded::new(AtomicU64::new(1)),
            next_event_id: AtomicU64::new(1),
            servers: RwLock::new(BTreeMap::new()),
            servers_count: AtomicUsize::new(0),
            certificates: RwLock::new(BTreeMap::new()),
            certs_count: AtomicUsize::new(0),
            last_tx_bps: AtomicU64::new(0),
            last_rx_bps: AtomicU64::new(0),
            process_health: Arc::new(ProcessHealthCache::new()),
            incoming_connections: DashMap::with_hasher(FxBuildHasher),
            outgoing_connections: DashMap::with_hasher(FxBuildHasher),
            recent_closed: Mutex::new(VecDeque::with_capacity(RECENT_CLOSED_CAPACITY)),
            recent_closed_count: AtomicUsize::new(0),
            clients: DashMap::with_hasher(FxBuildHasher),
            clients_gen: AtomicU64::new(1),
            clients_evicting: AtomicBool::new(false),
            recent_client_events: Mutex::new(VecDeque::with_capacity(
                RECENT_CLIENT_EVENTS_CAPACITY,
            )),
            recent_events_count: AtomicUsize::new(0),
            trojan: TrojanMetrics::default(),
            tuic: TuicMetrics::default(),
            users: UserRegistry::new(),
            history: RwLock::new(HistoryState::new(now)),
        }
    }

    #[inline]
    pub fn users(&self) -> &UserRegistry {
        &self.users
    }

    pub fn try_acquire_user_connection(&self, uuid: &str, protocol: &str) -> Option<UserConnGuard> {
        self.users
            .try_acquire_connection(uuid, protocol, self.fast_unix_secs())
    }

    /// Controls whether per-connection and per-client detail tables are populated.
    /// Disabled automatically when compiled without `monitor` or when `[monitor].enabled = false`
    /// so headless deployments skip hot-path `DashMap` updates, string formatting, and locks.
    pub fn set_detailed_tracking(&self, enabled: bool) {
        self.detailed_tracking.store(enabled, Ordering::Release);
    }

    #[inline(always)]
    pub fn detailed_tracking_enabled(&self) -> bool {
        self.detailed_tracking.load(Ordering::Relaxed)
    }

    #[inline(always)]
    pub(super) fn fast_unix_secs(&self) -> u64 {
        let anchor_ns = self.wall_clock_anchor_coarse_ns.load(Ordering::Acquire);
        let anchor_unix = self.wall_clock_anchor_unix_secs.load(Ordering::Relaxed);
        anchor_unix.saturating_add(coarse_elapsed_secs(anchor_ns, coarse_now_ns()))
    }

    #[inline]
    fn recalibrate_wall_clock(&self, now_ns: u64) -> u64 {
        let now_secs = unix_now_secs();
        self.wall_clock_anchor_unix_secs
            .store(now_secs, Ordering::Relaxed);
        self.wall_clock_anchor_coarse_ns
            .store(now_ns, Ordering::Release);
        now_secs
    }

    pub fn set_worker_threads(&self, threads: usize) {
        self.worker_threads.store(threads, Ordering::Relaxed);
    }

    pub fn register_server(&self, name: &str, listen_addr: &str, status: &str) {
        let mut servers = self.servers.write();
        servers.insert(
            name.to_string(),
            ServerStateInfo {
                name: name.to_string(),
                status: status.to_string(),
                listen_addr: listen_addr.to_string(),
            },
        );
        self.servers_count.store(servers.len(), Ordering::Release);
    }

    pub fn set_server_status(&self, name: &str, status: &str) {
        if let Some(entry) = self.servers.write().get_mut(name) {
            entry.status = status.to_string();
        }
    }

    pub fn register_certificate(
        &self,
        protocol: impl Into<String>,
        path: impl Into<String>,
        expires_at_secs: Option<u64>,
    ) {
        let mut certs = self.certificates.write();
        certs.insert(
            protocol.into(),
            CertRecord {
                path: path.into(),
                expires_at_secs,
                last_reloaded_secs: unix_now_secs(),
            },
        );
        self.certs_count.store(certs.len(), Ordering::Release);
    }

    #[inline]
    pub(super) fn snapshot_certificates(&self, now_secs: u64) -> Vec<CertInfoSnapshot> {
        if self.certs_count.load(Ordering::Acquire) == 0 {
            return Vec::new();
        }
        self.certificates
            .read()
            .iter()
            .map(|(protocol, rec)| {
                let days_remaining = rec.expires_at_secs.map(|exp| {
                    // Euclidean division maps `[0, 86399]` -> `0` (<1d left) and
                    // `[-86400, -1]` -> `-1` (expired), avoiding false "Expired" on the final day.
                    ((exp as i128) - (now_secs as i128)).div_euclid(86_400) as i64
                });
                CertInfoSnapshot {
                    protocol: protocol.clone(),
                    path: rec.path.clone(),
                    expires_at_secs: rec.expires_at_secs,
                    days_remaining,
                    last_reloaded_secs: rec.last_reloaded_secs,
                }
            })
            .collect()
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

        let (tx_bps, rx_bps) = self.history.write().record_sample(
            now,
            unix_now_secs(),
            uptime_secs,
            total_tx,
            total_rx,
            total_active_connections,
            total_active_relays,
            total_active_udp_sessions,
        );
        self.last_tx_bps.store(tx_bps, Ordering::Relaxed);
        self.last_rx_bps.store(rx_bps, Ordering::Relaxed);
        (tx_bps, rx_bps)
    }

    /// Samples current counters, updates rolling throughput (`tx_bps` / `rx_bps`),
    /// appends a point to the bounded history buffers, and returns the latest snapshot.
    pub fn sample(&self) -> MetricsSnapshot {
        self.record_history_sample();
        self.snapshot()
    }

    #[inline]
    fn snapshot_servers(&self) -> Vec<ServerStateInfo> {
        if self.servers_count.load(Ordering::Acquire) == 0 {
            return Vec::new();
        }
        self.servers.read().values().cloned().collect()
    }

    /// Fast scalar-only snapshot for Prometheus `/metrics` scrapes: avoids locking or
    /// cloning `incoming_connections`, `outgoing_connections`, `clients`, and event rings.
    #[inline]
    pub fn prometheus_snapshot_with(
        &self,
        security: Option<&SecurityManager>,
    ) -> PrometheusSnapshot {
        let now_ns = coarse_now_ns();
        let uptime_secs = coarse_elapsed_secs(self.started_coarse_ns, now_ns);
        let now_secs = self.recalibrate_wall_clock(now_ns);
        let (active_bans, banned_rejections, acl_blocks) = match security {
            Some(sec) => {
                if sec.has_active_bans() {
                    sec.prune_expired_bans(Instant::now());
                }
                (
                    sec.active_bans_count(),
                    sec.banned_rejections(),
                    sec.acl_blocks(),
                )
            }
            None => (0, 0, 0),
        };
        PrometheusSnapshot {
            version: crate::VERSION,
            git_commit: crate::GIT_COMMIT,
            uptime_secs,
            worker_threads: self.worker_threads.load(Ordering::Relaxed),
            servers: self.snapshot_servers(),
            tx_bps: self.last_tx_bps.load(Ordering::Relaxed),
            rx_bps: self.last_rx_bps.load(Ordering::Relaxed),
            active_bans,
            banned_rejections,
            acl_blocks,
            trojan: self.trojan.snapshot(),
            tuic: self.tuic.snapshot(),
            process: self.process_health.snapshot_coarse(now_ns),
            certificates: self.snapshot_certificates(now_secs),
            users: self.users.snapshots(),
        }
    }

    #[inline]
    pub fn prometheus_snapshot(&self) -> PrometheusSnapshot {
        self.prometheus_snapshot_with(None)
    }

    pub fn snapshot_with(
        &self,
        security: Option<&SecurityManager>,
        dns: DnsCacheStats,
    ) -> MetricsSnapshot {
        let now = Instant::now();
        let now_ns = coarse_now_ns();
        let uptime_secs = coarse_elapsed_secs(self.started_coarse_ns, now_ns);
        let now_secs = self.recalibrate_wall_clock(now_ns);
        let trojan = self.trojan.snapshot();
        let tuic = self.tuic.snapshot();
        let tx_bps = self.last_tx_bps.load(Ordering::Relaxed);
        let rx_bps = self.last_rx_bps.load(Ordering::Relaxed);
        let (security_snap, banned_ips) = match security {
            Some(sec) => sec.snapshot(now, now_secs),
            None => (SecuritySnapshot::default(), Vec::new()),
        };
        let connections::ConnectionsSnapshot {
            incoming: incoming_connections,
            outgoing: outgoing_connections,
            recent_closed,
            active_bytes_by_ip,
        } = self.snapshot_connections(now_ns);
        let (clients, recent_client_events) =
            self.snapshot_clients(now, now_secs, &active_bytes_by_ip, security);
        MetricsSnapshot {
            version: crate::VERSION,
            git_commit: crate::GIT_COMMIT,
            git_commit_full: crate::GIT_COMMIT_FULL,
            uptime_secs,
            worker_threads: self.worker_threads.load(Ordering::Relaxed),
            servers: self.snapshot_servers(),
            process: self.process_health.snapshot_coarse(now_ns),
            dns,
            certificates: self.snapshot_certificates(now_secs),
            security: security_snap,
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
            users: self.users.snapshots(),
            recent_client_events,
        }
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        self.snapshot_with(None, DnsCacheStats::default())
    }

    pub fn status_payload_with(
        &self,
        security: Option<&SecurityManager>,
        dns: DnsCacheStats,
    ) -> StatusPayload {
        let snapshot = self.snapshot_with(security, dns);
        let history = self.history.read().points_vec();
        StatusPayload { snapshot, history }
    }

    pub fn status_payload(&self) -> StatusPayload {
        self.status_payload_with(None, DnsCacheStats::default())
    }

    pub fn history_payload(&self, range: HistoryRange) -> HistoryPayload {
        self.history.read().select_range(range)
    }

    pub fn uptime_secs(&self) -> u64 {
        coarse_elapsed_secs(self.started_coarse_ns, coarse_now_ns())
    }

    pub fn all_servers_running(&self) -> bool {
        let servers = self.servers.read();
        !servers.is_empty() && servers.values().all(|s| s.status == "Running")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    #[test]
    fn prometheus_snapshot_matches_full_snapshot_and_client_batch_eviction_bounds_size() {
        let app = crate::runtime::AppContext::new();
        let metrics = app.metrics();
        let mut guards = Vec::new();
        for i in 0..32u16 {
            let peer: SocketAddr = format!("198.51.100.{}:{}", (i % 250) + 1, 10000 + i)
                .parse()
                .unwrap();
            metrics.record_client_connection(peer.ip(), "TUIC v5");
            guards.push(metrics.track_incoming("TUIC v5", peer, "Active"));
        }
        app.ban_ip("203.0.113.77".parse().unwrap(), 300, "test", false);
        app.record_acl_block(
            "Trojan",
            "198.51.100.1:1234".parse().unwrap(),
            "Blocked 10.0.0.1:80",
        );

        let prom = app.prometheus_snapshot();
        let full = app.snapshot();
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
}
