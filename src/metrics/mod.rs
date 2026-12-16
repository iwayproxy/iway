mod clients;
mod connections;
mod history;
mod process;
mod protocol;
mod security;
mod stream;

use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use dashmap::DashMap;
use parking_lot::RwLock;
use serde::Serialize;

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
pub use security::{BannedIpSnapshot, SecuritySnapshot};
pub(crate) use stream::BatchedByteCounter;
pub use stream::CountingStream;

use crate::net::util::FxBuildHasher;
use clients::ClientProfile;
use history::HistoryState;
use process::ProcessHealthCache;
use security::{BanEntry, SecurityPolicy};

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

pub(super) fn push_bounded_front<T>(ring: &mut VecDeque<T>, capacity: usize, item: T) {
    if ring.len() == capacity {
        ring.pop_back();
    }
    ring.push_front(item);
}

pub(super) fn truncate_detail(mut msg: String, max_len: usize) -> String {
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
    started_at: Instant,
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
    process_health: ProcessHealthCache,
    incoming_connections: DashMap<u64, Arc<IncomingConnEntry>, FxBuildHasher>,
    outgoing_connections: DashMap<u64, Arc<OutgoingConnEntry>, FxBuildHasher>,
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
            process_health: ProcessHealthCache::new(),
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
    pub(super) fn fast_unix_secs(&self) -> u64 {
        self.started_unix_secs
            .saturating_add(self.started_at.elapsed().as_secs())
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

    pub fn register_certificate(
        &self,
        protocol: impl Into<String>,
        path: impl Into<String>,
        expires_at_secs: Option<u64>,
    ) {
        self.certificates.write().insert(
            protocol.into(),
            CertRecord {
                path: path.into(),
                expires_at_secs,
                last_reloaded_secs: unix_now_secs(),
            },
        );
    }

    pub(super) fn snapshot_certificates(&self, now_secs: u64) -> Vec<CertInfoSnapshot> {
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

        self.history.write().record_sample(
            now,
            unix_now_secs(),
            uptime_secs,
            total_tx,
            total_rx,
            total_active_connections,
            total_active_relays,
            total_active_udp_sessions,
        )
    }

    /// Samples current counters, updates rolling throughput (`tx_bps` / `rx_bps`),
    /// appends a point to the bounded history buffers, and returns the latest snapshot.
    pub fn sample(&self) -> MetricsSnapshot {
        self.record_history_sample();
        self.snapshot()
    }

    fn snapshot_servers(&self) -> Vec<ServerStateInfo> {
        self.servers.read().values().cloned().collect()
    }

    /// Fast scalar-only snapshot for Prometheus `/metrics` scrapes: avoids locking or
    /// cloning `incoming_connections`, `outgoing_connections`, `clients`, and event rings.
    pub fn prometheus_snapshot(&self) -> PrometheusSnapshot {
        let now = Instant::now();
        let now_secs = unix_now_secs();
        if self.active_bans.load(Ordering::Acquire) > 0 {
            self.prune_expired_bans(now);
        }
        let (tx_bps, rx_bps) = self.history.read().last_bps();
        PrometheusSnapshot {
            version: crate::VERSION,
            git_commit: crate::GIT_COMMIT,
            uptime_secs: now.saturating_duration_since(self.started_at).as_secs(),
            worker_threads: self.worker_threads.load(Ordering::Relaxed),
            servers: self.snapshot_servers(),
            tx_bps,
            rx_bps,
            active_bans: self.active_bans.load(Ordering::Acquire),
            banned_rejections: self.banned_rejections.load(Ordering::Relaxed),
            acl_blocks: self.acl_blocks.load(Ordering::Relaxed),
            trojan: self.trojan.snapshot(),
            tuic: self.tuic.snapshot(),
            process: self.process_health.snapshot(now),
            certificates: self.snapshot_certificates(now_secs),
        }
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        let now = Instant::now();
        let now_secs = unix_now_secs();
        let trojan = self.trojan.snapshot();
        let tuic = self.tuic.snapshot();
        let (tx_bps, rx_bps) = self.history.read().last_bps();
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
            servers: self.snapshot_servers(),
            process: self.process_health.snapshot(now),
            dns: crate::net::dns::cache_stats(),
            certificates: self.snapshot_certificates(now_secs),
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
        let history = self.history.read().points_vec();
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
    use std::net::SocketAddr;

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
}
