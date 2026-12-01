use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Instant;

use dashmap::DashMap;
use parking_lot::RwLock;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub const HISTORY_CAPACITY: usize = 300;
pub const RECENT_CLOSED_CAPACITY: usize = 100;
pub const MAX_SNAPSHOT_CONNECTIONS: usize = 200;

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
    pub bytes_tx: Arc<AtomicU64>,
    pub bytes_rx: Arc<AtomicU64>,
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
            bytes_tx: Arc::new(AtomicU64::new(0)),
            bytes_rx: Arc::new(AtomicU64::new(0)),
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
            bytes_tx: self.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.bytes_rx.load(Ordering::Relaxed),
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
    pub udp_packets_tx: AtomicU64,
    pub udp_packets_rx: AtomicU64,
    pub bytes_tx: Arc<AtomicU64>,
    pub bytes_rx: Arc<AtomicU64>,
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
            udp_packets_tx: AtomicU64::new(0),
            udp_packets_rx: AtomicU64::new(0),
            bytes_tx: Arc::new(AtomicU64::new(0)),
            bytes_rx: Arc::new(AtomicU64::new(0)),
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
            udp_packets_tx: self.udp_packets_tx.load(Ordering::Relaxed),
            udp_packets_rx: self.udp_packets_rx.load(Ordering::Relaxed),
            bytes_tx: self.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.bytes_rx.load(Ordering::Relaxed),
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

#[derive(Debug, Clone, Copy, Serialize)]
pub struct HistoryPoint {
    pub uptime_secs: u64,
    pub active_connections: usize,
    pub active_relays: usize,
    pub active_udp_sessions: usize,
    pub tx_bps: u64,
    pub rx_bps: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct IncomingConnectionSnapshot {
    pub id: u64,
    pub protocol: &'static str,
    pub peer_addr: String,
    pub state: String,
    pub active_streams: usize,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub duration_secs: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct OutgoingConnectionSnapshot {
    pub id: u64,
    pub incoming_id: Option<u64>,
    pub protocol: &'static str,
    pub client_addr: String,
    pub target: String,
    pub resolved_addr: Option<String>,
    pub state: String,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub duration_secs: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClosedConnectionSnapshot {
    pub id: u64,
    pub incoming_id: Option<u64>,
    pub protocol: &'static str,
    pub client_addr: String,
    pub target: String,
    pub resolved_addr: Option<String>,
    pub outcome: String,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub duration_ms: u64,
    pub closed_uptime_secs: u64,
}

pub struct IncomingConnEntry {
    pub id: u64,
    pub protocol: &'static str,
    pub peer_addr: String,
    pub started_at: Instant,
    state: RwLock<String>,
    pub active_streams: AtomicUsize,
    pub bytes_tx: Arc<AtomicU64>,
    pub bytes_rx: Arc<AtomicU64>,
}

impl IncomingConnEntry {
    pub fn set_state(&self, state: impl Into<String>) {
        *self.state.write() = state.into();
    }

    pub fn add_tx(&self, bytes: u64) {
        if bytes > 0 {
            self.bytes_tx.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    pub fn add_rx(&self, bytes: u64) {
        if bytes > 0 {
            self.bytes_rx.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    fn snapshot(&self, now: Instant) -> IncomingConnectionSnapshot {
        IncomingConnectionSnapshot {
            id: self.id,
            protocol: self.protocol,
            peer_addr: self.peer_addr.clone(),
            state: self.state.read().clone(),
            active_streams: self.active_streams.load(Ordering::Relaxed),
            bytes_tx: self.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.bytes_rx.load(Ordering::Relaxed),
            duration_secs: now.saturating_duration_since(self.started_at).as_secs(),
        }
    }
}

pub struct IncomingConnGuard {
    metrics: Arc<ServerMetrics>,
    entry: Arc<IncomingConnEntry>,
}

impl IncomingConnGuard {
    pub fn id(&self) -> u64 {
        self.entry.id
    }

    pub fn entry(&self) -> Arc<IncomingConnEntry> {
        Arc::clone(&self.entry)
    }

    pub fn set_state(&self, state: impl Into<String>) {
        self.entry.set_state(state);
    }
}

impl Drop for IncomingConnGuard {
    fn drop(&mut self) {
        self.metrics.incoming_connections.remove(&self.entry.id);
    }
}

pub struct OutgoingConnEntry {
    pub id: u64,
    pub incoming_id: Option<u64>,
    pub protocol: &'static str,
    pub client_addr: String,
    pub started_at: Instant,
    target: RwLock<String>,
    resolved_addr: RwLock<Option<String>>,
    state: RwLock<String>,
    failure_reason: RwLock<Option<String>>,
    pub bytes_tx: Arc<AtomicU64>,
    pub bytes_rx: Arc<AtomicU64>,
}

impl OutgoingConnEntry {
    fn snapshot(&self, now: Instant) -> OutgoingConnectionSnapshot {
        OutgoingConnectionSnapshot {
            id: self.id,
            incoming_id: self.incoming_id,
            protocol: self.protocol,
            client_addr: self.client_addr.clone(),
            target: self.target.read().clone(),
            resolved_addr: self.resolved_addr.read().clone(),
            state: self.state.read().clone(),
            bytes_tx: self.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.bytes_rx.load(Ordering::Relaxed),
            duration_secs: now.saturating_duration_since(self.started_at).as_secs(),
        }
    }
}

pub struct OutgoingConnGuard {
    metrics: Arc<ServerMetrics>,
    entry: Arc<OutgoingConnEntry>,
    parent: Option<Arc<IncomingConnEntry>>,
}

impl OutgoingConnGuard {
    pub fn id(&self) -> u64 {
        self.entry.id
    }

    pub fn set_state(&self, state: impl Into<String>) {
        *self.entry.state.write() = state.into();
    }

    pub fn set_target(&self, target: impl Into<String>) {
        *self.entry.target.write() = target.into();
    }

    pub fn set_resolved_addr(&self, addr: SocketAddr) {
        *self.entry.resolved_addr.write() = Some(addr.to_string());
    }

    pub fn mark_failed(&self, reason: impl Into<String>) {
        let mut msg = reason.into();
        if msg.len() > 96 {
            msg.truncate(93);
            msg.push_str("...");
        }
        *self.entry.state.write() = "Failed".to_string();
        *self.entry.failure_reason.write() = Some(msg);
    }

    pub fn add_tx(&self, bytes: u64) {
        if bytes > 0 {
            self.entry.bytes_tx.fetch_add(bytes, Ordering::Relaxed);
            if let Some(parent) = &self.parent {
                parent.add_tx(bytes);
            }
        }
    }

    pub fn add_rx(&self, bytes: u64) {
        if bytes > 0 {
            self.entry.bytes_rx.fetch_add(bytes, Ordering::Relaxed);
            if let Some(parent) = &self.parent {
                parent.add_rx(bytes);
            }
        }
    }

    pub fn tx_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.entry.bytes_tx)
    }

    pub fn rx_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.entry.bytes_rx)
    }

    pub fn parent_tx_counter(&self) -> Option<Arc<AtomicU64>> {
        self.parent.as_ref().map(|p| Arc::clone(&p.bytes_tx))
    }

    pub fn parent_rx_counter(&self) -> Option<Arc<AtomicU64>> {
        self.parent.as_ref().map(|p| Arc::clone(&p.bytes_rx))
    }
}

impl Drop for OutgoingConnGuard {
    fn drop(&mut self) {
        self.metrics.outgoing_connections.remove(&self.entry.id);
        if let Some(parent) = &self.parent {
            parent.active_streams.fetch_sub(1, Ordering::Relaxed);
        }

        let now = Instant::now();
        let outcome = match self.entry.failure_reason.read().as_ref() {
            Some(reason) => format!("Failed: {reason}"),
            None => "Closed".to_string(),
        };
        let record = ClosedConnectionSnapshot {
            id: self.entry.id,
            incoming_id: self.entry.incoming_id,
            protocol: self.entry.protocol,
            client_addr: self.entry.client_addr.clone(),
            target: self.entry.target.read().clone(),
            resolved_addr: self.entry.resolved_addr.read().clone(),
            outcome,
            bytes_tx: self.entry.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.entry.bytes_rx.load(Ordering::Relaxed),
            duration_ms: now
                .saturating_duration_since(self.entry.started_at)
                .as_millis()
                .min(u64::MAX as u128) as u64,
            closed_uptime_secs: now
                .saturating_duration_since(self.metrics.started_at)
                .as_secs(),
        };
        self.metrics.push_closed_connection(record);
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct MetricsSnapshot {
    pub version: &'static str,
    pub git_commit: &'static str,
    pub git_commit_full: &'static str,
    pub uptime_secs: u64,
    pub worker_threads: usize,
    pub servers: Vec<ServerStateInfo>,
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
}

#[derive(Debug, Clone, Serialize)]
pub struct StatusPayload {
    pub snapshot: MetricsSnapshot,
    pub history: Vec<HistoryPoint>,
}

struct HistoryState {
    points: VecDeque<HistoryPoint>,
    last_tx: u64,
    last_rx: u64,
    last_sampled: Instant,
    last_tx_bps: u64,
    last_rx_bps: u64,
}

pub struct ServerMetrics {
    started_at: Instant,
    worker_threads: AtomicUsize,
    next_conn_id: AtomicU64,
    servers: RwLock<BTreeMap<String, ServerStateInfo>>,
    incoming_connections: DashMap<u64, Arc<IncomingConnEntry>>,
    outgoing_connections: DashMap<u64, Arc<OutgoingConnEntry>>,
    recent_closed: RwLock<VecDeque<ClosedConnectionSnapshot>>,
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
            worker_threads: AtomicUsize::new(default_workers),
            next_conn_id: AtomicU64::new(1),
            servers: RwLock::new(BTreeMap::new()),
            incoming_connections: DashMap::new(),
            outgoing_connections: DashMap::new(),
            recent_closed: RwLock::new(VecDeque::with_capacity(RECENT_CLOSED_CAPACITY)),
            trojan: TrojanMetrics::default(),
            tuic: TuicMetrics::default(),
            history: RwLock::new(HistoryState {
                points: VecDeque::with_capacity(HISTORY_CAPACITY),
                last_tx: 0,
                last_rx: 0,
                last_sampled: now,
                last_tx_bps: 0,
                last_rx_bps: 0,
            }),
        }
    }

    pub fn track_incoming(
        self: &Arc<Self>,
        protocol: &'static str,
        peer_addr: SocketAddr,
        initial_state: impl Into<String>,
    ) -> IncomingConnGuard {
        let id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let entry = Arc::new(IncomingConnEntry {
            id,
            protocol,
            peer_addr: peer_addr.to_string(),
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
        client_addr: impl Into<String>,
        target: impl Into<String>,
        initial_state: impl Into<String>,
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

    fn push_closed_connection(&self, record: ClosedConnectionSnapshot) {
        let mut closed = self.recent_closed.write();
        if closed.len() == RECENT_CLOSED_CAPACITY {
            closed.pop_back();
        }
        closed.push_front(record);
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

    /// Samples current counters, updates rolling throughput (`tx_bps` / `rx_bps`),
    /// appends a point to the bounded history buffer, and returns the latest snapshot.
    pub fn sample(&self) -> MetricsSnapshot {
        let now = Instant::now();
        let trojan = self.trojan.snapshot();
        let tuic = self.tuic.snapshot();
        let total_tx = trojan.bytes_tx.saturating_add(tuic.bytes_tx);
        let total_rx = trojan.bytes_rx.saturating_add(tuic.bytes_rx);
        let total_active_connections = trojan.active_connections + tuic.active_connections;
        let total_active_relays = trojan.active_tcp_relays + tuic.active_tcp_relays;
        let total_active_udp_sessions = trojan.active_udp_sessions + tuic.active_udp_sessions;
        let uptime_secs = now.saturating_duration_since(self.started_at).as_secs();

        let (tx_bps, rx_bps) = {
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

            if history.points.len() == HISTORY_CAPACITY {
                history.points.pop_front();
            }
            history.points.push_back(HistoryPoint {
                uptime_secs,
                active_connections: total_active_connections,
                active_relays: total_active_relays,
                active_udp_sessions: total_active_udp_sessions,
                tx_bps,
                rx_bps,
            });
            (tx_bps, rx_bps)
        };

        let servers = self.servers.read().values().cloned().collect();
        let (incoming_connections, outgoing_connections, recent_closed) =
            self.snapshot_connections(now);
        MetricsSnapshot {
            version: crate::VERSION,
            git_commit: crate::GIT_COMMIT,
            git_commit_full: crate::GIT_COMMIT_FULL,
            uptime_secs,
            worker_threads: self.worker_threads.load(Ordering::Relaxed),
            servers,
            total_active_connections,
            total_active_relays,
            total_active_udp_sessions,
            total_bytes_tx: total_tx,
            total_bytes_rx: total_rx,
            tx_bps,
            rx_bps,
            trojan,
            tuic,
            incoming_connections,
            outgoing_connections,
            recent_closed,
        }
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        let now = Instant::now();
        let trojan = self.trojan.snapshot();
        let tuic = self.tuic.snapshot();
        let (tx_bps, rx_bps) = {
            let history = self.history.read();
            (history.last_tx_bps, history.last_rx_bps)
        };
        let servers = self.servers.read().values().cloned().collect();
        let (incoming_connections, outgoing_connections, recent_closed) =
            self.snapshot_connections(now);
        MetricsSnapshot {
            version: crate::VERSION,
            git_commit: crate::GIT_COMMIT,
            git_commit_full: crate::GIT_COMMIT_FULL,
            uptime_secs: now.saturating_duration_since(self.started_at).as_secs(),
            worker_threads: self.worker_threads.load(Ordering::Relaxed),
            servers,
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
        }
    }

    pub fn status_payload(&self) -> StatusPayload {
        let snapshot = self.snapshot();
        let history = self.history.read().points.iter().copied().collect();
        StatusPayload { snapshot, history }
    }

    pub fn all_servers_running(&self) -> bool {
        let servers = self.servers.read();
        !servers.is_empty() && servers.values().all(|s| s.status == "Running")
    }
}

/// Zero-allocation `AsyncRead`/`AsyncWrite` wrapper that updates atomic byte counters on each I/O.
/// `read_bytes` counts bytes read from the inner stream; `write_bytes` counts bytes written to it.
pub struct CountingStream<S> {
    inner: S,
    read_bytes: Arc<AtomicU64>,
    write_bytes: Arc<AtomicU64>,
    extra_read: Option<Arc<AtomicU64>>,
    extra_write: Option<Arc<AtomicU64>>,
    parent_read: Option<Arc<AtomicU64>>,
    parent_write: Option<Arc<AtomicU64>>,
}

impl<S> CountingStream<S> {
    pub fn new(inner: S, read_bytes: Arc<AtomicU64>, write_bytes: Arc<AtomicU64>) -> Self {
        Self {
            inner,
            read_bytes,
            write_bytes,
            extra_read: None,
            extra_write: None,
            parent_read: None,
            parent_write: None,
        }
    }

    pub fn with_connection_counters(
        mut self,
        read_bytes: Arc<AtomicU64>,
        write_bytes: Arc<AtomicU64>,
        parent_read: Option<Arc<AtomicU64>>,
        parent_write: Option<Arc<AtomicU64>>,
    ) -> Self {
        self.extra_read = Some(read_bytes);
        self.extra_write = Some(write_bytes);
        self.parent_read = parent_read;
        self.parent_write = parent_write;
        self
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for CountingStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let delta = buf.filled().len().saturating_sub(before) as u64;
            if delta > 0 {
                self.read_bytes.fetch_add(delta, Ordering::Relaxed);
                if let Some(c) = &self.extra_read {
                    c.fetch_add(delta, Ordering::Relaxed);
                }
                if let Some(c) = &self.parent_read {
                    c.fetch_add(delta, Ordering::Relaxed);
                }
            }
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountingStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res
            && *n > 0
        {
            let delta = *n as u64;
            self.write_bytes.fetch_add(delta, Ordering::Relaxed);
            if let Some(c) = &self.extra_write {
                c.fetch_add(delta, Ordering::Relaxed);
            }
            if let Some(c) = &self.parent_write {
                c.fetch_add(delta, Ordering::Relaxed);
            }
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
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
}
