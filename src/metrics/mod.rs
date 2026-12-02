use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dashmap::DashMap;
use parking_lot::RwLock;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub const HISTORY_CAPACITY: usize = 900;
pub const HISTORY_10S_CAPACITY: usize = 360;
pub const HISTORY_1M_CAPACITY: usize = 1_440;
pub const HISTORY_15M_CAPACITY: usize = 672;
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

fn truncate_detail(mut msg: String, max_len: usize) -> String {
    if msg.chars().count() > max_len {
        let mut truncated: String = msg.chars().take(max_len.saturating_sub(3)).collect();
        truncated.push_str("...");
        msg = truncated;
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
    pub timestamp_secs: u64,
    pub uptime_secs: u64,
    pub active_connections: usize,
    pub active_relays: usize,
    pub active_udp_sessions: usize,
    pub tx_bps: u64,
    pub rx_bps: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryRange {
    FiveMin,
    FifteenMin,
    OneHour,
    SixHours,
    TwentyFourHours,
    SevenDays,
}

impl HistoryRange {
    pub fn parse(raw: Option<&str>) -> Self {
        match raw.map(str::trim) {
            Some("5m") => Self::FiveMin,
            Some("15m") => Self::FifteenMin,
            Some("1h") => Self::OneHour,
            Some("6h") => Self::SixHours,
            Some("24h") => Self::TwentyFourHours,
            Some("7d") => Self::SevenDays,
            _ => Self::OneHour,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::FiveMin => "5m",
            Self::FifteenMin => "15m",
            Self::OneHour => "1h",
            Self::SixHours => "6h",
            Self::TwentyFourHours => "24h",
            Self::SevenDays => "7d",
        }
    }

    pub fn window_secs(self) -> u64 {
        match self {
            Self::FiveMin => 300,
            Self::FifteenMin => 900,
            Self::OneHour => 3_600,
            Self::SixHours => 21_600,
            Self::TwentyFourHours => 86_400,
            Self::SevenDays => 604_800,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct HistoryPayload {
    pub range: &'static str,
    pub window_secs: u64,
    pub bucket_secs: u64,
    pub points: Vec<HistoryPoint>,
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
    pub peer_ip: IpAddr,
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
        let tx = self.entry.bytes_tx.load(Ordering::Relaxed);
        let rx = self.entry.bytes_rx.load(Ordering::Relaxed);
        if tx > 0 || rx > 0 {
            self.metrics
                .add_client_closed_bytes(self.entry.peer_ip, self.entry.protocol, tx, rx);
        }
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientEventKind {
    HandshakeFailed,
    AuthFailed,
    PlaintextProbe,
    TlsFallback,
    RequestTimeout,
    IpBanned,
}

impl ClientEventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ClientEventKind::HandshakeFailed => "Handshake Failed",
            ClientEventKind::AuthFailed => "Auth Failed",
            ClientEventKind::PlaintextProbe => "Plaintext Probe",
            ClientEventKind::TlsFallback => "TLS Fallback",
            ClientEventKind::RequestTimeout => "Request Timeout",
            ClientEventKind::IpBanned => "IP Banned",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ClientEventSnapshot {
    pub id: u64,
    pub timestamp_secs: u64,
    pub uptime_secs: u64,
    pub protocol: &'static str,
    pub event_type: &'static str,
    pub client_ip: String,
    pub client_addr: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClientProfileSnapshot {
    pub ip: String,
    pub protocols: Vec<&'static str>,
    pub first_seen_secs: u64,
    pub last_seen_secs: u64,
    pub total_connections: u64,
    pub auth_successes: u64,
    pub auth_failures: u64,
    pub handshake_failures: u64,
    pub fallbacks: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub is_banned: bool,
    pub ban_expires_secs: Option<u64>,
    pub last_event: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProcessHealthSnapshot {
    pub rss_bytes: Option<u64>,
    pub open_fds: Option<usize>,
    pub fd_limit: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CertInfoSnapshot {
    pub protocol: String,
    pub path: String,
    pub expires_at_secs: Option<u64>,
    pub days_remaining: Option<i64>,
    pub last_reloaded_secs: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BannedIpSnapshot {
    pub ip: String,
    pub banned_at_secs: u64,
    pub expires_at_secs: u64,
    pub remaining_secs: u64,
    pub reason: String,
    pub auto: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SecuritySnapshot {
    pub auto_ban_enabled: bool,
    pub max_failures: u64,
    pub window_secs: u64,
    pub ban_duration_secs: u64,
    pub banned_rejections: u64,
    pub active_bans: usize,
}

struct CertRecord {
    protocol: String,
    path: String,
    expires_at_secs: Option<u64>,
    last_reloaded_secs: u64,
}

struct BanEntry {
    banned_at_secs: u64,
    expires_at_secs: u64,
    reason: String,
    auto: bool,
}

struct SecurityPolicy {
    auto_ban_enabled: bool,
    max_failures: u64,
    window_secs: u64,
    ban_duration_secs: u64,
    whitelist: HashSet<IpAddr>,
}

impl Default for SecurityPolicy {
    fn default() -> Self {
        Self {
            auto_ban_enabled: true,
            max_failures: crate::config::DEFAULT_SECURITY_MAX_FAILURES,
            window_secs: crate::config::DEFAULT_SECURITY_WINDOW_SECS,
            ban_duration_secs: crate::config::DEFAULT_SECURITY_BAN_DURATION_SECS,
            whitelist: HashSet::new(),
        }
    }
}

struct CachedProcessHealth {
    sampled_at: Instant,
    snapshot: ProcessHealthSnapshot,
}

struct ClientProfile {
    seen_tuic: bool,
    seen_trojan: bool,
    first_seen_secs: u64,
    last_seen_secs: u64,
    total_connections: u64,
    auth_successes: u64,
    auth_failures: u64,
    handshake_failures: u64,
    fallbacks: u64,
    closed_bytes_tx: u64,
    closed_bytes_rx: u64,
    last_event: String,
}

impl ClientProfile {
    fn new(now_secs: u64, protocol: &'static str, last_event: String) -> Self {
        Self {
            seen_tuic: protocol == "TUIC v5",
            seen_trojan: protocol == "Trojan",
            first_seen_secs: now_secs,
            last_seen_secs: now_secs,
            total_connections: 0,
            auth_successes: 0,
            auth_failures: 0,
            handshake_failures: 0,
            fallbacks: 0,
            closed_bytes_tx: 0,
            closed_bytes_rx: 0,
            last_event,
        }
    }

    fn mark_protocol(&mut self, protocol: &'static str) {
        if protocol == "TUIC v5" {
            self.seen_tuic = true;
        } else if protocol == "Trojan" {
            self.seen_trojan = true;
        }
    }

    fn snapshot(
        &self,
        ip: IpAddr,
        active_tx: u64,
        active_rx: u64,
        ban_expires_secs: Option<u64>,
    ) -> ClientProfileSnapshot {
        let mut protocols = Vec::with_capacity(2);
        if self.seen_tuic {
            protocols.push("TUIC v5");
        }
        if self.seen_trojan {
            protocols.push("Trojan");
        }
        ClientProfileSnapshot {
            ip: ip.to_string(),
            protocols,
            first_seen_secs: self.first_seen_secs,
            last_seen_secs: self.last_seen_secs,
            total_connections: self.total_connections,
            auth_successes: self.auth_successes,
            auth_failures: self.auth_failures,
            handshake_failures: self.handshake_failures,
            fallbacks: self.fallbacks,
            bytes_tx: self.closed_bytes_tx.saturating_add(active_tx),
            bytes_rx: self.closed_bytes_rx.saturating_add(active_rx),
            is_banned: ban_expires_secs.is_some(),
            ban_expires_secs,
            last_event: self.last_event.clone(),
        }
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
    pub process: ProcessHealthSnapshot,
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

#[derive(Debug, Clone, Serialize)]
pub struct StatusPayload {
    pub snapshot: MetricsSnapshot,
    pub history: Vec<HistoryPoint>,
}

struct RollupBucket {
    bucket_id: u64,
    timestamp_secs: u64,
    uptime_secs: u64,
    samples: u64,
    tx_bps_sum: u128,
    rx_bps_sum: u128,
    max_connections: usize,
    max_relays: usize,
    max_udp_sessions: usize,
}

impl RollupBucket {
    fn new(bucket_id: u64, pt: HistoryPoint) -> Self {
        Self {
            bucket_id,
            timestamp_secs: pt.timestamp_secs,
            uptime_secs: pt.uptime_secs,
            samples: 1,
            tx_bps_sum: u128::from(pt.tx_bps),
            rx_bps_sum: u128::from(pt.rx_bps),
            max_connections: pt.active_connections,
            max_relays: pt.active_relays,
            max_udp_sessions: pt.active_udp_sessions,
        }
    }

    fn merge(&mut self, pt: HistoryPoint) {
        self.timestamp_secs = pt.timestamp_secs;
        self.uptime_secs = pt.uptime_secs;
        self.samples = self.samples.saturating_add(1);
        self.tx_bps_sum = self.tx_bps_sum.saturating_add(u128::from(pt.tx_bps));
        self.rx_bps_sum = self.rx_bps_sum.saturating_add(u128::from(pt.rx_bps));
        self.max_connections = self.max_connections.max(pt.active_connections);
        self.max_relays = self.max_relays.max(pt.active_relays);
        self.max_udp_sessions = self.max_udp_sessions.max(pt.active_udp_sessions);
    }

    fn to_point(&self) -> HistoryPoint {
        let count = u128::from(self.samples.max(1));
        HistoryPoint {
            timestamp_secs: self.timestamp_secs,
            uptime_secs: self.uptime_secs,
            active_connections: self.max_connections,
            active_relays: self.max_relays,
            active_udp_sessions: self.max_udp_sessions,
            tx_bps: (self.tx_bps_sum / count) as u64,
            rx_bps: (self.rx_bps_sum / count) as u64,
        }
    }
}

struct RollupRing {
    bucket_secs: u64,
    capacity: usize,
    buckets: VecDeque<RollupBucket>,
}

impl RollupRing {
    fn new(bucket_secs: u64, capacity: usize) -> Self {
        Self {
            bucket_secs: bucket_secs.max(1),
            capacity: capacity.max(1),
            buckets: VecDeque::with_capacity(capacity.min(256)),
        }
    }

    fn push(&mut self, pt: HistoryPoint) {
        let bucket_id = pt.uptime_secs / self.bucket_secs;
        if let Some(last) = self.buckets.back_mut()
            && last.bucket_id == bucket_id
        {
            last.merge(pt);
            return;
        }
        if self.buckets.len() == self.capacity {
            self.buckets.pop_front();
        }
        self.buckets.push_back(RollupBucket::new(bucket_id, pt));
    }

    fn len(&self) -> usize {
        self.buckets.len()
    }

    fn collect_window(&self, window_secs: u64, group_size: usize) -> Vec<HistoryPoint> {
        let Some(latest) = self.buckets.back() else {
            return Vec::new();
        };
        let cutoff = latest.uptime_secs.saturating_sub(window_secs);
        let raw: Vec<HistoryPoint> = self
            .buckets
            .iter()
            .filter(|b| b.uptime_secs >= cutoff)
            .map(RollupBucket::to_point)
            .collect();
        if group_size <= 1 || raw.len() <= 360 {
            return raw;
        }

        let mut out = Vec::with_capacity(raw.len().div_ceil(group_size));
        for chunk in raw.chunks(group_size) {
            let last = chunk[chunk.len() - 1];
            let count = chunk.len() as u128;
            let tx_sum: u128 = chunk.iter().map(|p| u128::from(p.tx_bps)).sum();
            let rx_sum: u128 = chunk.iter().map(|p| u128::from(p.rx_bps)).sum();
            out.push(HistoryPoint {
                timestamp_secs: last.timestamp_secs,
                uptime_secs: last.uptime_secs,
                active_connections: chunk
                    .iter()
                    .map(|p| p.active_connections)
                    .max()
                    .unwrap_or(0),
                active_relays: chunk.iter().map(|p| p.active_relays).max().unwrap_or(0),
                active_udp_sessions: chunk
                    .iter()
                    .map(|p| p.active_udp_sessions)
                    .max()
                    .unwrap_or(0),
                tx_bps: (tx_sum / count) as u64,
                rx_bps: (rx_sum / count) as u64,
            });
        }
        out
    }
}

struct HistoryState {
    points: VecDeque<HistoryPoint>,
    rollup_10s: RollupRing,
    rollup_1m: RollupRing,
    rollup_15m: RollupRing,
    last_tx: u64,
    last_rx: u64,
    last_sampled: Instant,
    last_tx_bps: u64,
    last_rx_bps: u64,
}

impl HistoryState {
    fn record_point(&mut self, pt: HistoryPoint) {
        if self.points.len() == HISTORY_CAPACITY {
            self.points.pop_front();
        }
        self.points.push_back(pt);
        self.rollup_10s.push(pt);
        self.rollup_1m.push(pt);
        self.rollup_15m.push(pt);
    }

    fn collect_raw_window(&self, window_secs: u64) -> Vec<HistoryPoint> {
        let Some(latest) = self.points.back() else {
            return Vec::new();
        };
        let cutoff = latest.uptime_secs.saturating_sub(window_secs);
        self.points
            .iter()
            .copied()
            .filter(|p| p.uptime_secs >= cutoff)
            .collect()
    }

    fn select_range(&self, range: HistoryRange) -> HistoryPayload {
        let window_secs = range.window_secs();
        let (bucket_secs, points) = match range {
            HistoryRange::FiveMin => (1, self.collect_raw_window(window_secs)),
            HistoryRange::FifteenMin => (1, self.collect_raw_window(window_secs)),
            HistoryRange::OneHour => {
                if self.rollup_10s.len() < 12 && self.points.len() > self.rollup_10s.len() {
                    (1, self.collect_raw_window(window_secs))
                } else {
                    (10, self.rollup_10s.collect_window(window_secs, 1))
                }
            }
            HistoryRange::SixHours => {
                if self.rollup_1m.len() < 12 {
                    if self.rollup_10s.len() < 12 && self.points.len() > self.rollup_10s.len() {
                        (1, self.collect_raw_window(window_secs))
                    } else {
                        (10, self.rollup_10s.collect_window(window_secs, 1))
                    }
                } else {
                    (60, self.rollup_1m.collect_window(window_secs, 1))
                }
            }
            HistoryRange::TwentyFourHours => {
                if self.rollup_1m.len() < 12 {
                    if self.rollup_10s.len() < 12 && self.points.len() > self.rollup_10s.len() {
                        (1, self.collect_raw_window(window_secs))
                    } else {
                        (10, self.rollup_10s.collect_window(window_secs, 1))
                    }
                } else {
                    let group = if self.rollup_1m.len() > 360 { 4 } else { 1 };
                    (
                        60 * group as u64,
                        self.rollup_1m.collect_window(window_secs, group),
                    )
                }
            }
            HistoryRange::SevenDays => {
                if self.rollup_15m.len() < 12 {
                    if self.rollup_1m.len() >= 12 {
                        let group = if self.rollup_1m.len() > 360 { 4 } else { 1 };
                        (
                            60 * group as u64,
                            self.rollup_1m.collect_window(window_secs, group),
                        )
                    } else if self.rollup_10s.len() < 12
                        && self.points.len() > self.rollup_10s.len()
                    {
                        (1, self.collect_raw_window(window_secs))
                    } else {
                        (10, self.rollup_10s.collect_window(window_secs, 1))
                    }
                } else {
                    let group = if self.rollup_15m.len() > 360 { 2 } else { 1 };
                    (
                        900 * group as u64,
                        self.rollup_15m.collect_window(window_secs, group),
                    )
                }
            }
        };

        HistoryPayload {
            range: range.as_str(),
            window_secs,
            bucket_secs,
            points,
        }
    }
}

pub struct ServerMetrics {
    started_at: Instant,
    worker_threads: AtomicUsize,
    next_conn_id: AtomicU64,
    next_event_id: AtomicU64,
    servers: RwLock<BTreeMap<String, ServerStateInfo>>,
    certificates: RwLock<BTreeMap<String, CertRecord>>,
    security_policy: RwLock<SecurityPolicy>,
    failure_windows: DashMap<IpAddr, VecDeque<u64>>,
    banned_ips: DashMap<IpAddr, BanEntry>,
    banned_rejections: AtomicU64,
    process_health: RwLock<Option<CachedProcessHealth>>,
    incoming_connections: DashMap<u64, Arc<IncomingConnEntry>>,
    outgoing_connections: DashMap<u64, Arc<OutgoingConnEntry>>,
    recent_closed: RwLock<VecDeque<ClosedConnectionSnapshot>>,
    clients: DashMap<IpAddr, ClientProfile>,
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
            worker_threads: AtomicUsize::new(default_workers),
            next_conn_id: AtomicU64::new(1),
            next_event_id: AtomicU64::new(1),
            servers: RwLock::new(BTreeMap::new()),
            certificates: RwLock::new(BTreeMap::new()),
            security_policy: RwLock::new(SecurityPolicy::default()),
            failure_windows: DashMap::new(),
            banned_ips: DashMap::new(),
            banned_rejections: AtomicU64::new(0),
            process_health: RwLock::new(None),
            incoming_connections: DashMap::new(),
            outgoing_connections: DashMap::new(),
            recent_closed: RwLock::new(VecDeque::with_capacity(RECENT_CLOSED_CAPACITY)),
            clients: DashMap::new(),
            recent_client_events: RwLock::new(VecDeque::with_capacity(
                RECENT_CLIENT_EVENTS_CAPACITY,
            )),
            trojan: TrojanMetrics::default(),
            tuic: TuicMetrics::default(),
            history: RwLock::new(HistoryState {
                points: VecDeque::with_capacity(HISTORY_CAPACITY),
                rollup_10s: RollupRing::new(10, HISTORY_10S_CAPACITY),
                rollup_1m: RollupRing::new(60, HISTORY_1M_CAPACITY),
                rollup_15m: RollupRing::new(900, HISTORY_15M_CAPACITY),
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
            peer_ip: peer_addr.ip().to_canonical(),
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

    fn ensure_client_capacity(&self, ip: IpAddr) {
        if self.clients.len() < MAX_TRACKED_CLIENTS || self.clients.contains_key(&ip) {
            return;
        }
        let oldest = self
            .clients
            .iter()
            .min_by_key(|entry| entry.value().last_seen_secs)
            .map(|entry| *entry.key());
        if let Some(evict_ip) = oldest {
            self.clients.remove(&evict_ip);
        }
    }

    fn add_client_closed_bytes(&self, ip: IpAddr, protocol: &'static str, tx: u64, rx: u64) {
        let ip = ip.to_canonical();
        let now_secs = unix_now_secs();
        self.ensure_client_capacity(ip);
        let mut entry = self
            .clients
            .entry(ip)
            .or_insert_with(|| ClientProfile::new(now_secs, protocol, "Closed".to_string()));
        entry.mark_protocol(protocol);
        entry.closed_bytes_tx = entry.closed_bytes_tx.saturating_add(tx);
        entry.closed_bytes_rx = entry.closed_bytes_rx.saturating_add(rx);
    }

    pub fn configure_security(&self, cfg: &crate::config::SecurityConfig) {
        let whitelist = cfg
            .whitelist()
            .iter()
            .filter_map(|raw| raw.parse::<IpAddr>().ok().map(|ip| ip.to_canonical()))
            .collect();
        let mut policy = self.security_policy.write();
        policy.auto_ban_enabled = cfg.auto_ban_enabled();
        policy.max_failures = cfg.max_failures();
        policy.window_secs = cfg.window_secs();
        policy.ban_duration_secs = cfg.ban_duration_secs();
        policy.whitelist = whitelist;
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

    pub fn is_ip_banned(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        let now_secs = unix_now_secs();
        if let Some(entry) = self.banned_ips.get(&ip) {
            if entry.expires_at_secs > now_secs {
                return true;
            }
            drop(entry);
            self.banned_ips.remove(&ip);
        }
        false
    }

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
        let now_secs = unix_now_secs();
        let duration_secs = duration_secs.max(1);
        let reason = truncate_detail(reason.into(), 140);
        let expires_at_secs = now_secs.saturating_add(duration_secs);

        self.banned_ips.insert(
            ip,
            BanEntry {
                banned_at_secs: now_secs,
                expires_at_secs,
                reason: reason.clone(),
                auto,
            },
        );
        self.failure_windows.remove(&ip);

        self.ensure_client_capacity(ip);
        if let Some(mut entry) = self.clients.get_mut(&ip) {
            entry.last_seen_secs = now_secs;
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
        if removed && let Some(mut entry) = self.clients.get_mut(&ip) {
            entry.last_seen_secs = unix_now_secs();
            entry.last_event = "Unbanned".to_string();
        }
        removed
    }

    fn maybe_trigger_auto_ban(&self, ip: IpAddr, now_secs: u64, protocol: &'static str) {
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

        // Prevent unbounded tracking table under DDoS from spoofed/random IPs.
        if self.failure_windows.len() >= MAX_TRACKED_CLIENTS
            && !self.failure_windows.contains_key(&ip)
        {
            self.failure_windows.retain(|_, q| {
                q.back()
                    .is_some_and(|&ts| now_secs.saturating_sub(ts) <= window_secs)
            });
            if self.failure_windows.len() >= MAX_TRACKED_CLIENTS {
                return;
            }
        }

        let cutoff = now_secs.saturating_sub(window_secs);
        let failure_count = {
            let mut window = self.failure_windows.entry(ip).or_default();
            while window.front().is_some_and(|&ts| ts < cutoff) {
                window.pop_front();
            }
            window.push_back(now_secs);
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
        let now_secs = unix_now_secs();
        self.ensure_client_capacity(ip);
        let mut entry = self
            .clients
            .entry(ip)
            .or_insert_with(|| ClientProfile::new(now_secs, protocol, "Connected".to_string()));
        entry.mark_protocol(protocol);
        entry.last_seen_secs = now_secs;
        entry.total_connections = entry.total_connections.saturating_add(1);
    }

    pub fn record_client_auth_success(&self, ip: IpAddr, protocol: &'static str) {
        let ip = ip.to_canonical();
        let now_secs = unix_now_secs();
        // Valid authentication proves the client has legitimate credentials; clear any prior auth failure window.
        self.failure_windows.remove(&ip);
        self.ensure_client_capacity(ip);
        let mut entry = self
            .clients
            .entry(ip)
            .or_insert_with(|| ClientProfile::new(now_secs, protocol, "Authenticated".to_string()));
        entry.mark_protocol(protocol);
        entry.last_seen_secs = now_secs;
        entry.auth_successes = entry.auth_successes.saturating_add(1);
        entry.last_event = "Authenticated".to_string();
    }

    pub fn record_client_event(
        &self,
        protocol: &'static str,
        kind: ClientEventKind,
        peer_addr: SocketAddr,
        detail: impl Into<String>,
    ) {
        let now_secs = unix_now_secs();
        let uptime_secs = self.started_at.elapsed().as_secs();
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
            entry.last_seen_secs = now_secs;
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
                ClientEventKind::IpBanned => {}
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
            self.maybe_trigger_auto_ban(ip, now_secs, protocol);
        }
    }

    fn snapshot_security(&self, now_secs: u64) -> (SecuritySnapshot, Vec<BannedIpSnapshot>) {
        self.banned_ips
            .retain(|_, entry| entry.expires_at_secs > now_secs);
        let mut banned: Vec<BannedIpSnapshot> = self
            .banned_ips
            .iter()
            .filter(|entry| entry.expires_at_secs > now_secs)
            .map(|entry| BannedIpSnapshot {
                ip: entry.key().to_string(),
                banned_at_secs: entry.banned_at_secs,
                expires_at_secs: entry.expires_at_secs,
                remaining_secs: entry.expires_at_secs.saturating_sub(now_secs),
                reason: entry.reason.clone(),
                auto: entry.auto,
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
                    (diff / 86_400) as i64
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
                let ban_expires_secs = self
                    .banned_ips
                    .get(&ip)
                    .filter(|b| b.expires_at_secs > now_secs)
                    .map(|b| b.expires_at_secs);
                entry
                    .value()
                    .snapshot(ip, active_tx, active_rx, ban_expires_secs)
            })
            .collect();
        clients.sort_unstable_by_key(|c| {
            (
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
            .load(Ordering::Relaxed)
            .saturating_add(self.tuic.bytes_tx.load(Ordering::Relaxed));
        let total_rx = self
            .trojan
            .bytes_rx
            .load(Ordering::Relaxed)
            .saturating_add(self.tuic.bytes_rx.load(Ordering::Relaxed));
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
        });
        (tx_bps, rx_bps)
    }

    /// Samples current counters, updates rolling throughput (`tx_bps` / `rx_bps`),
    /// appends a point to the bounded history buffers, and returns the latest snapshot.
    pub fn sample(&self) -> MetricsSnapshot {
        self.record_history_sample();
        self.snapshot()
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
        let (security, banned_ips) = self.snapshot_security(now_secs);
        let (incoming_connections, outgoing_connections, recent_closed) =
            self.snapshot_connections(now);
        let (clients, recent_client_events) = self.snapshot_clients(now_secs);
        MetricsSnapshot {
            version: crate::VERSION,
            git_commit: crate::GIT_COMMIT,
            git_commit_full: crate::GIT_COMMIT_FULL,
            uptime_secs: now.saturating_duration_since(self.started_at).as_secs(),
            worker_threads: self.worker_threads.load(Ordering::Relaxed),
            servers,
            process,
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

    pub fn all_servers_running(&self) -> bool {
        let servers = self.servers.read();
        !servers.is_empty() && servers.values().all(|s| s.status == "Running")
    }
}

fn collect_process_health() -> ProcessHealthSnapshot {
    #[cfg(target_os = "linux")]
    {
        let rss_bytes = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines().find_map(|line| {
                    let rest = line.strip_prefix("VmRSS:")?.trim();
                    let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
                    Some(kb.saturating_mul(1024))
                })
            });
        let open_fds = std::fs::read_dir("/proc/self/fd")
            .ok()
            .map(|iter| iter.count());
        let fd_limit = std::fs::read_to_string("/proc/self/limits")
            .ok()
            .and_then(|s| {
                s.lines().find_map(|line| {
                    let rest = line.strip_prefix("Max open files")?.trim();
                    rest.split_whitespace().next()?.parse::<u64>().ok()
                })
            });
        ProcessHealthSnapshot {
            rss_bytes,
            open_fds,
            fd_limit,
        }
    }

    #[cfg(target_os = "macos")]
    {
        let open_fds = std::fs::read_dir("/dev/fd").ok().map(|iter| iter.count());
        let rss_bytes = std::process::Command::new("ps")
            .args(["-o", "rss=", "-p", &std::process::id().to_string()])
            .output()
            .ok()
            .filter(|out| out.status.success())
            .and_then(|out| {
                let s = String::from_utf8_lossy(&out.stdout);
                s.trim()
                    .parse::<u64>()
                    .ok()
                    .map(|kb| kb.saturating_mul(1024))
            });
        ProcessHealthSnapshot {
            rss_bytes,
            open_fds,
            fd_limit: None,
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        ProcessHealthSnapshot {
            rss_bytes: None,
            open_fds: None,
            fd_limit: None,
        }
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
}
