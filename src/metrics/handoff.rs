//! In-memory Monitor metrics handoff and live draining-worker telemetry relay across Unix
//! zero-downtime rolling upgrades.
//!
//! - On upgrade handoff (`METRICS_SEED`), the old worker exports its cumulative protocol
//!   counters, 4-tier history rollup rings, client profiles, user totals, recent client
//!   events, recent closed connections, and uptime offset so the replacement worker continues
//!   seamlessly without zeroing telemetry.
//! - While the old worker drains existing long-lived TUIC/Trojan connections (`UpgradeDrain`),
//!   [`DrainDeltaTracker`] streams exact monotonic per-second deltas plus a live gauge overlay
//!   (`METRICS_DELTA`) and one final flush before exit so zero bytes or active connections are
//!   lost or double-counted.

use std::borrow::Cow;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use serde::{Deserialize, Serialize};

use crate::common::{FxBuildHasher, coarse_now_ns};

use super::clients::{ClientEventSnapshot, ClientProfile};
use super::connections::{
    ClosedConnectionRecord, IncomingConnectionSnapshot, OutgoingConnectionSnapshot,
};
use super::history::RollupBucketSnapshot;
use super::{
    RECENT_CLIENT_EVENTS_CAPACITY, RECENT_CLOSED_CAPACITY, ServerMetrics, push_bounded_front,
};

const MAX_DRAIN_OVERLAY_CONNECTIONS: usize = 64;

pub(crate) fn intern_protocol(proto: &str) -> &'static str {
    match proto {
        "TUIC v5" => "TUIC v5",
        "Trojan" => "Trojan",
        "TUIC TCP" => "TUIC TCP",
        "TUIC UDP" => "TUIC UDP",
        "Trojan TCP" => "Trojan TCP",
        "Trojan UDP" => "Trojan UDP",
        "Trojan Fallback" => "Trojan Fallback",
        _ => "Unknown",
    }
}

fn intern_event_type(event_type: &str) -> &'static str {
    match event_type {
        "Handshake Failed" => "Handshake Failed",
        "Auth Failed" => "Auth Failed",
        "Plaintext Probe" => "Plaintext Probe",
        "TLS Fallback" => "TLS Fallback",
        "Request Timeout" => "Request Timeout",
        "Local Blocked" => "Local Blocked",
        "Conn Limited" => "Conn Limited",
        _ => "Unknown",
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientEventHandoff {
    pub id: u64,
    pub timestamp_secs: u64,
    pub uptime_secs: u64,
    pub protocol: String,
    pub event_type: String,
    pub client_ip: String,
    pub client_addr: String,
    pub detail: String,
}

impl ClientEventHandoff {
    fn from_snapshot(ev: &ClientEventSnapshot) -> Self {
        Self {
            id: ev.id,
            timestamp_secs: ev.timestamp_secs,
            uptime_secs: ev.uptime_secs,
            protocol: ev.protocol.to_string(),
            event_type: ev.event_type.to_string(),
            client_ip: ev.client_ip.clone(),
            client_addr: ev.client_addr.clone(),
            detail: ev.detail.clone(),
        }
    }

    fn into_snapshot(self) -> ClientEventSnapshot {
        ClientEventSnapshot {
            id: self.id,
            timestamp_secs: self.timestamp_secs,
            uptime_secs: self.uptime_secs,
            protocol: intern_protocol(&self.protocol),
            event_type: intern_event_type(&self.event_type),
            client_ip: self.client_ip,
            client_addr: self.client_addr,
            detail: self.detail,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProtocolHandoff {
    pub total_connections: u64,
    pub auth_successes: u64,
    pub total_tcp_relays: u64,
    pub tcp_dial_failures: u64,
    pub total_udp_sessions: u64,
    pub udp_packets_tx: u64,
    pub udp_packets_rx: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    #[serde(default)]
    pub tls_handshake_failures: u64,
    #[serde(default)]
    pub plaintext_fallbacks: u64,
    #[serde(default)]
    pub tls_fallbacks: u64,
    #[serde(default)]
    pub handshake_failures: u64,
    #[serde(default)]
    pub auth_failures: u64,
}

impl ProtocolHandoff {
    fn delta_since(&self, prev: &Self) -> Self {
        Self {
            total_connections: self
                .total_connections
                .saturating_sub(prev.total_connections),
            auth_successes: self.auth_successes.saturating_sub(prev.auth_successes),
            total_tcp_relays: self.total_tcp_relays.saturating_sub(prev.total_tcp_relays),
            tcp_dial_failures: self
                .tcp_dial_failures
                .saturating_sub(prev.tcp_dial_failures),
            total_udp_sessions: self
                .total_udp_sessions
                .saturating_sub(prev.total_udp_sessions),
            udp_packets_tx: self.udp_packets_tx.saturating_sub(prev.udp_packets_tx),
            udp_packets_rx: self.udp_packets_rx.saturating_sub(prev.udp_packets_rx),
            bytes_tx: self.bytes_tx.saturating_sub(prev.bytes_tx),
            bytes_rx: self.bytes_rx.saturating_sub(prev.bytes_rx),
            tls_handshake_failures: self
                .tls_handshake_failures
                .saturating_sub(prev.tls_handshake_failures),
            plaintext_fallbacks: self
                .plaintext_fallbacks
                .saturating_sub(prev.plaintext_fallbacks),
            tls_fallbacks: self.tls_fallbacks.saturating_sub(prev.tls_fallbacks),
            handshake_failures: self
                .handshake_failures
                .saturating_sub(prev.handshake_failures),
            auth_failures: self.auth_failures.saturating_sub(prev.auth_failures),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HistoryHandoff {
    pub rollup_1s: Vec<RollupBucketSnapshot>,
    pub rollup_10s: Vec<RollupBucketSnapshot>,
    pub rollup_1m: Vec<RollupBucketSnapshot>,
    pub rollup_15m: Vec<RollupBucketSnapshot>,
    pub last_tx_bps: u64,
    pub last_rx_bps: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientHandoff {
    pub ip: IpAddr,
    pub protocols_mask: u8,
    pub first_seen_secs: u64,
    pub last_seen_secs: u64,
    pub total_connections: u64,
    pub auth_successes: u64,
    pub auth_failures: u64,
    pub handshake_failures: u64,
    pub fallbacks: u64,
    pub total_bytes_tx: u64,
    pub total_bytes_rx: u64,
    pub last_event: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserHandoff {
    pub uuid: String,
    pub protocols: u8,
    pub total_connections: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub last_seen_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClosedConnHandoff {
    pub id: u64,
    pub incoming_id: Option<u64>,
    pub protocol: String,
    pub client_addr: String,
    pub target: String,
    pub resolved_addr: Option<SocketAddr>,
    pub failure_reason: Option<String>,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub duration_ms: u64,
    pub closed_uptime_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DrainingIncomingHandoff {
    pub id: u64,
    pub protocol: String,
    pub peer_addr: String,
    pub state: String,
    pub active_streams: usize,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub duration_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DrainingOutgoingHandoff {
    pub id: u64,
    pub incoming_id: Option<u64>,
    pub protocol: String,
    pub client_addr: String,
    pub target: String,
    pub resolved_addr: Option<String>,
    pub state: String,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub duration_secs: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DrainGaugeOverlay {
    pub pid: u32,
    pub trojan_active_conns: usize,
    pub trojan_active_tcp_relays: usize,
    pub trojan_active_udp_sessions: usize,
    pub tuic_active_conns: usize,
    pub tuic_active_tcp_relays: usize,
    pub tuic_active_udp_sessions: usize,
    pub user_active_conns: Vec<(String, usize)>,
    pub incoming: Vec<DrainingIncomingHandoff>,
    pub outgoing: Vec<DrainingOutgoingHandoff>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricsHandoff {
    pub uptime_secs: u64,
    #[serde(default)]
    pub next_conn_id: u64,
    #[serde(default)]
    pub next_event_id: u64,
    pub trojan: ProtocolHandoff,
    pub tuic: ProtocolHandoff,
    pub history: HistoryHandoff,
    pub clients: Vec<ClientHandoff>,
    pub users: Vec<UserHandoff>,
    pub recent_client_events: Vec<ClientEventHandoff>,
    pub recent_closed: Vec<ClosedConnHandoff>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientBytesDelta {
    pub ip: IpAddr,
    pub protocols_mask: u8,
    pub last_seen_secs: u64,
    pub delta_tx: u64,
    pub delta_rx: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserDelta {
    pub uuid: String,
    pub protocols: u8,
    pub delta_total_connections: u64,
    pub delta_bytes_tx: u64,
    pub delta_bytes_rx: u64,
    pub last_seen_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DrainMetricsDelta {
    pub pid: u32,
    pub is_final: bool,
    pub trojan: ProtocolHandoff,
    pub tuic: ProtocolHandoff,
    pub client_deltas: Vec<ClientBytesDelta>,
    pub user_deltas: Vec<UserDelta>,
    pub new_closed: Vec<ClosedConnHandoff>,
    pub overlay: Option<DrainGaugeOverlay>,
}

#[derive(Default)]
pub(super) struct AggregatedDrainGauges {
    pub(super) trojan_active_conns: usize,
    pub(super) trojan_active_tcp_relays: usize,
    pub(super) trojan_active_udp_sessions: usize,
    pub(super) tuic_active_conns: usize,
    pub(super) tuic_active_tcp_relays: usize,
    pub(super) tuic_active_udp_sessions: usize,
}

/// Stateful per-worker delta tracker instantiated when the old worker emits `METRICS_SEED`
/// so every subsequent 1-second `METRICS_DELTA` (and final flush before exit) transfers exact
/// monotonic increments with zero double-counting.
pub struct DrainDeltaTracker {
    prev_trojan: ProtocolHandoff,
    prev_tuic: ProtocolHandoff,
    prev_client_bytes: HashMap<IpAddr, (u64, u64), FxBuildHasher>,
    prev_users: HashMap<String, (u64, u64, u64), FxBuildHasher>,
    last_closed_seq: u64,
}

impl DrainDeltaTracker {
    /// Computes the monotonic delta since the previous report (or initial `export_handoff`)
    /// plus a live gauge overlay (omitted when `is_final` is `true`).
    pub fn next_delta(
        &mut self,
        metrics: &ServerMetrics,
        pid: u32,
        is_final: bool,
    ) -> DrainMetricsDelta {
        let now_ns = coarse_now_ns();
        let cur_trojan = metrics.export_trojan_totals();
        let cur_tuic = metrics.export_tuic_totals();
        let trojan_delta = cur_trojan.delta_since(&self.prev_trojan);
        let tuic_delta = cur_tuic.delta_since(&self.prev_tuic);
        self.prev_trojan = cur_trojan;
        self.prev_tuic = cur_tuic;

        let conn_snap = metrics.snapshot_connections(now_ns);
        let mut client_deltas = Vec::new();
        let mut cur_client_totals: HashMap<IpAddr, (u64, u64, u8, u64), FxBuildHasher> =
            HashMap::with_hasher(FxBuildHasher);
        for entry in metrics.clients.iter() {
            let ip = *entry.key();
            let p = entry.value();
            let (act_tx, act_rx) = conn_snap
                .active_bytes_by_ip
                .get(&ip)
                .copied()
                .unwrap_or((0, 0));
            let total_tx = p
                .closed_bytes_tx
                .load(Ordering::Relaxed)
                .saturating_add(act_tx);
            let total_rx = p
                .closed_bytes_rx
                .load(Ordering::Relaxed)
                .saturating_add(act_rx);
            cur_client_totals.insert(
                ip,
                (
                    total_tx,
                    total_rx,
                    p.protocols_mask.load(Ordering::Relaxed),
                    p.last_seen_secs.load(Ordering::Relaxed),
                ),
            );
        }
        for (&ip, &(act_tx, act_rx)) in &conn_snap.active_bytes_by_ip {
            cur_client_totals
                .entry(ip)
                .or_insert((act_tx, act_rx, 0, metrics.fast_unix_secs()));
        }
        for (ip, (cur_tx, cur_rx, mask, last_seen)) in cur_client_totals {
            let prev = self.prev_client_bytes.entry(ip).or_insert((0, 0));
            let d_tx = cur_tx.saturating_sub(prev.0);
            let d_rx = cur_rx.saturating_sub(prev.1);
            if d_tx > 0 || d_rx > 0 {
                prev.0 = prev.0.max(cur_tx);
                prev.1 = prev.1.max(cur_rx);
                client_deltas.push(ClientBytesDelta {
                    ip,
                    protocols_mask: mask,
                    last_seen_secs: last_seen,
                    delta_tx: d_tx,
                    delta_rx: d_rx,
                });
            }
        }

        let mut user_deltas = Vec::new();
        let mut user_active_conns = Vec::new();
        for (u, active_conns) in metrics.users.export_handoff_with_active() {
            if !is_final && active_conns > 0 {
                user_active_conns.push((u.uuid.clone(), active_conns));
            }
            let prev = self.prev_users.entry(u.uuid.clone()).or_insert((0, 0, 0));
            let d_tx = u.bytes_tx.saturating_sub(prev.0);
            let d_rx = u.bytes_rx.saturating_sub(prev.1);
            let d_conns = u.total_connections.saturating_sub(prev.2);
            if d_tx > 0 || d_rx > 0 || d_conns > 0 {
                prev.0 = prev.0.max(u.bytes_tx);
                prev.1 = prev.1.max(u.bytes_rx);
                prev.2 = prev.2.max(u.total_connections);
                user_deltas.push(UserDelta {
                    uuid: u.uuid,
                    protocols: u.protocols,
                    delta_total_connections: d_conns,
                    delta_bytes_tx: d_tx,
                    delta_bytes_rx: d_rx,
                    last_seen_secs: u.last_seen_secs,
                });
            }
        }

        let (new_closed, max_seq) = metrics.export_closed_since(self.last_closed_seq);
        self.last_closed_seq = self.last_closed_seq.max(max_seq);

        let overlay = if is_final {
            None
        } else {
            let incoming = conn_snap
                .incoming
                .into_iter()
                .take(MAX_DRAIN_OVERLAY_CONNECTIONS)
                .map(|c| DrainingIncomingHandoff {
                    id: c.id,
                    protocol: c.protocol.to_string(),
                    peer_addr: c.peer_addr.to_string(),
                    state: format!("{} (draining)", c.state),
                    active_streams: c.active_streams,
                    bytes_tx: c.bytes_tx,
                    bytes_rx: c.bytes_rx,
                    duration_secs: c.duration_secs,
                })
                .collect();
            let outgoing = conn_snap
                .outgoing
                .into_iter()
                .take(MAX_DRAIN_OVERLAY_CONNECTIONS)
                .map(|c| DrainingOutgoingHandoff {
                    id: c.id,
                    incoming_id: c.incoming_id,
                    protocol: c.protocol.to_string(),
                    client_addr: c.client_addr.to_string(),
                    target: c.target.into_owned(),
                    resolved_addr: c.resolved_addr,
                    state: format!("{} (draining)", c.state),
                    bytes_tx: c.bytes_tx,
                    bytes_rx: c.bytes_rx,
                    duration_secs: c.duration_secs,
                })
                .collect();
            Some(DrainGaugeOverlay {
                pid,
                trojan_active_conns: metrics.trojan.active_connections.load(Ordering::Relaxed),
                trojan_active_tcp_relays: metrics.trojan.active_tcp_relays.load(Ordering::Relaxed),
                trojan_active_udp_sessions: metrics
                    .trojan
                    .active_udp_sessions
                    .load(Ordering::Relaxed),
                tuic_active_conns: metrics.tuic.active_connections.load(Ordering::Relaxed),
                tuic_active_tcp_relays: metrics.tuic.active_tcp_relays.load(Ordering::Relaxed),
                tuic_active_udp_sessions: metrics.tuic.active_udp_sessions.load(Ordering::Relaxed),
                user_active_conns,
                incoming,
                outgoing,
            })
        };

        DrainMetricsDelta {
            pid,
            is_final,
            trojan: trojan_delta,
            tuic: tuic_delta,
            client_deltas,
            user_deltas,
            new_closed,
            overlay,
        }
    }
}

impl ServerMetrics {
    fn export_trojan_totals(&self) -> ProtocolHandoff {
        let s = self.trojan.snapshot();
        ProtocolHandoff {
            total_connections: s.common.total_connections,
            auth_successes: s.common.auth_successes,
            total_tcp_relays: s.common.total_tcp_relays,
            tcp_dial_failures: s.common.tcp_dial_failures,
            total_udp_sessions: s.common.total_udp_sessions,
            udp_packets_tx: s.common.udp_packets_tx,
            udp_packets_rx: s.common.udp_packets_rx,
            bytes_tx: s.common.bytes_tx,
            bytes_rx: s.common.bytes_rx,
            tls_handshake_failures: s.tls_handshake_failures,
            plaintext_fallbacks: s.plaintext_fallbacks,
            tls_fallbacks: s.tls_fallbacks,
            handshake_failures: 0,
            auth_failures: 0,
        }
    }

    fn export_tuic_totals(&self) -> ProtocolHandoff {
        let s = self.tuic.snapshot();
        ProtocolHandoff {
            total_connections: s.common.total_connections,
            auth_successes: s.common.auth_successes,
            total_tcp_relays: s.common.total_tcp_relays,
            tcp_dial_failures: s.common.tcp_dial_failures,
            total_udp_sessions: s.common.total_udp_sessions,
            udp_packets_tx: s.common.udp_packets_tx,
            udp_packets_rx: s.common.udp_packets_rx,
            bytes_tx: s.common.bytes_tx,
            bytes_rx: s.common.bytes_rx,
            tls_handshake_failures: 0,
            plaintext_fallbacks: 0,
            tls_fallbacks: 0,
            handshake_failures: s.handshake_failures,
            auth_failures: s.auth_failures,
        }
    }

    fn add_trojan_totals(&self, d: &ProtocolHandoff) {
        if d.total_connections > 0 {
            self.trojan
                .total_connections
                .fetch_add(d.total_connections, Ordering::Relaxed);
        }
        if d.auth_successes > 0 {
            self.trojan
                .auth_successes
                .fetch_add(d.auth_successes, Ordering::Relaxed);
        }
        if d.total_tcp_relays > 0 {
            self.trojan
                .total_tcp_relays
                .fetch_add(d.total_tcp_relays, Ordering::Relaxed);
        }
        if d.tcp_dial_failures > 0 {
            self.trojan
                .tcp_dial_failures
                .fetch_add(d.tcp_dial_failures, Ordering::Relaxed);
        }
        if d.total_udp_sessions > 0 {
            self.trojan
                .total_udp_sessions
                .fetch_add(d.total_udp_sessions, Ordering::Relaxed);
        }
        if d.udp_packets_tx > 0 {
            self.trojan.udp_packets_tx.add(d.udp_packets_tx);
        }
        if d.udp_packets_rx > 0 {
            self.trojan.udp_packets_rx.add(d.udp_packets_rx);
        }
        if d.bytes_tx > 0 {
            self.trojan.bytes_tx.add(d.bytes_tx);
        }
        if d.bytes_rx > 0 {
            self.trojan.bytes_rx.add(d.bytes_rx);
        }
        if d.tls_handshake_failures > 0 {
            self.trojan
                .tls_handshake_failures
                .fetch_add(d.tls_handshake_failures, Ordering::Relaxed);
        }
        if d.plaintext_fallbacks > 0 {
            self.trojan
                .plaintext_fallbacks
                .fetch_add(d.plaintext_fallbacks, Ordering::Relaxed);
        }
        if d.tls_fallbacks > 0 {
            self.trojan
                .tls_fallbacks
                .fetch_add(d.tls_fallbacks, Ordering::Relaxed);
        }
    }

    fn add_tuic_totals(&self, d: &ProtocolHandoff) {
        if d.total_connections > 0 {
            self.tuic
                .total_connections
                .fetch_add(d.total_connections, Ordering::Relaxed);
        }
        if d.auth_successes > 0 {
            self.tuic
                .auth_successes
                .fetch_add(d.auth_successes, Ordering::Relaxed);
        }
        if d.total_tcp_relays > 0 {
            self.tuic
                .total_tcp_relays
                .fetch_add(d.total_tcp_relays, Ordering::Relaxed);
        }
        if d.tcp_dial_failures > 0 {
            self.tuic
                .tcp_dial_failures
                .fetch_add(d.tcp_dial_failures, Ordering::Relaxed);
        }
        if d.total_udp_sessions > 0 {
            self.tuic
                .total_udp_sessions
                .fetch_add(d.total_udp_sessions, Ordering::Relaxed);
        }
        if d.udp_packets_tx > 0 {
            self.tuic.udp_packets_tx.add(d.udp_packets_tx);
        }
        if d.udp_packets_rx > 0 {
            self.tuic.udp_packets_rx.add(d.udp_packets_rx);
        }
        if d.bytes_tx > 0 {
            self.tuic.bytes_tx.add(d.bytes_tx);
        }
        if d.bytes_rx > 0 {
            self.tuic.bytes_rx.add(d.bytes_rx);
        }
        if d.handshake_failures > 0 {
            self.tuic
                .handshake_failures
                .fetch_add(d.handshake_failures, Ordering::Relaxed);
        }
        if d.auth_failures > 0 {
            self.tuic
                .auth_failures
                .fetch_add(d.auth_failures, Ordering::Relaxed);
        }
    }

    fn export_closed_since(&self, min_close_seq_exclusive: u64) -> (Vec<ClosedConnHandoff>, u64) {
        if self.recent_closed_count.load(Ordering::Acquire) == 0 {
            return (Vec::new(), min_close_seq_exclusive);
        }
        let ring = self.recent_closed.lock();
        let mut max_seq = min_close_seq_exclusive;
        let out = ring
            .iter()
            .filter(|rec| rec.close_seq > min_close_seq_exclusive)
            .map(|rec| {
                max_seq = max_seq.max(rec.close_seq);
                rec.to_handoff()
            })
            .collect();
        (out, max_seq)
    }

    /// Exports a full serializable handoff snapshot and initializes a matching
    /// [`DrainDeltaTracker`] anchored at the exact same baseline counters.
    pub fn export_handoff(&self) -> (MetricsHandoff, DrainDeltaTracker) {
        let now_ns = coarse_now_ns();
        let uptime_secs = self.uptime_secs_at(now_ns);
        let trojan = self.export_trojan_totals();
        let tuic = self.export_tuic_totals();
        let history = self.history.read().export_handoff();
        let conn_snap = self.snapshot_connections(now_ns);

        let mut prev_client_bytes =
            HashMap::with_capacity_and_hasher(self.clients.len(), FxBuildHasher);
        let mut clients = Vec::with_capacity(self.clients.len());
        for entry in self.clients.iter() {
            let ip = *entry.key();
            let p = entry.value();
            let (act_tx, act_rx) = conn_snap
                .active_bytes_by_ip
                .get(&ip)
                .copied()
                .unwrap_or((0, 0));
            let total_tx = p
                .closed_bytes_tx
                .load(Ordering::Relaxed)
                .saturating_add(act_tx);
            let total_rx = p
                .closed_bytes_rx
                .load(Ordering::Relaxed)
                .saturating_add(act_rx);
            prev_client_bytes.insert(ip, (total_tx, total_rx));
            let snap = p.snapshot(act_tx, act_rx);
            clients.push(ClientHandoff {
                ip,
                protocols_mask: p.protocols_mask.load(Ordering::Relaxed),
                first_seen_secs: snap.first_seen_secs,
                last_seen_secs: snap.last_seen_secs,
                total_connections: snap.total_connections,
                auth_successes: snap.auth_successes,
                auth_failures: snap.auth_failures,
                handshake_failures: snap.handshake_failures,
                fallbacks: snap.fallbacks,
                total_bytes_tx: total_tx,
                total_bytes_rx: total_rx,
                last_event: snap.last_event.into_owned(),
            });
        }
        for (&ip, &(act_tx, act_rx)) in &conn_snap.active_bytes_by_ip {
            if let std::collections::hash_map::Entry::Vacant(e) = prev_client_bytes.entry(ip) {
                e.insert((act_tx, act_rx));
                let now_secs = self.fast_unix_secs();
                clients.push(ClientHandoff {
                    ip,
                    protocols_mask: 0,
                    first_seen_secs: now_secs,
                    last_seen_secs: now_secs,
                    total_connections: 1,
                    auth_successes: 0,
                    auth_failures: 0,
                    handshake_failures: 0,
                    fallbacks: 0,
                    total_bytes_tx: act_tx,
                    total_bytes_rx: act_rx,
                    last_event: "Active".to_string(),
                });
            }
        }

        let users_with_active = self.users.export_handoff_with_active();
        let mut prev_users =
            HashMap::with_capacity_and_hasher(users_with_active.len(), FxBuildHasher);
        let mut users = Vec::with_capacity(users_with_active.len());
        for (u, _) in users_with_active {
            prev_users.insert(
                u.uuid.clone(),
                (u.bytes_tx, u.bytes_rx, u.total_connections),
            );
            users.push(u);
        }

        let recent_client_events = if self.recent_events_count.load(Ordering::Acquire) == 0 {
            Vec::new()
        } else {
            self.recent_client_events
                .lock()
                .iter()
                .map(ClientEventHandoff::from_snapshot)
                .collect()
        };
        let (recent_closed, last_closed_seq) = self.export_closed_since(0);

        let tracker = DrainDeltaTracker {
            prev_trojan: trojan.clone(),
            prev_tuic: tuic.clone(),
            prev_client_bytes,
            prev_users,
            last_closed_seq,
        };
        let handoff = MetricsHandoff {
            uptime_secs,
            next_conn_id: self.next_conn_id.load(Ordering::Relaxed),
            next_event_id: self.next_event_id.load(Ordering::Relaxed),
            trojan,
            tuic,
            history,
            clients,
            users,
            recent_client_events,
            recent_closed,
        };
        (handoff, tracker)
    }

    /// Merges a pre-upgrade `MetricsHandoff` into this worker's `ServerMetrics` (additive so
    /// any early connections handled by the new worker before `METRICS_SEED` arrived are preserved).
    pub fn import_handoff(&self, handoff: MetricsHandoff) {
        // Hold `history.write()` across uptime/byte counter import + history baseline anchor
        // so the 1-second sampler cannot observe post-import lifetime bytes against a zero
        // `last_tx`/`last_rx` baseline and inject a permanent multi-GB/s spike.
        {
            let mut history = self.history.write();
            self.uptime_offset_secs
                .fetch_max(handoff.uptime_secs, Ordering::Relaxed);
            self.add_trojan_totals(&handoff.trojan);
            self.add_tuic_totals(&handoff.tuic);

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
            self.last_tx_bps
                .store(handoff.history.last_tx_bps, Ordering::Relaxed);
            self.last_rx_bps
                .store(handoff.history.last_rx_bps, Ordering::Relaxed);
            history.import_handoff(handoff.history, total_tx, total_rx);
        }

        for c in handoff.clients {
            let ip = c.ip.to_canonical();
            let profile = self
                .clients
                .entry(ip)
                .or_insert_with(|| {
                    Arc::new(ClientProfile::new(
                        ip,
                        c.first_seen_secs,
                        "",
                        Cow::Owned(c.last_event.clone()),
                    ))
                })
                .clone();
            if c.protocols_mask != 0 {
                profile
                    .protocols_mask
                    .fetch_or(c.protocols_mask, Ordering::Relaxed);
            }
            profile
                .last_seen_secs
                .fetch_max(c.last_seen_secs, Ordering::Relaxed);
            profile
                .total_connections
                .fetch_add(c.total_connections, Ordering::Relaxed);
            profile
                .auth_successes
                .fetch_add(c.auth_successes, Ordering::Relaxed);
            profile
                .auth_failures
                .fetch_add(c.auth_failures, Ordering::Relaxed);
            profile
                .handshake_failures
                .fetch_add(c.handshake_failures, Ordering::Relaxed);
            profile.fallbacks.fetch_add(c.fallbacks, Ordering::Relaxed);
            profile
                .closed_bytes_tx
                .fetch_add(c.total_bytes_tx, Ordering::Relaxed);
            profile
                .closed_bytes_rx
                .fetch_add(c.total_bytes_rx, Ordering::Relaxed);
        }
        self.clients_gen.fetch_add(1, Ordering::Release);

        for u in handoff.users {
            self.users.import_handoff_user(u);
        }

        let min_next_event_id = handoff.next_event_id.max(
            handoff
                .recent_client_events
                .iter()
                .map(|ev| ev.id.saturating_add(1))
                .max()
                .unwrap_or(0),
        );
        if min_next_event_id > 0 {
            self.next_event_id
                .fetch_max(min_next_event_id, Ordering::Relaxed);
        }
        if !handoff.recent_client_events.is_empty() {
            let mut ring = self.recent_client_events.lock();
            // `handoff.recent_client_events` is newest-first; push oldest-first behind any
            // newer events already captured on this worker.
            for ev in handoff.recent_client_events {
                if ring.len() >= RECENT_CLIENT_EVENTS_CAPACITY {
                    break;
                }
                ring.push_back(ev.into_snapshot());
            }
            self.recent_events_count
                .store(ring.len(), Ordering::Release);
        }

        let min_next_conn_id = handoff.next_conn_id.max(
            handoff
                .recent_closed
                .iter()
                .map(|rec| rec.id.saturating_add(1))
                .max()
                .unwrap_or(0),
        );
        self.advance_next_conn_id(min_next_conn_id);
        if !handoff.recent_closed.is_empty() {
            let mut ring = self.recent_closed.lock();
            for rec in handoff.recent_closed {
                if ring.len() >= RECENT_CLOSED_CAPACITY {
                    break;
                }
                let mut record = ClosedConnectionRecord::from_handoff(rec);
                // Assign a local monotonic `close_seq` so subsequent rolling upgrades
                // continue forwarding inherited closed-connection history.
                record.close_seq = self.next_close_seq.fetch_add(1, Ordering::Relaxed);
                ring.push_back(record);
            }
            self.recent_closed_count
                .store(ring.len(), Ordering::Release);
        }
    }

    /// Applies an incremental telemetry report from a draining worker (monotonic deltas plus
    /// live gauge overlay).
    pub fn apply_drain_delta(&self, delta: DrainMetricsDelta) {
        self.add_trojan_totals(&delta.trojan);
        self.add_tuic_totals(&delta.tuic);

        for c in delta.client_deltas {
            let ip = c.ip.to_canonical();
            let profile = self
                .clients
                .entry(ip)
                .or_insert_with(|| {
                    Arc::new(ClientProfile::new(
                        ip,
                        c.last_seen_secs,
                        "",
                        Cow::Borrowed("Active"),
                    ))
                })
                .clone();
            if c.protocols_mask != 0 {
                profile
                    .protocols_mask
                    .fetch_or(c.protocols_mask, Ordering::Relaxed);
            }
            profile
                .last_seen_secs
                .fetch_max(c.last_seen_secs, Ordering::Relaxed);
            if c.delta_tx > 0 {
                profile
                    .closed_bytes_tx
                    .fetch_add(c.delta_tx, Ordering::Relaxed);
            }
            if c.delta_rx > 0 {
                profile
                    .closed_bytes_rx
                    .fetch_add(c.delta_rx, Ordering::Relaxed);
            }
        }

        for u in delta.user_deltas {
            self.users.apply_drain_user_delta(u);
        }

        let mut max_seen_conn_id = delta.new_closed.iter().map(|rec| rec.id).max().unwrap_or(0);
        if let Some(overlay) = delta.overlay.as_ref() {
            for c in &overlay.incoming {
                max_seen_conn_id = max_seen_conn_id.max(c.id);
            }
            for c in &overlay.outgoing {
                max_seen_conn_id = max_seen_conn_id.max(c.id);
            }
        }
        if max_seen_conn_id > 0 {
            self.advance_next_conn_id(max_seen_conn_id.saturating_add(1));
        }

        if !delta.new_closed.is_empty() {
            let mut ring = self.recent_closed.lock();
            for rec in delta.new_closed.into_iter().rev() {
                let mut record = ClosedConnectionRecord::from_handoff(rec);
                record.close_seq = self.next_close_seq.fetch_add(1, Ordering::Relaxed);
                let _ = push_bounded_front(&mut ring, RECENT_CLOSED_CAPACITY, record);
            }
            self.recent_closed_count
                .store(ring.len(), Ordering::Release);
        }

        if delta.is_final {
            self.clear_drain_overlay(delta.pid);
        } else if let Some(overlay) = delta.overlay {
            let mut overlays = self.drain_overlays.write();
            overlays.insert(delta.pid, overlay);
            self.drain_overlay_count
                .store(overlays.len(), Ordering::Release);
        }
    }

    /// Clears the live gauge overlay for a draining worker PID once it exits.
    pub fn clear_drain_overlay(&self, pid: u32) {
        if self.drain_overlay_count.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut overlays = self.drain_overlays.write();
        overlays.remove(&pid);
        self.drain_overlay_count
            .store(overlays.len(), Ordering::Release);
    }

    #[inline]
    pub(super) fn drain_gauge_totals(&self) -> AggregatedDrainGauges {
        if self.drain_overlay_count.load(Ordering::Acquire) == 0 {
            return AggregatedDrainGauges::default();
        }
        let overlays = self.drain_overlays.read();
        let mut agg = AggregatedDrainGauges::default();
        for o in overlays.values() {
            agg.trojan_active_conns += o.trojan_active_conns;
            agg.trojan_active_tcp_relays += o.trojan_active_tcp_relays;
            agg.trojan_active_udp_sessions += o.trojan_active_udp_sessions;
            agg.tuic_active_conns += o.tuic_active_conns;
            agg.tuic_active_tcp_relays += o.tuic_active_tcp_relays;
            agg.tuic_active_udp_sessions += o.tuic_active_udp_sessions;
        }
        agg
    }

    pub(super) fn apply_drain_overlays_to_users(&self, users: &mut [super::UserSnapshot]) {
        if self.drain_overlay_count.load(Ordering::Acquire) == 0 || users.is_empty() {
            return;
        }
        let overlays = self.drain_overlays.read();
        for o in overlays.values() {
            for (uuid, active) in &o.user_active_conns {
                if let Some(u) = users.iter_mut().find(|u| u.uuid == *uuid) {
                    u.active_connections = u.active_connections.saturating_add(*active);
                }
            }
        }
    }

    pub(super) fn append_drain_overlay_connections(
        &self,
        incoming: &mut Vec<IncomingConnectionSnapshot>,
        outgoing: &mut Vec<OutgoingConnectionSnapshot>,
        max_len: usize,
    ) {
        if self.drain_overlay_count.load(Ordering::Acquire) == 0 {
            return;
        }
        let overlays = self.drain_overlays.read();
        for o in overlays.values() {
            for c in &o.incoming {
                if incoming.len() >= max_len {
                    break;
                }
                incoming.push(IncomingConnectionSnapshot {
                    id: c.id,
                    protocol: intern_protocol(&c.protocol),
                    peer_addr: Arc::from(c.peer_addr.as_str()),
                    state: Cow::Owned(c.state.clone()),
                    active_streams: c.active_streams,
                    bytes_tx: c.bytes_tx,
                    bytes_rx: c.bytes_rx,
                    duration_secs: c.duration_secs,
                });
            }
            for c in &o.outgoing {
                if outgoing.len() >= max_len {
                    break;
                }
                outgoing.push(OutgoingConnectionSnapshot {
                    id: c.id,
                    incoming_id: c.incoming_id,
                    protocol: intern_protocol(&c.protocol),
                    client_addr: Arc::from(c.client_addr.as_str()),
                    target: Cow::Owned(c.target.clone()),
                    resolved_addr: c.resolved_addr.clone(),
                    state: Cow::Owned(c.state.clone()),
                    bytes_tx: c.bytes_tx,
                    bytes_rx: c.bytes_rx,
                    duration_secs: c.duration_secs,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::UserLimits;
    use std::net::SocketAddr;

    #[test]
    fn handoff_and_drain_deltas_preserve_totals_without_double_counting_or_spike() {
        let old = Arc::new(ServerMetrics::new());
        old.users()
            .configure_limits([("u-1".to_string(), UserLimits::default())]);
        let peer: SocketAddr = "198.51.100.25:44321".parse().unwrap();
        let _conn = old.tuic.track_connection();
        old.record_client_connection(peer.ip(), "TUIC v5");
        let inc = old.track_incoming("TUIC v5", peer, "Active");
        let out = old.track_outgoing(
            "TUIC TCP",
            Arc::clone(&inc.entry().peer_addr),
            "example.com:443",
            "Relaying",
            Some(inc.entry()),
        );
        let user_guard = old.try_acquire_user_connection("u-1", "TUIC v5").unwrap();

        // Pre-upgrade traffic: 10 MiB TX, 50 MiB RX.
        old.tuic.bytes_tx.add(10_000_000);
        old.tuic.bytes_rx.add(50_000_000);
        out.add_tx(10_000_000);
        out.add_rx(50_000_000);
        user_guard.stats().add_tx(10_000_000);
        user_guard.stats().add_rx(50_000_000);
        old.record_history_sample();

        let (seed, mut tracker) = old.export_handoff();
        let encoded = serde_json::to_string(&seed).unwrap();
        let decoded: MetricsHandoff = serde_json::from_str(&encoded).unwrap();

        let new = Arc::new(ServerMetrics::new());
        new.users()
            .configure_limits([("u-1".to_string(), UserLimits::default())]);
        new.import_handoff(decoded);

        let snap0 = new.snapshot();
        assert_eq!(snap0.total_bytes_tx, 10_000_000);
        assert_eq!(snap0.total_bytes_rx, 50_000_000);
        assert_eq!(snap0.clients[0].bytes_tx, 10_000_000);
        assert_eq!(snap0.clients[0].bytes_rx, 50_000_000);
        assert_eq!(snap0.users[0].bytes_tx, 10_000_000);
        assert_eq!(snap0.users[0].bytes_rx, 50_000_000);

        // Immediately sampling history after import must NOT produce a fake 50 MB/s spike.
        let (tx_bps, rx_bps) = new.record_history_sample();
        assert_eq!(tx_bps, 0);
        assert_eq!(rx_bps, 0);

        // During drain, the live connection on `old` transfers +2 MiB TX, +8 MiB RX.
        old.tuic.bytes_tx.add(2_000_000);
        old.tuic.bytes_rx.add(8_000_000);
        out.add_tx(2_000_000);
        out.add_rx(8_000_000);
        user_guard.stats().add_tx(2_000_000);
        user_guard.stats().add_rx(8_000_000);

        let delta1 = tracker.next_delta(&old, 4242, false);
        new.apply_drain_delta(delta1);

        let snap1 = new.snapshot();
        assert_eq!(snap1.total_bytes_tx, 12_000_000);
        assert_eq!(snap1.total_bytes_rx, 58_000_000);
        assert_eq!(snap1.clients[0].bytes_tx, 12_000_000);
        assert_eq!(snap1.clients[0].bytes_rx, 58_000_000);
        assert_eq!(snap1.users[0].bytes_tx, 12_000_000);
        assert_eq!(snap1.users[0].bytes_rx, 58_000_000);
        assert_eq!(snap1.total_active_connections, 1);
        assert_eq!(snap1.users[0].active_connections, 1);
        assert_eq!(snap1.incoming_connections.len(), 1);
        assert!(snap1.incoming_connections[0].state.contains("draining"));

        // Connection finishes on `old` after another +1 MiB RX, then `old` emits final delta.
        old.tuic.bytes_rx.add(1_000_000);
        out.add_rx(1_000_000);
        user_guard.stats().add_rx(1_000_000);
        drop(out);
        drop(inc);
        drop(user_guard);
        drop(_conn);

        let final_delta = tracker.next_delta(&old, 4242, true);
        new.apply_drain_delta(final_delta);

        // Totals must match exact 12 MiB TX / 59 MiB RX with ZERO double-counting and 0 active gauges.
        let snap2 = new.snapshot();
        assert_eq!(snap2.total_bytes_tx, 12_000_000);
        assert_eq!(snap2.total_bytes_rx, 59_000_000);
        assert_eq!(snap2.clients[0].bytes_tx, 12_000_000);
        assert_eq!(snap2.clients[0].bytes_rx, 59_000_000);
        assert_eq!(snap2.users[0].bytes_tx, 12_000_000);
        assert_eq!(snap2.users[0].bytes_rx, 59_000_000);
        assert_eq!(snap2.total_active_connections, 0);
        assert_eq!(snap2.users[0].active_connections, 0);
        assert!(snap2.incoming_connections.is_empty());
        assert_eq!(snap2.recent_closed.len(), 1);
    }

    #[test]
    fn consecutive_rolling_upgrades_preserve_monotonic_ids_and_uptime() {
        use crate::metrics::ClientEventKind;

        let peer: SocketAddr = "198.51.100.30:55555".parse().unwrap();

        // Worker 1 creates several connections and events, with one long-lived connection still
        // active when upgrade #1 starts.
        let w1 = Arc::new(ServerMetrics::new());
        w1.uptime_offset_secs.store(3600, Ordering::Relaxed);
        let c1 = w1.track_incoming("TUIC v5", peer, "Active");
        let o1 = w1.track_outgoing(
            "TUIC TCP",
            Arc::clone(&c1.entry().peer_addr),
            "first.example:443",
            "Relaying",
            Some(c1.entry()),
        );
        drop(o1);
        let o2_long = w1.track_outgoing(
            "TUIC TCP",
            Arc::clone(&c1.entry().peer_addr),
            "long.example:443",
            "Relaying",
            Some(c1.entry()),
        );
        w1.record_client_event("TUIC v5", ClientEventKind::AuthFailed, peer, "bad token");
        let w1_max_id = o2_long.entry_opt().unwrap().id;

        let (seed1, mut tracker1) = w1.export_handoff();
        assert!(seed1.next_conn_id > w1_max_id);

        // Worker 2 accepts an early connection BEFORE `METRICS_SEED` arrives (warming up
        // `TLS_CONN_ID_BATCH` on this thread), then imports `seed1`.
        let w2 = Arc::new(ServerMetrics::new());
        let early = w2.track_incoming("TUIC v5", peer, "Active");
        let early_id = early.entry().id;
        drop(early);

        let decoded1: MetricsHandoff =
            serde_json::from_str(&serde_json::to_string(&seed1).unwrap()).unwrap();
        w2.import_handoff(decoded1);

        // New connections on Worker 2 must invalidate the stale TLS batch and get IDs > w1_max_id.
        let c2 = w2.track_incoming("TUIC v5", peer, "Active");
        let o2 = w2.track_outgoing(
            "TUIC TCP",
            Arc::clone(&c2.entry().peer_addr),
            "second.example:443",
            "Relaying",
            Some(c2.entry()),
        );
        assert!(c2.entry().id > w1_max_id);
        assert!(c2.entry().id > early_id);
        assert!(o2.entry_opt().unwrap().id > c2.entry().id);

        // Worker 1's long-lived connection closes during drain #1; Worker 2 imports the final delta.
        drop(o2_long);
        drop(c1);
        w2.apply_drain_delta(tracker1.next_delta(&w1, 1001, true));

        // Post-upgrade closed connections and client events on Worker 2 must preserve uptime offset.
        w2.record_client_event("TUIC v5", ClientEventKind::RequestTimeout, peer, "timeout");
        let snap_w2 = w2.snapshot();
        assert!(
            snap_w2.recent_client_events[0].uptime_secs >= 3600,
            "post-upgrade client event uptime must include uptime_offset_secs"
        );

        // Consecutive upgrade #2: Worker 2 hands off to Worker 3 while `o2` is still active.
        let (seed2, mut tracker2) = w2.export_handoff();
        let w3 = Arc::new(ServerMetrics::new());
        let decoded2: MetricsHandoff =
            serde_json::from_str(&serde_json::to_string(&seed2).unwrap()).unwrap();
        w3.import_handoff(decoded2);

        // `o2` closes during drain #2; it must NOT be dropped by `export_closed_since`.
        let o2_id = o2.entry_opt().unwrap().id;
        drop(o2);
        drop(c2);
        w3.apply_drain_delta(tracker2.next_delta(&w2, 1002, true));

        let snap_w3 = w3.snapshot();
        assert!(
            snap_w3
                .recent_closed
                .iter()
                .any(|rec| rec.target == "first.example:443"),
            "closed connection inherited from worker 1 seed must survive upgrade #2"
        );
        assert!(
            snap_w3
                .recent_closed
                .iter()
                .any(|rec| rec.target == "long.example:443"),
            "closed connection inherited from worker 1 drain delta must survive upgrade #2"
        );
        let closed_o2 = snap_w3
            .recent_closed
            .iter()
            .find(|rec| rec.id == o2_id)
            .expect("worker 2 draining closed connection must survive consecutive upgrade #2");
        assert!(
            closed_o2.closed_uptime_secs >= 3600,
            "post-upgrade closed_uptime_secs must include uptime_offset_secs"
        );
    }

    #[test]
    fn drain_delta_tracker_preserves_long_lived_closed_connections_across_ticks() {
        let w1 = Arc::new(ServerMetrics::new());
        let peer: SocketAddr = "198.51.100.88:50000".parse().unwrap();
        let inc = w1.track_incoming("Trojan", peer, "Active");

        // Open long-lived A first (lower open-time ID), then short-lived B (higher open-time ID).
        let out_a = w1.track_outgoing(
            "Trojan TCP",
            peer.to_string(),
            "long.example:443",
            "Relaying",
            Some(inc.entry()),
        );
        let id_a = out_a.entry_opt().unwrap().id;
        let out_b = w1.track_outgoing(
            "Trojan TCP",
            peer.to_string(),
            "short.example:443",
            "Relaying",
            Some(inc.entry()),
        );
        let id_b = out_b.entry_opt().unwrap().id;
        assert!(id_b > id_a);

        // B closes BEFORE upgrade handoff; A stays open and closes during drain.
        drop(out_b);
        let (seed, mut tracker) = w1.export_handoff();
        let w2 = Arc::new(ServerMetrics::new());
        w2.import_handoff(seed);

        drop(out_a);
        drop(inc);
        let final_delta = tracker.next_delta(&w1, 9999, true);
        assert!(
            final_delta.new_closed.iter().any(|c| c.id == id_a),
            "long-lived draining connection A (id={id_a}) must appear in drain delta even when newer B (id={id_b}) closed earlier"
        );
        w2.apply_drain_delta(final_delta);
        assert!(
            w2.snapshot().recent_closed.iter().any(|c| c.id == id_a),
            "worker 2 recent_closed must contain draining connection A"
        );
    }
}
