use std::borrow::Cow;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

use dashmap::DashMap;
use parking_lot::RwLock;
use serde::Serialize;

use crate::common::FxBuildHasher;

use super::{
    MAX_SNAPSHOT_CONNECTIONS, RECENT_CLOSED_CAPACITY, ServerMetrics, push_bounded_front,
    truncate_detail,
};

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

pub(super) struct ClosedConnectionRecord {
    id: u64,
    incoming_id: Option<u64>,
    protocol: &'static str,
    client_addr: Arc<str>,
    target: Cow<'static, str>,
    resolved_addr: Option<SocketAddr>,
    failure_reason: Option<String>,
    bytes_tx: u64,
    bytes_rx: u64,
    duration_ms: u64,
    closed_uptime_secs: u64,
}

impl ClosedConnectionRecord {
    fn to_snapshot(&self) -> ClosedConnectionSnapshot {
        let outcome = match self.failure_reason.as_deref() {
            Some(reason) => format!("Failed: {reason}"),
            None => "Closed".to_string(),
        };
        ClosedConnectionSnapshot {
            id: self.id,
            incoming_id: self.incoming_id,
            protocol: self.protocol,
            client_addr: self.client_addr.to_string(),
            target: self.target.to_string(),
            resolved_addr: self.resolved_addr.map(|addr| addr.to_string()),
            outcome,
            bytes_tx: self.bytes_tx,
            bytes_rx: self.bytes_rx,
            duration_ms: self.duration_ms,
            closed_uptime_secs: self.closed_uptime_secs,
        }
    }
}

pub struct IncomingConnEntry {
    pub id: u64,
    pub protocol: &'static str,
    pub peer_ip: IpAddr,
    pub peer_addr: Arc<str>,
    pub started_at: Instant,
    pub(super) state: RwLock<Cow<'static, str>>,
    pub active_streams: AtomicUsize,
    pub bytes_tx: AtomicU64,
    pub bytes_rx: AtomicU64,
}

impl IncomingConnEntry {
    pub fn set_state(&self, state: impl Into<Cow<'static, str>>) {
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

    pub(super) fn snapshot(&self, now: Instant) -> IncomingConnectionSnapshot {
        IncomingConnectionSnapshot {
            id: self.id,
            protocol: self.protocol,
            peer_addr: self.peer_addr.to_string(),
            state: self.state.read().to_string(),
            active_streams: self.active_streams.load(Ordering::Relaxed),
            bytes_tx: self.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.bytes_rx.load(Ordering::Relaxed),
            duration_secs: now.saturating_duration_since(self.started_at).as_secs(),
        }
    }
}

pub struct IncomingConnGuard {
    pub(super) metrics: Arc<ServerMetrics>,
    pub(super) entry: Arc<IncomingConnEntry>,
}

impl IncomingConnGuard {
    pub fn id(&self) -> u64 {
        self.entry.id
    }

    pub fn entry(&self) -> Arc<IncomingConnEntry> {
        Arc::clone(&self.entry)
    }

    pub fn set_state(&self, state: impl Into<Cow<'static, str>>) {
        self.entry.set_state(state);
    }
}

impl Drop for IncomingConnGuard {
    fn drop(&mut self) {
        // Remove from `incoming_connections` BEFORE transferring totals into `closed_bytes_*`
        // so concurrent `snapshot_clients()` never double-counts the connection's bytes.
        self.metrics.incoming_connections.remove(&self.entry.id);
        let tx = self.entry.bytes_tx.load(Ordering::Relaxed);
        let rx = self.entry.bytes_rx.load(Ordering::Relaxed);
        if tx > 0 || rx > 0 {
            self.metrics
                .add_client_closed_bytes(self.entry.peer_ip, self.entry.protocol, tx, rx);
        }
    }
}

struct OutgoingConnDetail {
    target: Cow<'static, str>,
    resolved_addr: Option<SocketAddr>,
    state: Cow<'static, str>,
    failure_reason: Option<String>,
}

pub struct OutgoingConnEntry {
    pub id: u64,
    pub incoming_id: Option<u64>,
    pub protocol: &'static str,
    pub client_addr: Arc<str>,
    pub started_at: Instant,
    detail: RwLock<OutgoingConnDetail>,
    pub bytes_tx: AtomicU64,
    pub bytes_rx: AtomicU64,
}

impl OutgoingConnEntry {
    #[inline]
    pub fn add_tx(&self, bytes: u64) {
        if bytes > 0 {
            self.bytes_tx.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn add_rx(&self, bytes: u64) {
        if bytes > 0 {
            self.bytes_rx.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    pub(super) fn snapshot(&self, now: Instant) -> OutgoingConnectionSnapshot {
        let detail = self.detail.read();
        OutgoingConnectionSnapshot {
            id: self.id,
            incoming_id: self.incoming_id,
            protocol: self.protocol,
            client_addr: self.client_addr.to_string(),
            target: detail.target.to_string(),
            resolved_addr: detail.resolved_addr.map(|addr| addr.to_string()),
            state: detail.state.to_string(),
            bytes_tx: self.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.bytes_rx.load(Ordering::Relaxed),
            duration_secs: now.saturating_duration_since(self.started_at).as_secs(),
        }
    }
}

pub struct OutgoingConnGuard {
    pub(super) metrics: Arc<ServerMetrics>,
    pub(super) entry: Arc<OutgoingConnEntry>,
    pub(super) parent: Option<Arc<IncomingConnEntry>>,
}

impl OutgoingConnGuard {
    pub fn id(&self) -> u64 {
        self.entry.id
    }

    pub fn entry(&self) -> Arc<OutgoingConnEntry> {
        Arc::clone(&self.entry)
    }

    pub fn parent(&self) -> Option<Arc<IncomingConnEntry>> {
        self.parent.as_ref().map(Arc::clone)
    }

    pub fn set_state(&self, state: impl Into<Cow<'static, str>>) {
        self.entry.detail.write().state = state.into();
    }

    pub fn set_target(&self, target: impl Into<Cow<'static, str>>) {
        let target = target.into();
        if self.entry.detail.read().target.as_ref() == target.as_ref() {
            return;
        }
        self.entry.detail.write().target = target;
    }

    pub fn resolved_addr_matches(&self, addr: SocketAddr) -> bool {
        self.entry.detail.read().resolved_addr == Some(addr)
    }

    pub fn set_resolved_addr(&self, addr: SocketAddr) {
        if self.resolved_addr_matches(addr) {
            return;
        }
        self.entry.detail.write().resolved_addr = Some(addr);
    }

    pub fn set_resolved_addr_and_state(
        &self,
        addr: SocketAddr,
        state: impl Into<Cow<'static, str>>,
    ) {
        let mut detail = self.entry.detail.write();
        detail.resolved_addr = Some(addr);
        detail.state = state.into();
    }

    pub fn mark_failed(&self, reason: impl Into<String>) {
        let msg = truncate_detail(reason.into(), 96);
        let mut detail = self.entry.detail.write();
        detail.state = Cow::Borrowed("Failed");
        detail.failure_reason = Some(msg);
    }

    pub fn add_tx(&self, bytes: u64) {
        if bytes > 0 {
            self.entry.add_tx(bytes);
            if let Some(parent) = &self.parent {
                parent.add_tx(bytes);
            }
        }
    }

    pub fn add_rx(&self, bytes: u64) {
        if bytes > 0 {
            self.entry.add_rx(bytes);
            if let Some(parent) = &self.parent {
                parent.add_rx(bytes);
            }
        }
    }
}

impl Drop for OutgoingConnGuard {
    fn drop(&mut self) {
        self.metrics.outgoing_connections.remove(&self.entry.id);
        if let Some(parent) = &self.parent {
            parent.active_streams.fetch_sub(1, Ordering::Relaxed);
        }

        let now = Instant::now();
        let (target, resolved_addr, failure_reason) =
            if let Some(entry) = Arc::get_mut(&mut self.entry) {
                let detail = entry.detail.get_mut();
                (
                    std::mem::replace(&mut detail.target, Cow::Borrowed("")),
                    detail.resolved_addr,
                    detail.failure_reason.take(),
                )
            } else {
                let mut detail = self.entry.detail.write();
                (
                    std::mem::replace(&mut detail.target, Cow::Borrowed("")),
                    detail.resolved_addr,
                    detail.failure_reason.take(),
                )
            };
        let record = ClosedConnectionRecord {
            id: self.entry.id,
            incoming_id: self.entry.incoming_id,
            protocol: self.entry.protocol,
            client_addr: Arc::clone(&self.entry.client_addr),
            target,
            resolved_addr,
            failure_reason,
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

fn top_entries_by_id<E, S>(
    mut entries: Vec<(u64, Arc<E>)>,
    to_snapshot: impl Fn(&E) -> S,
) -> Vec<S> {
    if entries.len() > MAX_SNAPSHOT_CONNECTIONS {
        entries
            .select_nth_unstable_by_key(MAX_SNAPSHOT_CONNECTIONS, |&(id, _)| std::cmp::Reverse(id));
        entries.truncate(MAX_SNAPSHOT_CONNECTIONS);
    }
    entries.sort_unstable_by_key(|&(id, _)| std::cmp::Reverse(id));
    entries.into_iter().map(|(_, e)| to_snapshot(&e)).collect()
}

fn snapshot_top_by_id<E, S>(
    map: &DashMap<u64, Arc<E>, FxBuildHasher>,
    to_snapshot: impl Fn(&E) -> S,
) -> Vec<S> {
    let entries: Vec<(u64, Arc<E>)> = map
        .iter()
        .map(|entry| (*entry.key(), Arc::clone(entry.value())))
        .collect();
    top_entries_by_id(entries, to_snapshot)
}

pub(super) type ActiveBytesByIp = HashMap<IpAddr, (u64, u64), FxBuildHasher>;

pub(super) struct ConnectionsSnapshot {
    pub(super) incoming: Vec<IncomingConnectionSnapshot>,
    pub(super) outgoing: Vec<OutgoingConnectionSnapshot>,
    pub(super) recent_closed: Vec<ClosedConnectionSnapshot>,
    pub(super) active_bytes_by_ip: ActiveBytesByIp,
}

impl ServerMetrics {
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
            bytes_tx: AtomicU64::new(0),
            bytes_rx: AtomicU64::new(0),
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
            detail: RwLock::new(OutgoingConnDetail {
                target: target.into(),
                resolved_addr: None,
                state: initial_state.into(),
                failure_reason: None,
            }),
            bytes_tx: AtomicU64::new(0),
            bytes_rx: AtomicU64::new(0),
        });
        self.outgoing_connections.insert(id, Arc::clone(&entry));
        OutgoingConnGuard {
            metrics: Arc::clone(self),
            entry,
            parent,
        }
    }

    pub(super) fn push_closed_connection(&self, record: ClosedConnectionRecord) {
        push_bounded_front(
            &mut self.recent_closed.write(),
            RECENT_CLOSED_CAPACITY,
            record,
        );
    }

    pub(super) fn snapshot_connections(&self, now: Instant) -> ConnectionsSnapshot {
        let mut active_bytes_by_ip = ActiveBytesByIp::with_hasher(FxBuildHasher);
        let mut incoming_entries: Vec<(u64, Arc<IncomingConnEntry>)> = Vec::new();
        for entry in self.incoming_connections.iter() {
            let e = entry.value();
            let tx = e.bytes_tx.load(Ordering::Relaxed);
            let rx = e.bytes_rx.load(Ordering::Relaxed);
            if tx > 0 || rx > 0 {
                let totals = active_bytes_by_ip.entry(e.peer_ip).or_insert((0, 0));
                totals.0 = totals.0.saturating_add(tx);
                totals.1 = totals.1.saturating_add(rx);
            }
            incoming_entries.push((*entry.key(), Arc::clone(e)));
        }
        let incoming = top_entries_by_id(incoming_entries, |e| e.snapshot(now));
        let outgoing = snapshot_top_by_id(&self.outgoing_connections, |e| e.snapshot(now));
        let recent_closed = self
            .recent_closed
            .read()
            .iter()
            .map(ClosedConnectionRecord::to_snapshot)
            .collect();
        ConnectionsSnapshot {
            incoming,
            outgoing,
            recent_closed,
            active_bytes_by_ip,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
