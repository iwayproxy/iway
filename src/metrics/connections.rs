use std::borrow::Cow;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

use parking_lot::RwLock;
use serde::Serialize;

use super::{ServerMetrics, truncate_detail};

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
    pub peer_addr: Arc<str>,
    pub started_at: Instant,
    pub(super) state: RwLock<Cow<'static, str>>,
    pub active_streams: AtomicUsize,
    pub bytes_tx: Arc<AtomicU64>,
    pub bytes_rx: Arc<AtomicU64>,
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

pub struct OutgoingConnEntry {
    pub id: u64,
    pub incoming_id: Option<u64>,
    pub protocol: &'static str,
    pub client_addr: Arc<str>,
    pub started_at: Instant,
    pub(super) target: RwLock<Cow<'static, str>>,
    pub(super) resolved_addr: RwLock<Option<SocketAddr>>,
    pub(super) state: RwLock<Cow<'static, str>>,
    pub(super) failure_reason: RwLock<Option<String>>,
    pub bytes_tx: Arc<AtomicU64>,
    pub bytes_rx: Arc<AtomicU64>,
}

impl OutgoingConnEntry {
    pub(super) fn snapshot(&self, now: Instant) -> OutgoingConnectionSnapshot {
        OutgoingConnectionSnapshot {
            id: self.id,
            incoming_id: self.incoming_id,
            protocol: self.protocol,
            client_addr: self.client_addr.to_string(),
            target: self.target.read().to_string(),
            resolved_addr: self.resolved_addr.read().map(|addr| addr.to_string()),
            state: self.state.read().to_string(),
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

    pub fn set_state(&self, state: impl Into<Cow<'static, str>>) {
        *self.entry.state.write() = state.into();
    }

    pub fn set_target(&self, target: impl Into<Cow<'static, str>>) {
        let target = target.into();
        if self.entry.target.read().as_ref() == target.as_ref() {
            return;
        }
        *self.entry.target.write() = target;
    }

    pub fn resolved_addr_matches(&self, addr: SocketAddr) -> bool {
        *self.entry.resolved_addr.read() == Some(addr)
    }

    pub fn set_resolved_addr(&self, addr: SocketAddr) {
        if *self.entry.resolved_addr.read() == Some(addr) {
            return;
        }
        *self.entry.resolved_addr.write() = Some(addr);
    }

    pub fn mark_failed(&self, reason: impl Into<String>) {
        let msg = truncate_detail(reason.into(), 96);
        *self.entry.state.write() = Cow::Borrowed("Failed");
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
            client_addr: self.entry.client_addr.to_string(),
            target: self.entry.target.read().to_string(),
            resolved_addr: self.entry.resolved_addr.read().map(|addr| addr.to_string()),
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
