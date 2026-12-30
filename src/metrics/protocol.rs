use std::ops::Deref;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use serde::Serialize;

use crate::common::{CachePadded, ShardedCounter};
use crate::metrics::OutgoingConnGuard;

/// RAII guard that increments an active counter on creation and decrements on drop,
/// preventing drift on early returns, cancellations, or panics.
pub struct ActiveGuard {
    counter: Arc<CachePadded<AtomicUsize>>,
}

impl ActiveGuard {
    pub fn new(counter: &Arc<CachePadded<AtomicUsize>>) -> Self {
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

/// Shared connection, relay, UDP, and byte counters common to every proxy protocol.
#[derive(Default)]
pub struct ProtocolMetrics {
    pub active_connections: Arc<CachePadded<AtomicUsize>>,
    pub total_connections: AtomicU64,
    pub max_connections: AtomicUsize,
    pub auth_successes: AtomicU64,
    pub active_tcp_relays: Arc<CachePadded<AtomicUsize>>,
    pub total_tcp_relays: AtomicU64,
    pub tcp_dial_failures: AtomicU64,
    pub active_udp_sessions: Arc<CachePadded<AtomicUsize>>,
    pub total_udp_sessions: AtomicU64,
    pub udp_packets_tx: ShardedCounter,
    pub udp_packets_rx: ShardedCounter,
    pub bytes_tx: Arc<ShardedCounter>,
    pub bytes_rx: Arc<ShardedCounter>,
}

impl ProtocolMetrics {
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

    /// Records outbound UDP datagrams sent to upstream (`bytes_tx` / `udp_packets_tx`).
    #[inline]
    pub fn record_udp_tx(&self, packets: u64, bytes: u64, outgoing: Option<&OutgoingConnGuard>) {
        if packets > 0 {
            self.udp_packets_tx.add(packets);
        }
        if bytes > 0 {
            self.bytes_tx.add(bytes);
            if let Some(guard) = outgoing {
                guard.add_tx(bytes);
            }
        }
    }

    /// Records inbound UDP datagrams received from upstream (`bytes_rx` / `udp_packets_rx`).
    #[inline]
    pub fn record_udp_rx(&self, packets: u64, bytes: u64, outgoing: Option<&OutgoingConnGuard>) {
        if packets > 0 {
            self.udp_packets_rx.add(packets);
        }
        if bytes > 0 {
            self.bytes_rx.add(bytes);
            if let Some(guard) = outgoing {
                guard.add_rx(bytes);
            }
        }
    }

    pub fn snapshot(&self) -> ProtocolSnapshot {
        ProtocolSnapshot {
            active_connections: self.active_connections.load(Ordering::Relaxed),
            total_connections: self.total_connections.load(Ordering::Relaxed),
            max_connections: self.max_connections.load(Ordering::Relaxed),
            auth_successes: self.auth_successes.load(Ordering::Relaxed),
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
pub struct ProtocolSnapshot {
    pub active_connections: usize,
    pub total_connections: u64,
    pub max_connections: usize,
    pub auth_successes: u64,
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

#[derive(Default)]
pub struct TrojanMetrics {
    pub common: ProtocolMetrics,
    pub tls_handshake_failures: AtomicU64,
    pub plaintext_fallbacks: AtomicU64,
    pub tls_fallbacks: AtomicU64,
}

impl Deref for TrojanMetrics {
    type Target = ProtocolMetrics;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.common
    }
}

impl TrojanMetrics {
    pub fn snapshot(&self) -> TrojanSnapshot {
        TrojanSnapshot {
            common: self.common.snapshot(),
            tls_handshake_failures: self.tls_handshake_failures.load(Ordering::Relaxed),
            plaintext_fallbacks: self.plaintext_fallbacks.load(Ordering::Relaxed),
            tls_fallbacks: self.tls_fallbacks.load(Ordering::Relaxed),
        }
    }
}

#[derive(Default)]
pub struct TuicMetrics {
    pub common: ProtocolMetrics,
    pub handshake_failures: AtomicU64,
    pub auth_failures: AtomicU64,
}

impl Deref for TuicMetrics {
    type Target = ProtocolMetrics;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.common
    }
}

impl TuicMetrics {
    pub fn snapshot(&self) -> TuicSnapshot {
        TuicSnapshot {
            common: self.common.snapshot(),
            handshake_failures: self.handshake_failures.load(Ordering::Relaxed),
            auth_failures: self.auth_failures.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TrojanSnapshot {
    #[serde(flatten)]
    pub common: ProtocolSnapshot,
    pub tls_handshake_failures: u64,
    pub plaintext_fallbacks: u64,
    pub tls_fallbacks: u64,
}

impl Deref for TrojanSnapshot {
    type Target = ProtocolSnapshot;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.common
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TuicSnapshot {
    #[serde(flatten)]
    pub common: ProtocolSnapshot,
    pub handshake_failures: u64,
    pub auth_failures: u64,
}

impl Deref for TuicSnapshot {
    type Target = ProtocolSnapshot;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.common
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_guard_tracks_lifecycle_accurately() {
        let tuic = TuicMetrics::default();
        assert_eq!(tuic.active_connections.load(Ordering::Relaxed), 0);
        {
            let _g1 = tuic.track_connection();
            let _g2 = tuic.track_connection();
            assert_eq!(tuic.active_connections.load(Ordering::Relaxed), 2);
            assert_eq!(tuic.total_connections.load(Ordering::Relaxed), 2);
        }
        assert_eq!(tuic.active_connections.load(Ordering::Relaxed), 0);
        assert_eq!(tuic.total_connections.load(Ordering::Relaxed), 2);
    }
}
