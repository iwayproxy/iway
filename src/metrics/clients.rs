use std::borrow::Cow;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::Instant;

use serde::Serialize;

use crate::common::evict_batch_by_key;

use super::connections::ActiveBytesByIp;

use super::{
    MAX_SNAPSHOT_CONNECTIONS, MAX_TRACKED_CLIENTS, RECENT_CLIENT_EVENTS_CAPACITY, ServerMetrics,
    push_bounded_front, truncate_detail, unix_now_secs,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientEventKind {
    HandshakeFailed,
    AuthFailed,
    PlaintextProbe,
    TlsFallback,
    RequestTimeout,
    AclBlocked,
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
            ClientEventKind::AclBlocked => "ACL Blocked",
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

const PROTO_BITS: [(&str, u8); 2] = [("TUIC v5", 1 << 0), ("Trojan", 1 << 1)];

pub(super) struct ClientProfile {
    protocols_mask: AtomicU8,
    pub(super) first_seen_secs: u64,
    pub(super) last_seen_secs: AtomicU64,
    pub(super) total_connections: AtomicU64,
    pub(super) auth_successes: AtomicU64,
    pub(super) auth_failures: u64,
    pub(super) handshake_failures: u64,
    pub(super) fallbacks: u64,
    pub(super) closed_bytes_tx: AtomicU64,
    pub(super) closed_bytes_rx: AtomicU64,
    pub(super) last_event: Cow<'static, str>,
}

impl ClientProfile {
    #[inline]
    fn proto_bit(protocol: &str) -> u8 {
        PROTO_BITS
            .iter()
            .find_map(|&(name, bit)| (name == protocol).then_some(bit))
            .unwrap_or(0)
    }

    pub(super) fn new(
        now_secs: u64,
        protocol: &'static str,
        last_event: Cow<'static, str>,
    ) -> Self {
        Self {
            protocols_mask: AtomicU8::new(Self::proto_bit(protocol)),
            first_seen_secs: now_secs,
            last_seen_secs: AtomicU64::new(now_secs),
            total_connections: AtomicU64::new(0),
            auth_successes: AtomicU64::new(0),
            auth_failures: 0,
            handshake_failures: 0,
            fallbacks: 0,
            closed_bytes_tx: AtomicU64::new(0),
            closed_bytes_rx: AtomicU64::new(0),
            last_event,
        }
    }

    #[inline]
    pub(super) fn mark_protocol(&self, protocol: &'static str) {
        let bit = Self::proto_bit(protocol);
        if bit != 0 && (self.protocols_mask.load(Ordering::Relaxed) & bit) == 0 {
            self.protocols_mask.fetch_or(bit, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(super) fn touch_connection(&self, now_secs: u64, protocol: &'static str) {
        self.mark_protocol(protocol);
        if self.last_seen_secs.load(Ordering::Relaxed) < now_secs {
            self.last_seen_secs.fetch_max(now_secs, Ordering::Relaxed);
        }
        self.total_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn snapshot(
        &self,
        ip: IpAddr,
        active_tx: u64,
        active_rx: u64,
        ban_expires_secs: Option<u64>,
    ) -> ClientProfileSnapshot {
        let mask = self.protocols_mask.load(Ordering::Relaxed);
        let mut protocols = Vec::with_capacity(mask.count_ones() as usize);
        for &(name, bit) in &PROTO_BITS {
            if (mask & bit) != 0 {
                protocols.push(name);
            }
        }
        ClientProfileSnapshot {
            ip: ip.to_string(),
            protocols,
            first_seen_secs: self.first_seen_secs,
            last_seen_secs: self.last_seen_secs.load(Ordering::Relaxed),
            total_connections: self.total_connections.load(Ordering::Relaxed),
            auth_successes: self.auth_successes.load(Ordering::Relaxed),
            auth_failures: self.auth_failures,
            handshake_failures: self.handshake_failures,
            fallbacks: self.fallbacks,
            bytes_tx: self
                .closed_bytes_tx
                .load(Ordering::Relaxed)
                .saturating_add(active_tx),
            bytes_rx: self
                .closed_bytes_rx
                .load(Ordering::Relaxed)
                .saturating_add(active_rx),
            is_banned: ban_expires_secs.is_some(),
            ban_expires_secs,
            last_event: self.last_event.clone().into_owned(),
        }
    }
}

impl ServerMetrics {
    pub(super) fn push_client_event(&self, event: ClientEventSnapshot) {
        push_bounded_front(
            &mut self.recent_client_events.write(),
            RECENT_CLIENT_EVENTS_CAPACITY,
            event,
        );
    }

    pub(super) fn ensure_client_capacity(&self, ip: IpAddr) {
        if self.clients.len() < MAX_TRACKED_CLIENTS || self.clients.contains_key(&ip) {
            return;
        }
        // Amortized O(1) batch eviction: remove the oldest ~5% (at least 1) so sustained
        // unique-IP churn does not scan all 1,024 entries on every single insert.
        evict_batch_by_key(&self.clients, MAX_TRACKED_CLIENTS, |profile| {
            profile.last_seen_secs.load(Ordering::Relaxed)
        });
    }

    /// Fast read-lock upsert helper for repeat clients where updates are purely atomic.
    #[inline(always)]
    fn with_client_read(
        &self,
        ip: IpAddr,
        protocol: &'static str,
        initial_event: &'static str,
        update: impl Fn(&ClientProfile, u64),
    ) {
        let ip = ip.to_canonical();
        let now_secs = self.fast_unix_secs();
        if let Some(entry) = self.clients.get(&ip) {
            update(&entry, now_secs);
            return;
        }
        self.ensure_client_capacity(ip);
        let entry = self.clients.entry(ip).or_insert_with(|| {
            ClientProfile::new(now_secs, protocol, Cow::Borrowed(initial_event))
        });
        update(&entry, now_secs);
    }

    /// Mutable upsert helper for client updates that touch non-atomic fields like `last_event`.
    pub(super) fn with_client_mut(
        &self,
        ip: IpAddr,
        now_secs: u64,
        protocol: &'static str,
        initial_event: Cow<'static, str>,
        update: impl FnOnce(&mut ClientProfile),
    ) {
        if let Some(mut entry) = self.clients.get_mut(&ip) {
            update(&mut entry);
            return;
        }
        self.ensure_client_capacity(ip);
        let mut entry = self
            .clients
            .entry(ip)
            .or_insert_with(|| ClientProfile::new(now_secs, protocol, initial_event));
        update(&mut entry);
    }

    pub(super) fn add_client_closed_bytes(
        &self,
        ip: IpAddr,
        protocol: &'static str,
        tx: u64,
        rx: u64,
    ) {
        self.with_client_read(ip, protocol, "Closed", |entry, _| {
            entry.mark_protocol(protocol);
            entry.closed_bytes_tx.fetch_add(tx, Ordering::Relaxed);
            entry.closed_bytes_rx.fetch_add(rx, Ordering::Relaxed);
        });
    }

    pub fn record_client_connection(&self, ip: IpAddr, protocol: &'static str) {
        self.with_client_read(ip, protocol, "Connected", |entry, now_secs| {
            entry.touch_connection(now_secs, protocol);
        });
    }

    pub fn record_client_auth_success(&self, ip: IpAddr, protocol: &'static str) {
        let ip = ip.to_canonical();
        let now_secs = self.fast_unix_secs();
        // Valid authentication proves the client has legitimate credentials; clear any prior auth failure window.
        self.security.clear_failure_window(ip);
        // Shared-read fast path: steady-state repeat authentications only touch atomic fields
        // when `last_event` is already `"Authenticated"`, avoiding shard write locks and
        // `ensure_client_capacity()`'s full-table `len()` scan.
        if let Some(entry) = self.clients.get(&ip) {
            entry.mark_protocol(protocol);
            if entry.last_seen_secs.load(Ordering::Relaxed) < now_secs {
                entry.last_seen_secs.fetch_max(now_secs, Ordering::Relaxed);
            }
            entry.auth_successes.fetch_add(1, Ordering::Relaxed);
            if entry.last_event.as_ref() == "Authenticated" {
                return;
            }
            drop(entry);
            if let Some(mut entry) = self.clients.get_mut(&ip) {
                entry.last_event = Cow::Borrowed("Authenticated");
                return;
            }
        }
        self.with_client_mut(
            ip,
            now_secs,
            protocol,
            Cow::Borrowed("Authenticated"),
            |entry| {
                entry.mark_protocol(protocol);
                if entry.last_seen_secs.load(Ordering::Relaxed) < now_secs {
                    entry.last_seen_secs.fetch_max(now_secs, Ordering::Relaxed);
                }
                entry.auth_successes.fetch_add(1, Ordering::Relaxed);
                entry.last_event = Cow::Borrowed("Authenticated");
            },
        );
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

        self.with_client_mut(ip, now_secs, protocol, Cow::Borrowed(event_type), |entry| {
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
                Cow::Borrowed(event_type)
            } else {
                Cow::Owned(format!("{event_type}: {detail}"))
            };
        });

        self.push_client_event(ClientEventSnapshot {
            id: self.next_event_id.fetch_add(1, Ordering::Relaxed),
            timestamp_secs: now_secs,
            uptime_secs,
            protocol,
            event_type,
            client_ip: ip.to_string(),
            client_addr: peer_addr.to_string(),
            detail,
        });

        // Only repeated authentication failures (invalid password/token/UUID) trigger auto-ban;
        // transient network errors (handshake timeouts/resets, request timeouts) must never ban users.
        if kind == ClientEventKind::AuthFailed {
            self.maybe_trigger_auto_ban(ip, now, protocol);
        }
    }

    pub(super) fn snapshot_clients(
        &self,
        now: Instant,
        now_secs: u64,
        active_bytes_by_ip: &ActiveBytesByIp,
    ) -> (Vec<ClientProfileSnapshot>, Vec<ClientEventSnapshot>) {
        let has_active_bans = self.security.has_active_bans();
        let mut ranked: Vec<(IpAddr, Option<u64>, u64, u64)> = self
            .clients
            .iter()
            .map(|entry| {
                let ip = *entry.key();
                let profile = entry.value();
                let ban_expires_secs = if has_active_bans {
                    self.security.ban_expires_unix(ip, now, now_secs)
                } else {
                    None
                };
                let last_seen = profile.last_seen_secs.load(Ordering::Relaxed);
                let failures = profile.auth_failures + profile.handshake_failures;
                (ip, ban_expires_secs, last_seen, failures)
            })
            .collect();

        let sort_key =
            |&(_, ban_expires, last_seen, failures): &(IpAddr, Option<u64>, u64, u64)| {
                (
                    std::cmp::Reverse(ban_expires.is_some()),
                    std::cmp::Reverse(last_seen),
                    std::cmp::Reverse(failures),
                )
            };
        if ranked.len() > MAX_SNAPSHOT_CONNECTIONS {
            ranked.select_nth_unstable_by_key(MAX_SNAPSHOT_CONNECTIONS, sort_key);
            ranked.truncate(MAX_SNAPSHOT_CONNECTIONS);
        }
        ranked.sort_unstable_by_key(sort_key);

        let clients: Vec<ClientProfileSnapshot> = ranked
            .into_iter()
            .filter_map(|(ip, ban_expires_secs, _, _)| {
                let entry = self.clients.get(&ip)?;
                let (active_tx, active_rx) = active_bytes_by_ip.get(&ip).copied().unwrap_or((0, 0));
                Some(
                    entry
                        .value()
                        .snapshot(ip, active_tx, active_rx, ban_expires_secs),
                )
            })
            .collect();

        let recent_client_events = self.recent_client_events.read().iter().cloned().collect();
        (clients, recent_client_events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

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
