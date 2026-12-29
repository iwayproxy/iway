use std::borrow::Cow;
use std::cell::UnsafeCell;
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::time::Instant;

use parking_lot::RwLock;
use serde::Serialize;

use crate::common::{FxBuildHasher, truncate_detail, unix_now_secs};

use super::connections::ActiveBytesByIp;

use super::{
    MAX_SNAPSHOT_CONNECTIONS, MAX_TRACKED_CLIENTS, RECENT_CLIENT_EVENTS_CAPACITY, ServerMetrics,
    push_bounded_front,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientEventKind {
    HandshakeFailed,
    AuthFailed,
    PlaintextProbe,
    TlsFallback,
    RequestTimeout,
    AclBlocked,
    ConnectionLimited,
}

impl ClientEventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ClientEventKind::HandshakeFailed => "Handshake Failed",
            ClientEventKind::AuthFailed => "Auth Failed",
            ClientEventKind::PlaintextProbe => "Plaintext Probe",
            ClientEventKind::TlsFallback => "TLS Fallback",
            ClientEventKind::RequestTimeout => "Request Timeout",
            ClientEventKind::AclBlocked => "Local Blocked",
            ClientEventKind::ConnectionLimited => "Conn Limited",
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
    #[serde(serialize_with = "super::serialize_arc_str")]
    pub ip: Arc<str>,
    pub protocols: &'static [&'static str],
    pub first_seen_secs: u64,
    pub last_seen_secs: u64,
    pub total_connections: u64,
    pub auth_successes: u64,
    pub auth_failures: u64,
    pub handshake_failures: u64,
    pub fallbacks: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub last_event: Cow<'static, str>,
}

const PROTO_TABLE: [&[&str]; 4] = [&[], &["TUIC v5"], &["Trojan"], &["TUIC v5", "Trojan"]];

const CLIENT_EVENT_CONNECTED: u8 = 0;
const CLIENT_EVENT_AUTHENTICATED: u8 = 1;
const CLIENT_EVENT_CLOSED: u8 = 2;
const CLIENT_EVENT_CUSTOM: u8 = 3;

#[inline(always)]
fn encode_client_event_code(s: &str) -> u8 {
    match s {
        "Connected" => CLIENT_EVENT_CONNECTED,
        "Authenticated" => CLIENT_EVENT_AUTHENTICATED,
        "Closed" => CLIENT_EVENT_CLOSED,
        _ => CLIENT_EVENT_CUSTOM,
    }
}

#[inline(always)]
fn decode_client_event_code(code: u8) -> Option<&'static str> {
    match code {
        CLIENT_EVENT_CONNECTED => Some("Connected"),
        CLIENT_EVENT_AUTHENTICATED => Some("Authenticated"),
        CLIENT_EVENT_CLOSED => Some("Closed"),
        _ => None,
    }
}

pub(super) struct ClientProfile {
    pub(super) ip_str: Arc<str>,
    pub(super) protocols_mask: AtomicU8,
    pub(super) first_seen_secs: u64,
    pub(super) last_seen_secs: AtomicU64,
    pub(super) total_connections: AtomicU64,
    pub(super) auth_successes: AtomicU64,
    pub(super) auth_failures: AtomicU64,
    pub(super) handshake_failures: AtomicU64,
    pub(super) fallbacks: AtomicU64,
    pub(super) closed_bytes_tx: AtomicU64,
    pub(super) closed_bytes_rx: AtomicU64,
    pub(super) last_event_code: AtomicU8,
    pub(super) last_event_custom: RwLock<Cow<'static, str>>,
    pub(super) evicted: AtomicBool,
}

impl ClientProfile {
    #[inline(always)]
    fn proto_bit(protocol: &str) -> u8 {
        if protocol == "TUIC v5" {
            1 << 0
        } else if protocol == "Trojan" {
            1 << 1
        } else {
            0
        }
    }

    pub(super) fn new(
        ip: IpAddr,
        now_secs: u64,
        protocol: &'static str,
        last_event: Cow<'static, str>,
    ) -> Self {
        let code = encode_client_event_code(last_event.as_ref());
        let custom = if code == CLIENT_EVENT_CUSTOM {
            last_event
        } else {
            Cow::Borrowed("")
        };
        Self {
            ip_str: Arc::from(ip.to_string()),
            protocols_mask: AtomicU8::new(Self::proto_bit(protocol)),
            first_seen_secs: now_secs,
            last_seen_secs: AtomicU64::new(now_secs),
            total_connections: AtomicU64::new(0),
            auth_successes: AtomicU64::new(0),
            auth_failures: AtomicU64::new(0),
            handshake_failures: AtomicU64::new(0),
            fallbacks: AtomicU64::new(0),
            closed_bytes_tx: AtomicU64::new(0),
            closed_bytes_rx: AtomicU64::new(0),
            last_event_code: AtomicU8::new(code),
            last_event_custom: RwLock::new(custom),
            evicted: AtomicBool::new(false),
        }
    }

    #[inline]
    pub(super) fn set_last_event(&self, event: Cow<'static, str>) {
        let code = encode_client_event_code(event.as_ref());
        if code != CLIENT_EVENT_CUSTOM {
            self.last_event_code.store(code, Ordering::Release);
            return;
        }
        *self.last_event_custom.write() = event;
        self.last_event_code
            .store(CLIENT_EVENT_CUSTOM, Ordering::Release);
    }

    #[inline(always)]
    pub(super) fn mark_protocol(&self, protocol: &'static str) {
        let bit = Self::proto_bit(protocol);
        if bit != 0 && (self.protocols_mask.load(Ordering::Relaxed) & bit) == 0 {
            self.protocols_mask.fetch_or(bit, Ordering::Relaxed);
        }
    }

    #[inline(always)]
    pub(super) fn touch_connection(&self, now_secs: u64, protocol: &'static str) {
        self.mark_protocol(protocol);
        if self.last_seen_secs.load(Ordering::Relaxed) < now_secs {
            self.last_seen_secs.fetch_max(now_secs, Ordering::Relaxed);
        }
        self.total_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn snapshot(&self, active_tx: u64, active_rx: u64) -> ClientProfileSnapshot {
        let mask = self.protocols_mask.load(Ordering::Relaxed);
        let protocols = PROTO_TABLE[(mask & 0b11) as usize];
        let code = self.last_event_code.load(Ordering::Acquire);
        let last_event = match decode_client_event_code(code) {
            Some(s) => Cow::Borrowed(s),
            None => self.last_event_custom.read().clone(),
        };
        ClientProfileSnapshot {
            ip: Arc::clone(&self.ip_str),
            protocols,
            first_seen_secs: self.first_seen_secs,
            last_seen_secs: self.last_seen_secs.load(Ordering::Relaxed),
            total_connections: self.total_connections.load(Ordering::Relaxed),
            auth_successes: self.auth_successes.load(Ordering::Relaxed),
            auth_failures: self.auth_failures.load(Ordering::Relaxed),
            handshake_failures: self.handshake_failures.load(Ordering::Relaxed),
            fallbacks: self.fallbacks.load(Ordering::Relaxed),
            bytes_tx: self
                .closed_bytes_tx
                .load(Ordering::Relaxed)
                .saturating_add(active_tx),
            bytes_rx: self
                .closed_bytes_rx
                .load(Ordering::Relaxed)
                .saturating_add(active_rx),
            last_event,
        }
    }
}

const TLS_CLIENT_CACHE_SLOTS: usize = 4;

struct TlsClientSlot {
    instance_id: u64,
    generation: u64,
    ip: IpAddr,
    profile: Arc<ClientProfile>,
}

struct TlsClientCache {
    slots: [Option<TlsClientSlot>; TLS_CLIENT_CACHE_SLOTS],
    next: usize,
}

impl TlsClientCache {
    const EMPTY: Self = Self {
        slots: [const { None }; TLS_CLIENT_CACHE_SLOTS],
        next: 0,
    };
}

thread_local! {
    static TLS_CLIENT_CACHE: UnsafeCell<TlsClientCache> =
        const { UnsafeCell::new(TlsClientCache::EMPTY) };
}

enum ClientOp {
    Connection {
        now_secs: u64,
        protocol: &'static str,
    },
    AuthSuccess {
        now_secs: u64,
        protocol: &'static str,
    },
    ClosedBytes {
        now_secs: u64,
        protocol: &'static str,
        tx: u64,
        rx: u64,
    },
    Event {
        now_secs: u64,
        protocol: &'static str,
        kind: ClientEventKind,
        event_msg: Cow<'static, str>,
    },
}

impl ServerMetrics {
    pub(super) fn push_client_event(&self, event: ClientEventSnapshot) {
        let evicted = {
            let mut ring = self.recent_client_events.lock();
            let ev = push_bounded_front(&mut ring, RECENT_CLIENT_EVENTS_CAPACITY, event);
            self.recent_events_count
                .store(ring.len(), Ordering::Release);
            ev
        };
        drop(evicted);
    }

    pub(super) fn ensure_client_capacity(&self, ip: IpAddr) {
        if self.clients.len() < MAX_TRACKED_CLIENTS || self.clients.contains_key(&ip) {
            return;
        }
        // Single-flight eviction guard prevents concurrent worker threads from performing
        // redundant full-table scans and repeated TLS cache invalidations under IP floods.
        if self
            .clients_evicting
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        struct EvictReset<'a>(&'a std::sync::atomic::AtomicBool);
        impl Drop for EvictReset<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _reset = EvictReset(&self.clients_evicting);

        if self.clients.len() < MAX_TRACKED_CLIENTS {
            return;
        }
        // Amortized O(1) batch eviction: remove the oldest ~5% (at least 1) idle clients,
        // NEVER evicting an IP that currently has an active connection in `incoming_connections`.
        let active_ips: HashSet<IpAddr, FxBuildHasher> = self
            .incoming_connections
            .iter()
            .map(|e| e.value().peer_ip)
            .collect();
        let evict_target = (MAX_TRACKED_CLIENTS / 20).max(1);
        let mut candidates: Vec<(u64, IpAddr)> = self
            .clients
            .iter()
            .filter_map(|e| {
                let candidate_ip = *e.key();
                if active_ips.contains(&candidate_ip) {
                    return None;
                }
                Some((
                    e.value().last_seen_secs.load(Ordering::Relaxed),
                    candidate_ip,
                ))
            })
            .collect();
        if candidates.is_empty() {
            return;
        }
        if candidates.len() > evict_target {
            candidates.select_nth_unstable_by_key(evict_target, |(k, _)| *k);
            candidates.truncate(evict_target);
        }
        let mut evicted = 0usize;
        for (_, candidate_ip) in candidates {
            if let Some((_, removed)) = self.clients.remove(&candidate_ip) {
                // Mark evicted immediately so any worker holding a cached `Arc<ClientProfile>`
                // in `TLS_CLIENT_CACHE` notices and falls through to re-insert cleanly.
                removed.evicted.store(true, Ordering::Release);
                evicted += 1;
            }
        }
        if evicted > 0 {
            self.clients_gen.fetch_add(1, Ordering::Release);
        }
    }

    #[cold]
    fn cache_tls_client(&self, ip: IpAddr, profile: &Arc<ClientProfile>, generation: u64) {
        let instance_id = self.instance_id;
        let _ = TLS_CLIENT_CACHE.try_with(|cell| {
            // SAFETY: Leaf thread-local mutation; no re-entrancy into `TLS_CLIENT_CACHE`.
            let cache = unsafe { &mut *cell.get() };
            for slot in cache.slots.iter_mut() {
                if let Some(s) = slot
                    && s.instance_id == instance_id
                    && s.ip == ip
                {
                    s.generation = generation;
                    s.profile = Arc::clone(profile);
                    return;
                }
            }
            let idx = cache.next;
            cache.next = (idx + 1) & (TLS_CLIENT_CACHE_SLOTS - 1);
            cache.slots[idx] = Some(TlsClientSlot {
                instance_id,
                generation,
                ip,
                profile: Arc::clone(profile),
            });
        });
    }

    /// Closed set of leaf updates executed directly against a `ClientProfile` inside the
    /// thread-local cache without cloning `Arc<ClientProfile>` (saving 2 atomic RMWs per warm
    /// accept). Every variant only touches atomic/`RwLock` fields of `ClientProfile` and
    /// cannot re-enter `TLS_CLIENT_CACHE`.
    fn apply_client_op(entry: &ClientProfile, op: ClientOp) {
        match op {
            ClientOp::Connection { now_secs, protocol } => {
                entry.touch_connection(now_secs, protocol);
            }
            ClientOp::AuthSuccess { now_secs, protocol } => {
                entry.mark_protocol(protocol);
                if entry.last_seen_secs.load(Ordering::Relaxed) < now_secs {
                    entry.last_seen_secs.fetch_max(now_secs, Ordering::Relaxed);
                }
                entry.auth_successes.fetch_add(1, Ordering::Relaxed);
                if entry.last_event_code.load(Ordering::Relaxed) != CLIENT_EVENT_AUTHENTICATED {
                    entry
                        .last_event_code
                        .store(CLIENT_EVENT_AUTHENTICATED, Ordering::Release);
                }
            }
            ClientOp::ClosedBytes {
                now_secs,
                protocol,
                tx,
                rx,
            } => {
                entry.mark_protocol(protocol);
                if entry.last_seen_secs.load(Ordering::Relaxed) < now_secs {
                    entry.last_seen_secs.fetch_max(now_secs, Ordering::Relaxed);
                }
                entry.closed_bytes_tx.fetch_add(tx, Ordering::Relaxed);
                entry.closed_bytes_rx.fetch_add(rx, Ordering::Relaxed);
            }
            ClientOp::Event {
                now_secs,
                protocol,
                kind,
                event_msg,
            } => {
                entry.mark_protocol(protocol);
                entry.last_seen_secs.fetch_max(now_secs, Ordering::Relaxed);
                match kind {
                    ClientEventKind::HandshakeFailed => {
                        entry.handshake_failures.fetch_add(1, Ordering::Relaxed);
                    }
                    ClientEventKind::AuthFailed | ClientEventKind::RequestTimeout => {
                        entry.auth_failures.fetch_add(1, Ordering::Relaxed);
                    }
                    ClientEventKind::PlaintextProbe | ClientEventKind::TlsFallback => {
                        entry.fallbacks.fetch_add(1, Ordering::Relaxed);
                    }
                    ClientEventKind::AclBlocked | ClientEventKind::ConnectionLimited => {}
                }
                entry.set_last_event(event_msg);
            }
        }
    }

    /// Lock-free thread-local fast path for repeat clients, falling back to `DashMap` only on
    /// TLS cache miss, thread teardown (`try_with`), or after eviction bumps `clients_gen`.
    #[inline(always)]
    fn with_client_fast(
        &self,
        ip: IpAddr,
        now_secs: u64,
        protocol: &'static str,
        initial_event: Cow<'static, str>,
        op: ClientOp,
    ) {
        let instance_id = self.instance_id;
        let cur_gen = self.clients_gen.load(Ordering::Acquire);
        let mut op_slot = Some(op);
        let hit = TLS_CLIENT_CACHE
            .try_with(|cell| {
                // SAFETY: Leaf thread-local lookup/swap; `apply_client_op` is a closed internal
                // helper that only updates atomic/`RwLock` fields of `ClientProfile` and cannot
                // re-enter `TLS_CLIENT_CACHE` or yield across `.await`.
                let slots = unsafe { &mut (&mut *cell.get()).slots };
                for i in 0..TLS_CLIENT_CACHE_SLOTS {
                    if let Some(slot) = &slots[i]
                        && slot.instance_id == instance_id
                        && slot.ip == ip
                        && slot.generation == cur_gen
                        && !slot.profile.evicted.load(Ordering::Acquire)
                    {
                        if let Some(op) = op_slot.take() {
                            Self::apply_client_op(&slot.profile, op);
                        }
                        if i > 0 {
                            slots.swap(0, i);
                        }
                        return true;
                    }
                }
                false
            })
            .unwrap_or(false);
        if hit {
            return;
        }
        if let Some(op) = op_slot {
            self.with_client_slow(ip, now_secs, protocol, initial_event, cur_gen, op);
        }
    }

    #[cold]
    fn with_client_slow(
        &self,
        ip: IpAddr,
        now_secs: u64,
        protocol: &'static str,
        initial_event: Cow<'static, str>,
        cur_gen: u64,
        op: ClientOp,
    ) {
        if let Some(entry) = self.clients.get(&ip) {
            let profile = Arc::clone(entry.value());
            drop(entry);
            if !profile.evicted.load(Ordering::Acquire) {
                Self::apply_client_op(&profile, op);
                self.cache_tls_client(ip, &profile, cur_gen);
                return;
            }
        }
        self.ensure_client_capacity(ip);
        // Under a multi-core unique-IP flood while another thread is actively evicting, shed
        // new untracked IP connection probes above the hard burst ceiling, but NEVER drop
        // `ClosedBytes` accounting for a client whose real session just finished.
        if !matches!(op, ClientOp::ClosedBytes { .. })
            && self.clients.len() >= MAX_TRACKED_CLIENTS + 128
            && !self.clients.contains_key(&ip)
        {
            return;
        }
        let gen_after = self.clients_gen.load(Ordering::Acquire);
        let profile = {
            let entry = self.clients.entry(ip).or_insert_with(|| {
                Arc::new(ClientProfile::new(ip, now_secs, protocol, initial_event))
            });
            Arc::clone(entry.value())
        };
        Self::apply_client_op(&profile, op);
        self.cache_tls_client(ip, &profile, gen_after);
    }

    pub(super) fn add_client_closed_bytes(
        &self,
        ip: IpAddr,
        protocol: &'static str,
        tx: u64,
        rx: u64,
    ) {
        let ip = ip.to_canonical();
        let now_secs = self.fast_unix_secs();
        self.with_client_fast(
            ip,
            now_secs,
            protocol,
            Cow::Borrowed("Closed"),
            ClientOp::ClosedBytes {
                now_secs,
                protocol,
                tx,
                rx,
            },
        );
    }

    #[inline(always)]
    pub fn record_client_connection(&self, ip: IpAddr, protocol: &'static str) {
        if !self.detailed_tracking_enabled() {
            return;
        }
        let ip = ip.to_canonical();
        let now_secs = self.fast_unix_secs();
        self.with_client_fast(
            ip,
            now_secs,
            protocol,
            Cow::Borrowed("Connected"),
            ClientOp::Connection { now_secs, protocol },
        );
    }

    pub fn record_client_auth_success(&self, ip: IpAddr, protocol: &'static str) {
        if !self.detailed_tracking_enabled() {
            return;
        }
        let ip = ip.to_canonical();
        let now_secs = self.fast_unix_secs();
        self.with_client_fast(
            ip,
            now_secs,
            protocol,
            Cow::Borrowed("Authenticated"),
            ClientOp::AuthSuccess { now_secs, protocol },
        );
    }

    pub fn record_client_event(
        &self,
        protocol: &'static str,
        kind: ClientEventKind,
        peer_addr: SocketAddr,
        detail: impl Into<String>,
    ) {
        if !self.detailed_tracking_enabled() {
            return;
        }
        let now = Instant::now();
        let now_secs = unix_now_secs();
        let uptime_secs = now.saturating_duration_since(self.started_at).as_secs();
        let detail = truncate_detail(detail.into(), 140);
        let event_type = kind.as_str();
        let ip = peer_addr.ip().to_canonical();
        let event_msg = if detail.is_empty() {
            Cow::Borrowed(event_type)
        } else {
            Cow::Owned(format!("{event_type}: {detail}"))
        };

        self.with_client_fast(
            ip,
            now_secs,
            protocol,
            Cow::Borrowed(event_type),
            ClientOp::Event {
                now_secs,
                protocol,
                kind,
                event_msg,
            },
        );

        let canonical_addr = SocketAddr::new(ip, peer_addr.port());
        self.push_client_event(ClientEventSnapshot {
            id: self.next_event_id.fetch_add(1, Ordering::Relaxed),
            timestamp_secs: now_secs,
            uptime_secs,
            protocol,
            event_type,
            client_ip: ip.to_string(),
            client_addr: canonical_addr.to_string(),
            detail,
        });
    }

    pub(super) fn snapshot_clients(
        &self,
        active_bytes_by_ip: &ActiveBytesByIp,
    ) -> (Vec<ClientProfileSnapshot>, Vec<ClientEventSnapshot>) {
        // Pack `(last_seen_secs, failures)` into one `u64` sort key so
        // `select_nth_unstable_by_key` + `sort_unstable_by_key` operate on compact
        // cache-friendly entries without moving full `ClientProfileSnapshot` structs.
        struct RankedClient {
            sort_key: u64,
            profile: Arc<ClientProfile>,
            ip: IpAddr,
        }

        let has_active_bytes = !active_bytes_by_ip.is_empty();
        let mut ranked: Vec<RankedClient> = Vec::with_capacity(MAX_SNAPSHOT_CONNECTIONS + 64);
        let mut seen_active: HashSet<IpAddr, FxBuildHasher> = if has_active_bytes {
            HashSet::with_capacity_and_hasher(active_bytes_by_ip.len(), FxBuildHasher)
        } else {
            HashSet::with_hasher(FxBuildHasher)
        };
        for entry in self.clients.iter() {
            let ip = *entry.key();
            let profile = Arc::clone(entry.value());
            let is_active = has_active_bytes && active_bytes_by_ip.contains_key(&ip);
            if is_active {
                seen_active.insert(ip);
            }
            let last_seen = profile.last_seen_secs.load(Ordering::Relaxed);
            let failures = profile
                .auth_failures
                .load(Ordering::Relaxed)
                .saturating_add(profile.handshake_failures.load(Ordering::Relaxed));
            // Always rank clients with live active traffic ahead of idle/scanner IPs so
            // long-lived sessions never drop off the top-200 snapshot behind recent probes.
            let active_bit = if is_active { 1u64 << 63 } else { 0 };
            let sort_key =
                active_bit | ((last_seen & 0x3FFF_FFFF_FFFF) << 17) | failures.min(0x1_FFFF);
            ranked.push(RankedClient {
                sort_key,
                profile,
                ip,
            });
        }

        if ranked.len() > MAX_SNAPSHOT_CONNECTIONS {
            ranked.select_nth_unstable_by_key(MAX_SNAPSHOT_CONNECTIONS, |c| {
                std::cmp::Reverse(c.sort_key)
            });
            ranked.truncate(MAX_SNAPSHOT_CONNECTIONS);
        }
        ranked.sort_unstable_by_key(|c| std::cmp::Reverse(c.sort_key));

        let mut clients: Vec<ClientProfileSnapshot> = ranked
            .into_iter()
            .map(|c| {
                let (active_tx, active_rx) = if has_active_bytes {
                    active_bytes_by_ip.get(&c.ip).copied().unwrap_or((0, 0))
                } else {
                    (0, 0)
                };
                c.profile.snapshot(active_tx, active_rx)
            })
            .collect();

        // Synthesize snapshots for any active IP that was not in `self.clients` (e.g. during
        // brief concurrent eviction or draining-worker overlay) so live bytes never disappear.
        if has_active_bytes && seen_active.len() < active_bytes_by_ip.len() {
            let now_secs = self.fast_unix_secs();
            for (&ip, &(tx, rx)) in active_bytes_by_ip {
                if seen_active.contains(&ip) || clients.len() >= MAX_SNAPSHOT_CONNECTIONS {
                    continue;
                }
                clients.push(ClientProfileSnapshot {
                    ip: Arc::from(ip.to_string()),
                    protocols: &[],
                    first_seen_secs: now_secs,
                    last_seen_secs: now_secs,
                    total_connections: 1,
                    auth_successes: 0,
                    auth_failures: 0,
                    handshake_failures: 0,
                    fallbacks: 0,
                    bytes_tx: tx,
                    bytes_rx: rx,
                    last_event: Cow::Borrowed("Active"),
                });
            }
        }

        let recent_client_events = if self.recent_events_count.load(Ordering::Acquire) == 0 {
            Vec::new()
        } else {
            self.recent_client_events.lock().iter().cloned().collect()
        };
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
            .find(|c| &*c.ip == "203.0.113.42")
            .unwrap();
        assert_eq!(attacker_profile.handshake_failures, 1);
        assert_eq!(attacker_profile.auth_failures, 1);
        assert_eq!(attacker_profile.auth_successes, 0);
        assert_eq!(attacker_profile.protocols, &["TUIC v5"]);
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
                .find(|c| &*c.ip == "198.51.100.88")
                .unwrap();
            assert_eq!(cli.bytes_tx, 1500);
            assert_eq!(cli.bytes_rx, 3200);
        }
        let after = metrics.snapshot();
        let cli = after
            .clients
            .iter()
            .find(|c| &*c.ip == "198.51.100.88")
            .unwrap();
        assert_eq!(cli.bytes_tx, 1500);
        assert_eq!(cli.bytes_rx, 3200);
    }

    #[test]
    fn active_client_survives_scanner_flood_eviction_and_ranks_first() {
        let metrics = Arc::new(ServerMetrics::new());
        let active_peer: SocketAddr = "198.51.100.99:55555".parse().unwrap();
        metrics.record_client_connection(active_peer.ip(), "TUIC v5");
        let guard = metrics.track_incoming("TUIC v5", active_peer, "Active");
        guard.entry().add_tx(4096);
        guard.entry().add_rx(8192);

        // Age the active client's `last_seen_secs` artificially so it would be the #1 eviction
        // target if active-connection protection were missing.
        metrics
            .clients
            .get(&active_peer.ip())
            .unwrap()
            .last_seen_secs
            .store(1, Ordering::Relaxed);

        // Flood with 1,200 unique scanner IPs exceeding `MAX_TRACKED_CLIENTS` (1,024).
        for i in 0..1200u32 {
            let ip = IpAddr::V4(std::net::Ipv4Addr::new(
                10,
                ((i >> 16) & 0xff) as u8,
                ((i >> 8) & 0xff) as u8,
                (i & 0xff) as u8,
            ));
            metrics.record_client_connection(ip, "Trojan");
        }

        let snap = metrics.snapshot();
        assert_eq!(snap.clients.len(), MAX_SNAPSHOT_CONNECTIONS);
        // Active client must survive eviction AND appear in the top-200 snapshot with exact bytes.
        let cli = snap
            .clients
            .iter()
            .find(|c| &*c.ip == "198.51.100.99")
            .expect("active client must not be evicted or hidden behind scanner probes");
        assert_eq!(cli.bytes_tx, 4096);
        assert_eq!(cli.bytes_rx, 8192);
        drop(guard);
    }
}
