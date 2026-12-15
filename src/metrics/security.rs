use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::net::util::evict_batch_by_key;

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
    pub acl_blocks: u64,
    pub active_bans: usize,
}

pub(super) struct CertRecord {
    pub(super) protocol: String,
    pub(super) path: String,
    pub(super) expires_at_secs: Option<u64>,
    pub(super) last_reloaded_secs: u64,
}

pub(super) struct BanEntry {
    pub(super) banned_at_secs: u64,
    pub(super) expires_at: std::time::Instant,
    pub(super) reason: String,
    pub(super) auto: bool,
}

pub(super) struct SecurityPolicy {
    pub(super) auto_ban_enabled: bool,
    pub(super) max_failures: u64,
    pub(super) window_secs: u64,
    pub(super) ban_duration_secs: u64,
    pub(super) whitelist: HashSet<IpAddr>,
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

const PROTO_TUIC_BIT: u8 = 1 << 0;
const PROTO_TROJAN_BIT: u8 = 1 << 1;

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
    pub(super) last_event: String,
}

impl ClientProfile {
    #[inline]
    fn proto_bit(protocol: &'static str) -> u8 {
        if protocol == "TUIC v5" {
            PROTO_TUIC_BIT
        } else if protocol == "Trojan" {
            PROTO_TROJAN_BIT
        } else {
            0
        }
    }

    pub(super) fn new(now_secs: u64, protocol: &'static str, last_event: String) -> Self {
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
        let mut protocols = Vec::with_capacity(2);
        if (mask & PROTO_TUIC_BIT) != 0 {
            protocols.push("TUIC v5");
        }
        if (mask & PROTO_TROJAN_BIT) != 0 {
            protocols.push("Trojan");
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
            last_event: self.last_event.clone(),
        }
    }
}

impl ServerMetrics {
    pub(super) fn prune_expired_bans(&self, now: Instant) {
        self.banned_ips.retain(|_, entry| {
            if entry.expires_at > now {
                true
            } else {
                self.active_bans.fetch_sub(1, Ordering::AcqRel);
                false
            }
        });
    }

    fn push_client_event(&self, event: ClientEventSnapshot) {
        push_bounded_front(
            &mut self.recent_client_events.write(),
            RECENT_CLIENT_EVENTS_CAPACITY,
            event,
        );
    }

    fn ensure_client_capacity(&self, ip: IpAddr) {
        if self.clients.len() < MAX_TRACKED_CLIENTS || self.clients.contains_key(&ip) {
            return;
        }
        // Amortized O(1) batch eviction: remove the oldest ~5% (at least 1) so sustained
        // unique-IP churn does not scan all 1,024 entries on every single insert.
        evict_batch_by_key(&self.clients, MAX_TRACKED_CLIENTS, |profile| {
            profile.last_seen_secs.load(Ordering::Relaxed)
        });
    }

    pub(super) fn add_client_closed_bytes(
        &self,
        ip: IpAddr,
        protocol: &'static str,
        tx: u64,
        rx: u64,
    ) {
        let ip = ip.to_canonical();
        if let Some(entry) = self.clients.get(&ip) {
            entry.mark_protocol(protocol);
            entry.closed_bytes_tx.fetch_add(tx, Ordering::Relaxed);
            entry.closed_bytes_rx.fetch_add(rx, Ordering::Relaxed);
            return;
        }
        let now_secs = self.fast_unix_secs();
        self.ensure_client_capacity(ip);
        let entry = self
            .clients
            .entry(ip)
            .or_insert_with(|| ClientProfile::new(now_secs, protocol, "Closed".to_string()));
        entry.mark_protocol(protocol);
        entry.closed_bytes_tx.fetch_add(tx, Ordering::Relaxed);
        entry.closed_bytes_rx.fetch_add(rx, Ordering::Relaxed);
    }

    pub fn configure_security(&self, cfg: &crate::config::SecurityConfig) {
        let whitelist_ips: Vec<IpAddr> = cfg
            .whitelist()
            .iter()
            .filter_map(|raw| raw.parse::<IpAddr>().ok().map(|ip| ip.to_canonical()))
            .collect();
        let whitelist: HashSet<IpAddr> = whitelist_ips.iter().copied().collect();
        {
            let mut policy = self.security_policy.write();
            policy.auto_ban_enabled = cfg.auto_ban_enabled();
            policy.max_failures = cfg.max_failures();
            policy.window_secs = cfg.window_secs();
            policy.ban_duration_secs = cfg.ban_duration_secs();
            policy.whitelist = whitelist;
        }
        // Immediately lift any active bans or failure history for newly whitelisted IPs.
        for ip in whitelist_ips {
            self.unban_ip(ip);
        }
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

    #[inline]
    pub fn is_ip_banned(&self, ip: IpAddr) -> bool {
        if self.active_bans.load(Ordering::Acquire) == 0 {
            return false;
        }
        let ip = ip.to_canonical();
        let now = Instant::now();
        if let Some(entry) = self.banned_ips.get(&ip) {
            if entry.expires_at > now {
                return true;
            }
            drop(entry);
            // Atomic conditional removal prevents deleting a concurrently inserted fresh ban.
            if self
                .banned_ips
                .remove_if(&ip, |_, e| e.expires_at <= now)
                .is_some()
            {
                self.active_bans.fetch_sub(1, Ordering::AcqRel);
            }
        }
        false
    }

    #[inline]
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
        let now = Instant::now();
        let now_secs = unix_now_secs();
        let duration_secs = duration_secs.max(1);
        let reason = truncate_detail(reason.into(), 140);
        let expires_at = now
            .checked_add(Duration::from_secs(duration_secs))
            .unwrap_or_else(|| now + Duration::from_secs(10 * 365 * 86_400));

        if self.banned_ips.len() >= MAX_TRACKED_CLIENTS && !self.banned_ips.contains_key(&ip) {
            self.prune_expired_bans(now);
            if self.banned_ips.len() >= MAX_TRACKED_CLIENTS {
                let victim = self
                    .banned_ips
                    .iter()
                    .filter(|entry| !auto || entry.value().auto)
                    .min_by_key(|entry| entry.value().expires_at)
                    .map(|entry| *entry.key());
                if let Some(soonest) = victim {
                    if self.banned_ips.remove(&soonest).is_some() {
                        self.active_bans.fetch_sub(1, Ordering::AcqRel);
                    }
                } else {
                    // Table is 100% full of manual bans; still clear failure_windows so the
                    // per-IP VecDeque cannot grow without bound.
                    self.failure_windows.remove(&ip);
                    return;
                }
            }
        }

        let new_entry = BanEntry {
            banned_at_secs: now_secs,
            expires_at,
            reason: reason.clone(),
            auto,
        };
        // Increment `active_bans` while holding the DashMap shard write lock BEFORE the entry
        // becomes visible so no concurrent `unban_ip`/expiry can `fetch_sub` before `fetch_add`.
        match self.banned_ips.entry(ip) {
            dashmap::mapref::entry::Entry::Occupied(mut slot) => {
                slot.insert(new_entry);
            }
            dashmap::mapref::entry::Entry::Vacant(slot) => {
                self.active_bans.fetch_add(1, Ordering::AcqRel);
                slot.insert(new_entry);
            }
        }
        self.failure_windows.remove(&ip);

        let ban_event = format!("IP Banned: {reason}");
        if !auto {
            // Ensure manually banned IPs (even if unseen) appear in the dashboard Clients tab.
            self.ensure_client_capacity(ip);
            let mut entry = self
                .clients
                .entry(ip)
                .or_insert_with(|| ClientProfile::new(now_secs, "Security", ban_event.clone()));
            entry.last_seen_secs.fetch_max(now_secs, Ordering::Relaxed);
            entry.last_event = ban_event;
        } else if let Some(mut entry) = self.clients.get_mut(&ip) {
            entry.last_seen_secs.fetch_max(now_secs, Ordering::Relaxed);
            entry.last_event = ban_event;
        }

        self.push_client_event(ClientEventSnapshot {
            id: self.next_event_id.fetch_add(1, Ordering::Relaxed),
            timestamp_secs: now_secs,
            uptime_secs: self.started_at.elapsed().as_secs(),
            protocol: "Security",
            event_type: ClientEventKind::IpBanned.as_str(),
            client_ip: ip.to_string(),
            client_addr: ip.to_string(),
            detail: format!("{reason} (for {duration_secs}s)"),
        });
    }

    pub fn unban_ip(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.failure_windows.remove(&ip);
        let removed = self.banned_ips.remove(&ip).is_some();
        if removed {
            self.active_bans.fetch_sub(1, Ordering::AcqRel);
            if let Some(mut entry) = self.clients.get_mut(&ip) {
                entry
                    .last_seen_secs
                    .fetch_max(unix_now_secs(), Ordering::Relaxed);
                entry.last_event = "Unbanned".to_string();
            }
        }
        removed
    }

    pub(super) fn maybe_trigger_auto_ban(&self, ip: IpAddr, now: Instant, protocol: &'static str) {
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

        let window_dur = Duration::from_secs(window_secs);
        // Prevent unbounded tracking table under DDoS from spoofed/random IPs without failing
        // open: prune expired windows first, then batch-evict the oldest ~5% lowest-count entries.
        if self.failure_windows.len() >= MAX_TRACKED_CLIENTS
            && !self.failure_windows.contains_key(&ip)
        {
            self.failure_windows.retain(|_, q| {
                q.back()
                    .is_some_and(|&ts| now.saturating_duration_since(ts) <= window_dur)
            });
            if self.failure_windows.len() >= MAX_TRACKED_CLIENTS {
                evict_batch_by_key(&self.failure_windows, MAX_TRACKED_CLIENTS, |q| {
                    (q.len(), q.back().copied())
                });
            }
        }

        let cap = (max_failures as usize).max(1);
        let failure_count = {
            let mut window = self.failure_windows.entry(ip).or_default();
            while window
                .front()
                .is_some_and(|&ts| now.saturating_duration_since(ts) > window_dur)
            {
                window.pop_front();
            }
            if window.len() >= cap {
                window.pop_front();
            }
            window.push_back(now);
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
        let now_secs = self.fast_unix_secs();
        // Fast path: single shared shard read-lock + atomic increments for repeat clients.
        if let Some(entry) = self.clients.get(&ip) {
            entry.touch_connection(now_secs, protocol);
            return;
        }
        self.ensure_client_capacity(ip);
        let entry = self
            .clients
            .entry(ip)
            .or_insert_with(|| ClientProfile::new(now_secs, protocol, "Connected".to_string()));
        entry.touch_connection(now_secs, protocol);
    }

    pub fn record_client_auth_success(&self, ip: IpAddr, protocol: &'static str) {
        let ip = ip.to_canonical();
        let now_secs = self.fast_unix_secs();
        // Valid authentication proves the client has legitimate credentials; clear any prior auth failure window.
        if !self.failure_windows.is_empty() {
            self.failure_windows.remove(&ip);
        }
        let apply = |entry: &mut ClientProfile| {
            entry.mark_protocol(protocol);
            entry.last_seen_secs.fetch_max(now_secs, Ordering::Relaxed);
            entry.auth_successes.fetch_add(1, Ordering::Relaxed);
            if entry.last_event != "Authenticated" {
                entry.last_event = "Authenticated".to_string();
            }
        };
        if let Some(mut entry) = self.clients.get_mut(&ip) {
            apply(&mut entry);
            return;
        }
        self.ensure_client_capacity(ip);
        let mut entry = self
            .clients
            .entry(ip)
            .or_insert_with(|| ClientProfile::new(now_secs, protocol, "Authenticated".to_string()));
        apply(&mut entry);
    }

    pub fn record_acl_block(
        &self,
        protocol: &'static str,
        peer_addr: SocketAddr,
        detail: impl Into<String>,
    ) {
        self.acl_blocks.fetch_add(1, Ordering::Relaxed);
        self.record_client_event(protocol, ClientEventKind::AclBlocked, peer_addr, detail);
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

        self.ensure_client_capacity(ip);
        {
            let mut entry = self
                .clients
                .entry(ip)
                .or_insert_with(|| ClientProfile::new(now_secs, protocol, event_type.to_string()));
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
                event_type.to_string()
            } else {
                format!("{event_type}: {detail}")
            };
        }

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

    pub(super) fn snapshot_security(
        &self,
        now: Instant,
        now_secs: u64,
    ) -> (SecuritySnapshot, Vec<BannedIpSnapshot>) {
        self.prune_expired_bans(now);
        let mut banned: Vec<BannedIpSnapshot> = self
            .banned_ips
            .iter()
            .filter(|entry| entry.expires_at > now)
            .map(|entry| {
                let remaining_secs = entry.expires_at.saturating_duration_since(now).as_secs();
                BannedIpSnapshot {
                    ip: entry.key().to_string(),
                    banned_at_secs: entry.banned_at_secs,
                    expires_at_secs: now_secs.saturating_add(remaining_secs),
                    remaining_secs,
                    reason: entry.reason.clone(),
                    auto: entry.auto,
                }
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
            acl_blocks: self.acl_blocks.load(Ordering::Relaxed),
            active_bans: banned.len(),
        };
        (security, banned)
    }

    pub(super) fn snapshot_certificates(&self, now_secs: u64) -> Vec<CertInfoSnapshot> {
        self.certificates
            .read()
            .values()
            .map(|rec| {
                let days_remaining = rec.expires_at_secs.map(|exp| {
                    let diff = (exp as i128) - (now_secs as i128);
                    // Euclidean division maps `[0, 86399]` -> `0` (<1d left) and
                    // `[-86400, -1]` -> `-1` (expired), avoiding false "Expired" on the final day.
                    diff.div_euclid(86_400) as i64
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

    pub(super) fn snapshot_clients(
        &self,
        now: Instant,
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
                let ban_expires_secs =
                    self.banned_ips
                        .get(&ip)
                        .filter(|b| b.expires_at > now)
                        .map(|b| {
                            now_secs.saturating_add(
                                b.expires_at.saturating_duration_since(now).as_secs(),
                            )
                        });
                entry
                    .value()
                    .snapshot(ip, active_tx, active_rx, ban_expires_secs)
            })
            .collect();
        clients.sort_unstable_by_key(|c| {
            (
                std::cmp::Reverse(c.is_banned),
                std::cmp::Reverse(c.last_seen_secs),
                std::cmp::Reverse(c.auth_failures + c.handshake_failures),
            )
        });
        clients.truncate(MAX_SNAPSHOT_CONNECTIONS);

        let recent_client_events = self.recent_client_events.read().iter().cloned().collect();
        (clients, recent_client_events)
    }
}
