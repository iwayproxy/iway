use std::borrow::Cow;
use std::collections::{HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::Result;
use dashmap::DashMap;
use parking_lot::RwLock;
use serde::Serialize;

use crate::common::{FxBuildHasher, evict_batch_by_key};
use crate::net::acl::{OutboundAcl, OutboundAclSlot};

use super::clients::{ClientEventKind, ClientEventSnapshot};
use super::{MAX_TRACKED_CLIENTS, ServerMetrics, truncate_detail, unix_now_secs};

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

pub(super) struct BanEntry {
    pub(super) banned_at_secs: u64,
    pub(super) expires_at: Instant,
    pub(super) reason: String,
    pub(super) auto: bool,
}

impl BanEntry {
    #[inline]
    pub(super) fn remaining_secs(&self, now: Instant) -> Option<u64> {
        (self.expires_at > now).then(|| self.expires_at.saturating_duration_since(now).as_secs())
    }

    #[inline]
    pub(super) fn expires_at_unix(&self, now: Instant, now_secs: u64) -> Option<u64> {
        self.remaining_secs(now)
            .map(|rem| now_secs.saturating_add(rem))
    }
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

/// Encapsulates active security enforcement state (auto-ban policy, failure windows, active
/// IP bans, and per-instance outbound ACL) separately from passive metrics telemetry.
pub(super) struct SecurityState {
    pub(super) policy: RwLock<SecurityPolicy>,
    pub(super) failure_windows: DashMap<IpAddr, VecDeque<Instant>, FxBuildHasher>,
    pub(super) failure_window_count: AtomicUsize,
    pub(super) banned_ips: DashMap<IpAddr, BanEntry, FxBuildHasher>,
    pub(super) active_bans: AtomicUsize,
    pub(super) banned_rejections: AtomicU64,
    pub(super) acl_blocks: AtomicU64,
    pub(super) outbound_acl: OutboundAclSlot,
}

impl SecurityState {
    pub(super) fn new() -> Self {
        Self {
            policy: RwLock::new(SecurityPolicy::default()),
            failure_windows: DashMap::with_hasher(FxBuildHasher),
            failure_window_count: AtomicUsize::new(0),
            banned_ips: DashMap::with_hasher(FxBuildHasher),
            active_bans: AtomicUsize::new(0),
            banned_rejections: AtomicU64::new(0),
            acl_blocks: AtomicU64::new(0),
            outbound_acl: OutboundAclSlot::new(),
        }
    }

    #[inline]
    pub(super) fn clear_failure_window(&self, ip: IpAddr) {
        if self.failure_window_count.load(Ordering::Acquire) > 0
            && self.failure_windows.remove(&ip).is_some()
        {
            self.failure_window_count.fetch_sub(1, Ordering::AcqRel);
        }
    }

    #[inline(always)]
    pub(super) fn has_active_bans(&self) -> bool {
        self.active_bans.load(Ordering::Acquire) > 0
    }

    #[inline]
    pub(super) fn ban_expires_unix(&self, ip: IpAddr, now: Instant, now_secs: u64) -> Option<u64> {
        self.banned_ips
            .get(&ip)
            .and_then(|b| b.expires_at_unix(now, now_secs))
    }
}

impl ServerMetrics {
    pub(crate) fn install_outbound_acl(&self, acl: OutboundAcl) {
        self.security.outbound_acl.install(acl);
    }

    #[inline]
    pub(crate) fn allow_and_normalize(&self, addr: SocketAddr) -> Option<SocketAddr> {
        self.security.outbound_acl.allow_and_normalize(addr)
    }

    pub(crate) fn filter_allowed_addrs(&self, addrs: Vec<SocketAddr>) -> Result<Vec<SocketAddr>> {
        self.security.outbound_acl.filter_allowed_addrs(addrs)
    }

    pub(super) fn prune_expired_bans(&self, now: Instant) {
        self.security.banned_ips.retain(|_, entry| {
            if entry.expires_at > now {
                true
            } else {
                self.security.active_bans.fetch_sub(1, Ordering::AcqRel);
                false
            }
        });
    }

    pub fn configure_security(&self, cfg: &crate::config::SecurityConfig) {
        let whitelist_ips: Vec<IpAddr> = cfg
            .whitelist()
            .iter()
            .filter_map(|raw| raw.parse::<IpAddr>().ok().map(|ip| ip.to_canonical()))
            .collect();
        let whitelist: HashSet<IpAddr> = whitelist_ips.iter().copied().collect();
        {
            let mut policy = self.security.policy.write();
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

    #[inline(always)]
    pub fn is_ip_banned(&self, ip: IpAddr) -> bool {
        if !self.security.has_active_bans() {
            return false;
        }
        self.is_ip_banned_slow(ip)
    }

    #[cold]
    #[inline(never)]
    fn is_ip_banned_slow(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        let now = Instant::now();
        if let Some(entry) = self.security.banned_ips.get(&ip) {
            if entry.expires_at > now {
                return true;
            }
            drop(entry);
            // Atomic conditional removal prevents deleting a concurrently inserted fresh ban.
            if self
                .security
                .banned_ips
                .remove_if(&ip, |_, e| e.expires_at <= now)
                .is_some()
            {
                self.security.active_bans.fetch_sub(1, Ordering::AcqRel);
            }
        }
        false
    }

    #[inline(always)]
    pub fn check_and_count_banned(&self, ip: IpAddr) -> bool {
        if !self.security.has_active_bans() {
            return false;
        }
        self.check_and_count_banned_slow(ip)
    }

    #[cold]
    #[inline(never)]
    fn check_and_count_banned_slow(&self, ip: IpAddr) -> bool {
        if self.is_ip_banned_slow(ip) {
            self.security
                .banned_rejections
                .fetch_add(1, Ordering::Relaxed);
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

        if self.security.active_bans.load(Ordering::Acquire) >= MAX_TRACKED_CLIENTS
            && !self.security.banned_ips.contains_key(&ip)
        {
            self.prune_expired_bans(now);
            if self.security.active_bans.load(Ordering::Acquire) >= MAX_TRACKED_CLIENTS {
                let victim = self
                    .security
                    .banned_ips
                    .iter()
                    .filter(|entry| !auto || entry.value().auto)
                    .min_by_key(|entry| entry.value().expires_at)
                    .map(|entry| *entry.key());
                if let Some(soonest) = victim {
                    if self.security.banned_ips.remove(&soonest).is_some() {
                        self.security.active_bans.fetch_sub(1, Ordering::AcqRel);
                    }
                } else {
                    // Table is 100% full of manual bans; still clear failure_windows so the
                    // per-IP VecDeque cannot grow without bound.
                    self.security.clear_failure_window(ip);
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
        match self.security.banned_ips.entry(ip) {
            dashmap::mapref::entry::Entry::Occupied(mut slot) => {
                slot.insert(new_entry);
            }
            dashmap::mapref::entry::Entry::Vacant(slot) => {
                self.security.active_bans.fetch_add(1, Ordering::AcqRel);
                slot.insert(new_entry);
            }
        }
        self.security.clear_failure_window(ip);

        let ban_event: Cow<'static, str> = Cow::Owned(format!("IP Banned: {reason}"));
        if !auto {
            // Ensure manually banned IPs (even if unseen) appear in the dashboard Clients tab.
            self.with_client_mut(ip, now_secs, "Security", ban_event.clone(), |entry| {
                entry.last_seen_secs.fetch_max(now_secs, Ordering::Relaxed);
                entry.set_last_event(ban_event);
            });
        } else if let Some(entry) = self.clients.get(&ip) {
            entry.last_seen_secs.fetch_max(now_secs, Ordering::Relaxed);
            entry.set_last_event(ban_event);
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
        self.security.clear_failure_window(ip);
        let removed = self.security.banned_ips.remove(&ip).is_some();
        if removed {
            self.security.active_bans.fetch_sub(1, Ordering::AcqRel);
            if let Some(entry) = self.clients.get(&ip) {
                entry
                    .last_seen_secs
                    .fetch_max(unix_now_secs(), Ordering::Relaxed);
                entry.set_last_event(Cow::Borrowed("Unbanned"));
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
            let policy = self.security.policy.read();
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
        if self.security.failure_window_count.load(Ordering::Acquire) >= MAX_TRACKED_CLIENTS
            && !self.security.failure_windows.contains_key(&ip)
        {
            self.security.failure_windows.retain(|_, q| {
                if q.back()
                    .is_some_and(|&ts| now.saturating_duration_since(ts) <= window_dur)
                {
                    true
                } else {
                    self.security
                        .failure_window_count
                        .fetch_sub(1, Ordering::AcqRel);
                    false
                }
            });
            if self.security.failure_window_count.load(Ordering::Acquire) >= MAX_TRACKED_CLIENTS {
                let evicted =
                    evict_batch_by_key(&self.security.failure_windows, MAX_TRACKED_CLIENTS, |q| {
                        (q.len(), q.back().copied())
                    });
                if evicted > 0 {
                    self.security
                        .failure_window_count
                        .fetch_sub(evicted, Ordering::AcqRel);
                }
            }
        }

        let cap = (max_failures as usize).max(1);
        let failure_count = {
            // Increment `failure_window_count` while holding the shard write lock BEFORE the
            // entry becomes visible so concurrent removals can never decrement before increment.
            let mut window = match self.security.failure_windows.entry(ip) {
                dashmap::mapref::entry::Entry::Occupied(slot) => slot.into_ref(),
                dashmap::mapref::entry::Entry::Vacant(slot) => {
                    self.security
                        .failure_window_count
                        .fetch_add(1, Ordering::AcqRel);
                    slot.insert(VecDeque::new())
                }
            };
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

    pub fn record_acl_block(
        &self,
        protocol: &'static str,
        peer_addr: SocketAddr,
        detail: impl Into<String>,
    ) {
        self.security.acl_blocks.fetch_add(1, Ordering::Relaxed);
        self.record_client_event(protocol, ClientEventKind::AclBlocked, peer_addr, detail);
    }

    pub(super) fn snapshot_security(
        &self,
        now: Instant,
        now_secs: u64,
    ) -> (SecuritySnapshot, Vec<BannedIpSnapshot>) {
        let banned = if self.security.has_active_bans() {
            self.prune_expired_bans(now);
            let mut banned: Vec<BannedIpSnapshot> = self
                .security
                .banned_ips
                .iter()
                .filter_map(|entry| {
                    let remaining_secs = entry.remaining_secs(now)?;
                    Some(BannedIpSnapshot {
                        ip: entry.key().to_string(),
                        banned_at_secs: entry.banned_at_secs,
                        expires_at_secs: now_secs.saturating_add(remaining_secs),
                        remaining_secs,
                        reason: entry.reason.clone(),
                        auto: entry.auto,
                    })
                })
                .collect();
            banned.sort_unstable_by_key(|b| std::cmp::Reverse(b.banned_at_secs));
            banned
        } else {
            Vec::new()
        };

        let policy = self.security.policy.read();
        let security = SecuritySnapshot {
            auto_ban_enabled: policy.auto_ban_enabled,
            max_failures: policy.max_failures,
            window_secs: policy.window_secs,
            ban_duration_secs: policy.ban_duration_secs,
            banned_rejections: self.security.banned_rejections.load(Ordering::Relaxed),
            acl_blocks: self.security.acl_blocks.load(Ordering::Relaxed),
            active_bans: banned.len(),
        };
        (security, banned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metrics_with_auto_ban(
        max_failures: u64,
        window_secs: u64,
        ban_duration_secs: u64,
    ) -> ServerMetrics {
        let metrics = ServerMetrics::new();
        let mut policy = metrics.security.policy.write();
        policy.auto_ban_enabled = true;
        policy.max_failures = max_failures;
        policy.window_secs = window_secs;
        policy.ban_duration_secs = ban_duration_secs;
        drop(policy);
        metrics
    }

    #[test]
    fn auto_ban_triggers_and_manual_unban_clears() {
        let metrics = metrics_with_auto_ban(3, 60, 300);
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
                .find(|c| &*c.ip == "203.0.113.77")
                .unwrap()
                .is_banned
        );

        assert!(metrics.unban_ip(bad_peer.ip()));
        assert!(!metrics.is_ip_banned(bad_peer.ip()));
    }

    #[test]
    fn network_errors_never_trigger_auto_ban_and_auth_success_resets_window() {
        let metrics = metrics_with_auto_ban(3, 60, 300);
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

        for _ in 0..2 {
            metrics.record_client_event(
                "TUIC v5",
                ClientEventKind::AuthFailed,
                user_peer,
                "Invalid authentication token",
            );
        }
        assert_eq!(
            metrics
                .security
                .failure_window_count
                .load(Ordering::Acquire),
            1
        );
        metrics.record_client_auth_success(user_peer.ip(), "TUIC v5");
        assert_eq!(
            metrics
                .security
                .failure_window_count
                .load(Ordering::Acquire),
            0
        );
        metrics.record_client_event(
            "TUIC v5",
            ClientEventKind::AuthFailed,
            user_peer,
            "Invalid authentication token",
        );
        assert_eq!(
            metrics
                .security
                .failure_window_count
                .load(Ordering::Acquire),
            1
        );
        assert!(!metrics.is_ip_banned(user_peer.ip()));
    }

    #[test]
    fn acl_blocks_are_metered_and_never_trigger_auto_ban() {
        let metrics = ServerMetrics::new();
        let cfg: crate::config::Config = toml::from_str(
            r#"
[security]
auto_ban_enabled = true
max_failures = 2
window_secs = 60
ban_duration_secs = 300
"#,
        )
        .unwrap();
        metrics.configure_security(cfg.security());

        let peer: SocketAddr = "198.51.100.77:54321".parse().unwrap();
        for _ in 0..5 {
            metrics.record_acl_block("TUIC v5", peer, "Blocked TCP target 169.254.169.254:80");
        }

        let snap = metrics.snapshot();
        assert_eq!(snap.security.acl_blocks, 5);
        assert!(
            !metrics.is_ip_banned(peer.ip()),
            "ACL blocks must be audit-only and never auto-ban legitimate clients"
        );
        assert_eq!(snap.recent_client_events[0].event_type, "ACL Blocked");
    }

    #[test]
    fn whitelist_reload_unbans_and_cert_days_remaining_distinguishes_final_day() {
        let metrics = ServerMetrics::new();
        let ip: IpAddr = "203.0.113.88".parse().unwrap();
        metrics.ban_ip(ip, 600, "manual-unseen", false);
        assert!(metrics.is_ip_banned(ip));
        let snap = metrics.snapshot();
        assert!(
            snap.clients
                .iter()
                .any(|c| &*c.ip == "203.0.113.88" && c.is_banned),
            "manually banned unseen IP must be visible in snapshot.clients"
        );

        let cfg: crate::config::Config = toml::from_str(
            r#"
[security]
whitelist = ["203.0.113.88"]
"#,
        )
        .unwrap();
        metrics.configure_security(cfg.security());
        assert!(
            !metrics.is_ip_banned(ip),
            "newly whitelisted IP must be unbanned immediately on reload"
        );

        let now = unix_now_secs();
        metrics.register_certificate("TUIC v5", "/tmp/soon.pem", Some(now + 3_600));
        metrics.register_certificate("Trojan", "/tmp/expired.pem", Some(now - 3_600));
        let certs = metrics.snapshot_certificates(now);
        let soon = certs.iter().find(|c| c.protocol == "TUIC v5").unwrap();
        let expired = certs.iter().find(|c| c.protocol == "Trojan").unwrap();
        assert_eq!(soon.days_remaining, Some(0));
        assert_eq!(expired.days_remaining, Some(-1));
    }

    #[test]
    fn monotonic_ban_expiry_and_failure_window_slide_accurately() {
        let metrics = metrics_with_auto_ban(3, 10, 60);
        let ip: IpAddr = "203.0.113.99".parse().unwrap();

        let t0 = Instant::now();
        metrics.maybe_trigger_auto_ban(ip, t0, "TUIC v5");
        metrics.maybe_trigger_auto_ban(ip, t0 + Duration::from_secs(1), "TUIC v5");
        metrics.maybe_trigger_auto_ban(ip, t0 + Duration::from_secs(15), "TUIC v5");
        assert!(!metrics.is_ip_banned(ip));

        metrics.maybe_trigger_auto_ban(ip, t0 + Duration::from_secs(16), "TUIC v5");
        metrics.maybe_trigger_auto_ban(ip, t0 + Duration::from_secs(17), "TUIC v5");
        assert!(metrics.is_ip_banned(ip));
        assert_eq!(metrics.security.active_bans.load(Ordering::Acquire), 1);

        if let Some(mut entry) = metrics.security.banned_ips.get_mut(&ip) {
            entry.expires_at = metrics.started_at;
        }
        assert!(!metrics.is_ip_banned(ip));
        assert_eq!(metrics.security.active_bans.load(Ordering::Acquire), 0);
    }
}
