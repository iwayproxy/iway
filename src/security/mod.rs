//! Active security enforcement: per-instance outbound ACL, IP ban table,
//! sliding-window auth failure tracking, and whitelist policy.
//!
//! Deliberately decoupled from passive observability (`crate::metrics::ServerMetrics`)
//! so enforcement hot paths stay self-contained and testable in isolation.

use std::collections::{HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::Result;
use dashmap::DashMap;
use parking_lot::RwLock;
use serde::Serialize;

use crate::common::{evict_batch_by_key, truncate_detail, unix_now_secs};
use crate::net::acl::{OutboundAcl, OutboundAclSlot};

/// Upper bound on concurrently tracked IP bans and failure windows to bound memory under DDoS.
pub const MAX_TRACKED_SECURITY_IPS: usize = 1024;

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

impl Default for SecuritySnapshot {
    fn default() -> Self {
        Self {
            auto_ban_enabled: true,
            max_failures: crate::config::DEFAULT_SECURITY_MAX_FAILURES,
            window_secs: crate::config::DEFAULT_SECURITY_WINDOW_SECS,
            ban_duration_secs: crate::config::DEFAULT_SECURITY_BAN_DURATION_SECS,
            banned_rejections: 0,
            acl_blocks: 0,
            active_bans: 0,
        }
    }
}

/// Returned when a ban is applied so callers can emit passive telemetry events without
/// coupling `SecurityManager` to `ServerMetrics`.
#[derive(Debug, Clone)]
pub struct BanRecord {
    pub ip: IpAddr,
    pub duration_secs: u64,
    pub reason: String,
    pub now_secs: u64,
    pub auto: bool,
}

struct BanEntry {
    banned_at_secs: u64,
    expires_at: Instant,
    reason: String,
    auto: bool,
}

impl BanEntry {
    #[inline]
    fn remaining_secs(&self, now: Instant) -> Option<u64> {
        (self.expires_at > now).then(|| self.expires_at.saturating_duration_since(now).as_secs())
    }

    #[inline]
    fn expires_at_unix(&self, now: Instant, now_secs: u64) -> Option<u64> {
        self.remaining_secs(now)
            .map(|rem| now_secs.saturating_add(rem))
    }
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

/// Owns all active security enforcement state for a single `ServerManager` instance:
/// outbound ACL, auto-ban policy, auth failure windows, and active IP bans.
pub struct SecurityManager {
    policy: RwLock<SecurityPolicy>,
    failure_windows: DashMap<IpAddr, VecDeque<Instant>>,
    failure_window_count: AtomicUsize,
    banned_ips: DashMap<IpAddr, BanEntry>,
    active_bans: AtomicUsize,
    banned_rejections: AtomicU64,
    acl_blocks: AtomicU64,
    outbound_acl: OutboundAclSlot,
}

impl Default for SecurityManager {
    fn default() -> Self {
        Self::new()
    }
}

impl SecurityManager {
    pub fn new() -> Self {
        Self {
            policy: RwLock::new(SecurityPolicy::default()),
            failure_windows: DashMap::new(),
            failure_window_count: AtomicUsize::new(0),
            banned_ips: DashMap::new(),
            active_bans: AtomicUsize::new(0),
            banned_rejections: AtomicU64::new(0),
            acl_blocks: AtomicU64::new(0),
            outbound_acl: OutboundAclSlot::new(),
        }
    }

    pub fn install_outbound_acl(&self, acl: OutboundAcl) {
        self.outbound_acl.install(acl);
    }

    #[inline]
    pub fn allow_and_normalize(&self, addr: SocketAddr) -> Option<SocketAddr> {
        self.outbound_acl.allow_and_normalize(addr)
    }

    #[inline]
    pub fn is_domain_blocked(&self, host: &str) -> bool {
        self.outbound_acl.is_domain_blocked(host)
    }

    pub fn filter_allowed_addrs(&self, addrs: Vec<SocketAddr>) -> Result<Vec<SocketAddr>> {
        self.outbound_acl.filter_allowed_addrs(addrs)
    }

    /// Updates security policy and immediately lifts any active bans or failure history
    /// for newly whitelisted IPs. Returns the list of IPs that were actively unbanned.
    pub fn configure(&self, cfg: &crate::config::SecurityConfig) -> Vec<IpAddr> {
        let mut whitelist_ips = Vec::with_capacity(cfg.whitelist().len());
        for raw in cfg.whitelist() {
            match raw.parse::<IpAddr>() {
                Ok(ip) => whitelist_ips.push(ip.to_canonical()),
                Err(err) => {
                    tracing::warn!("Ignoring invalid IP in [security].whitelist '{raw}': {err}");
                }
            }
        }
        let whitelist: HashSet<IpAddr> = whitelist_ips.iter().copied().collect();
        {
            let mut policy = self.policy.write();
            policy.auto_ban_enabled = cfg.auto_ban_enabled();
            policy.max_failures = cfg.max_failures();
            policy.window_secs = cfg.window_secs();
            policy.ban_duration_secs = cfg.ban_duration_secs();
            policy.whitelist = whitelist;
        }
        let mut unbanned = Vec::new();
        for ip in whitelist_ips {
            if self.unban_ip(ip) {
                unbanned.push(ip);
            }
        }
        unbanned
    }

    #[inline]
    pub fn clear_failure_window(&self, ip: IpAddr) {
        let ip = ip.to_canonical();
        if self.failure_window_count.load(Ordering::Acquire) > 0
            && self.failure_windows.remove(&ip).is_some()
        {
            self.failure_window_count.fetch_sub(1, Ordering::AcqRel);
        }
    }

    #[inline(always)]
    pub fn has_active_bans(&self) -> bool {
        self.active_bans.load(Ordering::Acquire) > 0
    }

    #[inline]
    pub fn active_bans_count(&self) -> usize {
        self.active_bans.load(Ordering::Acquire)
    }

    #[inline]
    pub fn banned_rejections(&self) -> u64 {
        self.banned_rejections.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn acl_blocks(&self) -> u64 {
        self.acl_blocks.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn record_acl_block(&self) {
        self.acl_blocks.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn ban_expires_unix(&self, ip: IpAddr, now: Instant, now_secs: u64) -> Option<u64> {
        let ip = ip.to_canonical();
        self.banned_ips
            .get(&ip)
            .and_then(|b| b.expires_at_unix(now, now_secs))
    }

    pub fn prune_expired_bans(&self, now: Instant) {
        self.banned_ips.retain(|_, entry| {
            if entry.expires_at > now {
                true
            } else {
                self.active_bans.fetch_sub(1, Ordering::AcqRel);
                false
            }
        });
    }

    #[inline(always)]
    pub fn is_ip_banned(&self, ip: IpAddr) -> bool {
        if !self.has_active_bans() {
            return false;
        }
        self.is_ip_banned_slow(ip)
    }

    #[cold]
    #[inline(never)]
    fn is_ip_banned_slow(&self, ip: IpAddr) -> bool {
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

    #[inline(always)]
    pub fn check_and_count_banned(&self, ip: IpAddr) -> bool {
        if !self.has_active_bans() {
            return false;
        }
        self.check_and_count_banned_slow(ip)
    }

    #[cold]
    #[inline(never)]
    fn check_and_count_banned_slow(&self, ip: IpAddr) -> bool {
        if self.is_ip_banned_slow(ip) {
            self.banned_rejections.fetch_add(1, Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    /// Applies an IP ban and returns `Some(BanRecord)` if recorded, or `None` if skipped
    /// because the table is 100% full of manual bans during an auto-ban attempt.
    pub fn ban_ip(
        &self,
        ip: IpAddr,
        duration_secs: u64,
        reason: impl Into<String>,
        auto: bool,
    ) -> Option<BanRecord> {
        let ip = ip.to_canonical();
        let now = Instant::now();
        let now_secs = unix_now_secs();
        let duration_secs = duration_secs.max(1);
        let reason = truncate_detail(reason.into(), 140);
        let expires_at = now
            .checked_add(Duration::from_secs(duration_secs))
            .unwrap_or_else(|| now + Duration::from_secs(10 * 365 * 86_400));

        if self.active_bans.load(Ordering::Acquire) >= MAX_TRACKED_SECURITY_IPS
            && !self.banned_ips.contains_key(&ip)
        {
            self.prune_expired_bans(now);
            if self.active_bans.load(Ordering::Acquire) >= MAX_TRACKED_SECURITY_IPS {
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
                    self.clear_failure_window(ip);
                    return None;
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
        self.clear_failure_window(ip);

        Some(BanRecord {
            ip,
            duration_secs,
            reason,
            now_secs,
            auto,
        })
    }

    pub fn unban_ip(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.clear_failure_window(ip);
        let removed = self.banned_ips.remove(&ip).is_some();
        if removed {
            self.active_bans.fetch_sub(1, Ordering::AcqRel);
        }
        removed
    }

    /// Records a single authentication failure in `ip`'s sliding window and triggers an
    /// auto-ban if the configured threshold is reached.
    pub fn record_auth_failure(
        &self,
        ip: IpAddr,
        now: Instant,
        protocol: &'static str,
    ) -> Option<BanRecord> {
        let ip = ip.to_canonical();
        if ip.is_loopback() {
            return None;
        }
        let (enabled, max_failures, window_secs, ban_duration_secs, whitelisted) = {
            let policy = self.policy.read();
            (
                policy.auto_ban_enabled,
                policy.max_failures,
                policy.window_secs,
                policy.ban_duration_secs,
                policy.whitelist.contains(&ip),
            )
        };
        if !enabled || whitelisted || self.is_ip_banned(ip) {
            return None;
        }

        let window_dur = Duration::from_secs(window_secs);
        // Prevent unbounded tracking table under DDoS from spoofed/random IPs without failing
        // open: prune expired windows first, then batch-evict the oldest ~5% lowest-count entries.
        if self.failure_window_count.load(Ordering::Acquire) >= MAX_TRACKED_SECURITY_IPS
            && !self.failure_windows.contains_key(&ip)
        {
            self.failure_windows.retain(|_, q| {
                if q.back()
                    .is_some_and(|&ts| now.saturating_duration_since(ts) <= window_dur)
                {
                    true
                } else {
                    self.failure_window_count.fetch_sub(1, Ordering::AcqRel);
                    false
                }
            });
            if self.failure_window_count.load(Ordering::Acquire) >= MAX_TRACKED_SECURITY_IPS {
                let evicted =
                    evict_batch_by_key(&self.failure_windows, MAX_TRACKED_SECURITY_IPS, |q| {
                        (q.len(), q.back().copied())
                    });
                if evicted > 0 {
                    self.failure_window_count
                        .fetch_sub(evicted, Ordering::AcqRel);
                }
            }
        }

        let cap = (max_failures as usize).max(1);
        let failure_count = {
            // Increment `failure_window_count` while holding the shard write lock BEFORE the
            // entry becomes visible so concurrent removals can never decrement before increment.
            let mut window = match self.failure_windows.entry(ip) {
                dashmap::mapref::entry::Entry::Occupied(slot) => slot.into_ref(),
                dashmap::mapref::entry::Entry::Vacant(slot) => {
                    self.failure_window_count.fetch_add(1, Ordering::AcqRel);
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
            )
        } else {
            None
        }
    }

    pub fn snapshot(
        &self,
        now: Instant,
        now_secs: u64,
    ) -> (SecuritySnapshot, Vec<BannedIpSnapshot>) {
        let banned = if self.has_active_bans() {
            self.prune_expired_bans(now);
            let mut banned: Vec<BannedIpSnapshot> = self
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

        let policy = self.policy.read();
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::ClientEventKind;
    use crate::runtime::AppContext;

    fn app_with_auto_ban(
        max_failures: u64,
        window_secs: u64,
        ban_duration_secs: u64,
    ) -> AppContext {
        let app = AppContext::new();
        let mut policy = app.security().policy.write();
        policy.auto_ban_enabled = true;
        policy.max_failures = max_failures;
        policy.window_secs = window_secs;
        policy.ban_duration_secs = ban_duration_secs;
        drop(policy);
        app
    }

    #[test]
    fn auto_ban_triggers_and_manual_unban_clears() {
        let app = app_with_auto_ban(3, 60, 300);
        let bad_peer: SocketAddr = "203.0.113.77:12345".parse().unwrap();
        for _ in 0..3 {
            app.record_client_event(
                "Trojan",
                ClientEventKind::AuthFailed,
                bad_peer,
                "Invalid Trojan password hash",
            );
        }

        assert!(app.security().is_ip_banned(bad_peer.ip()));
        assert!(app.security().check_and_count_banned(bad_peer.ip()));

        let snap = app.snapshot();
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

        assert!(app.unban_ip(bad_peer.ip()));
        assert!(!app.security().is_ip_banned(bad_peer.ip()));
    }

    #[test]
    fn network_errors_never_trigger_auto_ban_and_auth_success_resets_window() {
        let app = app_with_auto_ban(3, 60, 300);
        let user_peer: SocketAddr = "198.51.100.55:44000".parse().unwrap();
        for _ in 0..10 {
            app.record_client_event(
                "TUIC v5",
                ClientEventKind::HandshakeFailed,
                user_peer,
                "QUIC handshake timed out",
            );
            app.record_client_event(
                "Trojan",
                ClientEventKind::RequestTimeout,
                user_peer,
                "Request read timed out",
            );
        }
        assert!(!app.security().is_ip_banned(user_peer.ip()));

        for _ in 0..2 {
            app.record_client_event(
                "TUIC v5",
                ClientEventKind::AuthFailed,
                user_peer,
                "Invalid authentication token",
            );
        }
        assert_eq!(
            app.security().failure_window_count.load(Ordering::Acquire),
            1
        );
        app.record_auth_success(user_peer.ip(), "TUIC v5");
        assert_eq!(
            app.security().failure_window_count.load(Ordering::Acquire),
            0
        );
        app.record_client_event(
            "TUIC v5",
            ClientEventKind::AuthFailed,
            user_peer,
            "Invalid authentication token",
        );
        assert_eq!(
            app.security().failure_window_count.load(Ordering::Acquire),
            1
        );
        assert!(!app.security().is_ip_banned(user_peer.ip()));
    }

    #[test]
    fn acl_blocks_are_metered_and_never_trigger_auto_ban() {
        let app = AppContext::new();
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
        app.configure_security(cfg.security());

        let peer: SocketAddr = "198.51.100.77:54321".parse().unwrap();
        for _ in 0..5 {
            app.record_acl_block("TUIC v5", peer, "Blocked TCP target 169.254.169.254:80");
        }

        let snap = app.snapshot();
        assert_eq!(snap.security.acl_blocks, 5);
        assert!(
            !app.security().is_ip_banned(peer.ip()),
            "ACL blocks must be audit-only and never auto-ban legitimate clients"
        );
        assert_eq!(snap.recent_client_events[0].event_type, "ACL Blocked");
    }

    #[test]
    fn whitelist_reload_unbans_and_cert_days_remaining_distinguishes_final_day() {
        let app = AppContext::new();
        let ip: IpAddr = "203.0.113.88".parse().unwrap();
        app.ban_ip(ip, 600, "manual-unseen", false);
        assert!(app.security().is_ip_banned(ip));
        let snap = app.snapshot();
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
        app.configure_security(cfg.security());
        assert!(
            !app.security().is_ip_banned(ip),
            "newly whitelisted IP must be unbanned immediately on reload"
        );

        let now = unix_now_secs();
        app.metrics()
            .register_certificate("TUIC v5", "/tmp/soon.pem", Some(now + 3_600));
        app.metrics()
            .register_certificate("Trojan", "/tmp/expired.pem", Some(now - 3_600));
        let certs = app.snapshot().certificates;
        let soon = certs.iter().find(|c| c.protocol == "TUIC v5").unwrap();
        let expired = certs.iter().find(|c| c.protocol == "Trojan").unwrap();
        assert_eq!(soon.days_remaining, Some(0));
        assert_eq!(expired.days_remaining, Some(-1));
    }

    #[test]
    fn monotonic_ban_expiry_and_failure_window_slide_accurately() {
        let app = app_with_auto_ban(3, 10, 60);
        let ip: IpAddr = "203.0.113.99".parse().unwrap();
        let sec = app.security();

        let t0 = Instant::now();
        sec.record_auth_failure(ip, t0, "TUIC v5");
        sec.record_auth_failure(ip, t0 + Duration::from_secs(1), "TUIC v5");
        sec.record_auth_failure(ip, t0 + Duration::from_secs(15), "TUIC v5");
        assert!(!sec.is_ip_banned(ip));

        sec.record_auth_failure(ip, t0 + Duration::from_secs(16), "TUIC v5");
        sec.record_auth_failure(ip, t0 + Duration::from_secs(17), "TUIC v5");
        assert!(sec.is_ip_banned(ip));
        assert_eq!(sec.active_bans.load(Ordering::Acquire), 1);

        if let Some(mut entry) = sec.banned_ips.get_mut(&ip) {
            entry.expires_at = Instant::now() - Duration::from_secs(1);
        }
        assert!(!sec.is_ip_banned(ip));
        assert_eq!(sec.active_bans.load(Ordering::Acquire), 0);
    }

    #[test]
    fn ban_expires_unix_matches_ipv4_mapped_ipv6() {
        let sec = SecurityManager::new();
        let v4: IpAddr = "198.51.100.7".parse().unwrap();
        let mapped: IpAddr = "::ffff:198.51.100.7".parse().unwrap();
        assert!(sec.ban_ip(v4, 120, "test", false).is_some());
        assert!(
            sec.ban_expires_unix(mapped, Instant::now(), unix_now_secs())
                .is_some()
        );
    }
}
