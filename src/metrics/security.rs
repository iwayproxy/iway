use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use serde::Serialize;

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
