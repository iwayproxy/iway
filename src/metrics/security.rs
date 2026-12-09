use std::collections::HashSet;
use std::net::IpAddr;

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
    pub(super) expires_at_secs: u64,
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

pub(super) struct ClientProfile {
    seen_tuic: bool,
    seen_trojan: bool,
    pub(super) first_seen_secs: u64,
    pub(super) last_seen_secs: u64,
    pub(super) total_connections: u64,
    pub(super) auth_successes: u64,
    pub(super) auth_failures: u64,
    pub(super) handshake_failures: u64,
    pub(super) fallbacks: u64,
    pub(super) closed_bytes_tx: u64,
    pub(super) closed_bytes_rx: u64,
    pub(super) last_event: String,
}

impl ClientProfile {
    pub(super) fn new(now_secs: u64, protocol: &'static str, last_event: String) -> Self {
        Self {
            seen_tuic: protocol == "TUIC v5",
            seen_trojan: protocol == "Trojan",
            first_seen_secs: now_secs,
            last_seen_secs: now_secs,
            total_connections: 0,
            auth_successes: 0,
            auth_failures: 0,
            handshake_failures: 0,
            fallbacks: 0,
            closed_bytes_tx: 0,
            closed_bytes_rx: 0,
            last_event,
        }
    }

    pub(super) fn mark_protocol(&mut self, protocol: &'static str) {
        if protocol == "TUIC v5" {
            self.seen_tuic = true;
        } else if protocol == "Trojan" {
            self.seen_trojan = true;
        }
    }

    pub(super) fn snapshot(
        &self,
        ip: IpAddr,
        active_tx: u64,
        active_rx: u64,
        ban_expires_secs: Option<u64>,
    ) -> ClientProfileSnapshot {
        let mut protocols = Vec::with_capacity(2);
        if self.seen_tuic {
            protocols.push("TUIC v5");
        }
        if self.seen_trojan {
            protocols.push("Trojan");
        }
        ClientProfileSnapshot {
            ip: ip.to_string(),
            protocols,
            first_seen_secs: self.first_seen_secs,
            last_seen_secs: self.last_seen_secs,
            total_connections: self.total_connections,
            auth_successes: self.auth_successes,
            auth_failures: self.auth_failures,
            handshake_failures: self.handshake_failures,
            fallbacks: self.fallbacks,
            bytes_tx: self.closed_bytes_tx.saturating_add(active_tx),
            bytes_rx: self.closed_bytes_rx.saturating_add(active_rx),
            is_banned: ban_expires_secs.is_some(),
            ban_expires_secs,
            last_event: self.last_event.clone(),
        }
    }
}
