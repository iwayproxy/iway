//! Per-`ServerManager` runtime service container (`AppContext`).
//!
//! Separates passive telemetry (`ServerMetrics`), active security enforcement
//! (`SecurityManager`), DNS resolution (`DnsResolver`), and per-instance OS offload toggles
//! (`ktls_enabled`, `io_uring_enabled`) so concurrent `ServerManager` instances are completely
//! isolated without process-global mutable state.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use arc_swap::ArcSwap;

use crate::config::{RuntimeConfig, SecurityConfig};
use crate::metrics::{
    ClientEventKind, MetricsSnapshot, PrometheusSnapshot, ServerMetrics, StatusPayload,
};
use crate::net::acl::OutboundAcl;
use crate::net::dns::DnsResolver;
use crate::net::util::OutboundBindConfig;
use crate::security::SecurityManager;

/// Shared per-instance runtime services owned by a `ServerManager` and passed to
/// servers and processors.
pub struct AppContext {
    metrics: Arc<ServerMetrics>,
    security: Arc<SecurityManager>,
    dns: Arc<DnsResolver>,
    outbound_bind: ArcSwap<OutboundBindConfig>,
    ktls_enabled: bool,
    io_uring_enabled: bool,
}

impl Default for AppContext {
    fn default() -> Self {
        Self::new()
    }
}

impl AppContext {
    pub fn new() -> Self {
        Self {
            metrics: Arc::new(ServerMetrics::new()),
            security: Arc::new(SecurityManager::new()),
            dns: Arc::new(DnsResolver::new()),
            outbound_bind: ArcSwap::from_pointee(OutboundBindConfig::default()),
            ktls_enabled: false,
            io_uring_enabled: false,
        }
    }

    /// Constructs a per-instance `AppContext`, probing OS capabilities for kTLS and `io_uring`
    /// only when requested by `runtime_cfg` without mutating other instances' settings.
    pub fn from_runtime_config(runtime_cfg: &RuntimeConfig) -> Self {
        let io_uring_enabled = crate::net::io_uring_engine::ensure_engine(runtime_cfg.io_uring());
        let ktls_enabled = crate::net::ktls::probe_for_instance(runtime_cfg.ktls());
        Self {
            metrics: Arc::new(ServerMetrics::new()),
            security: Arc::new(SecurityManager::new()),
            dns: Arc::new(DnsResolver::new()),
            outbound_bind: ArcSwap::from_pointee(OutboundBindConfig::default()),
            ktls_enabled,
            io_uring_enabled,
        }
    }

    pub fn with_parts(
        metrics: Arc<ServerMetrics>,
        security: Arc<SecurityManager>,
        dns: Arc<DnsResolver>,
    ) -> Self {
        Self {
            metrics,
            security,
            dns,
            outbound_bind: ArcSwap::from_pointee(OutboundBindConfig::default()),
            ktls_enabled: false,
            io_uring_enabled: false,
        }
    }

    #[inline]
    pub fn metrics(&self) -> &Arc<ServerMetrics> {
        &self.metrics
    }

    #[inline]
    pub fn security(&self) -> &Arc<SecurityManager> {
        &self.security
    }

    #[inline]
    pub fn dns(&self) -> &Arc<DnsResolver> {
        &self.dns
    }

    #[inline(always)]
    pub fn ktls_enabled(&self) -> bool {
        self.ktls_enabled
    }

    #[inline(always)]
    pub fn io_uring_enabled(&self) -> bool {
        self.io_uring_enabled
    }

    pub fn install_outbound_acl(&self, acl: OutboundAcl) {
        self.security.install_outbound_acl(acl);
    }

    pub fn install_outbound_bind(&self, bind: OutboundBindConfig) {
        self.outbound_bind.store(Arc::new(bind));
    }

    #[inline]
    pub fn outbound_bind(&self) -> Arc<OutboundBindConfig> {
        self.outbound_bind.load_full()
    }

    pub fn configure_security(&self, cfg: &SecurityConfig) {
        let unbanned = self.security.configure(cfg);
        for ip in unbanned {
            self.metrics.record_unban_event(ip);
        }
    }

    pub fn ban_ip(&self, ip: IpAddr, duration_secs: u64, reason: impl Into<String>, auto: bool) {
        if let Some(record) = self.security.ban_ip(ip, duration_secs, reason, auto) {
            self.metrics.record_ban_event(&record);
        }
    }

    pub fn unban_ip(&self, ip: IpAddr) -> bool {
        let removed = self.security.unban_ip(ip);
        if removed {
            self.metrics.record_unban_event(ip);
        }
        removed
    }

    pub fn record_auth_success(&self, ip: IpAddr, protocol: &'static str) {
        self.security.clear_failure_window(ip);
        self.metrics.record_client_auth_success(ip, protocol);
    }

    pub fn record_client_event(
        &self,
        protocol: &'static str,
        kind: ClientEventKind,
        peer_addr: SocketAddr,
        detail: impl Into<String>,
    ) {
        self.metrics
            .record_client_event(protocol, kind, peer_addr, detail);
        // Only repeated authentication failures (invalid password/token/UUID) trigger auto-ban;
        // transient network errors (handshake timeouts/resets, request timeouts) must never ban users.
        if kind == ClientEventKind::AuthFailed
            && let Some(record) =
                self.security
                    .record_auth_failure(peer_addr.ip(), Instant::now(), protocol)
        {
            self.metrics.record_ban_event(&record);
        }
    }

    pub fn record_acl_block(
        &self,
        protocol: &'static str,
        peer_addr: SocketAddr,
        detail: impl Into<String>,
    ) {
        self.security.record_acl_block();
        self.metrics
            .record_client_event(protocol, ClientEventKind::AclBlocked, peer_addr, detail);
    }

    pub fn record_history_sample(&self) -> (u64, u64) {
        crate::net::local_ip::refresh_if_due();
        self.metrics.record_history_sample()
    }

    pub fn sample(&self) -> MetricsSnapshot {
        self.record_history_sample();
        self.snapshot()
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        self.metrics
            .snapshot_with(Some(&self.security), self.dns.stats())
    }

    pub fn prometheus_snapshot(&self) -> PrometheusSnapshot {
        self.metrics.prometheus_snapshot_with(Some(&self.security))
    }

    pub fn status_payload(&self) -> StatusPayload {
        self.metrics
            .status_payload_with(Some(&self.security), self.dns.stats())
    }
}
