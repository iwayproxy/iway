//! Shared outbound target resolution, ACL enforcement, IPv6->IPv4 UDP fallback,
//! and Happy Eyeballs TCP dialing used by both Trojan and TUIC processors.

use anyhow::{Context, Result, anyhow, bail};
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

use crate::metrics::{IncomingConnEntry, OutgoingConnGuard, ServerMetrics};
use crate::net::acl::{allow_and_normalize, filter_allowed_addrs};
use crate::net::dns::{
    invalidate_host, lookup_cached, lookup_cached_all, lookup_cached_v4, record_tcp_winner,
    resolve_host,
};
use crate::net::tcp as net_tcp;
use crate::protocol::trojan::address::Address as TrojanAddress;
use crate::protocol::tuic::address::Address as TuicAddress;

/// Borrowed protocol-agnostic outbound target (IP literal or domain + port).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OutboundTarget<'a> {
    Socket(SocketAddr),
    Domain(&'a str, u16),
}

impl<'a> OutboundTarget<'a> {
    #[inline]
    pub(crate) fn from_trojan(addr: &'a TrojanAddress) -> Self {
        match addr {
            TrojanAddress::Socket(sa) => Self::Socket(*sa),
            TrojanAddress::Domain(host, port) => Self::Domain(host.as_str(), *port),
        }
    }

    #[inline]
    pub(crate) fn from_tuic(addr: &'a TuicAddress) -> Option<Self> {
        match addr {
            TuicAddress::Socket(sa) => Some(Self::Socket(*sa)),
            TuicAddress::Domain(host, port) => Some(Self::Domain(host.as_str(), *port)),
            TuicAddress::None => None,
        }
    }

    #[inline]
    pub(crate) fn is_domain(self) -> bool {
        matches!(self, Self::Domain(..))
    }

    #[inline]
    pub(crate) fn domain_host(self) -> Option<&'a str> {
        match self {
            Self::Domain(host, _) => Some(host),
            Self::Socket(_) => None,
        }
    }

    #[inline]
    pub(crate) fn resolve_cached(self) -> Option<SocketAddr> {
        match self {
            Self::Socket(addr) => Some(addr),
            Self::Domain(host, port) => lookup_cached(host, port),
        }
    }

    #[inline]
    pub(crate) fn resolve_cached_all(self) -> Option<Vec<SocketAddr>> {
        match self {
            Self::Socket(addr) => Some(vec![addr]),
            Self::Domain(host, port) => lookup_cached_all(host, port),
        }
    }

    pub(crate) async fn resolve_all(self) -> Result<Vec<SocketAddr>> {
        match self {
            Self::Socket(addr) => Ok(vec![addr]),
            Self::Domain(host, port) => resolve_host(host, port).await,
        }
    }

    pub(crate) async fn resolve_one(self) -> Result<SocketAddr> {
        if let Some(addr) = self.resolve_cached() {
            return Ok(addr);
        }
        self.resolve_all()
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| anyhow!("No addresses found for {self}"))
    }
}

impl fmt::Display for OutboundTarget<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Socket(addr) => write!(f, "{addr}"),
            Self::Domain(host, port) => write!(f, "{host}:{port}"),
        }
    }
}

/// Reuses the pre-formatted `peer_addr` from an `IncomingConnEntry` when available,
/// falling back to formatting `peer` on demand.
#[inline]
pub(crate) fn outgoing_client_addr(
    incoming: Option<&Arc<IncomingConnEntry>>,
    peer: SocketAddr,
) -> Arc<str> {
    incoming
        .map(|i| Arc::clone(&i.peer_addr))
        .unwrap_or_else(|| Arc::from(peer.to_string()))
}

/// Looks up an ACL-allowed cached IPv4 fallback address when sending a UDP datagram to
/// a domain's IPv6 address failed with an unreachable error.
#[inline]
pub(crate) fn lookup_allowed_v4_fallback(
    target: OutboundTarget<'_>,
    failed_target: SocketAddr,
) -> Option<SocketAddr> {
    if !failed_target.is_ipv6() {
        return None;
    }
    let OutboundTarget::Domain(host, port) = target else {
        return None;
    };
    allow_and_normalize(lookup_cached_v4(host, port)?)
}

/// Resolves a UDP target (using the zero-allocation DNS cache first), enforces the
/// outbound security ACL, and records ACL blocks on `metrics`.
pub(crate) async fn resolve_udp_target(
    target: OutboundTarget<'_>,
    resolve_timeout: Duration,
    protocol_label: &'static str,
    client_addr: SocketAddr,
    metrics: Option<&ServerMetrics>,
) -> Result<SocketAddr> {
    let raw_addr = if let Some(cached) = target.resolve_cached() {
        cached
    } else {
        tokio::time::timeout(resolve_timeout, target.resolve_one())
            .await
            .with_context(|| format!("Timed out resolving UDP target address {target}"))??
    };

    let Some(allowed) = allow_and_normalize(raw_addr) else {
        if let Some(metrics) = metrics {
            metrics.record_acl_block(
                protocol_label,
                client_addr,
                format!("Blocked UDP target {raw_addr}"),
            );
        }
        bail!("Blocked {protocol_label} UDP destination {raw_addr} by security ACL policy");
    };
    Ok(allowed)
}

pub(crate) struct TcpDialContext<'a> {
    pub protocol_label: &'static str,
    pub client_addr: SocketAddr,
    pub timeout: Duration,
    pub metrics: &'a ServerMetrics,
    pub dial_failures: &'a AtomicU64,
    pub outgoing: &'a OutgoingConnGuard,
    pub shutdown: Option<&'a CancellationToken>,
}

async fn run_cancellable<T>(
    shutdown: Option<&CancellationToken>,
    fut: impl std::future::Future<Output = T>,
) -> Option<T> {
    if let Some(token) = shutdown {
        tokio::select! {
            biased;
            _ = token.cancelled() => None,
            out = fut => Some(out),
        }
    } else {
        Some(fut.await)
    }
}

/// Resolves, ACL-filters, and connects an outbound TCP stream using Happy Eyeballs with
/// automatic stale-DNS invalidation + single retry within `ctx.timeout`.
///
/// Returns `Ok(None)` if `ctx.shutdown` cancelled before dialing completed.
pub(crate) async fn dial_outbound_tcp(
    target: OutboundTarget<'_>,
    ctx: &TcpDialContext<'_>,
) -> Result<Option<TcpStream>> {
    let dial_deadline = tokio::time::Instant::now() + ctx.timeout;
    let (target_addrs, from_dns_cache) = if let Some(cached) = target.resolve_cached_all() {
        (cached, target.is_domain())
    } else {
        let Some(resolve_result) = run_cancellable(
            ctx.shutdown,
            tokio::time::timeout_at(dial_deadline, target.resolve_all()),
        )
        .await
        else {
            return Ok(None);
        };
        match resolve_result {
            Ok(Ok(addrs)) => (addrs, false),
            Ok(Err(err)) => {
                ctx.dial_failures.fetch_add(1, Ordering::Relaxed);
                ctx.outgoing.mark_failed(err.to_string());
                return Err(err.context(format!("Failed to resolve address {target}")));
            }
            Err(err) => {
                ctx.dial_failures.fetch_add(1, Ordering::Relaxed);
                ctx.outgoing.mark_failed("DNS resolution timeout");
                return Err(anyhow::Error::from(err)
                    .context(format!("Timed out resolving target address {target}")));
            }
        }
    };

    let target_addrs = match filter_allowed_addrs(target_addrs) {
        Ok(addrs) => addrs,
        Err(err) => {
            ctx.dial_failures.fetch_add(1, Ordering::Relaxed);
            ctx.metrics.record_acl_block(
                ctx.protocol_label,
                ctx.client_addr,
                format!("Blocked TCP target {target}"),
            );
            ctx.outgoing.mark_failed(err.to_string());
            return Err(err.context(format!(
                "Blocked {} TCP target {target}",
                ctx.protocol_label
            )));
        }
    };

    let first_timeout = dial_deadline
        .saturating_duration_since(tokio::time::Instant::now())
        .max(Duration::from_millis(1));
    let Some(connect_result) = run_cancellable(
        ctx.shutdown,
        net_tcp::connect_any(target_addrs.clone(), first_timeout),
    )
    .await
    else {
        return Ok(None);
    };

    let connect_result = match connect_result {
        Ok(stream) => Ok(stream),
        Err(first_err) if from_dns_cache => {
            // Cached edge IP may have rotated or gone down; evict and retry once
            // if fresh DNS returns different allowed addresses within the dial budget.
            if let Some(host) = target.domain_host() {
                invalidate_host(host);
            }
            let left = dial_deadline.saturating_duration_since(tokio::time::Instant::now());
            if left >= Duration::from_millis(200) {
                let Some(fresh) = run_cancellable(
                    ctx.shutdown,
                    tokio::time::timeout_at(dial_deadline, target.resolve_all()),
                )
                .await
                else {
                    return Ok(None);
                };
                if let Ok(Ok(fresh_addrs)) = fresh
                    && let Ok(allowed) = filter_allowed_addrs(fresh_addrs)
                    && allowed != target_addrs
                {
                    let retry_timeout = dial_deadline
                        .saturating_duration_since(tokio::time::Instant::now())
                        .max(Duration::from_millis(1));
                    let Some(retry_res) =
                        run_cancellable(ctx.shutdown, net_tcp::connect_any(allowed, retry_timeout))
                            .await
                    else {
                        return Ok(None);
                    };
                    retry_res
                } else {
                    Err(first_err)
                }
            } else {
                Err(first_err)
            }
        }
        Err(err) => Err(err),
    };

    let server_stream = match connect_result {
        Ok(stream) => stream,
        Err(err) => {
            ctx.dial_failures.fetch_add(1, Ordering::Relaxed);
            ctx.outgoing.mark_failed(format!("{err:#}"));
            return Err(err.context(format!("Failed to connect to {target}")));
        }
    };

    if let Ok(peer) = server_stream.peer_addr() {
        if let Some(host) = target.domain_host() {
            record_tcp_winner(host, peer.ip());
        }
        ctx.outgoing.set_resolved_addr(peer);
    }
    ctx.outgoing.set_state("Relaying");
    Ok(Some(server_stream))
}
