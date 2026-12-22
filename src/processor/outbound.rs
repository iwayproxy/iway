//! Shared outbound target resolution, ACL enforcement, IPv6->IPv4 UDP fallback,
//! and Happy Eyeballs TCP dialing used by both Trojan and TUIC processors.

use anyhow::{Context, Result, anyhow};
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

use crate::metrics::{IncomingConnEntry, OutgoingConnGuard};
use crate::net::dns::DnsResolver;
use crate::net::tcp as net_tcp;
use crate::protocol::trojan::address::Address as TrojanAddress;
use crate::protocol::tuic::address::Address as TuicAddress;
use crate::protocol::wire::{BorrowedWireAddr, WireAddrKind, parse_wire_addr_body};
use crate::runtime::AppContext;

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
    pub(crate) fn parse_wire_body(kind: WireAddrKind, body: &'a [u8]) -> Option<(Self, usize)> {
        let (addr, consumed) = parse_wire_addr_body(kind, body).ok()?;
        let target = match addr {
            BorrowedWireAddr::Socket(sa) => Self::Socket(sa),
            BorrowedWireAddr::Domain(host, port) => Self::Domain(host, port),
        };
        Some((target, consumed))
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
    pub(crate) fn resolve_cached(self, dns: &DnsResolver) -> Option<SocketAddr> {
        match self {
            Self::Socket(addr) => Some(addr),
            Self::Domain(host, port) => dns.lookup_cached(host, port),
        }
    }

    #[inline]
    pub(crate) fn resolve_cached_all(self, dns: &DnsResolver) -> Option<Vec<SocketAddr>> {
        match self {
            Self::Socket(addr) => Some(vec![addr]),
            Self::Domain(host, port) => dns.lookup_cached_all(host, port),
        }
    }

    pub(crate) async fn resolve_all(self, dns: &DnsResolver) -> Result<Vec<SocketAddr>> {
        match self {
            Self::Socket(addr) => Ok(vec![addr]),
            Self::Domain(host, port) => dns.resolve_host(host, port).await,
        }
    }

    pub(crate) async fn resolve_one(self, dns: &DnsResolver) -> Result<SocketAddr> {
        if let Some(addr) = self.resolve_cached(dns) {
            return Ok(addr);
        }
        self.resolve_all(dns)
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
    app: Option<&AppContext>,
) -> Option<SocketAddr> {
    if !failed_target.is_ipv6() {
        return None;
    }
    let OutboundTarget::Domain(host, port) = target else {
        return None;
    };
    let dns: &DnsResolver = match app {
        Some(ctx) => ctx.dns().as_ref(),
        None => DnsResolver::global(),
    };
    let candidate = dns.lookup_cached_v4(host, port)?;
    match app {
        Some(ctx) => ctx.security().allow_and_normalize(candidate),
        None => Some(crate::net::util::normalize_local_addr(candidate)),
    }
}

/// Validates a resolved UDP target against the active ACL policy, recording an ACL block
/// event on `app` if rejected.
#[inline]
pub(crate) fn allow_udp_target(
    raw_addr: SocketAddr,
    protocol_label: &'static str,
    client_addr: SocketAddr,
    app: Option<&AppContext>,
) -> Option<SocketAddr> {
    let allowed = match app {
        Some(ctx) => ctx.security().allow_and_normalize(raw_addr),
        None => Some(crate::net::util::normalize_local_addr(raw_addr)),
    };
    if allowed.is_none()
        && let Some(ctx) = app
    {
        ctx.record_acl_block(
            protocol_label,
            client_addr,
            format!("Blocked UDP target {raw_addr}"),
        );
    }
    allowed
}

/// Resolves a UDP target (using the zero-allocation DNS cache first), enforces the
/// outbound security ACL, and records ACL blocks on `app`.
pub(crate) async fn resolve_udp_target(
    target: OutboundTarget<'_>,
    resolve_timeout: Duration,
    protocol_label: &'static str,
    client_addr: SocketAddr,
    app: Option<&AppContext>,
) -> Result<SocketAddr> {
    let dns: &DnsResolver = match app {
        Some(ctx) => ctx.dns().as_ref(),
        None => DnsResolver::global(),
    };
    let raw_addr = if let Some(cached) = target.resolve_cached(dns) {
        cached
    } else {
        tokio::time::timeout(resolve_timeout, target.resolve_one(dns))
            .await
            .with_context(|| format!("Timed out resolving UDP target address {target}"))??
    };

    allow_udp_target(raw_addr, protocol_label, client_addr, app).ok_or_else(|| {
        anyhow!("Blocked {protocol_label} UDP destination {raw_addr} by security ACL policy")
    })
}

pub(crate) struct TcpDialContext<'a> {
    pub protocol_label: &'static str,
    pub client_addr: SocketAddr,
    pub timeout: Duration,
    pub app: &'a AppContext,
    pub dial_failures: &'a AtomicU64,
    pub outgoing: &'a OutgoingConnGuard,
    pub shutdown: Option<&'a CancellationToken>,
}

impl TcpDialContext<'_> {
    fn record_failure(&self, reason: impl Into<String>) {
        self.dial_failures.fetch_add(1, Ordering::Relaxed);
        self.outgoing.mark_failed(reason);
    }
}

pub(crate) async fn run_cancellable<T>(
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

#[inline]
fn remaining_budget(deadline: tokio::time::Instant) -> Duration {
    deadline
        .saturating_duration_since(tokio::time::Instant::now())
        .max(Duration::from_millis(1))
}

async fn retry_with_fresh_dns(
    target: OutboundTarget<'_>,
    previous_addrs: &[SocketAddr],
    dial_deadline: tokio::time::Instant,
    ctx: &TcpDialContext<'_>,
) -> Option<Result<TcpStream>> {
    if let Some(host) = target.domain_host() {
        ctx.app.dns().invalidate_host(host);
    }
    if dial_deadline.saturating_duration_since(tokio::time::Instant::now())
        < Duration::from_millis(200)
    {
        return None;
    }
    let fresh = run_cancellable(
        ctx.shutdown,
        tokio::time::timeout_at(dial_deadline, target.resolve_all(ctx.app.dns())),
    )
    .await?;
    let Ok(Ok(fresh_addrs)) = fresh else {
        return None;
    };
    let Ok(allowed) = ctx.app.security().filter_allowed_addrs(fresh_addrs) else {
        return None;
    };
    if allowed == previous_addrs {
        return None;
    }
    run_cancellable(
        ctx.shutdown,
        net_tcp::connect_any(allowed, remaining_budget(dial_deadline)),
    )
    .await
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

    // Fast path for IP-literal targets: skip `Vec<SocketAddr>` allocation and `filter_allowed_addrs`.
    if let OutboundTarget::Socket(raw_addr) = target {
        let Some(allowed) = ctx.app.security().allow_and_normalize(raw_addr) else {
            ctx.app.record_acl_block(
                ctx.protocol_label,
                ctx.client_addr,
                format!("Blocked TCP target {target}"),
            );
            ctx.record_failure("Outbound destination blocked by security ACL policy");
            return Err(anyhow!(
                "Blocked {} TCP target {target}",
                ctx.protocol_label
            ));
        };
        let Some(res) = run_cancellable(
            ctx.shutdown,
            net_tcp::connect_any([allowed], remaining_budget(dial_deadline)),
        )
        .await
        else {
            return Ok(None);
        };
        return match res {
            Ok(stream) => {
                if let Ok(peer) = stream.peer_addr() {
                    ctx.outgoing.set_resolved_addr_and_state(peer, "Relaying");
                } else {
                    ctx.outgoing.set_state("Relaying");
                }
                Ok(Some(stream))
            }
            Err(err) => {
                ctx.record_failure(format!("{err:#}"));
                Err(err.context(format!("Failed to connect to {target}")))
            }
        };
    }

    let dns = ctx.app.dns();
    let (target_addrs, from_dns_cache) = if let Some(cached) = target.resolve_cached_all(dns) {
        (cached, target.is_domain())
    } else {
        let Some(resolve_result) = run_cancellable(
            ctx.shutdown,
            tokio::time::timeout_at(dial_deadline, target.resolve_all(dns)),
        )
        .await
        else {
            return Ok(None);
        };
        match resolve_result {
            Ok(Ok(addrs)) => (addrs, false),
            Ok(Err(err)) => {
                ctx.record_failure(err.to_string());
                return Err(err.context(format!("Failed to resolve address {target}")));
            }
            Err(err) => {
                ctx.record_failure("DNS resolution timeout");
                return Err(anyhow::Error::from(err)
                    .context(format!("Timed out resolving target address {target}")));
            }
        }
    };

    let target_addrs = match ctx.app.security().filter_allowed_addrs(target_addrs) {
        Ok(addrs) => addrs,
        Err(err) => {
            ctx.app.record_acl_block(
                ctx.protocol_label,
                ctx.client_addr,
                format!("Blocked TCP target {target}"),
            );
            ctx.record_failure(err.to_string());
            return Err(err.context(format!(
                "Blocked {} TCP target {target}",
                ctx.protocol_label
            )));
        }
    };

    let Some(first_result) = run_cancellable(
        ctx.shutdown,
        net_tcp::connect_any(
            target_addrs.iter().copied(),
            remaining_budget(dial_deadline),
        ),
    )
    .await
    else {
        return Ok(None);
    };

    let connect_result = match first_result {
        Ok(stream) => Ok(stream),
        Err(first_err) if from_dns_cache => {
            match retry_with_fresh_dns(target, &target_addrs, dial_deadline, ctx).await {
                Some(res) => res,
                None if ctx.shutdown.is_some_and(CancellationToken::is_cancelled) => {
                    return Ok(None);
                }
                None => Err(first_err),
            }
        }
        Err(err) => Err(err),
    };

    let server_stream = match connect_result {
        Ok(stream) => stream,
        Err(err) => {
            ctx.record_failure(format!("{err:#}"));
            return Err(err.context(format!("Failed to connect to {target}")));
        }
    };

    if let Ok(peer) = server_stream.peer_addr() {
        if let Some(host) = target.domain_host() {
            ctx.app.dns().record_tcp_winner(host, peer.ip());
        }
        ctx.outgoing.set_resolved_addr_and_state(peer, "Relaying");
    } else {
        ctx.outgoing.set_state("Relaying");
    }
    Ok(Some(server_stream))
}
