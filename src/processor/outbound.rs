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

/// Looks up a permitted cached alternate-family fallback address (IPv6->IPv4 on IPv4-only
/// hosts, or IPv4->IPv6 on IPv6-only hosts) when sending a UDP datagram failed with an
/// address-family unreachable error.
#[inline]
pub(crate) fn lookup_allowed_family_fallback(
    target: OutboundTarget<'_>,
    failed_target: SocketAddr,
    app: Option<&AppContext>,
    allow_local: bool,
) -> Option<SocketAddr> {
    let OutboundTarget::Domain(host, port) = target else {
        return None;
    };
    let dns: &DnsResolver = match app {
        Some(ctx) => ctx.dns().as_ref(),
        None => DnsResolver::global(),
    };
    let want_v4 = failed_target.is_ipv6();
    let candidate = dns.lookup_cached_alternate_family(host, port, want_v4)?;
    crate::net::acl::allow_and_normalize_outbound(candidate, allow_local)
}

/// Synchronous result of resolving and checking a cached UDP destination.
pub(crate) enum CachedUdpTarget {
    /// Allowed destination normalized for local hairpinning.
    Allowed(SocketAddr),
    /// Blocked because the target is local/private and the user is not an admin.
    Blocked,
    /// Domain is not yet in the DNS cache; caller should fall back to async resolution.
    Uncached,
}

/// Synchronously resolves cached IP(s), enforces admin-only local access, and records blocked
/// attempts on `app`. `client_addr` is evaluated lazily only on the cold ACL-block branch so
/// QUIC callers avoid acquiring `Connection::state.lock()` on every datagram.
#[inline]
pub(crate) fn resolve_cached_udp_target(
    target: OutboundTarget<'_>,
    protocol_label: &'static str,
    client_addr: impl FnOnce() -> SocketAddr,
    app: &AppContext,
    allow_local: bool,
) -> CachedUdpTarget {
    let dns = app.dns().as_ref();
    let Some(cached) = target.resolve_cached(dns) else {
        return CachedUdpTarget::Uncached;
    };
    if let Some(allowed) = crate::net::acl::allow_and_normalize_outbound(cached, allow_local) {
        return CachedUdpTarget::Allowed(allowed);
    }
    if let Some(all_cached) = target.resolve_cached_all(dns) {
        for candidate in all_cached {
            if candidate != cached
                && let Some(allowed) =
                    crate::net::acl::allow_and_normalize_outbound(candidate, allow_local)
            {
                return CachedUdpTarget::Allowed(allowed);
            }
        }
    }
    app.record_local_access_block(
        protocol_label,
        client_addr(),
        format!("Blocked non-admin UDP target {cached}"),
    );
    CachedUdpTarget::Blocked
}

/// Resolves a UDP target (using the zero-allocation DNS cache first), enforces admin-only local
/// access, and records blocked attempts on `app`.
pub(crate) async fn resolve_udp_target(
    target: OutboundTarget<'_>,
    resolve_timeout: Duration,
    protocol_label: &'static str,
    client_addr: impl FnOnce() -> SocketAddr,
    app: Option<&AppContext>,
    allow_local: bool,
) -> Result<SocketAddr> {
    let mut client_addr = Some(client_addr);
    if let Some(ctx) = app {
        match resolve_cached_udp_target(
            target,
            protocol_label,
            || {
                client_addr
                    .take()
                    .expect("client_addr evaluated at most once")()
            },
            ctx,
            allow_local,
        ) {
            CachedUdpTarget::Allowed(addr) => return Ok(addr),
            CachedUdpTarget::Blocked => {
                return Err(anyhow!(
                    "Blocked {protocol_label} UDP local/private destination {target} (admin required)"
                ));
            }
            CachedUdpTarget::Uncached => {}
        }
    }
    let dns: &DnsResolver = match app {
        Some(ctx) => ctx.dns().as_ref(),
        None => DnsResolver::global(),
    };
    let check_candidate = |raw_addr: SocketAddr| -> Option<SocketAddr> {
        crate::net::acl::allow_and_normalize_outbound(raw_addr, allow_local)
    };

    // Standalone (`app == None`) cached fast path.
    if app.is_none()
        && let Some(cached) = target.resolve_cached(dns)
        && let Some(allowed) = check_candidate(cached)
    {
        return Ok(allowed);
    }

    let resolved = tokio::time::timeout(resolve_timeout, target.resolve_all(dns))
        .await
        .with_context(|| format!("Timed out resolving UDP target address {target}"))??;
    let Some(&first) = resolved.first() else {
        return Err(anyhow!("No addresses found for {target}"));
    };
    for &candidate in &resolved {
        if let Some(allowed) = check_candidate(candidate) {
            return Ok(allowed);
        }
    }
    if let Some(ctx) = app {
        let peer = client_addr
            .take()
            .expect("client_addr evaluated at most once")();
        ctx.record_local_access_block(
            protocol_label,
            peer,
            format!("Blocked non-admin UDP target {first}"),
        );
    }
    Err(anyhow!(
        "Blocked {protocol_label} UDP local/private destination {first} (admin required)"
    ))
}

pub(crate) struct TcpDialContext<'a> {
    pub protocol_label: &'static str,
    pub client_addr: SocketAddr,
    pub timeout: Duration,
    pub app: &'a AppContext,
    pub dial_failures: &'a AtomicU64,
    pub outgoing: &'a OutgoingConnGuard,
    pub shutdown: Option<&'a CancellationToken>,
    pub allow_local: bool,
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
    let Ok(allowed) = crate::net::acl::filter_outbound_addrs(fresh_addrs, ctx.allow_local) else {
        return None;
    };
    if allowed == previous_addrs {
        return None;
    }
    let bind = ctx.app.outbound_bind();
    run_cancellable(
        ctx.shutdown,
        net_tcp::connect_any_with_bind(allowed, remaining_budget(dial_deadline), &bind),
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
    let bind = ctx.app.outbound_bind();

    // Fast path for IP-literal targets: skip `Vec<SocketAddr>` allocation and `filter_outbound_addrs`.
    if let OutboundTarget::Socket(raw_addr) = target {
        let Some(allowed) =
            crate::net::acl::allow_and_normalize_outbound(raw_addr, ctx.allow_local)
        else {
            ctx.app.record_local_access_block(
                ctx.protocol_label,
                ctx.client_addr,
                format!("Blocked non-admin TCP target {target}"),
            );
            ctx.record_failure("Outbound local/private destination requires admin privileges");
            return Err(anyhow!(
                "Blocked {} TCP local/private target {target} (admin required)",
                ctx.protocol_label
            ));
        };
        let Some(res) = run_cancellable(
            ctx.shutdown,
            net_tcp::connect_any_with_bind([allowed], remaining_budget(dial_deadline), &bind),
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

    let target_addrs = match crate::net::acl::filter_outbound_addrs(target_addrs, ctx.allow_local) {
        Ok(addrs) => addrs,
        Err(err) => {
            ctx.app.record_local_access_block(
                ctx.protocol_label,
                ctx.client_addr,
                format!("Blocked non-admin TCP target {target}"),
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
        net_tcp::connect_any_with_bind(
            target_addrs.iter().copied(),
            remaining_budget(dial_deadline),
            &bind,
        ),
    )
    .await
    else {
        return Ok(None);
    };

    let connect_result = match first_result {
        Ok(stream) => Ok(stream),
        // Do not evict the shared DNS cache on `ConnectionRefused`: the resolved IP is reachable
        // and only the target port is closed, so invalidating would allow clients to churn shared DNS.
        Err(first_err)
            if from_dns_cache
                && !first_err.chain().any(|cause| {
                    cause
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused)
                }) =>
        {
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
        if target_addrs.len() > 1
            && target_addrs[0].ip() != peer.ip()
            && let Some(host) = target.domain_host()
        {
            ctx.app.dns().record_tcp_winner(host, peer.ip());
        }
        ctx.outgoing.set_resolved_addr_and_state(peer, "Relaying");
    } else {
        ctx.outgoing.set_state("Relaying");
    }
    Ok(Some(server_stream))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::AtomicU64;
    use tokio::net::TcpListener;

    #[test]
    fn parse_wire_body_decodes_ipv4_ipv6_and_domain_targets() {
        let v4 = [198, 51, 100, 7, 0x01, 0xBB];
        let (target, consumed) = OutboundTarget::parse_wire_body(WireAddrKind::IpV4, &v4).unwrap();
        assert_eq!(consumed, 6);
        assert!(matches!(
            target,
            OutboundTarget::Socket(addr) if addr == "198.51.100.7:443".parse::<SocketAddr>().unwrap()
        ));

        let domain = b"\x0bexample.com\x00\x50";
        let (target, consumed) =
            OutboundTarget::parse_wire_body(WireAddrKind::Domain, domain).unwrap();
        assert_eq!(consumed, domain.len());
        assert!(matches!(target, OutboundTarget::Domain("example.com", 80)));
    }

    #[tokio::test]
    async fn dial_outbound_tcp_enforces_admin_local_access() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            for _ in 0..2 {
                let _ = listener.accept().await;
            }
        });

        let app = Arc::new(AppContext::new());
        let client_addr: SocketAddr = "198.51.100.1:50000".parse().unwrap();
        let dial_failures = AtomicU64::new(0);
        let outgoing = app.metrics().track_outgoing(
            "Test TCP",
            Arc::from(client_addr.to_string()),
            addr.to_string(),
            "Connecting",
            None,
        );
        let non_admin_ctx = TcpDialContext {
            protocol_label: "Test",
            client_addr,
            timeout: Duration::from_secs(2),
            app: &app,
            dial_failures: &dial_failures,
            outgoing: &outgoing,
            shutdown: None,
            allow_local: false,
        };

        // Private loopback target must be blocked for non-admin users.
        assert!(
            dial_outbound_tcp(OutboundTarget::Socket(addr), &non_admin_ctx)
                .await
                .is_err()
        );
        assert!(
            resolve_udp_target(
                OutboundTarget::Socket(addr),
                Duration::from_secs(2),
                "Test",
                || client_addr,
                Some(app.as_ref()),
                false,
            )
            .await
            .is_err()
        );

        // Admin users (`allow_local = true`) can reach local services via TCP and UDP.
        let admin_ctx = TcpDialContext {
            allow_local: true,
            ..non_admin_ctx
        };
        let stream = dial_outbound_tcp(OutboundTarget::Socket(addr), &admin_ctx)
            .await
            .unwrap()
            .expect("admin TCP target should connect");
        assert_eq!(stream.peer_addr().unwrap(), addr);
        let udp_resolved = resolve_udp_target(
            OutboundTarget::Socket(addr),
            Duration::from_secs(2),
            "Test",
            || client_addr,
            Some(app.as_ref()),
            true,
        )
        .await
        .unwrap();
        assert_eq!(udp_resolved, addr);
        drop(stream);

        // Domain resolving to loopback (DNS rebinding / internal hostname) must be blocked for
        // non-admin users across both TCP and UDP, and allowed for admin users.
        app.dns()
            .seed_cached_ips("internal.local.test", &[addr.ip()]);
        let domain_target = OutboundTarget::Domain("internal.local.test", addr.port());
        assert!(
            dial_outbound_tcp(domain_target, &non_admin_ctx)
                .await
                .is_err()
        );
        assert!(
            resolve_udp_target(
                domain_target,
                Duration::from_secs(2),
                "Test",
                || client_addr,
                Some(app.as_ref()),
                false,
            )
            .await
            .is_err()
        );
        assert!(matches!(
            resolve_cached_udp_target(
                OutboundTarget::Domain("internal.local.test", addr.port()),
                "Test",
                || client_addr,
                &app,
                false,
            ),
            CachedUdpTarget::Blocked
        ));
        let admin_domain_stream = dial_outbound_tcp(domain_target, &admin_ctx)
            .await
            .unwrap()
            .expect("admin should connect to domain resolving to loopback");
        assert_eq!(admin_domain_stream.peer_addr().unwrap(), addr);
        drop(admin_domain_stream);
        assert_eq!(
            resolve_udp_target(
                domain_target,
                Duration::from_secs(2),
                "Test",
                || client_addr,
                Some(app.as_ref()),
                true,
            )
            .await
            .unwrap(),
            addr
        );

        // Dual-stack domain with private IPv6 + public IPv4: `lookup_allowed_family_fallback`
        // must only return the public IPv4 for non-admin users, and never fall back to loopback.
        app.dns().seed_cached_ips(
            "mixed.example.test",
            &["::1".parse().unwrap(), "1.1.1.1".parse().unwrap()],
        );
        assert_eq!(
            lookup_allowed_family_fallback(
                OutboundTarget::Domain("mixed.example.test", 53),
                "[::1]:53".parse().unwrap(),
                Some(&app),
                false,
            ),
            Some("1.1.1.1:53".parse().unwrap())
        );
        assert_eq!(
            lookup_allowed_family_fallback(
                OutboundTarget::Domain("mixed.example.test", 53),
                "1.1.1.1:53".parse().unwrap(),
                Some(&app),
                false,
            ),
            None
        );
        accept_task.await.unwrap();
    }
}
