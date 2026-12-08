use arc_swap::ArcSwap;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

const REFRESH_INTERVAL: Duration = Duration::from_secs(60);

struct LocalIpCache {
    ips: ArcSwap<HashSet<IpAddr>>,
    epoch: Instant,
    last_refresh_ms: AtomicU64,
}

impl LocalIpCache {
    fn new() -> Self {
        Self {
            ips: ArcSwap::from_pointee(build_local_ips()),
            epoch: Instant::now(),
            last_refresh_ms: AtomicU64::new(0),
        }
    }

    fn load(&self) -> arc_swap::Guard<Arc<HashSet<IpAddr>>> {
        let now_ms = self.epoch.elapsed().as_millis().min(u64::MAX as u128) as u64;
        let last_ms = self.last_refresh_ms.load(Ordering::Relaxed);
        let interval_ms = REFRESH_INTERVAL.as_millis() as u64;

        if now_ms.saturating_sub(last_ms) >= interval_ms
            && self
                .last_refresh_ms
                .compare_exchange(last_ms, now_ms, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            self.ips.store(Arc::new(build_local_ips()));
        }

        self.ips.load()
    }
}

fn build_local_ips() -> HashSet<IpAddr> {
    let mut set = HashSet::new();

    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for iface in ifaces {
            set.insert(iface.ip());
        }
    }

    set.insert(IpAddr::V4(Ipv4Addr::LOCALHOST));
    set.insert(IpAddr::V6(Ipv6Addr::LOCALHOST));

    set
}

static LOCAL_IPS: LazyLock<LocalIpCache> = LazyLock::new(LocalIpCache::new);

pub fn is_local_addr(addr: &SocketAddr) -> bool {
    let ip = addr.ip();

    if ip.is_loopback() {
        return true;
    }

    match ip {
        IpAddr::V4(_) => LOCAL_IPS.load().contains(&ip),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.is_loopback() || LOCAL_IPS.load().contains(&IpAddr::V4(v4));
            }
            LOCAL_IPS.load().contains(&IpAddr::V6(v6))
        }
    }
}

/// Normalize local host addresses to loopback so hairpin traffic stays local,
/// preserving IPv4 for IPv4-mapped IPv6 addresses.
pub fn normalize_local_addr(addr: SocketAddr) -> SocketAddr {
    if !is_local_addr(&addr) {
        return addr;
    }

    match addr.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port()),
        IpAddr::V6(v6) => {
            if v6.to_ipv4_mapped().is_some() {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port())
            } else {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), addr.port())
            }
        }
    }
}

/// Unmap IPv4-mapped IPv6 socket addresses (e.g., from a dual-stack socket) back to IPv4.
pub fn unmap_ipv4_mapped(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => addr,
        },
        SocketAddr::V4(_) => addr,
    }
}

/// Best-effort tuning of UDP socket kernel send/receive buffers with graceful fallback
/// when OS limits (`net.core.rmem_max` / `net.core.wmem_max`) are lower than requested.
pub fn tune_udp_socket_buffers(socket: &socket2::Socket, desired_bytes: usize) {
    const FALLBACK_SIZES: [usize; 4] = [
        8 * 1024 * 1024,
        4 * 1024 * 1024,
        2 * 1024 * 1024,
        1024 * 1024,
    ];

    for size in std::iter::once(desired_bytes)
        .chain(FALLBACK_SIZES.into_iter().filter(|&s| s < desired_bytes))
    {
        if socket.set_recv_buffer_size(size).is_ok() {
            break;
        }
    }
    for size in std::iter::once(desired_bytes)
        .chain(FALLBACK_SIZES.into_iter().filter(|&s| s < desired_bytes))
    {
        if socket.set_send_buffer_size(size).is_ok() {
            break;
        }
    }
}

/// Bind a non-blocking UDP socket with tuned kernel send/receive buffers.
pub fn bind_tuned_udp_socket(
    addr: SocketAddr,
    desired_buf_bytes: usize,
) -> std::io::Result<std::net::UdpSocket> {
    bind_tuned_udp_socket_with_reuse_port(addr, desired_buf_bytes, false)
}

/// Bind a non-blocking UDP socket with tuned kernel send/receive buffers and optional
/// `SO_REUSEPORT` (Unix) for multi-endpoint QUIC sharding.
pub fn bind_tuned_udp_socket_with_reuse_port(
    addr: SocketAddr,
    desired_buf_bytes: usize,
    reuse_port: bool,
) -> std::io::Result<std::net::UdpSocket> {
    let domain = match addr {
        SocketAddr::V4(_) => socket2::Domain::IPV4,
        SocketAddr::V6(_) => socket2::Domain::IPV6,
    };
    let socket = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    if let SocketAddr::V6(v6) = addr
        && v6.ip().is_unspecified()
    {
        let _ = socket.set_only_v6(false);
    }
    if reuse_port {
        #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
        {
            socket.set_reuse_address(true)?;
            socket.set_reuse_port(true)?;
        }
    }
    tune_udp_socket_buffers(&socket, desired_buf_bytes);
    socket.bind(&socket2::SockAddr::from(addr))?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

/// Outbound proxy UDP socket binding: either a single dual-stack IPv6/IPv4 socket
/// or separate IPv4 / IPv6 sockets when dual-stack is unavailable.
pub enum ProxyUdpSockets {
    Dual(Arc<tokio::net::UdpSocket>),
    Split {
        v4: Option<Arc<tokio::net::UdpSocket>>,
        v6: Option<Arc<tokio::net::UdpSocket>>,
    },
}

/// Binds an ephemeral dual-stack UDP socket with tuned kernel buffers, falling back
/// to separate IPv4 and IPv6 sockets if dual-stack is unsupported by the OS.
pub fn bind_proxy_udp_sockets(desired_buf_bytes: usize) -> std::io::Result<ProxyUdpSockets> {
    let dual = (|| -> std::io::Result<Arc<tokio::net::UdpSocket>> {
        let sock = socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;
        sock.set_only_v6(false)?;
        tune_udp_socket_buffers(&sock, desired_buf_bytes);
        let bind_addr = SocketAddr::V6(std::net::SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0));
        sock.bind(&socket2::SockAddr::from(bind_addr))?;
        sock.set_nonblocking(true)?;
        let std_sock: std::net::UdpSocket = sock.into();
        Ok(Arc::new(tokio::net::UdpSocket::from_std(std_sock)?))
    })()
    .ok();

    if let Some(dual_sock) = dual {
        return Ok(ProxyUdpSockets::Dual(dual_sock));
    }

    let v4_bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    let v4 = bind_tuned_udp_socket(v4_bind, desired_buf_bytes)
        .and_then(tokio::net::UdpSocket::from_std)
        .map(Arc::new)
        .ok();

    let v6_bind = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
    let v6 = bind_tuned_udp_socket(v6_bind, desired_buf_bytes)
        .and_then(tokio::net::UdpSocket::from_std)
        .map(Arc::new)
        .ok();

    if v4.is_none() && v6.is_none() {
        return Err(std::io::Error::other(
            "Failed to bind any IPv4 or IPv6 UDP socket",
        ));
    }

    Ok(ProxyUdpSockets::Split { v4, v6 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_and_normalizes_ipv4_mapped_loopback() {
        let mapped_loopback = SocketAddr::new(
            IpAddr::V6(Ipv4Addr::new(127, 0, 0, 2).to_ipv6_mapped()),
            8080,
        );
        assert!(is_local_addr(&mapped_loopback));
        assert_eq!(
            normalize_local_addr(mapped_loopback),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080)
        );
    }

    #[test]
    fn unmaps_ipv4_mapped_socket_address() {
        let mapped = SocketAddr::new(
            IpAddr::V6(Ipv4Addr::new(192, 0, 2, 10).to_ipv6_mapped()),
            53,
        );
        assert_eq!(
            unmap_ipv4_mapped(mapped),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 53)
        );
    }
}
