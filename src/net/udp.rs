use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use crate::net::local_ip::{map_for_dual_stack, unmap_ipv4_mapped};
use crate::net::util::{OutboundBindConfig, bind_socket_to_interface};

/// Target kernel send/receive buffer size for outbound proxy UDP sockets.
pub const UDP_PROXY_SOCKET_BUF_BYTES: usize = 4 * 1024 * 1024;

/// Best-effort tuning of UDP socket kernel send/receive buffers with graceful fallback
/// when OS limits (`net.core.rmem_max` / `net.core.wmem_max` or macOS `maxsockbuf`) are
/// lower than requested. On Linux, attempts `SO_RCVBUFFORCE`/`SO_SNDBUFFORCE` first so
/// `CAP_NET_ADMIN` deployments bypass the default 208 KiB `rmem_max` ceiling.
pub fn tune_udp_socket_buffers(socket: &socket2::Socket, desired_bytes: usize) {
    const FALLBACK_SIZES: [usize; 8] = [
        16 * 1024 * 1024,
        8 * 1024 * 1024,
        6 * 1024 * 1024,
        4 * 1024 * 1024,
        2 * 1024 * 1024,
        1024 * 1024,
        512 * 1024,
        256 * 1024,
    ];

    fn try_fallback(desired: usize, mut set: impl FnMut(usize) -> io::Result<()>) {
        for size in
            std::iter::once(desired).chain(FALLBACK_SIZES.into_iter().filter(|&s| s < desired))
        {
            if set(size).is_ok() {
                break;
            }
        }
    }

    #[cfg(target_os = "linux")]
    let (rcv_forced, snd_forced) = {
        use crate::net::util::setsockopt_val;
        use std::os::fd::AsRawFd;
        let force_bytes = desired_bytes.min(libc::c_int::MAX as usize) as libc::c_int;
        let fd = socket.as_raw_fd();
        (
            setsockopt_val(fd, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, &force_bytes).is_ok(),
            setsockopt_val(fd, libc::SOL_SOCKET, libc::SO_SNDBUFFORCE, &force_bytes).is_ok(),
        )
    };
    #[cfg(not(target_os = "linux"))]
    let (rcv_forced, snd_forced) = (false, false);

    if !rcv_forced {
        try_fallback(desired_bytes, |s| socket.set_recv_buffer_size(s));
    }
    if !snd_forced {
        try_fallback(desired_bytes, |s| socket.set_send_buffer_size(s));
    }
}

#[derive(Clone, Copy)]
enum DualStackMode {
    Disabled,
    BestEffort,
    Required,
}

fn bind_udp_socket_raw(
    addr: SocketAddr,
    desired_buf_bytes: usize,
    dual_stack: DualStackMode,
    reuse_port: bool,
    bind_interface: Option<&str>,
) -> io::Result<std::net::UdpSocket> {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    match dual_stack {
        DualStackMode::Required => socket.set_only_v6(false)?,
        DualStackMode::BestEffort => {
            if let SocketAddr::V6(v6) = addr
                && v6.ip().is_unspecified()
            {
                let _ = socket.set_only_v6(false);
            }
        }
        DualStackMode::Disabled => {}
    }
    if reuse_port {
        #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
        {
            socket.set_reuse_address(true)?;
            socket.set_reuse_port(true)?;
        }
    }
    if let Some(iface) = bind_interface {
        bind_socket_to_interface(&socket, addr.is_ipv6(), iface)?;
    }
    tune_udp_socket_buffers(&socket, desired_buf_bytes);
    socket.bind(&socket2::SockAddr::from(addr))?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

/// Bind a non-blocking UDP socket with tuned kernel send/receive buffers.
pub fn bind_tuned_udp_socket(
    addr: SocketAddr,
    desired_buf_bytes: usize,
) -> io::Result<std::net::UdpSocket> {
    bind_tuned_udp_socket_with_reuse_port(addr, desired_buf_bytes, false)
}

/// Bind a non-blocking UDP socket with tuned kernel send/receive buffers and optional
/// `SO_REUSEPORT` (Unix) for multi-endpoint QUIC sharding.
pub fn bind_tuned_udp_socket_with_reuse_port(
    addr: SocketAddr,
    desired_buf_bytes: usize,
    reuse_port: bool,
) -> io::Result<std::net::UdpSocket> {
    bind_udp_socket_raw(
        addr,
        desired_buf_bytes,
        DualStackMode::BestEffort,
        reuse_port,
        None,
    )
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

impl ProxyUdpSockets {
    /// Returns the socket and target address (IPv4-mapped for dual-stack, unmapped for split)
    /// for sending to `addr`.
    #[inline]
    pub fn resolve_send_target(
        &self,
        addr: SocketAddr,
    ) -> Option<(&Arc<tokio::net::UdpSocket>, SocketAddr)> {
        match self {
            Self::Dual(sock) => Some((sock, map_for_dual_stack(addr))),
            Self::Split { v4, v6 } => {
                let target = unmap_ipv4_mapped(addr);
                match target {
                    SocketAddr::V4(_) => v4.as_ref().map(|s| (s, target)),
                    SocketAddr::V6(_) => v6.as_ref().map(|s| (s, target)),
                }
            }
        }
    }

    #[inline]
    fn send_target_or_err(
        &self,
        addr: SocketAddr,
    ) -> io::Result<(&Arc<tokio::net::UdpSocket>, SocketAddr)> {
        self.resolve_send_target(addr).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("No UDP socket available for destination {addr}"),
            )
        })
    }

    #[inline]
    pub fn dual_socket(&self) -> Option<&Arc<tokio::net::UdpSocket>> {
        match self {
            Self::Dual(sock) => Some(sock),
            Self::Split { .. } => None,
        }
    }

    #[inline]
    pub fn try_send_to(&self, payload: &[u8], addr: SocketAddr) -> io::Result<usize> {
        let (sock, target) = self.send_target_or_err(addr)?;
        sock.try_send_to(payload, target)
    }

    pub async fn send_to(&self, payload: &[u8], addr: SocketAddr) -> io::Result<usize> {
        let (sock, target) = self.send_target_or_err(addr)?;
        sock.send_to(payload, target).await
    }

    pub fn for_each_socket(&self, mut f: impl FnMut(&Arc<tokio::net::UdpSocket>)) {
        match self {
            Self::Dual(sock) => f(sock),
            Self::Split { v4, v6 } => {
                if let Some(s) = v4 {
                    f(s);
                }
                if let Some(s) = v6 {
                    f(s);
                }
            }
        }
    }
}

/// Binds an ephemeral dual-stack UDP socket with tuned kernel buffers, falling back
/// to separate IPv4 and IPv6 sockets if dual-stack is unsupported by the OS.
pub fn bind_proxy_udp_sockets(desired_buf_bytes: usize) -> io::Result<ProxyUdpSockets> {
    bind_proxy_udp_sockets_with_bind(desired_buf_bytes, &OutboundBindConfig::default())
}

/// Binds outbound proxy UDP socket(s) honoring optional source-IP (`bind_v4`/`bind_v6`) and
/// interface (`bind_interface`) bindings.
pub fn bind_proxy_udp_sockets_with_bind(
    desired_buf_bytes: usize,
    bind: &OutboundBindConfig,
) -> io::Result<ProxyUdpSockets> {
    let iface = bind.bind_interface.as_deref();
    let bind_tokio = |addr: SocketAddr, dual_stack: DualStackMode| {
        let std_sock = bind_udp_socket_raw(addr, desired_buf_bytes, dual_stack, false, iface)?;
        Ok::<_, io::Error>(Arc::new(tokio::net::UdpSocket::from_std(std_sock)?))
    };

    if bind.bind_v4.is_none() && bind.bind_v6.is_none() {
        let v6_bind = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
        if let Ok(dual_sock) = bind_tokio(v6_bind, DualStackMode::Required) {
            return Ok(ProxyUdpSockets::Dual(dual_sock));
        }
    }

    let v4_ip = bind.bind_v4.unwrap_or(Ipv4Addr::UNSPECIFIED);
    let v6_ip = bind.bind_v6.unwrap_or(Ipv6Addr::UNSPECIFIED);
    let v4_bind = SocketAddr::new(IpAddr::V4(v4_ip), 0);
    let v6_bind = SocketAddr::new(IpAddr::V6(v6_ip), 0);

    let v4 = if bind.bind_v4.is_some() || bind.bind_v6.is_none() {
        bind_tokio(v4_bind, DualStackMode::Disabled).ok()
    } else {
        None
    };
    let v6 = if bind.bind_v6.is_some() || bind.bind_v4.is_none() {
        bind_tokio(v6_bind, DualStackMode::Disabled).ok()
    } else {
        None
    };

    if v4.is_none() && v6.is_none() {
        return Err(io::Error::other(
            "Failed to bind any IPv4 or IPv6 UDP socket",
        ));
    }

    Ok(ProxyUdpSockets::Split { v4, v6 })
}

/// Returns `true` for per-datagram ICMP / transient errors on an unconnected UDP socket
/// (e.g. `WSAECONNRESET` 10054 on Windows or ICMP Port/Host/Net Unreachable) that must
/// not kill the socket's receive loop.
#[inline]
pub fn is_transient_udp_recv_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
    )
}

/// Returns `true` if `err` indicates that a UDP send could not reach the destination's
/// address family (for example, sending to IPv6 on an IPv4-only host).
#[inline]
pub fn is_udp_unreachable_io_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::AddrNotAvailable
    )
}

/// Returns `true` if any error in `err`'s cause chain is a UDP address-family
/// unreachable I/O error.
#[inline]
pub fn is_udp_unreachable_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<io::Error>()
            .is_some_and(is_udp_unreachable_io_error)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_udp_unreachable_errors_through_anyhow_chain() {
        let unreachable = io::Error::from(io::ErrorKind::NetworkUnreachable);
        assert!(is_udp_unreachable_io_error(&unreachable));
        let wrapped = anyhow::Error::new(unreachable).context("udp send failed");
        assert!(is_udp_unreachable_error(&wrapped));

        let refused = io::Error::from(io::ErrorKind::ConnectionRefused);
        assert!(!is_udp_unreachable_io_error(&refused));
        assert!(!is_udp_unreachable_error(&anyhow::Error::new(refused)));

        assert!(is_transient_udp_recv_error(&io::Error::from(
            io::ErrorKind::ConnectionReset
        )));
        assert!(is_transient_udp_recv_error(&io::Error::from(
            io::ErrorKind::ConnectionRefused
        )));
        assert!(is_transient_udp_recv_error(&io::Error::from(
            io::ErrorKind::HostUnreachable
        )));
        assert!(!is_transient_udp_recv_error(&io::Error::from(
            io::ErrorKind::BrokenPipe
        )));
    }
}
