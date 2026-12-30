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

/// Allocates `count` non-blocking `SO_REUSEPORT` UDP sockets up front and binds them in
/// **reverse FD order** (`highest FD -> shard 0`, ..., `lowest FD -> shard count-1`).
///
/// On Linux, `reuseport_detach_sock()` fills a removed slot with the tail socket
/// (`socks[i] = socks[--num_socks]`). Binding in reverse FD order guarantees that even if a
/// draining worker is abruptly terminated (`SIGKILL`/OOM) and kernel `exit_files()` closes
/// FDs in ascending numerical order, the old shards detach from `socks[count-1]` down to
/// `socks[0]` so a replacement worker's shards `[count..2*count)` shift into exact slots
/// `[0..count)` without permuting cBPF shard indices.
#[cfg(target_os = "linux")]
pub fn bind_tuned_udp_shards_reverse_fd(
    addr: SocketAddr,
    count: usize,
    desired_buf_bytes: usize,
) -> io::Result<Vec<std::net::UdpSocket>> {
    let count = count.max(1);
    let mut raw_sockets = Vec::with_capacity(count);
    for _ in 0..count {
        let socket = socket2::Socket::new(
            socket2::Domain::for_address(addr),
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;
        if let SocketAddr::V6(v6) = addr
            && v6.ip().is_unspecified()
        {
            let _ = socket.set_only_v6(false);
        }
        socket.set_reuse_address(true)?;
        socket.set_reuse_port(true)?;
        tune_udp_socket_buffers(&socket, desired_buf_bytes);
        raw_sockets.push(socket);
    }

    let mut bound = Vec::with_capacity(count);
    let mut bind_addr = addr;
    // Pop from the back (highest FD first) so shard 0 holds the highest FD and shard K-1
    // holds the lowest FD.
    while let Some(socket) = raw_sockets.pop() {
        socket.bind(&socket2::SockAddr::from(bind_addr))?;
        socket.set_nonblocking(true)?;
        let std_sock: std::net::UdpSocket = socket.into();
        if bound.is_empty()
            && bind_addr.port() == 0
            && let Ok(local) = std_sock.local_addr()
        {
            bind_addr = local;
        }
        bound.push(std_sock);
    }
    Ok(bound)
}

/// Resolved outbound UDP socket and wire destination address, carrying the original
/// unmapped IP family so batch callers compare [`UdpSendTarget::same_batch_as`] instead
/// of calling `dest.is_ipv6()` on an IPv4-mapped `[::ffff:...]` dual-stack address.
#[derive(Clone, Copy)]
pub struct UdpSendTarget<'a> {
    pub socket: &'a Arc<tokio::net::UdpSocket>,
    pub dest: SocketAddr,
    original_is_v6: bool,
}

impl<'a> UdpSendTarget<'a> {
    #[inline(always)]
    pub fn same_batch_as(&self, other: &Self) -> bool {
        Arc::ptr_eq(self.socket, other.socket) && self.original_is_v6 == other.original_is_v6
    }

    #[inline(always)]
    pub fn is_original_ipv6(&self) -> bool {
        self.original_is_v6
    }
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
    /// Returns the resolved outbound socket, wire destination (IPv4-mapped for dual-stack,
    /// unmapped for split), and original unmapped IP family for sending to `addr`.
    #[inline]
    pub fn resolve_send_target(&self, addr: SocketAddr) -> Option<UdpSendTarget<'_>> {
        let unmapped = unmap_ipv4_mapped(addr);
        let original_is_v6 = unmapped.is_ipv6();
        match self {
            Self::Dual(sock) => Some(UdpSendTarget {
                socket: sock,
                dest: map_for_dual_stack(unmapped),
                original_is_v6,
            }),
            Self::Split { v4, v6 } => match unmapped {
                SocketAddr::V4(_) => v4.as_ref().map(|socket| UdpSendTarget {
                    socket,
                    dest: unmapped,
                    original_is_v6: false,
                }),
                SocketAddr::V6(_) => v6.as_ref().map(|socket| UdpSendTarget {
                    socket,
                    dest: unmapped,
                    original_is_v6: true,
                }),
            },
        }
    }

    #[inline]
    fn send_target_or_err(&self, addr: SocketAddr) -> io::Result<UdpSendTarget<'_>> {
        self.resolve_send_target(addr).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("No UDP socket available for destination {addr}"),
            )
        })
    }

    #[inline]
    pub fn try_send_to(&self, payload: &[u8], addr: SocketAddr) -> io::Result<usize> {
        let target = self.send_target_or_err(addr)?;
        target.socket.try_send_to(payload, target.dest)
    }

    pub async fn send_to(&self, payload: &[u8], addr: SocketAddr) -> io::Result<usize> {
        let target = self.send_target_or_err(addr)?;
        target.socket.send_to(payload, target.dest).await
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

    // On macOS, `bind_socket_to_interface` sets `IPV6_BOUND_IF` on AF_INET6 sockets which does
    // not bind IPv4-mapped packets (`IP_BOUND_IF` is separate); use split v4/v6 sockets when
    // `bind_interface` is configured on macOS so both address families honor the interface.
    let allow_dual = bind.bind_v4.is_none()
        && bind.bind_v6.is_none()
        && !(cfg!(target_os = "macos") && iface.is_some());
    if allow_dual {
        let v6_bind = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
        if let Ok(dual_sock) = bind_tokio(v6_bind, DualStackMode::Required) {
            return Ok(ProxyUdpSockets::Dual(dual_sock));
        }
    }

    let v4_ip = bind.bind_v4.unwrap_or(Ipv4Addr::UNSPECIFIED);
    let v6_ip = bind.bind_v6.unwrap_or(Ipv6Addr::UNSPECIFIED);
    let v4_bind = SocketAddr::new(IpAddr::V4(v4_ip), 0);
    let v6_bind = SocketAddr::new(IpAddr::V6(v6_ip), 0);

    // Propagate explicit `bind_v4` / `bind_v6` errors directly instead of discarding them,
    // while still permitting best-effort wildcard binding on the unconfigured address family
    // so UDP outbound routing matches `net::tcp::connect_with_bind`.
    let mut last_err: Option<io::Error> = None;
    let v4 = match bind_tokio(v4_bind, DualStackMode::Disabled) {
        Ok(sock) => Some(sock),
        Err(err) if bind.bind_v4.is_some() => return Err(err),
        Err(err) => {
            last_err = Some(err);
            None
        }
    };
    let v6 = match bind_tokio(v6_bind, DualStackMode::Disabled) {
        Ok(sock) => Some(sock),
        Err(err) if bind.bind_v6.is_some() => return Err(err),
        Err(err) => {
            last_err = Some(err);
            None
        }
    };

    if v4.is_none() && v6.is_none() {
        return Err(last_err
            .unwrap_or_else(|| io::Error::other("Failed to bind any IPv4 or IPv6 UDP socket")));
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
    ) || is_non_draining_udp_recv_error(err)
}

/// Returns `true` for kernel-level resource/interface transient errors (`ENETDOWN`, `ENOMEM`,
/// `ENOBUFS`) that do NOT drain a datagram from the receive queue; callers should back off
/// briefly before retrying to avoid 100% CPU busy-spinning.
#[inline]
pub fn is_non_draining_udp_recv_error(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::NetworkDown | io::ErrorKind::OutOfMemory
    ) {
        return true;
    }
    #[cfg(unix)]
    {
        if matches!(
            err.raw_os_error(),
            Some(libc::ENETDOWN | libc::ENOMEM | libc::ENOBUFS)
        ) {
            return true;
        }
    }
    #[cfg(windows)]
    {
        // WSAENETDOWN (10050), WSAENOBUFS (10055)
        if matches!(err.raw_os_error(), Some(10050 | 10055)) {
            return true;
        }
    }
    false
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

    #[tokio::test]
    async fn udp_send_target_splits_dual_stack_ipv4_and_ipv6_batches() {
        let sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let dual = ProxyUdpSockets::Dual(sock);
        let v4_a = dual
            .resolve_send_target("198.51.100.1:53".parse().unwrap())
            .unwrap();
        let v4_b = dual
            .resolve_send_target("[::ffff:198.51.100.2]:53".parse().unwrap())
            .unwrap();
        let v6_a = dual
            .resolve_send_target("[2001:db8::1]:53".parse().unwrap())
            .unwrap();

        assert!(
            v4_a.dest.is_ipv6(),
            "dual-stack wire dest is IPv4-mapped v6"
        );
        assert!(!v4_a.is_original_ipv6());
        assert!(!v4_b.is_original_ipv6());
        assert!(v6_a.is_original_ipv6());
        assert!(v4_a.same_batch_as(&v4_b));
        assert!(!v4_a.same_batch_as(&v6_a));
    }
}
