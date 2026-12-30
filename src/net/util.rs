pub use crate::common::ShardedCounter;
#[allow(unused_imports)]
pub(crate) use crate::common::{ActivityTracker, CachePadded, FxBuildHasher, evict_batch_by_key};
pub use crate::net::local_ip::{
    is_local_addr, map_for_dual_stack, normalize_local_addr, unmap_ipv4_mapped,
};
pub use crate::net::udp::{
    ProxyUdpSockets, UDP_PROXY_SOCKET_BUF_BYTES, UdpSendTarget, bind_proxy_udp_sockets,
    bind_proxy_udp_sockets_with_bind, bind_tuned_udp_socket, bind_tuned_udp_socket_with_reuse_port,
    is_non_draining_udp_recv_error, is_transient_udp_recv_error, is_udp_unreachable_error,
    is_udp_unreachable_io_error, tune_udp_socket_buffers,
};

/// Optional source-IP and network-interface binding applied to outbound TCP and UDP sockets.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OutboundBindConfig {
    pub bind_v4: Option<std::net::Ipv4Addr>,
    pub bind_v6: Option<std::net::Ipv6Addr>,
    pub bind_interface: Option<String>,
}

impl OutboundBindConfig {
    #[inline]
    pub fn is_default(&self) -> bool {
        self.bind_v4.is_none() && self.bind_v6.is_none() && self.bind_interface.is_none()
    }
}

/// Binds a `socket2::Socket` to an outbound network interface (`SO_BINDTODEVICE` on Linux,
/// `IP_BOUND_IF`/`IPV6_BOUND_IF` on macOS).
pub(crate) fn bind_socket_to_interface(
    socket: &socket2::Socket,
    is_v6: bool,
    iface: &str,
) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let _ = is_v6;
        socket.bind_device(Some(iface.as_bytes()))
    }
    #[cfg(target_os = "macos")]
    {
        let c_iface = std::ffi::CString::new(iface).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "interface name contains NUL byte",
            )
        })?;
        // SAFETY: `c_iface` is a valid NUL-terminated C string.
        let idx = unsafe { libc::if_nametoindex(c_iface.as_ptr()) };
        let Some(non_zero) = std::num::NonZeroU32::new(idx) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("network interface '{iface}' not found"),
            ));
        };
        if is_v6 {
            socket.bind_device_by_index_v6(Some(non_zero))
        } else {
            socket.bind_device_by_index_v4(Some(non_zero))
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (socket, is_v6);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            format!("outbound bind_interface '{iface}' is only supported on Linux and macOS"),
        ))
    }
}

/// Marker trait sealed to plain-old-data C scalar socket option types with no padding bytes.
#[cfg(target_os = "linux")]
pub(crate) trait PodSockOpt: Copy {}

#[cfg(target_os = "linux")]
impl PodSockOpt for libc::c_int {}
#[cfg(target_os = "linux")]
impl PodSockOpt for libc::c_uint {}

/// Linux `setsockopt(2)` wrapper restricted to padding-free [`PodSockOpt`] scalar option values.
#[cfg(target_os = "linux")]
#[inline]
pub(crate) fn setsockopt_val<T: PodSockOpt>(
    fd: std::os::fd::RawFd,
    level: libc::c_int,
    optname: libc::c_int,
    val: &T,
) -> std::io::Result<()> {
    let len = libc::socklen_t::try_from(std::mem::size_of::<T>()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "setsockopt option size exceeds socklen_t",
        )
    })?;
    // SAFETY: `T: PodSockOpt` is a padding-free C scalar and `len` is its exact byte size.
    let ret = unsafe { libc::setsockopt(fd, level, optname, (val as *const T).cast(), len) };
    if ret == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Linux `setsockopt(2)` wrapper for raw byte-slice options (e.g., `TCP_CONGESTION`, `TCP_ULP`,
/// `SOL_TLS` crypto info structs).
#[cfg(target_os = "linux")]
#[inline]
pub(crate) fn setsockopt_bytes(
    fd: std::os::fd::RawFd,
    level: libc::c_int,
    optname: libc::c_int,
    bytes: &[u8],
) -> std::io::Result<()> {
    let len = libc::socklen_t::try_from(bytes.len()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "setsockopt byte length exceeds socklen_t",
        )
    })?;
    // SAFETY: `bytes.as_ptr()` is valid for `len` initialized bytes for the duration of `setsockopt`.
    let ret = unsafe { libc::setsockopt(fd, level, optname, bytes.as_ptr().cast(), len) };
    if ret == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Retries a POSIX syscall returning `< 0` on error while `errno == EINTR`.
#[cfg(target_os = "linux")]
#[inline]
pub(crate) fn retry_eintr(mut f: impl FnMut() -> isize) -> std::io::Result<usize> {
    loop {
        let ret = f();
        if ret < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Ok(ret as usize);
    }
}
