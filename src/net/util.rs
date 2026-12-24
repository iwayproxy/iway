pub use crate::common::ShardedCounter;
#[allow(unused_imports)]
pub(crate) use crate::common::{ActivityTracker, CachePadded, FxBuildHasher, evict_batch_by_key};
pub use crate::net::local_ip::{
    is_local_addr, map_for_dual_stack, normalize_local_addr, unmap_ipv4_mapped,
};
pub use crate::net::udp::{
    ProxyUdpSockets, UDP_PROXY_SOCKET_BUF_BYTES, bind_proxy_udp_sockets, bind_tuned_udp_socket,
    bind_tuned_udp_socket_with_reuse_port, is_transient_udp_recv_error, is_udp_unreachable_error,
    is_udp_unreachable_io_error, tune_udp_socket_buffers,
};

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
