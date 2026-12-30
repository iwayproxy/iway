//! High-throughput `quinn::AsyncUdpSocket` wrapper around `quinn-udp`.

use quinn::{AsyncUdpSocket, UdpPoller};
use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::sync::atomic::AtomicI32;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

/// Cached socket-level `IP_TOS` / `IPV6_TCLASS` state for `FastQuicUdpSocket`.
///
/// Passing per-packet `IP_TOS` / `IPV6_TCLASS` control messages (`cmsg`) on every `sendmsg_x`
/// (macOS XNU) or `sendmsg` (Linux) forces the kernel to allocate/copyin/parse ancillary data
/// for every packet even though homogeneous QUIC workloads use a single ECN codepoint.
/// Setting `setsockopt(IP_TOS / IPV6_TCLASS)` once on the first transition lets `sendto` /
/// `sendmsg_x` / Linux GSO `sendmsg` omit ECN `cmsg` on the hot path with zero locking.
///
/// Because `quinn::AsyncUdpSocket::try_send` is called concurrently across Tokio worker threads
/// from multiple `ConnectionDriver` tasks sharing one socket, all state transitions are
/// serialized by `lock`. If mixed ECN codepoints are ever observed on the same address family
/// (e.g., an ECN-capable client alongside a client whose path black-holed ECN), the socket's
/// default TOS/TCLASS is reset to `0` (`Not-ECT`) and latched into `MIXED_CLEAN` so `None`
/// packets stay cmsg-free while `Some(ecn)` packets use per-packet inline `cmsg` — preventing
/// concurrent `setsockopt` races and cross-connection ECN bleed.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[derive(Debug)]
struct EcnSockCache {
    v4_tos: AtomicI32,
    v6_tclass: AtomicI32,
    lock: parking_lot::Mutex<()>,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EcnSyncOutcome {
    /// Socket-level TOS/TCLASS matches `transmit.ecn`; caller may omit inline ECN `cmsg`.
    OmitCmsg,
    /// Socket-level TOS/TCLASS is `0` (`Not-ECT`), but `transmit.ecn` is `Some(_)` and must
    /// be passed via inline per-packet `cmsg`.
    InlineCmsg,
    /// Socket-level TOS/TCLASS could not be reset cleanly; caller must delegate to `inner.send`
    /// even for `transmit.ecn == None`.
    DelegateFallback,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl EcnSockCache {
    const UNINIT: i32 = -1;
    /// Mixed ECN observed and socket TOS/TCLASS cleanly reset to `0` (`Not-ECT`).
    const MIXED_CLEAN: i32 = -2;
    /// `setsockopt` failed while leaving socket TOS/TCLASS potentially non-zero; always delegate.
    const UNSUPPORTED_DIRTY: i32 = -3;

    #[cfg(test)]
    const fn new() -> Self {
        Self::for_socket(false)
    }

    const fn for_socket(is_v6_socket: bool) -> Self {
        // On macOS XNU, `setsockopt(AF_INET6, IPPROTO_IP, IP_TOS)` unconditionally fails with
        // `EINVAL` (errno 22); latch IPv4 to `MIXED_CLEAN` up front on dual-stack IPv6 sockets
        // so IPv4 ECN packets skip a doomed `setsockopt` and use inline cmsg directly.
        let initial_v4 = if cfg!(target_os = "macos") && is_v6_socket {
            Self::MIXED_CLEAN
        } else {
            Self::UNINIT
        };
        Self {
            v4_tos: AtomicI32::new(initial_v4),
            v6_tclass: AtomicI32::new(Self::UNINIT),
            lock: parking_lot::Mutex::new(()),
        }
    }

    #[inline]
    fn ensure_synced(
        &self,
        fd: std::os::fd::RawFd,
        dest: SocketAddr,
        ecn: Option<quinn_udp::EcnCodepoint>,
    ) -> EcnSyncOutcome {
        let is_v4 = dest.is_ipv4()
            || matches!(dest.ip(), std::net::IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some());
        let desired = ecn.map_or(0, |e| e as i32);
        let slot = if is_v4 { &self.v4_tos } else { &self.v6_tclass };
        let cur = slot.load(Ordering::Acquire);
        if cur == desired {
            return EcnSyncOutcome::OmitCmsg;
        }
        if cur == Self::MIXED_CLEAN {
            return if desired == 0 {
                EcnSyncOutcome::OmitCmsg
            } else {
                EcnSyncOutcome::InlineCmsg
            };
        }
        if cur == Self::UNSUPPORTED_DIRTY {
            return EcnSyncOutcome::DelegateFallback;
        }
        self.update_slow(fd, is_v4, desired, slot)
    }

    fn set_sock_tos(fd: std::os::fd::RawFd, is_v4: bool, val: i32) -> bool {
        let (level, opt) = if is_v4 {
            (libc::IPPROTO_IP, libc::IP_TOS)
        } else {
            (libc::IPPROTO_IPV6, libc::IPV6_TCLASS)
        };
        let raw: libc::c_int = val;
        // SAFETY: `fd` is an open UDP socket owned by `FastQuicUdpSocket` and `raw` is a valid `c_int`.
        let ret = unsafe {
            libc::setsockopt(
                fd,
                level,
                opt,
                (&raw as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        ret == 0
    }

    #[cold]
    #[inline(never)]
    fn update_slow(
        &self,
        fd: std::os::fd::RawFd,
        is_v4: bool,
        desired: i32,
        slot: &AtomicI32,
    ) -> EcnSyncOutcome {
        let _guard = self.lock.lock();
        let cur = slot.load(Ordering::Acquire);
        if cur == desired {
            return EcnSyncOutcome::OmitCmsg;
        }
        if cur == Self::MIXED_CLEAN {
            return if desired == 0 {
                EcnSyncOutcome::OmitCmsg
            } else {
                EcnSyncOutcome::InlineCmsg
            };
        }
        if cur == Self::UNSUPPORTED_DIRTY {
            return EcnSyncOutcome::DelegateFallback;
        }

        if cur == Self::UNINIT {
            // First packet on this address family: configure socket-level TOS/TCLASS once.
            if Self::set_sock_tos(fd, is_v4, desired) {
                slot.store(desired, Ordering::Release);
                return EcnSyncOutcome::OmitCmsg;
            }
            // Socket was never modified away from default 0 (`Not-ECT`).
            slot.store(Self::MIXED_CLEAN, Ordering::Release);
            return if desired == 0 {
                EcnSyncOutcome::OmitCmsg
            } else {
                EcnSyncOutcome::InlineCmsg
            };
        }

        // Mixed ECN observed on a socket already configured to `cur >= 0`: reset socket-level
        // TOS/TCLASS back to 0 (`Not-ECT`) once and permanently stop mutating socket state so
        // concurrent connections never race or corrupt each other's ECN codepoints.
        if cur == 0 || Self::set_sock_tos(fd, is_v4, 0) {
            slot.store(Self::MIXED_CLEAN, Ordering::Release);
            if desired == 0 {
                EcnSyncOutcome::OmitCmsg
            } else {
                EcnSyncOutcome::InlineCmsg
            }
        } else {
            slot.store(Self::UNSUPPORTED_DIRTY, Ordering::Release);
            EcnSyncOutcome::DelegateFallback
        }
    }
}

/// Signals waiting upgrade-drain tasks strictly AFTER `FastQuicUdpSocket::io` has been dropped
/// and its OS file descriptor closed (relies on Rust's struct field drop order).
#[derive(Debug)]
struct SocketDropSignal(Arc<tokio::sync::Notify>);

impl Drop for SocketDropSignal {
    fn drop(&mut self) {
        // `notify_one()` stores a permit so callers awaiting `notified()` after drop return immediately.
        self.0.notify_one();
    }
}

/// High-throughput `quinn::AsyncUdpSocket` wrapper around `quinn_udp::UdpSocketState` that:
/// 1. Skips per-transmit `Arc` clones, `writable()` future allocations, and Tokio reactor readiness
///    checks on the 99.99% non-blocking UDP send fast path, falling back to Tokio's multi-waiter
///    `writable()` notification only when the OS actually returns `WouldBlock`.
/// 2. Caches socket-level `IP_TOS` / `IPV6_TCLASS` (`EcnSockCache`) for homogeneous single-ECN
///    workloads and safely latches to per-packet inline `cmsg` if mixed ECN codepoints appear.
/// 3. Uses `poll_recv_ready` + `try_io(READABLE, ...)` so each readiness wakeup drains queued
///    packets and clears Tokio's readiness bit in a single `WouldBlock` syscall.
#[derive(Debug)]
struct FastQuicUdpSocket {
    io: tokio::net::UdpSocket,
    inner: quinn_udp::UdpSocketState,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    bound_ip: Option<std::net::IpAddr>,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    ecn_cache: EcnSockCache,
    send_blocked: AtomicBool,
    recv_backoff_active: AtomicBool,
    recv_backoff: parking_lot::Mutex<Option<Pin<Box<tokio::time::Sleep>>>>,
    // IMPORTANT: Must remain declared AFTER `io` so `io` drops and closes the OS UDP FD
    // BEFORE `_drop_signal` notifies waiters (used by Linux reverse-order cBPF drain).
    _drop_signal: Option<SocketDropSignal>,
}

type WritableFuture = Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync + 'static>>;

struct FastUdpPoller {
    socket: Arc<FastQuicUdpSocket>,
    waiter: Option<WritableFuture>,
}

impl fmt::Debug for FastUdpPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FastUdpPoller")
            .field("waiting", &self.waiter.is_some())
            .finish()
    }
}

impl UdpPoller for FastUdpPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.waiter.is_none() && !this.socket.send_blocked.load(Ordering::Acquire) {
            return Poll::Ready(Ok(()));
        }
        let socket = &this.socket;
        let fut = this.waiter.get_or_insert_with(|| {
            let sock = Arc::clone(socket);
            Box::pin(async move { sock.io.writable().await })
        });
        match fut.as_mut().poll(cx) {
            Poll::Ready(res) => {
                this.waiter = None;
                this.socket.send_blocked.store(false, Ordering::Release);
                Poll::Ready(res)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(target_os = "macos")]
mod fast_send {
    use std::io;
    use std::mem::{self, MaybeUninit};
    use std::net::{IpAddr, SocketAddr};
    use std::os::fd::AsRawFd;
    use std::ptr;

    const BATCH_SIZE: usize = 32;

    #[repr(C)]
    struct MsghdrX {
        msg_name: *mut libc::c_void,
        msg_namelen: libc::socklen_t,
        msg_iov: *mut libc::iovec,
        msg_iovlen: libc::c_int,
        msg_control: *mut libc::c_void,
        msg_controllen: libc::socklen_t,
        msg_flags: libc::c_int,
        msg_datalen: usize,
    }

    unsafe extern "C" {
        fn sendmsg_x(
            s: libc::c_int,
            msgp: *const MsghdrX,
            cnt: libc::c_uint,
            flags: libc::c_int,
        ) -> isize;
    }

    /// 128-byte 8-byte-aligned stack buffer holding optional source-IP (`IP_PKTINFO` 28 B or
    /// `IPV6_PKTINFO` 36 B) + optional inline ECN (`IP_TOS`/`IPV6_TCLASS` 20 B) cmsgs.
    #[repr(C, align(8))]
    struct ControlCmsgBuf([u8; 128]);

    #[inline(always)]
    fn write_sockaddr(
        addr: SocketAddr,
        storage: &mut MaybeUninit<libc::sockaddr_storage>,
    ) -> libc::socklen_t {
        match addr {
            SocketAddr::V4(v4) => {
                // SAFETY: `libc::sockaddr_in` is a POD C struct.
                let mut sin: libc::sockaddr_in = unsafe { mem::zeroed() };
                sin.sin_len = mem::size_of::<libc::sockaddr_in>() as u8;
                sin.sin_family = libc::AF_INET as libc::sa_family_t;
                sin.sin_port = v4.port().to_be();
                sin.sin_addr = libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                };
                // SAFETY: `sockaddr_storage` is large enough and properly aligned for `sockaddr_in`.
                unsafe {
                    storage.as_mut_ptr().cast::<libc::sockaddr_in>().write(sin);
                }
                mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
            }
            SocketAddr::V6(v6) => {
                // SAFETY: `libc::sockaddr_in6` is a POD C struct.
                let mut sin6: libc::sockaddr_in6 = unsafe { mem::zeroed() };
                sin6.sin6_len = mem::size_of::<libc::sockaddr_in6>() as u8;
                sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                sin6.sin6_port = v6.port().to_be();
                sin6.sin6_flowinfo = v6.flowinfo();
                sin6.sin6_addr = libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                };
                sin6.sin6_scope_id = v6.scope_id();
                // SAFETY: `sockaddr_storage` is large enough and properly aligned for `sockaddr_in6`.
                unsafe {
                    storage
                        .as_mut_ptr()
                        .cast::<libc::sockaddr_in6>()
                        .write(sin6);
                }
                mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t
            }
        }
    }

    /// Zero-`bzero` `sendto` / `sendmsg_x` fast path for macOS:
    /// - Syncs socket-level `IP_TOS` / `IPV6_TCLASS` via `ecn_cache` so homogeneous workloads omit
    ///   per-packet ECN `cmsg` completely (avoiding XNU per-packet `m_get`/`copyin`/`m_freem`).
    /// - When `transmit.src_ip` matches the socket's already-bound non-unspecified IP, omits the
    ///   redundant source-IP cmsg; on wildcard binds (`0.0.0.0`/`[::]`), encodes `IP_PKTINFO` /
    ///   `IPV6_PKTINFO` once into a shared 128-byte stack control buffer across all `0..cnt`
    ///   `MaybeUninit<MsghdrX>` slots without `quinn-udp`'s ~5.5 KiB per-call stack zeroing.
    pub(super) fn try_send_fast(
        io_sock: &tokio::net::UdpSocket,
        inner: &quinn_udp::UdpSocketState,
        bound_ip: Option<IpAddr>,
        ecn_cache: &super::EcnSockCache,
        transmit: &quinn_udp::Transmit,
    ) -> io::Result<()> {
        let contents = transmit.contents;
        let segment_size = transmit.segment_size.unwrap_or(contents.len()).max(1);
        let seg_count = if contents.is_empty() {
            1
        } else {
            contents.len().div_ceil(segment_size)
        };
        if seg_count > BATCH_SIZE {
            return inner.send(io_sock.into(), transmit);
        }

        let fd = io_sock.as_raw_fd();
        let ecn_outcome = ecn_cache.ensure_synced(fd, transmit.destination, transmit.ecn);
        if ecn_outcome == super::EcnSyncOutcome::DelegateFallback {
            return inner.send(io_sock.into(), transmit);
        }
        let inline_ecn = if ecn_outcome == super::EcnSyncOutcome::InlineCmsg {
            transmit.ecn
        } else {
            None
        };
        // Compare canonically against `bound_ip` without stripping IPv4-mapped IPv6 addresses:
        // on dual-stack `AF_INET6` sockets (`[::]`), `IPV6_PKTINFO` expects the V6 form.
        let needed_src_ip = transmit
            .src_ip
            .filter(|src| bound_ip != Some(src.to_canonical()))
            .map(|src| match src {
                IpAddr::V4(v4) if transmit.destination.is_ipv6() => IpAddr::V6(v4.to_ipv6_mapped()),
                other => other,
            });

        let mut addr_storage = MaybeUninit::<libc::sockaddr_storage>::uninit();
        let addr_len = write_sockaddr(transmit.destination, &mut addr_storage);
        let addr_ptr = addr_storage.as_ptr().cast::<libc::sockaddr>();

        // Fastest path: single datagram with no cmsg needed -> direct `sendto(2)`.
        if seg_count == 1 && inline_ecn.is_none() && needed_src_ip.is_none() {
            loop {
                // SAFETY: `contents` and `addr_storage` are initialized and valid for `sendto`.
                let n = unsafe {
                    libc::sendto(
                        fd,
                        contents.as_ptr().cast(),
                        contents.len(),
                        0,
                        addr_ptr,
                        addr_len,
                    )
                };
                if n >= 0 {
                    return Ok(());
                }
                let e = io::Error::last_os_error();
                match e.kind() {
                    io::ErrorKind::Interrupted => continue,
                    io::ErrorKind::WouldBlock => return Err(e),
                    _ if e.raw_os_error() == Some(libc::EMSGSIZE) => return Ok(()),
                    _ => return inner.send(io_sock.into(), transmit),
                }
            }
        }

        // Encode shared optional `src_ip` + optional inline ECN cmsgs once on the stack.
        let mut cmsg_buf = ControlCmsgBuf([0u8; 128]);
        let (ctrl_ptr, ctrl_len): (*mut libc::c_void, libc::socklen_t) = if inline_ecn.is_none()
            && needed_src_ip.is_none()
        {
            (ptr::null_mut(), 0)
        } else {
            let mut total_space = 0usize;
            if let Some(src) = needed_src_ip {
                let src_len = match src {
                    IpAddr::V4(_) => mem::size_of::<libc::in_pktinfo>() as libc::c_uint,
                    IpAddr::V6(_) => mem::size_of::<libc::in6_pktinfo>() as libc::c_uint,
                };
                // SAFETY: `CMSG_SPACE` is a pure size calculation.
                total_space += unsafe { libc::CMSG_SPACE(src_len) as usize };
            }
            if inline_ecn.is_some() {
                let ecn_len = mem::size_of::<libc::c_int>() as libc::c_uint;
                // SAFETY: `CMSG_SPACE` is a pure size calculation.
                total_space += unsafe { libc::CMSG_SPACE(ecn_len) as usize };
            }
            if total_space > mem::size_of::<ControlCmsgBuf>() {
                return inner.send(io_sock.into(), transmit);
            }
            // SAFETY: `ControlCmsgBuf` is 8-byte aligned and sized >= `total_space` bytes;
            // `CMSG_FIRSTHDR` / `CMSG_NXTHDR` stay strictly within `dummy.msg_controllen`.
            let encoded = unsafe {
                let mut dummy: libc::msghdr = mem::zeroed();
                dummy.msg_control = cmsg_buf.0.as_mut_ptr().cast();
                dummy.msg_controllen = total_space as libc::socklen_t;
                let mut cmsg = libc::CMSG_FIRSTHDR(&dummy);
                let mut ok = true;
                if let Some(src) = needed_src_ip {
                    if cmsg.is_null() {
                        ok = false;
                    } else {
                        match src {
                            IpAddr::V4(v4) => {
                                let data_len = mem::size_of::<libc::in_pktinfo>() as libc::c_uint;
                                let mut pktinfo: libc::in_pktinfo = mem::zeroed();
                                pktinfo.ipi_spec_dst = libc::in_addr {
                                    s_addr: u32::from_ne_bytes(v4.octets()),
                                };
                                (*cmsg).cmsg_level = libc::IPPROTO_IP;
                                (*cmsg).cmsg_type = libc::IP_PKTINFO;
                                (*cmsg).cmsg_len = libc::CMSG_LEN(data_len) as libc::socklen_t;
                                ptr::copy_nonoverlapping(
                                    (&pktinfo as *const libc::in_pktinfo).cast::<u8>(),
                                    libc::CMSG_DATA(cmsg),
                                    mem::size_of::<libc::in_pktinfo>(),
                                );
                            }
                            IpAddr::V6(v6) => {
                                let data_len = mem::size_of::<libc::in6_pktinfo>() as libc::c_uint;
                                let mut pktinfo: libc::in6_pktinfo = mem::zeroed();
                                pktinfo.ipi6_addr = libc::in6_addr {
                                    s6_addr: v6.octets(),
                                };
                                (*cmsg).cmsg_level = libc::IPPROTO_IPV6;
                                (*cmsg).cmsg_type = libc::IPV6_PKTINFO;
                                (*cmsg).cmsg_len = libc::CMSG_LEN(data_len) as libc::socklen_t;
                                ptr::copy_nonoverlapping(
                                    (&pktinfo as *const libc::in6_pktinfo).cast::<u8>(),
                                    libc::CMSG_DATA(cmsg),
                                    mem::size_of::<libc::in6_pktinfo>(),
                                );
                            }
                        }
                        if inline_ecn.is_some() {
                            cmsg = libc::CMSG_NXTHDR(&dummy, cmsg);
                        }
                    }
                }
                if ok && let Some(ecn) = inline_ecn {
                    if cmsg.is_null() {
                        ok = false;
                    } else {
                        let is_ipv4 = transmit.destination.is_ipv4()
                            || matches!(transmit.destination.ip(), IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some());
                        let (level, ty) = if is_ipv4 {
                            (libc::IPPROTO_IP, libc::IP_TOS)
                        } else {
                            (libc::IPPROTO_IPV6, libc::IPV6_TCLASS)
                        };
                        let val: libc::c_int = ecn as libc::c_int;
                        let data_len = mem::size_of::<libc::c_int>() as libc::c_uint;
                        (*cmsg).cmsg_level = level;
                        (*cmsg).cmsg_type = ty;
                        (*cmsg).cmsg_len = libc::CMSG_LEN(data_len) as libc::socklen_t;
                        ptr::copy_nonoverlapping(
                            (&val as *const libc::c_int).cast::<u8>(),
                            libc::CMSG_DATA(cmsg),
                            mem::size_of::<libc::c_int>(),
                        );
                    }
                }
                ok.then_some((
                    cmsg_buf.0.as_mut_ptr().cast(),
                    total_space as libc::socklen_t,
                ))
            };
            match encoded {
                Some(pair) => pair,
                None => return inner.send(io_sock.into(), transmit),
            }
        };

        let mut hdrs = [const { MaybeUninit::<MsghdrX>::uninit() }; BATCH_SIZE];
        let mut iovs = [const { MaybeUninit::<libc::iovec>::uninit() }; BATCH_SIZE];
        let hdrs_ptr = hdrs.as_mut_ptr().cast::<MsghdrX>();
        let iovs_ptr = iovs.as_mut_ptr().cast::<libc::iovec>();
        let name_ptr = addr_storage.as_mut_ptr().cast::<libc::c_void>();

        let mut cnt = 0usize;
        if contents.is_empty() {
            // SAFETY: `BATCH_SIZE >= 1`, so slot 0 of `iovs` and `hdrs` is in-bounds and aligned.
            unsafe {
                iovs_ptr.write(libc::iovec {
                    iov_base: ptr::null_mut(),
                    iov_len: 0,
                });
                hdrs_ptr.write(MsghdrX {
                    msg_name: name_ptr,
                    msg_namelen: addr_len,
                    msg_iov: iovs_ptr,
                    msg_iovlen: 1,
                    msg_control: ctrl_ptr,
                    msg_controllen: ctrl_len,
                    msg_flags: 0,
                    msg_datalen: 0,
                });
            }
            cnt = 1;
        } else {
            for (i, chunk) in contents.chunks(segment_size).enumerate() {
                // SAFETY: `seg_count <= BATCH_SIZE`, so `i < BATCH_SIZE` is in-bounds for both arrays.
                unsafe {
                    let iov_slot = iovs_ptr.add(i);
                    iov_slot.write(libc::iovec {
                        iov_base: chunk.as_ptr() as *mut libc::c_void,
                        iov_len: chunk.len(),
                    });
                    hdrs_ptr.add(i).write(MsghdrX {
                        msg_name: name_ptr,
                        msg_namelen: addr_len,
                        msg_iov: iov_slot,
                        msg_iovlen: 1,
                        msg_control: ctrl_ptr,
                        msg_controllen: ctrl_len,
                        msg_flags: 0,
                        msg_datalen: chunk.len(),
                    });
                }
                cnt += 1;
            }
        }

        loop {
            // SAFETY: `hdrs[..cnt]`, `iovs[..cnt]`, `addr_storage`, and `cmsg_buf` are initialized.
            let n = unsafe { sendmsg_x(fd, hdrs_ptr, cnt as u32, 0) };
            if n >= 0 {
                return Ok(());
            }
            let e = io::Error::last_os_error();
            match e.kind() {
                io::ErrorKind::Interrupted => continue,
                io::ErrorKind::WouldBlock => return Err(e),
                _ if e.raw_os_error() == Some(libc::EMSGSIZE) => return Ok(()),
                _ => return inner.send(io_sock.into(), transmit),
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod fast_send {
    use std::io;
    use std::mem::{self, MaybeUninit};
    use std::net::IpAddr;
    use std::os::fd::AsRawFd;
    use std::ptr;

    /// 128-byte 8-byte-aligned stack buffer holding up to 3 cmsgs:
    /// `UDP_SEGMENT` (~24 B) + `IP_TOS`/`IPV6_TCLASS` (~24 B) + `IP_PKTINFO`/`IPV6_PKTINFO` (~40 B).
    #[repr(C, align(8))]
    struct ControlCmsgBuf([u8; 128]);

    /// Direct Linux QUIC transmit fast path when `EcnSockCache` is clean:
    /// - Single-segment packets with matching socket TOS/TCLASS and no explicit `src_ip` needed:
    ///   direct `libc::sendto(2)` (0 cmsg).
    /// - Multi-segment GSO batches, wildcard-bind `src_ip` (`IP_PKTINFO`/`IPV6_PKTINFO`), and/or
    ///   inline per-packet ECN (`MIXED_CLEAN`): direct `libc::sendmsg(2)` using a 128-byte stack
    ///   control buffer. Any unexpected error (e.g. `EIO`/`EINVAL` on NICs rejecting GSO)
    ///   delegates to `inner.send` so `quinn-udp`'s GSO auto-disable remains intact.
    pub(super) fn try_send_fast(
        io_sock: &tokio::net::UdpSocket,
        inner: &quinn_udp::UdpSocketState,
        bound_ip: Option<IpAddr>,
        ecn_cache: &super::EcnSockCache,
        transmit: &quinn_udp::Transmit,
    ) -> io::Result<()> {
        let fd = io_sock.as_raw_fd();
        let ecn_outcome = ecn_cache.ensure_synced(fd, transmit.destination, transmit.ecn);
        if ecn_outcome == super::EcnSyncOutcome::DelegateFallback {
            return inner.send(io_sock.into(), transmit);
        }
        let inline_ecn = if ecn_outcome == super::EcnSyncOutcome::InlineCmsg {
            transmit.ecn
        } else {
            None
        };
        let needed_src_ip = transmit
            .src_ip
            .filter(|src| bound_ip != Some(src.to_canonical()));

        let mut addr_storage = MaybeUninit::<libc::sockaddr_storage>::uninit();
        let addr_len = crate::net::udp_batch::socket_addr_to_sockaddr_uninit(
            transmit.destination,
            &mut addr_storage,
        );

        let gso_seg = transmit
            .segment_size
            .filter(|&seg| seg < transmit.contents.len());

        if gso_seg.is_some() || inline_ecn.is_some() || needed_src_ip.is_some() {
            let seg_u16 = match gso_seg {
                Some(seg_size) => match u16::try_from(seg_size) {
                    Ok(v) => Some(v),
                    Err(_) => return inner.send(io_sock.into(), transmit),
                },
                None => None,
            };
            let gso_data_len = mem::size_of::<u16>() as libc::c_uint;
            let ecn_data_len = mem::size_of::<libc::c_int>() as libc::c_uint;
            let mut total_cmsg_space = 0usize;
            if seg_u16.is_some() {
                // SAFETY: `CMSG_SPACE` is a pure size calculation.
                total_cmsg_space += unsafe { libc::CMSG_SPACE(gso_data_len) as usize };
            }
            if let Some(src) = needed_src_ip {
                let src_data_len = match src {
                    IpAddr::V4(_) => mem::size_of::<libc::in_pktinfo>() as libc::c_uint,
                    IpAddr::V6(_) => mem::size_of::<libc::in6_pktinfo>() as libc::c_uint,
                };
                // SAFETY: `CMSG_SPACE` is a pure size calculation.
                total_cmsg_space += unsafe { libc::CMSG_SPACE(src_data_len) as usize };
            }
            if inline_ecn.is_some() {
                // SAFETY: `CMSG_SPACE` is a pure size calculation.
                total_cmsg_space += unsafe { libc::CMSG_SPACE(ecn_data_len) as usize };
            }
            if total_cmsg_space > mem::size_of::<ControlCmsgBuf>() {
                return inner.send(io_sock.into(), transmit);
            }

            let mut cmsg_buf = ControlCmsgBuf([0u8; 128]);
            let mut iov = libc::iovec {
                iov_base: transmit.contents.as_ptr() as *mut libc::c_void,
                iov_len: transmit.contents.len(),
            };
            // SAFETY: `msghdr`, `iov`, `addr_storage`, and `cmsg_buf` are valid and properly
            // aligned for the duration of the non-blocking `sendmsg(2)` call.
            let mut hdr: libc::msghdr = unsafe { mem::zeroed() };
            hdr.msg_name = addr_storage.as_mut_ptr().cast();
            hdr.msg_namelen = addr_len;
            hdr.msg_iov = &mut iov;
            hdr.msg_iovlen = 1 as _;
            hdr.msg_control = cmsg_buf.0.as_mut_ptr().cast();
            hdr.msg_controllen = total_cmsg_space as _;
            // SAFETY: `cmsg_buf` is 8-byte aligned and sized >= `total_cmsg_space` bytes;
            // `CMSG_FIRSTHDR`/`CMSG_NXTHDR` stay strictly within `hdr.msg_controllen`.
            unsafe {
                let mut cmsg = libc::CMSG_FIRSTHDR(&hdr);
                if let Some(seg) = seg_u16 {
                    if cmsg.is_null() {
                        return inner.send(io_sock.into(), transmit);
                    }
                    (*cmsg).cmsg_level = libc::SOL_UDP;
                    (*cmsg).cmsg_type = libc::UDP_SEGMENT;
                    (*cmsg).cmsg_len = libc::CMSG_LEN(gso_data_len) as _;
                    ptr::copy_nonoverlapping(
                        (&seg as *const u16).cast::<u8>(),
                        libc::CMSG_DATA(cmsg),
                        mem::size_of::<u16>(),
                    );
                    if needed_src_ip.is_some() || inline_ecn.is_some() {
                        cmsg = libc::CMSG_NXTHDR(&hdr, cmsg);
                    }
                }
                if let Some(src) = needed_src_ip {
                    if cmsg.is_null() {
                        return inner.send(io_sock.into(), transmit);
                    }
                    match src {
                        IpAddr::V4(v4) => {
                            let data_len = mem::size_of::<libc::in_pktinfo>() as libc::c_uint;
                            let mut pktinfo: libc::in_pktinfo = mem::zeroed();
                            pktinfo.ipi_spec_dst = libc::in_addr {
                                s_addr: u32::from_ne_bytes(v4.octets()),
                            };
                            (*cmsg).cmsg_level = libc::IPPROTO_IP;
                            (*cmsg).cmsg_type = libc::IP_PKTINFO;
                            (*cmsg).cmsg_len = libc::CMSG_LEN(data_len) as _;
                            ptr::copy_nonoverlapping(
                                (&pktinfo as *const libc::in_pktinfo).cast::<u8>(),
                                libc::CMSG_DATA(cmsg),
                                mem::size_of::<libc::in_pktinfo>(),
                            );
                        }
                        IpAddr::V6(v6) => {
                            let data_len = mem::size_of::<libc::in6_pktinfo>() as libc::c_uint;
                            let mut pktinfo: libc::in6_pktinfo = mem::zeroed();
                            pktinfo.ipi6_addr = libc::in6_addr {
                                s6_addr: v6.octets(),
                            };
                            (*cmsg).cmsg_level = libc::IPPROTO_IPV6;
                            (*cmsg).cmsg_type = libc::IPV6_PKTINFO;
                            (*cmsg).cmsg_len = libc::CMSG_LEN(data_len) as _;
                            ptr::copy_nonoverlapping(
                                (&pktinfo as *const libc::in6_pktinfo).cast::<u8>(),
                                libc::CMSG_DATA(cmsg),
                                mem::size_of::<libc::in6_pktinfo>(),
                            );
                        }
                    }
                    if inline_ecn.is_some() {
                        cmsg = libc::CMSG_NXTHDR(&hdr, cmsg);
                    }
                }
                if let Some(ecn) = inline_ecn {
                    if cmsg.is_null() {
                        return inner.send(io_sock.into(), transmit);
                    }
                    let is_v4 = transmit.destination.is_ipv4()
                        || matches!(
                            transmit.destination.ip(),
                            IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some()
                        );
                    let (level, opt) = if is_v4 {
                        (libc::IPPROTO_IP, libc::IP_TOS)
                    } else {
                        (libc::IPPROTO_IPV6, libc::IPV6_TCLASS)
                    };
                    let val: libc::c_int = ecn as libc::c_int;
                    (*cmsg).cmsg_level = level;
                    (*cmsg).cmsg_type = opt;
                    (*cmsg).cmsg_len = libc::CMSG_LEN(ecn_data_len) as _;
                    ptr::copy_nonoverlapping(
                        (&val as *const libc::c_int).cast::<u8>(),
                        libc::CMSG_DATA(cmsg),
                        mem::size_of::<libc::c_int>(),
                    );
                }
            }
            loop {
                // SAFETY: `hdr` references initialized stack buffers valid during `sendmsg`.
                let n = unsafe { libc::sendmsg(fd, &hdr, libc::MSG_DONTWAIT) };
                if n >= 0 {
                    return Ok(());
                }
                let e = io::Error::last_os_error();
                match e.kind() {
                    io::ErrorKind::Interrupted => continue,
                    io::ErrorKind::WouldBlock => return Err(e),
                    _ if e.raw_os_error() == Some(libc::EMSGSIZE) => return Ok(()),
                    _ => return inner.send(io_sock.into(), transmit),
                }
            }
        }

        loop {
            // SAFETY: `transmit.contents` and `addr_storage` are valid for the `sendto` syscall.
            let n = unsafe {
                libc::sendto(
                    fd,
                    transmit.contents.as_ptr().cast(),
                    transmit.contents.len(),
                    libc::MSG_DONTWAIT,
                    addr_storage.as_ptr().cast(),
                    addr_len,
                )
            };
            if n >= 0 {
                return Ok(());
            }
            let e = io::Error::last_os_error();
            match e.kind() {
                io::ErrorKind::Interrupted => continue,
                io::ErrorKind::WouldBlock => return Err(e),
                _ if e.raw_os_error() == Some(libc::EMSGSIZE) => return Ok(()),
                _ => return inner.send(io_sock.into(), transmit),
            }
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod fast_send {
    use std::io;

    #[inline(always)]
    pub(super) fn try_send_fast(
        io_sock: &tokio::net::UdpSocket,
        inner: &quinn_udp::UdpSocketState,
        transmit: &quinn_udp::Transmit,
    ) -> io::Result<()> {
        inner.send(io_sock.into(), transmit)
    }
}

impl AsyncUdpSocket for FastQuicUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(FastUdpPoller {
            socket: self,
            waiter: None,
        })
    }

    fn try_send(&self, transmit: &quinn_udp::Transmit) -> io::Result<()> {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        let attempt = || {
            fast_send::try_send_fast(
                &self.io,
                &self.inner,
                self.bound_ip,
                &self.ecn_cache,
                transmit,
            )
        };
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        let attempt = || fast_send::try_send_fast(&self.io, &self.inner, transmit);

        match attempt() {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                // Retry inside Tokio's `try_io` so the reactor captures the readiness epoch
                // BEFORE the syscall and only clears cached `WRITABLE` readiness if the socket
                // is still blocked—preventing edge-triggered lost-wakeup stalls if EPOLLOUT /
                // EVFILT_WRITE arrived right after the fast-path attempt.
                match self.io.try_io(tokio::io::Interest::WRITABLE, attempt) {
                    Ok(()) => Ok(()),
                    Err(retry_err) if retry_err.kind() == io::ErrorKind::WouldBlock => {
                        self.send_blocked.store(true, Ordering::Release);
                        Err(retry_err)
                    }
                    Err(retry_err) => Err(retry_err),
                }
            }
            Err(err) => Err(err),
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [quinn_udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if self.recv_backoff_active.load(Ordering::Acquire) {
            let mut guard = self.recv_backoff.lock();
            if let Some(sleep) = guard.as_mut() {
                if sleep.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                *guard = None;
            }
            self.recv_backoff_active.store(false, Ordering::Release);
        }
        loop {
            std::task::ready!(self.io.poll_recv_ready(cx))?;
            match self.io.try_io(tokio::io::Interest::READABLE, || {
                self.inner.recv((&self.io).into(), bufs, meta)
            }) {
                Ok(n) => return Poll::Ready(Ok(n)),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                Err(err) if is_transient_quic_recv_error(&err) => {
                    // Mirror Quinn's built-in `TokioRuntime::poll_recv`: per-datagram / transient
                    // errors (such as `WSAEMSGSIZE` on Windows from an oversized UDP packet or
                    // ICMP unreachable/ENOBUFS) must NOT bubble up and kill `EndpointDriver`.
                    tracing::debug!("Ignoring transient QUIC UDP recv error: {err}");
                    if crate::net::udp::is_non_draining_udp_recv_error(&err) {
                        let mut sleep =
                            Box::pin(tokio::time::sleep(std::time::Duration::from_millis(10)));
                        if sleep.as_mut().poll(cx).is_pending() {
                            *self.recv_backoff.lock() = Some(sleep);
                            self.recv_backoff_active.store(true, Ordering::Release);
                            return Poll::Pending;
                        }
                    }
                }
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_gso_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.gro_segments()
    }
}

/// Returns `true` for per-datagram / transient UDP recv errors (such as `WSAEMSGSIZE` / `EMSGSIZE`
/// from an oversized remote UDP packet, ICMP unreachable, or transient buffer pressure) that
/// must not terminate Quinn's `EndpointDriver`.
#[inline]
fn is_transient_quic_recv_error(err: &io::Error) -> bool {
    if crate::net::udp::is_transient_udp_recv_error(err)
        || matches!(
            err.kind(),
            io::ErrorKind::ConnectionAborted
                | io::ErrorKind::NetworkDown
                | io::ErrorKind::OutOfMemory
        )
    {
        return true;
    }
    #[cfg(windows)]
    {
        // WSAEMSGSIZE (10040), WSAENETRESET (10052), WSAENOBUFS (10055)
        if matches!(err.raw_os_error(), Some(10040 | 10052 | 10055)) {
            return true;
        }
    }
    #[cfg(unix)]
    {
        if matches!(
            err.raw_os_error(),
            Some(libc::EMSGSIZE | libc::ENOBUFS | libc::ENOMEM)
        ) {
            return true;
        }
    }
    false
}

/// Wraps a non-blocking `std::net::UdpSocket` into a zero-overhead `quinn::AsyncUdpSocket`
/// backed by `quinn-udp` (`sendmsg_x`/`recvmsg_x` on Apple, `UDP_SEGMENT` GSO + `UDP_GRO` +
/// `recvmmsg` on Linux).
pub fn wrap_fast_quic_udp_socket(sock: std::net::UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
    wrap_fast_quic_udp_socket_inner(sock, None)
}

/// Variant of [`wrap_fast_quic_udp_socket`] that also returns a [`tokio::sync::Notify`] signalled
/// immediately after the underlying OS UDP socket FD is closed on drop.
pub fn wrap_fast_quic_udp_socket_with_drop_signal(
    sock: std::net::UdpSocket,
) -> io::Result<(Arc<dyn AsyncUdpSocket>, Arc<tokio::sync::Notify>)> {
    let notify = Arc::new(tokio::sync::Notify::new());
    let wrapped =
        wrap_fast_quic_udp_socket_inner(sock, Some(SocketDropSignal(Arc::clone(&notify))))?;
    Ok((wrapped, notify))
}

fn wrap_fast_quic_udp_socket_inner(
    sock: std::net::UdpSocket,
    drop_signal: Option<SocketDropSignal>,
) -> io::Result<Arc<dyn AsyncUdpSocket>> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let local_addr = sock.local_addr().ok();
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let bound_ip = local_addr
        .map(|a| a.ip().to_canonical())
        .filter(|ip| !ip.is_unspecified());
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let is_v6_socket = local_addr.is_some_and(|a| a.is_ipv6());
    let inner = quinn_udp::UdpSocketState::new((&sock).into())?;
    let io = tokio::net::UdpSocket::from_std(sock)?;
    Ok(Arc::new(FastQuicUdpSocket {
        io,
        inner,
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        bound_ip,
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        ecn_cache: EcnSockCache::for_socket(is_v6_socket),
        send_blocked: AtomicBool::new(false),
        recv_backoff_active: AtomicBool::new(false),
        recv_backoff: parking_lot::Mutex::new(None),
        _drop_signal: drop_signal,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_transient_quic_recv_errors_without_killing_endpoint() {
        assert!(is_transient_quic_recv_error(&io::Error::from(
            io::ErrorKind::ConnectionReset
        )));
        assert!(is_transient_quic_recv_error(&io::Error::from(
            io::ErrorKind::ConnectionRefused
        )));
        assert!(is_transient_quic_recv_error(&io::Error::from(
            io::ErrorKind::HostUnreachable
        )));
        #[cfg(windows)]
        assert!(is_transient_quic_recv_error(&io::Error::from_raw_os_error(
            10040
        )));
        #[cfg(target_os = "linux")]
        assert!(is_transient_quic_recv_error(&io::Error::from_raw_os_error(
            libc::EMSGSIZE
        )));
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
        assert!(is_transient_quic_recv_error(&io::Error::from_raw_os_error(
            40
        )));
        assert!(!is_transient_quic_recv_error(&io::Error::from(
            io::ErrorKind::BrokenPipe
        )));
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn ecn_sock_cache_latches_mixed_ecn_and_handles_invalid_fd_safely() {
        use std::os::fd::AsRawFd;

        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let dest = sock.local_addr().unwrap();
        let cache = EcnSockCache::new();

        // Homogeneous ECT0 stays lock-free `OmitCmsg`.
        assert_eq!(
            cache.ensure_synced(sock.as_raw_fd(), dest, Some(quinn_udp::EcnCodepoint::Ect0)),
            EcnSyncOutcome::OmitCmsg
        );
        assert_eq!(
            cache.ensure_synced(sock.as_raw_fd(), dest, Some(quinn_udp::EcnCodepoint::Ect0)),
            EcnSyncOutcome::OmitCmsg
        );

        // Observing a different ECN codepoint (`None`) resets socket TOS to 0 and permanently
        // latches `MIXED_CLEAN` so concurrent connections never race or bleed ECN markings.
        assert_eq!(
            cache.ensure_synced(sock.as_raw_fd(), dest, None),
            EcnSyncOutcome::OmitCmsg
        );
        assert_eq!(
            cache.ensure_synced(sock.as_raw_fd(), dest, Some(quinn_udp::EcnCodepoint::Ect0)),
            EcnSyncOutcome::InlineCmsg
        );
        assert_eq!(
            cache.ensure_synced(sock.as_raw_fd(), dest, None),
            EcnSyncOutcome::OmitCmsg
        );

        // Invalid fd on UNINIT never modified socket TOS from 0 -> `MIXED_CLEAN`.
        let bad_cache = EcnSockCache::new();
        assert_eq!(
            bad_cache.ensure_synced(-1, dest, Some(quinn_udp::EcnCodepoint::Ect0)),
            EcnSyncOutcome::InlineCmsg
        );
        assert_eq!(
            bad_cache.ensure_synced(-1, dest, None),
            EcnSyncOutcome::OmitCmsg
        );

        // If a socket was already set to ECT0 and resetting to 0 fails, it latches
        // `UNSUPPORTED_DIRTY` so even `None` delegates to `inner.send` instead of sending stale ECT0.
        let dirty_cache = EcnSockCache::new();
        assert_eq!(
            dirty_cache.ensure_synced(sock.as_raw_fd(), dest, Some(quinn_udp::EcnCodepoint::Ect0)),
            EcnSyncOutcome::OmitCmsg
        );
        assert_eq!(
            dirty_cache.ensure_synced(-1, dest, None),
            EcnSyncOutcome::DelegateFallback
        );
        assert_eq!(
            dirty_cache.ensure_synced(sock.as_raw_fd(), dest, None),
            EcnSyncOutcome::DelegateFallback
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test]
    async fn fast_quic_udp_socket_sends_with_explicit_src_ip_on_specific_and_wildcard_binds() {
        use std::net::{IpAddr, Ipv4Addr};

        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dst = receiver.local_addr().unwrap();

        for bind_addr in ["127.0.0.1:0", "0.0.0.0:0"] {
            let std_sock = std::net::UdpSocket::bind(bind_addr).unwrap();
            std_sock.set_nonblocking(true).unwrap();
            let fast = wrap_fast_quic_udp_socket(std_sock).unwrap();

            let payload = b"hello-fast-quic-src-ip";
            let transmit = quinn_udp::Transmit {
                destination: dst,
                ecn: Some(quinn_udp::EcnCodepoint::Ect0),
                contents: payload,
                segment_size: None,
                src_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            };
            fast.try_send(&transmit).unwrap();

            let mut buf = [0u8; 64];
            let (n, _) = receiver.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], payload, "failed for bind {bind_addr}");

            // Multi-segment batch with explicit src_ip (exercises sendmsg_x on macOS / GSO on Linux).
            let batch_payload = [0xABu8; 2400];
            let batch_transmit = quinn_udp::Transmit {
                destination: dst,
                ecn: None,
                contents: &batch_payload,
                segment_size: Some(1200),
                src_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            };
            fast.try_send(&batch_transmit).unwrap();

            let mut received = 0usize;
            let mut seg_buf = [0u8; 2048];
            while received < batch_payload.len() {
                let (m, _) = receiver.recv_from(&mut seg_buf).await.unwrap();
                assert_eq!(&seg_buf[..m], &batch_payload[received..received + m]);
                received += m;
            }
            assert_eq!(received, batch_payload.len());
        }

        // Dual-stack `[::]:0` socket sending to IPv4-mapped destination with explicit V6/V4 src_ip + ECN.
        if let Ok(dual_sock) =
            crate::net::udp::bind_tuned_udp_socket("[::]:0".parse().unwrap(), 256 * 1024)
        {
            let fast = wrap_fast_quic_udp_socket(dual_sock).unwrap();
            let mapped_dst =
                SocketAddr::new(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), dst.port());
            for src_ip in [
                Some(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped())),
                Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            ] {
                let payload = b"dual-stack-src-ip-ecn";
                let transmit = quinn_udp::Transmit {
                    destination: mapped_dst,
                    ecn: Some(quinn_udp::EcnCodepoint::Ect0),
                    contents: payload,
                    segment_size: None,
                    src_ip,
                };
                fast.try_send(&transmit).unwrap();
                let mut buf = [0u8; 64];
                let (n, _) = receiver.recv_from(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], payload);
            }
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_dual_stack_ecn_cache_skips_doomed_v4_setsockopt() {
        let cache = EcnSockCache::for_socket(true);
        assert_eq!(
            cache.v4_tos.load(Ordering::Acquire),
            EcnSockCache::MIXED_CLEAN
        );
        let mapped_v4: SocketAddr = "[::ffff:127.0.0.1]:5353".parse().unwrap();
        // Passing an invalid fd (-1) proves `ensure_synced` returns directly without calling `setsockopt`.
        assert_eq!(
            cache.ensure_synced(-1, mapped_v4, Some(quinn_udp::EcnCodepoint::Ect0)),
            EcnSyncOutcome::InlineCmsg
        );
        assert_eq!(
            cache.ensure_synced(-1, mapped_v4, None),
            EcnSyncOutcome::OmitCmsg
        );
    }
}
