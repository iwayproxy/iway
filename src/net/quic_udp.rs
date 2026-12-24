//! High-throughput `quinn::AsyncUdpSocket` wrapper around `quinn-udp`.

use quinn::{AsyncUdpSocket, UdpPoller};
use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

/// High-throughput `quinn::AsyncUdpSocket` wrapper around `quinn_udp::UdpSocketState` that:
/// 1. Skips per-transmit `Arc` clones, `writable()` future allocations, and Tokio reactor readiness
///    checks on the 99.99% non-blocking UDP send fast path, falling back to Tokio's multi-waiter
///    `writable()` notification only when the OS actually returns `WouldBlock`.
/// 2. Uses zero-`bzero` `MaybeUninit` `sendmsg_x` / `sendto` fast paths on macOS (sharing one
///    24-byte `cmsg` across all segments in a batch or omitting `cmsg` completely when
///    `ecn.is_none() && src_ip.is_none()`) and direct `sendto` for single-segment sends on Linux.
/// 3. Tracks `readable_armed` so `poll_recv` clears Tokio's cached readiness bit on the first
///    `WouldBlock` after wakeup and falls back to direct `recv` + `poll_recv_ready` while unarmed.
#[derive(Debug)]
struct FastQuicUdpSocket {
    io: tokio::net::UdpSocket,
    inner: quinn_udp::UdpSocketState,
    send_blocked: AtomicBool,
    readable_armed: AtomicBool,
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

    #[repr(C, align(8))]
    struct SingleCmsgBuf([u8; 32]);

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

    /// Zero-`bzero` `sendto` / `sendmsg_x` fast path for macOS when `src_ip.is_none()`:
    /// - Single packet with `ecn.is_none()`: direct `libc::sendto` (0 `cmsg`, 0 `msghdr_x` array).
    /// - Multi-segment batch (`<= 32`): initializes only `0..cnt` `MaybeUninit<MsghdrX>` slots
    ///   and either omits `msg_control` completely (`ecn.is_none()`) or shares ONE single 32-byte
    ///   `cmsg` buffer across all `cnt` headers (`ecn.is_some()`), eliminating 5.4 KiB of stack
    ///   zeroing and per-packet `cmsg` encoding on every `try_send`.
    pub(super) fn try_send_fast(
        io_sock: &tokio::net::UdpSocket,
        inner: &quinn_udp::UdpSocketState,
        transmit: &quinn_udp::Transmit,
    ) -> io::Result<()> {
        if transmit.src_ip.is_some() {
            return inner.send(io_sock.into(), transmit);
        }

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
        let mut addr_storage = MaybeUninit::<libc::sockaddr_storage>::uninit();
        let addr_len = write_sockaddr(transmit.destination, &mut addr_storage);
        let addr_ptr = addr_storage.as_ptr().cast::<libc::sockaddr>();

        // Fastest path: single datagram with default TOS (ecn == None) -> direct `sendto(2)`.
        if seg_count == 1 && transmit.ecn.is_none() {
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

        // Encode at most ONE shared ECN control message (or none at all when `ecn.is_none()`).
        let mut cmsg_buf = SingleCmsgBuf([0u8; 32]);
        let (ctrl_ptr, ctrl_len): (*mut libc::c_void, libc::socklen_t) = match transmit.ecn {
            None => (ptr::null_mut(), 0),
            Some(ecn) => {
                let is_ipv4 = transmit.destination.is_ipv4()
                    || matches!(transmit.destination.ip(), IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some());
                let (level, ty) = if is_ipv4 {
                    (libc::IPPROTO_IP, libc::IP_TOS)
                } else {
                    (libc::IPPROTO_IPV6, libc::IPV6_TCLASS)
                };
                let val: libc::c_int = ecn as libc::c_int;
                let data_len = mem::size_of::<libc::c_int>() as libc::c_uint;
                // SAFETY: `SingleCmsgBuf` is 8-byte aligned and 32 bytes >= `CMSG_SPACE(4)` (16B).
                let cmsg_space = unsafe { libc::CMSG_SPACE(data_len) as libc::socklen_t };
                if (cmsg_space as usize) > mem::size_of::<SingleCmsgBuf>() {
                    return inner.send(io_sock.into(), transmit);
                }
                let encoded = unsafe {
                    let cmsg_len = libc::CMSG_LEN(data_len) as libc::socklen_t;
                    let mut dummy: libc::msghdr = mem::zeroed();
                    dummy.msg_control = cmsg_buf.0.as_mut_ptr().cast();
                    dummy.msg_controllen = cmsg_space;
                    let hdr = libc::CMSG_FIRSTHDR(&dummy);
                    if hdr.is_null() {
                        None
                    } else {
                        (*hdr).cmsg_level = level;
                        (*hdr).cmsg_type = ty;
                        (*hdr).cmsg_len = cmsg_len;
                        ptr::copy_nonoverlapping(
                            (&val as *const libc::c_int).cast::<u8>(),
                            libc::CMSG_DATA(hdr),
                            mem::size_of::<libc::c_int>(),
                        );
                        Some((cmsg_buf.0.as_mut_ptr().cast(), cmsg_space))
                    }
                };
                match encoded {
                    Some(pair) => pair,
                    None => return inner.send(io_sock.into(), transmit),
                }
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
    use std::mem::MaybeUninit;
    use std::os::fd::AsRawFd;

    /// Direct `sendto(2)` fast path for single-segment Linux QUIC transmits with no ECN or
    /// pinned `src_ip` (skips `msghdr`, `iovec`, and `IP_TOS=0` `cmsg` setup/copyin).
    /// Multi-segment GSO transmits and ECN/src_ip packets delegate to `quinn-udp`.
    pub(super) fn try_send_fast(
        io_sock: &tokio::net::UdpSocket,
        inner: &quinn_udp::UdpSocketState,
        transmit: &quinn_udp::Transmit,
    ) -> io::Result<()> {
        let is_gso = transmit
            .segment_size
            .is_some_and(|seg| seg < transmit.contents.len());
        if is_gso || transmit.ecn.is_some() || transmit.src_ip.is_some() {
            return inner.send(io_sock.into(), transmit);
        }

        let mut addr_storage = MaybeUninit::<libc::sockaddr_storage>::uninit();
        let addr_len = crate::net::udp_batch::socket_addr_to_sockaddr_uninit(
            transmit.destination,
            &mut addr_storage,
        );
        let fd = io_sock.as_raw_fd();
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
        match fast_send::try_send_fast(&self.io, &self.inner, transmit) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                // Retry inside Tokio's `try_io` so the reactor captures the readiness epoch
                // BEFORE the syscall and only clears cached `WRITABLE` readiness if the socket
                // is still blocked—preventing edge-triggered lost-wakeup stalls if EPOLLOUT /
                // EVFILT_WRITE arrived right after the fast-path attempt.
                match self.io.try_io(tokio::io::Interest::WRITABLE, || {
                    fast_send::try_send_fast(&self.io, &self.inner, transmit)
                }) {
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
        // When `readable_armed` is true (right after `poll_recv_ready` woke us), execute `recv`
        // directly inside `try_io(READABLE)` so a `WouldBlock` clears Tokio's readiness bit in
        // ONE syscall instead of two. When `readable_armed` is false, attempt a direct non-blocking
        // `recv` first before parking on `poll_recv_ready` so packets that arrived before the
        // reactor ran are consumed immediately without a kevent/epoll round-trip.
        loop {
            let res = if self.readable_armed.load(Ordering::Acquire) {
                match self.io.try_io(tokio::io::Interest::READABLE, || {
                    self.inner.recv((&self.io).into(), bufs, meta)
                }) {
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        self.readable_armed.store(false, Ordering::Release);
                        std::task::ready!(self.io.poll_recv_ready(cx))?;
                        self.readable_armed.store(true, Ordering::Release);
                        continue;
                    }
                    other => other,
                }
            } else {
                match self.inner.recv((&self.io).into(), bufs, meta) {
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        std::task::ready!(self.io.poll_recv_ready(cx))?;
                        self.readable_armed.store(true, Ordering::Release);
                        continue;
                    }
                    other => other,
                }
            };
            match res {
                Ok(n) => return Poll::Ready(Ok(n)),
                Err(err) if is_transient_quic_recv_error(&err) => {
                    // Mirror Quinn's built-in `TokioRuntime::poll_recv`: per-datagram / transient
                    // errors (such as `WSAEMSGSIZE` on Windows from an oversized UDP packet or
                    // ICMP unreachable/ENOBUFS) must NOT bubble up and kill `EndpointDriver`.
                    tracing::debug!("Ignoring transient QUIC UDP recv error: {err}");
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
    let inner = quinn_udp::UdpSocketState::new((&sock).into())?;
    let io = tokio::net::UdpSocket::from_std(sock)?;
    Ok(Arc::new(FastQuicUdpSocket {
        io,
        inner,
        send_blocked: AtomicBool::new(false),
        readable_armed: AtomicBool::new(false),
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
}
