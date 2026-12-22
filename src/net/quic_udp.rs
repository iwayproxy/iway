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

/// High-throughput `quinn::AsyncUdpSocket` wrapper around `quinn_udp::UdpSocketState` that
/// skips per-transmit `Arc` clones, `writable()` future allocations, and Tokio reactor readiness
/// checks on the 99.99% non-blocking UDP send fast path, falling back to Tokio's multi-waiter
/// `writable()` notification only when the OS actually returns `WouldBlock`.
#[derive(Debug)]
struct FastQuicUdpSocket {
    io: tokio::net::UdpSocket,
    inner: quinn_udp::UdpSocketState,
    send_blocked: AtomicBool,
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

impl AsyncUdpSocket for FastQuicUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(FastUdpPoller {
            socket: self,
            waiter: None,
        })
    }

    fn try_send(&self, transmit: &quinn_udp::Transmit) -> io::Result<()> {
        match self.inner.send((&self.io).into(), transmit) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                // Retry inside Tokio's `try_io` so the reactor captures the readiness epoch
                // BEFORE the syscall and only clears cached `WRITABLE` readiness if the socket
                // is still blocked—preventing edge-triggered lost-wakeup stalls if EPOLLOUT /
                // EVFILT_WRITE arrived right after the fast-path attempt.
                match self.io.try_io(tokio::io::Interest::WRITABLE, || {
                    self.inner.send((&self.io).into(), transmit)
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
        // Fast path: attempt non-blocking `recvmsg_x` / `recvmmsg` directly before touching
        // Tokio's readiness registration. Only on `WouldBlock` do we retry inside `try_io`
        // (capturing the readiness epoch before clearing READABLE) and park on `poll_recv_ready`.
        loop {
            match self.inner.recv((&self.io).into(), bufs, meta) {
                Ok(n) => return Poll::Ready(Ok(n)),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    match self.io.try_io(tokio::io::Interest::READABLE, || {
                        self.inner.recv((&self.io).into(), bufs, meta)
                    }) {
                        Ok(n) => return Poll::Ready(Ok(n)),
                        Err(retry_err) if retry_err.kind() == io::ErrorKind::WouldBlock => {
                            std::task::ready!(self.io.poll_recv_ready(cx))?;
                        }
                        Err(retry_err) if is_transient_quic_recv_error(&retry_err) => {
                            tracing::debug!("Ignoring transient QUIC UDP recv error: {retry_err}");
                        }
                        Err(retry_err) => return Poll::Ready(Err(retry_err)),
                    }
                }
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
        // EMSGSIZE, ENOBUFS, ENOMEM (Linux/BSD/macOS numeric values via ErrorKind or raw codes)
        #[cfg(target_os = "linux")]
        if matches!(
            err.raw_os_error(),
            Some(libc::EMSGSIZE | libc::ENOBUFS | libc::ENOMEM)
        ) {
            return true;
        }
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
        if matches!(err.raw_os_error(), Some(40 | 55 | 12)) {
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
