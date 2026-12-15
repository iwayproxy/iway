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
                // Clear Tokio's cached write readiness so `writable().await` waits for the next
                // OS readiness edge instead of busy-spinning.
                let _ = self.io.try_io(tokio::io::Interest::WRITABLE, || {
                    Err::<(), _>(io::Error::from(io::ErrorKind::WouldBlock))
                });
                self.send_blocked.store(true, Ordering::Release);
                Err(err)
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
        loop {
            match self.io.try_io(tokio::io::Interest::READABLE, || {
                self.inner.recv((&self.io).into(), bufs, meta)
            }) {
                Ok(n) => return Poll::Ready(Ok(n)),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    std::task::ready!(self.io.poll_recv_ready(cx))?;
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
