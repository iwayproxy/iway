//! High-throughput bidirectional stream relay and half-close idle-drain helpers.

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

/// Maximum idle time (with zero bytes transferred) to wait for the sibling direction
/// to close once one half of a bidirectional relay has reached EOF.
/// Active slow downloads reset this timer.
pub const DEFAULT_HALF_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

/// Returns `true` when an `io::Error` represents a normal peer/client-side connection abort
/// (TCP RST, broken pipe, abrupt disconnect without TLS `close_notify`, etc.) rather than a
/// protocol corruption or server-side failure.
#[inline]
pub fn is_peer_abort_io_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::NotConnected
    )
}

/// Returns `true` if any error in `err`'s cause chain is a peer/client-side socket abort.
#[inline]
pub fn is_peer_abort_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<io::Error>()
            .is_some_and(is_peer_abort_io_error)
    })
}

const RELAY_BUF_POOL_MAX_PER_THREAD: usize = 8;
pub(crate) const RELAY_BUF_POOL_MAX_CAP: usize = 512 * 1024;
const READAHEAD_MIN_FREE_BYTES: usize = 64 * 1024;
const TLS_RECORD_MAX_PLAINTEXT: usize = 16 * 1024;

/// Polls `fut` until completion or until `idle_timeout` elapses with no forward progress
/// reported via `progress`. Returns `Some(output)` if `fut` completed, or `None` if it
/// stalled for an entire idle window without moving any bytes.
pub async fn drain_with_idle_timeout<F, T>(
    fut: F,
    progress: &AtomicBool,
    idle_timeout: Duration,
) -> Option<T>
where
    F: std::future::Future<Output = T>,
{
    tokio::pin!(fut);
    progress.store(false, Ordering::Relaxed);
    let sleep = tokio::time::sleep(idle_timeout);
    tokio::pin!(sleep);

    loop {
        tokio::select! {
            biased;
            output = &mut fut => return Some(output),
            _ = &mut sleep => {
                if progress.swap(false, Ordering::Relaxed) {
                    sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                } else {
                    return None;
                }
            }
        }
    }
}

/// Drives two opposite-direction relay futures concurrently; when either finishes cleanly,
/// drains the sibling direction with a progress-resetting `idle_timeout` so zombie peers
/// cannot leak connection slots while active slow downloads complete normally.
pub async fn relay_bidirectional_half_close<F1, F2>(
    l2r: F1,
    l2r_progress: &AtomicBool,
    r2l: F2,
    r2l_progress: &AtomicBool,
    idle_timeout: Duration,
) -> io::Result<()>
where
    F1: std::future::Future<Output = io::Result<()>>,
    F2: std::future::Future<Output = io::Result<()>>,
{
    tokio::pin!(l2r);
    tokio::pin!(r2l);
    tokio::select! {
        res = &mut l2r => {
            res?;
            drain_with_idle_timeout(r2l, r2l_progress, idle_timeout)
                .await
                .unwrap_or(Ok(()))
        }
        res = &mut r2l => {
            res?;
            drain_with_idle_timeout(l2r, l2r_progress, idle_timeout)
                .await
                .unwrap_or(Ok(()))
        }
    }
}

thread_local! {
    static RELAY_BUF_POOL: std::cell::RefCell<Vec<Vec<u8>>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

#[inline]
fn acquire_relay_buf(min_cap: usize) -> Vec<u8> {
    crate::common::buf_pool::acquire_cap(&RELAY_BUF_POOL, min_cap)
}

#[inline]
fn release_relay_buf(buf: Vec<u8>) {
    crate::common::buf_pool::release_cap(
        &RELAY_BUF_POOL,
        buf,
        1,
        RELAY_BUF_POOL_MAX_CAP,
        RELAY_BUF_POOL_MAX_PER_THREAD,
    );
}

struct PooledRelayBuf(Vec<u8>);

impl PooledRelayBuf {
    #[inline]
    fn acquire(min_cap: usize) -> Self {
        Self(acquire_relay_buf(min_cap))
    }
}

impl Drop for PooledRelayBuf {
    fn drop(&mut self) {
        release_relay_buf(std::mem::take(&mut self.0));
    }
}

pub(crate) struct AdaptiveCopyBuf {
    buf: Vec<u8>,
    max_cap: usize,
    pos: usize,
    cap: usize,
    pub(crate) bytes_copied: u64,
    read_done: bool,
    pending_read_err: Option<io::Error>,
    need_flush: bool,
    pub(crate) flushing: bool,
    pub(crate) shutdown_done: bool,
}

impl Drop for AdaptiveCopyBuf {
    fn drop(&mut self) {
        release_relay_buf(std::mem::take(&mut self.buf));
    }
}

impl AdaptiveCopyBuf {
    pub(crate) fn new(max_cap: usize) -> Self {
        Self {
            // Acquire lazily on first read so unidirectional/idle directions hold 0 bytes,
            // then borrow a full `max_cap` uninitialized buffer directly from the thread-local
            // pool so bulk flows never pay mid-stream reallocations.
            buf: Vec::new(),
            max_cap,
            pos: 0,
            cap: 0,
            bytes_copied: 0,
            read_done: false,
            pending_read_err: None,
            need_flush: false,
            flushing: false,
            shutdown_done: false,
        }
    }

    fn poll_read_once<R: AsyncRead + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut R,
    ) -> Poll<io::Result<usize>> {
        let remaining = self.max_cap - self.cap;
        let spare = &mut self.buf.spare_capacity_mut()[..remaining];
        let mut read_buf = ReadBuf::uninit(spare);
        match Pin::new(reader).poll_read(cx, &mut read_buf) {
            Poll::Ready(Ok(())) => {
                let n = read_buf.filled().len();
                if n == 0 {
                    self.read_done = true;
                } else {
                    // SAFETY: `poll_read` initialized the first `n` bytes of `spare`,
                    // immediately following `self.buf[..self.cap]`.
                    unsafe {
                        self.buf.set_len(self.cap + n);
                    }
                    self.cap += n;
                    self.bytes_copied = self.bytes_copied.wrapping_add(n as u64);
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }

    pub(crate) fn poll_copy<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut R,
        writer: &mut W,
    ) -> Poll<io::Result<()>>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        self.flushing = false;
        loop {
            if self.pos == self.cap && !self.read_done {
                if let Some(err) = self.pending_read_err.take() {
                    return Poll::Ready(Err(err));
                }
                self.buf.clear();
                self.pos = 0;
                self.cap = 0;
                if self.buf.capacity() < self.max_cap {
                    if self.buf.capacity() == 0 {
                        self.buf = acquire_relay_buf(self.max_cap);
                    } else {
                        self.buf.reserve(self.max_cap - self.buf.len());
                    }
                }
                // Coalesce immediately-ready small/TLS-record reads (<= 16 KiB) into a single larger
                // write, while skipping speculative extra reads once a > 16 KiB chunk arrived.
                while self.cap < self.max_cap {
                    match self.poll_read_once(cx, reader) {
                        Poll::Ready(Ok(0)) => break,
                        Poll::Ready(Ok(n)) => {
                            if n > TLS_RECORD_MAX_PLAINTEXT {
                                break;
                            }
                        }
                        Poll::Ready(Err(err)) => {
                            if self.cap == 0 {
                                return Poll::Ready(Err(err));
                            }
                            self.pending_read_err = Some(err);
                            break;
                        }
                        Poll::Pending => {
                            if self.cap == 0 {
                                if self.need_flush {
                                    match Pin::new(&mut *writer).poll_flush(cx) {
                                        Poll::Ready(Ok(())) => self.need_flush = false,
                                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                                        Poll::Pending => {
                                            self.flushing = true;
                                            return Poll::Pending;
                                        }
                                    }
                                }
                                return Poll::Pending;
                            }
                            break;
                        }
                    }
                }
            }

            while self.pos < self.cap {
                match Pin::new(&mut *writer).poll_write(cx, &self.buf[self.pos..self.cap]) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "write zero byte into writer",
                        )));
                    }
                    Poll::Ready(Ok(n)) => {
                        self.pos += n;
                        self.bytes_copied = self.bytes_copied.wrapping_add(n as u64);
                        self.need_flush = true;
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => {
                        // While the downstream writer (e.g. client WAN TCP socket) is backpressured,
                        // keep draining the upstream reader into the remaining 512 KiB slab so
                        // kernel TCP receive-window auto-tuning (`tcp_rcv_space_adjust`) never stalls.
                        if !self.read_done && self.pending_read_err.is_none() {
                            if self.pos > 0
                                && self.max_cap - self.cap < READAHEAD_MIN_FREE_BYTES
                                && self.pos >= self.max_cap / 2
                            {
                                let rem = self.cap - self.pos;
                                self.buf.copy_within(self.pos..self.cap, 0);
                                self.buf.truncate(rem);
                                self.pos = 0;
                                self.cap = rem;
                            }
                            while !self.read_done
                                && self.max_cap - self.cap >= READAHEAD_MIN_FREE_BYTES
                            {
                                match self.poll_read_once(cx, reader) {
                                    Poll::Ready(Ok(0)) => break,
                                    Poll::Ready(Ok(_)) => continue,
                                    Poll::Ready(Err(err)) => {
                                        self.pending_read_err = Some(err);
                                        break;
                                    }
                                    Poll::Pending => break,
                                }
                            }
                        }
                        return Poll::Pending;
                    }
                }
            }

            if self.pos == self.cap && self.read_done {
                if self.need_flush {
                    match Pin::new(&mut *writer).poll_flush(cx) {
                        Poll::Ready(Ok(())) => self.need_flush = false,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Pending => {
                            self.flushing = true;
                            return Poll::Pending;
                        }
                    }
                }
                match Pin::new(&mut *writer).poll_shutdown(cx) {
                    Poll::Ready(Ok(())) => {
                        self.shutdown_done = true;
                        release_relay_buf(std::mem::take(&mut self.buf));
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                }
            }
        }
    }
}

/// High-throughput single-task bidirectional stream relay with thread-local buffer pooling,
/// `<= 16 KiB` TLS-record coalescing, and bounded progress-aware half-close draining.
pub async fn relay_tcp(
    left: impl AsyncRead + AsyncWrite + Unpin,
    right: impl AsyncRead + AsyncWrite + Unpin,
    buf_size: usize,
) -> anyhow::Result<()> {
    relay_tcp_with_half_close_timeout(left, right, buf_size, DEFAULT_HALF_CLOSE_DRAIN_TIMEOUT).await
}

/// Tracks the bounded progress-aware half-close idle timer shared by bidirectional relays.
pub(crate) struct HalfCloseDrainTimer {
    timeout: Duration,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    progress_since_check: bool,
}

impl HalfCloseDrainTimer {
    pub(crate) fn new(timeout: Duration) -> Self {
        Self {
            timeout,
            sleep: None,
            progress_since_check: false,
        }
    }

    /// Returns `Poll::Ready(Ok(()))` when the sibling direction has stalled without progress
    /// for a full `timeout` window, or `Poll::Pending` while still draining.
    #[inline(always)]
    pub(crate) fn poll_drain(
        &mut self,
        cx: &mut Context<'_>,
        made_progress: bool,
        was_flushing: bool,
    ) -> Poll<io::Result<()>> {
        if let Some(sleep) = self.sleep.as_mut() {
            if made_progress {
                self.progress_since_check = true;
            }
            if sleep.as_mut().poll(cx).is_ready() {
                if self.progress_since_check {
                    self.progress_since_check = false;
                    sleep
                        .as_mut()
                        .reset(tokio::time::Instant::now() + self.timeout);
                    // Re-poll immediately so the current task waker is registered
                    // with the timer wheel for the new deadline.
                    if sleep.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(Ok(()));
                    }
                } else {
                    return Poll::Ready(Ok(()));
                }
            } else if was_flushing {
                // Woken by writer readiness before the half-close deadline while flushing a
                // buffered writer: count as progress so actively draining slow downloads
                // are not truncated prematurely.
                self.progress_since_check = true;
            }
        } else {
            let mut sleep = Box::pin(tokio::time::sleep(self.timeout));
            if sleep.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Ok(()));
            }
            self.sleep = Some(sleep);
        }
        Poll::Pending
    }
}

async fn relay_tcp_with_half_close_timeout(
    mut left: impl AsyncRead + AsyncWrite + Unpin,
    mut right: impl AsyncRead + AsyncWrite + Unpin,
    buf_size: usize,
    half_close_timeout: Duration,
) -> anyhow::Result<()> {
    let max_buf = buf_size.clamp(1024, RELAY_BUF_POOL_MAX_CAP);
    let mut left_to_right = AdaptiveCopyBuf::new(max_buf);
    let mut right_to_left = AdaptiveCopyBuf::new(max_buf);
    let mut half_close = HalfCloseDrainTimer::new(half_close_timeout);

    std::future::poll_fn(|cx| {
        let before = left_to_right
            .bytes_copied
            .wrapping_add(right_to_left.bytes_copied);
        let was_flushing = left_to_right.flushing || right_to_left.flushing;
        if !left_to_right.shutdown_done
            && let Poll::Ready(Err(err)) = left_to_right.poll_copy(cx, &mut left, &mut right)
        {
            return Poll::Ready(Err(err));
        }
        if !right_to_left.shutdown_done
            && let Poll::Ready(Err(err)) = right_to_left.poll_copy(cx, &mut right, &mut left)
        {
            return Poll::Ready(Err(err));
        }
        if left_to_right.shutdown_done && right_to_left.shutdown_done {
            return Poll::Ready(Ok(()));
        }
        if left_to_right.shutdown_done || right_to_left.shutdown_done {
            let after = left_to_right
                .bytes_copied
                .wrapping_add(right_to_left.bytes_copied);
            return half_close.poll_drain(cx, after != before, was_flushing);
        }
        Poll::Pending
    })
    .await?;
    Ok(())
}

async fn copy_one_way<F>(
    reader: &mut tokio::net::tcp::ReadHalf<'_>,
    writer: &mut tokio::net::tcp::WriteHalf<'_>,
    progress: &AtomicBool,
    on_bytes: F,
) -> io::Result<()>
where
    F: Fn(u64),
{
    let mut pooled = PooledRelayBuf::acquire(256 * 1024);
    loop {
        pooled.0.clear();
        let n = reader.read_buf(&mut pooled.0).await?;
        if n == 0 {
            let _ = writer.shutdown().await;
            return Ok(());
        }
        progress.store(true, Ordering::Relaxed);
        writer.write_all(&pooled.0[..n]).await?;
        progress.store(true, Ordering::Relaxed);
        on_bytes(n as u64);
    }
}

#[cfg(target_os = "linux")]
mod splice_imp {
    use super::{PooledRelayBuf, copy_one_way};
    use crate::net::util::retry_eintr;
    use std::io;
    use std::mem::MaybeUninit;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use tokio::io::{AsyncWriteExt, Interest};

    const SPLICE_COUNTER_FLUSH_BYTES: u64 = 256 * 1024;
    const PIPE_MIN_FREE_BYTES: usize = 64 * 1024;
    const PIPE_DEFAULT_CAP_BYTES: usize = 64 * 1024;
    const PIPE_TARGET_SIZES: [libc::c_int; 4] = [1024 * 1024, 512 * 1024, 256 * 1024, 128 * 1024];
    const PIPE_POOL_MAX_PER_THREAD: usize = 8;
    const SPLICE_COOP_BUDGET: u8 = 32;
    const SOL_TLS: libc::c_int = 282;
    const TLS_GET_RECORD_TYPE: libc::c_int = 1;
    const TLS_RECORD_TYPE_ALERT: u8 = 21;
    const TLS_RECORD_TYPE_DATA: u8 = 23;

    static SPLICE_BYTES: AtomicU64 = AtomicU64::new(0);

    thread_local! {
        static SPLICE_PIPE_POOL: std::cell::RefCell<Vec<KernelPipe>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }

    enum KtlsReadOutcome {
        Eof,
        Data(usize),
        NonKtls(usize),
    }

    /// Probes a socket after `splice()` returns `EINVAL` using `recvmsg(2)` with a `SOL_TLS`
    /// control-message buffer so kTLS control records (such as TLS `close_notify` alerts) are
    /// handled as clean half-close EOFs rather than returning `-EIO` from plain `read(2)`.
    fn recv_ktls_or_plain(fd: RawFd, buf: &mut [MaybeUninit<u8>]) -> io::Result<KtlsReadOutcome> {
        #[repr(C, align(8))]
        struct CmsgBuf([u8; 64]);

        let mut cmsg_buf = CmsgBuf([0u8; 64]);
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        // SAFETY: `msghdr` is a POD C struct; zeroing handles musl padding fields safely.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1 as _;
        msg.msg_control = cmsg_buf.0.as_mut_ptr().cast();
        msg.msg_controllen = std::mem::size_of::<CmsgBuf>() as _;

        let n = retry_eintr(|| {
            // SAFETY: `msg` points to valid stack `iov` and `cmsg_buf` for the duration of `recvmsg`.
            unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_DONTWAIT) }
        })?;
        if n == 0 {
            return Ok(KtlsReadOutcome::Eof);
        }

        // Inspect control messages for Linux kTLS `TLS_GET_RECORD_TYPE`.
        let mut record_type: Option<u8> = None;
        // SAFETY: `msg` was populated by `recvmsg` using our aligned `CmsgBuf`.
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == SOL_TLS
                    && (*cmsg).cmsg_type == TLS_GET_RECORD_TYPE
                    && ((*cmsg).cmsg_len as usize) >= (libc::CMSG_LEN(1) as usize)
                {
                    record_type = Some(*libc::CMSG_DATA(cmsg));
                    break;
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
        }

        match record_type {
            None => Ok(KtlsReadOutcome::NonKtls(n)),
            Some(TLS_RECORD_TYPE_DATA) => Ok(KtlsReadOutcome::Data(n)),
            Some(TLS_RECORD_TYPE_ALERT) => {
                // RFC 8446 §6: alert payload is `[level, description]`; `close_notify` has
                // description `0` (`[1, 0]`). Fatal alerts (`level == 2` or non-`close_notify`)
                // signal an abrupt peer abort and must tear down immediately instead of waiting
                // out the 30s half-close drain timer.
                if n >= 2 {
                    // SAFETY: `recvmsg` initialized the first `n >= 2` bytes of `buf`.
                    let (level, desc) = unsafe { (buf[0].assume_init(), buf[1].assume_init()) };
                    if desc == 0 {
                        Ok(KtlsReadOutcome::Eof)
                    } else {
                        Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            format!("kTLS peer alert (level={level}, desc={desc})"),
                        ))
                    }
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "kTLS peer alert (level=0, desc=0)",
                    ))
                }
            }
            Some(other) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Unsupported kTLS control record type {other}"),
            )),
        }
    }

    #[inline]
    pub(super) fn total_bytes() -> u64 {
        SPLICE_BYTES.load(Ordering::Relaxed)
    }

    struct KernelPipe {
        read_fd: OwnedFd,
        write_fd: OwnedFd,
        cap: usize,
    }

    impl KernelPipe {
        fn new() -> io::Result<Self> {
            let mut fds = [0 as RawFd; 2];
            // SAFETY: `pipe2` initializes both elements of `fds` on success.
            let ret = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
            if ret < 0 {
                return Err(io::Error::last_os_error());
            }
            // Negotiate the largest unprivileged pipe ring allowed by `/proc/sys/fs/pipe-max-size`
            // (1 MiB on standard Linux kernels; gracefully steps down on restricted containers
            // instead of failing `EPERM` and remaining stuck at 64 KiB).
            let mut cap = 0usize;
            for target in PIPE_TARGET_SIZES {
                // SAFETY: `fds[1]` is a valid pipe fd; `F_SETPIPE_SZ` returns new byte capacity.
                let res = unsafe { libc::fcntl(fds[1], libc::F_SETPIPE_SZ, target) };
                if res > 0 {
                    cap = res as usize;
                    break;
                }
            }
            if cap == 0 {
                // SAFETY: `fds[1]` is a valid pipe fd.
                let cur = unsafe { libc::fcntl(fds[1], libc::F_GETPIPE_SZ) };
                cap = if cur > 0 {
                    cur as usize
                } else {
                    PIPE_DEFAULT_CAP_BYTES
                };
            }
            Ok(Self {
                // SAFETY: Both fds were freshly created by `pipe2`.
                read_fd: unsafe { OwnedFd::from_raw_fd(fds[0]) },
                write_fd: unsafe { OwnedFd::from_raw_fd(fds[1]) },
                cap,
            })
        }
    }

    fn is_splice_unsupported(err: &io::Error) -> bool {
        matches!(
            err.raw_os_error(),
            Some(libc::EINVAL) | Some(libc::EOPNOTSUPP) | Some(libc::ENOSYS)
        )
    }

    #[inline]
    fn splice_nonblocking(
        fd_in: RawFd,
        fd_out: RawFd,
        len: usize,
        flags: libc::c_uint,
    ) -> io::Result<usize> {
        retry_eintr(|| {
            // SAFETY: Caller passes valid open non-blocking socket/pipe fds.
            unsafe {
                libc::splice(
                    fd_in,
                    std::ptr::null_mut(),
                    fd_out,
                    std::ptr::null_mut(),
                    len,
                    flags,
                )
            }
        })
    }

    async fn drain_pipe_to_writer<F>(
        pipe_read_fd: RawFd,
        mut buffered: usize,
        writer: &mut tokio::net::tcp::WriteHalf<'_>,
        progress: &AtomicBool,
        on_bytes: &F,
    ) -> io::Result<()>
    where
        F: Fn(u64),
    {
        let mut buf = PooledRelayBuf::acquire(buffered.min(256 * 1024));
        let cap = buf.0.capacity();
        while buffered > 0 {
            let want = buffered.min(cap);
            let spare = &mut buf.0.spare_capacity_mut()[..want];
            // SAFETY: `pipe_read_fd` is a valid open non-blocking pipe fd holding `buffered` bytes.
            let n = retry_eintr(|| unsafe {
                libc::read(pipe_read_fd, spare.as_mut_ptr().cast(), want)
            })?;
            if n == 0 {
                break;
            }
            // SAFETY: `read(2)` initialized the first `n` bytes of `spare`.
            unsafe { buf.0.set_len(n) };
            writer.write_all(&buf.0[..n]).await?;
            buf.0.clear();
            buffered -= n;
            progress.store(true, Ordering::Relaxed);
            on_bytes(n as u64);
        }
        Ok(())
    }

    struct PooledPipe {
        pipe: Option<KernelPipe>,
        is_empty: bool,
    }

    impl PooledPipe {
        fn acquire() -> io::Result<Self> {
            let cached = SPLICE_PIPE_POOL.with(|pool| pool.borrow_mut().pop());
            let pipe = match cached {
                Some(p) => p,
                None => KernelPipe::new()?,
            };
            Ok(Self {
                pipe: Some(pipe),
                is_empty: true,
            })
        }

        #[inline]
        fn read_fd(&self) -> RawFd {
            self.pipe
                .as_ref()
                .expect("pipe present until drop")
                .read_fd
                .as_raw_fd()
        }

        #[inline]
        fn write_fd(&self) -> RawFd {
            self.pipe
                .as_ref()
                .expect("pipe present until drop")
                .write_fd
                .as_raw_fd()
        }

        #[inline]
        fn cap(&self) -> usize {
            self.pipe.as_ref().expect("pipe present until drop").cap
        }
    }

    impl Drop for PooledPipe {
        fn drop(&mut self) {
            // Only return empty pipes to the thread-local pool so stale unread bytes can never
            // leak across connections; non-empty pipes are closed by the OS on drop.
            if self.is_empty
                && let Some(pipe) = self.pipe.take()
            {
                let _ = SPLICE_PIPE_POOL.try_with(|pool| {
                    if let Ok(mut pool) = pool.try_borrow_mut()
                        && pool.len() < PIPE_POOL_MAX_PER_THREAD
                    {
                        pool.push(pipe);
                    }
                });
            }
        }
    }

    pub(super) async fn relay_one_way<F>(
        reader: &mut tokio::net::tcp::ReadHalf<'_>,
        writer: &mut tokio::net::tcp::WriteHalf<'_>,
        progress: &AtomicBool,
        on_bytes: F,
    ) -> io::Result<()>
    where
        F: Fn(u64),
    {
        let mut pipe = PooledPipe::acquire()?;
        let pipe_cap = pipe.cap();
        let mut buffered: usize = 0;
        let mut eof = false;
        let mut read_blocked = false;
        let mut write_blocked = false;
        let mut defer_probe = false;
        let mut coop_steps: u8 = 0;
        let mut pending_splice_bytes: u64 = 0;

        let flush_splice_bytes = |pending: &mut u64| {
            if *pending > 0 {
                let delta = *pending;
                *pending = 0;
                SPLICE_BYTES.fetch_add(delta, Ordering::Relaxed);
                on_bytes(delta);
            }
        };

        loop {
            // 1. Continuously fill the 1 MiB kernel pipe from `reader` whenever free space is
            //    available — even while `writer` is temporarily backpressured on WAN ACKs — so
            //    Linux `tcp_rcv_space_adjust` grows upstream `rwnd` to full BDP and kTLS TX
            //    receives multi-page batches that pack into full 16 KiB TLS 1.3 records.
            if !eof && !defer_probe && !read_blocked {
                let r_sock = reader.as_ref();
                while buffered == 0 || buffered + PIPE_MIN_FREE_BYTES <= pipe_cap {
                    let max_pull = pipe_cap.saturating_sub(buffered).max(16 * 1024);
                    match r_sock.try_io(Interest::READABLE, || {
                        splice_nonblocking(
                            r_sock.as_raw_fd(),
                            pipe.write_fd(),
                            max_pull,
                            libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK,
                        )
                    }) {
                        Ok(0) => {
                            eof = true;
                            break;
                        }
                        Ok(n) => {
                            buffered += n;
                            pipe.is_empty = false;
                            progress.store(true, Ordering::Relaxed);
                        }
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                            read_blocked = true;
                            break;
                        }
                        Err(err) if is_splice_unsupported(&err) => {
                            if buffered > 0 {
                                // Drain already-spliced payload bytes before consuming the
                                // trailing kTLS control/alert record so byte ordering stays exact.
                                defer_probe = true;
                                break;
                            }
                            flush_splice_bytes(&mut pending_splice_bytes);
                            let mut probe_buf = PooledRelayBuf::acquire(16 * 1024);
                            let probe_res = r_sock.try_io(Interest::READABLE, || {
                                let spare = &mut probe_buf.0.spare_capacity_mut()[..16 * 1024];
                                recv_ktls_or_plain(r_sock.as_raw_fd(), spare)
                            });
                            match probe_res {
                                Ok(KtlsReadOutcome::Eof) => {
                                    eof = true;
                                    break;
                                }
                                Ok(KtlsReadOutcome::Data(n)) => {
                                    // SAFETY: `recvmsg` initialized the first `n` bytes.
                                    unsafe { probe_buf.0.set_len(n) };
                                    writer.write_all(&probe_buf.0[..n]).await?;
                                    progress.store(true, Ordering::Relaxed);
                                    on_bytes(n as u64);
                                }
                                Ok(KtlsReadOutcome::NonKtls(n)) => {
                                    // SAFETY: `recvmsg` initialized the first `n` bytes.
                                    unsafe { probe_buf.0.set_len(n) };
                                    drop(pipe);
                                    writer.write_all(&probe_buf.0[..n]).await?;
                                    drop(probe_buf);
                                    progress.store(true, Ordering::Relaxed);
                                    on_bytes(n as u64);
                                    return copy_one_way(reader, writer, progress, on_bytes).await;
                                }
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                    read_blocked = true;
                                    break;
                                }
                                Err(e) => return Err(e),
                            }
                        }
                        Err(err) => {
                            flush_splice_bytes(&mut pending_splice_bytes);
                            return Err(err);
                        }
                    }
                }
            }

            // 2. Drain buffered pipe pages into `writer` (`kTLS` TX or plain TCP).
            if buffered > 0 && !write_blocked {
                let w_sock = writer.as_ref();
                // Never pass `SPLICE_F_MORE` here: Linux `tls_sw` (`ctx->open_rec`) has no
                // flush timer, so `MSG_MORE` on the final byte of a >16 KiB non-multiple message
                // permanently deadlocks keep-alive connections. Within a single `splice(2)` call
                // of `buffered` bytes, `pipe_to_sendpage` sets `MSG_SENDPAGE_NOTLAST` on pages
                // `0..N-2` so `tls_sw` packs full 16 KiB TLS records automatically.
                let splice_flags = libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK;
                while buffered > 0 {
                    match w_sock.try_io(Interest::WRITABLE, || {
                        splice_nonblocking(
                            pipe.read_fd(),
                            w_sock.as_raw_fd(),
                            buffered,
                            splice_flags,
                        )
                    }) {
                        Ok(0) => {
                            flush_splice_bytes(&mut pending_splice_bytes);
                            return Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "zero-copy splice wrote 0 bytes",
                            ));
                        }
                        Ok(n) => {
                            buffered -= n;
                            if buffered == 0 {
                                pipe.is_empty = true;
                                defer_probe = false;
                            }
                            progress.store(true, Ordering::Relaxed);
                            pending_splice_bytes += n as u64;
                            if pending_splice_bytes >= SPLICE_COUNTER_FLUSH_BYTES {
                                flush_splice_bytes(&mut pending_splice_bytes);
                            }
                        }
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                            write_blocked = true;
                            break;
                        }
                        Err(err) if is_splice_unsupported(&err) => {
                            flush_splice_bytes(&mut pending_splice_bytes);
                            drain_pipe_to_writer(
                                pipe.read_fd(),
                                buffered,
                                writer,
                                progress,
                                &on_bytes,
                            )
                            .await?;
                            pipe.is_empty = true;
                            drop(pipe);
                            if eof {
                                let _ = writer.shutdown().await;
                                return Ok(());
                            }
                            return copy_one_way(reader, writer, progress, on_bytes).await;
                        }
                        Err(err) => {
                            flush_splice_bytes(&mut pending_splice_bytes);
                            return Err(err);
                        }
                    }
                }
            }

            if eof && buffered == 0 {
                flush_splice_bytes(&mut pending_splice_bytes);
                let _ = writer.shutdown().await;
                return Ok(());
            }

            let room_to_read = buffered == 0 || buffered + PIPE_MIN_FREE_BYTES <= pipe_cap;
            let can_read_now = !eof && !defer_probe && !read_blocked && room_to_read;
            let can_write_now = buffered > 0 && !write_blocked;
            if can_read_now || can_write_now {
                coop_steps = coop_steps.wrapping_add(1);
                if coop_steps >= SPLICE_COOP_BUDGET {
                    coop_steps = 0;
                    flush_splice_bytes(&mut pending_splice_bytes);
                    tokio::task::yield_now().await;
                }
                continue;
            }

            flush_splice_bytes(&mut pending_splice_bytes);
            coop_steps = 0;
            let wait_read = !eof && !defer_probe && room_to_read;
            let wait_write = buffered > 0;
            let r_sock = reader.as_ref();
            let w_sock = writer.as_ref();
            match (wait_read, wait_write) {
                (true, false) => {
                    r_sock.readable().await?;
                    read_blocked = false;
                }
                (false, true) => {
                    w_sock.writable().await?;
                    write_blocked = false;
                }
                (true, true) => {
                    tokio::select! {
                        res = r_sock.readable() => {
                            res?;
                            read_blocked = false;
                        }
                        res = w_sock.writable() => {
                            res?;
                            write_blocked = false;
                        }
                    }
                }
                (false, false) => {
                    let _ = writer.shutdown().await;
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod splice_imp {
    use super::copy_one_way;
    use std::io;
    use std::sync::atomic::AtomicBool;

    pub(super) async fn relay_one_way<F>(
        reader: &mut tokio::net::tcp::ReadHalf<'_>,
        writer: &mut tokio::net::tcp::WriteHalf<'_>,
        progress: &AtomicBool,
        on_bytes: F,
    ) -> io::Result<()>
    where
        F: Fn(u64),
    {
        copy_one_way(reader, writer, progress, on_bytes).await
    }
}

/// Total bytes transferred via Linux kernel `splice(2)` zero-copy TCP relays.
#[cfg(target_os = "linux")]
#[inline]
pub fn splice_bytes_total() -> u64 {
    splice_imp::total_bytes()
}

/// Zero-copy bidirectional TCP relay (`splice(2)` on Linux, `copy_one_way` fallback on
/// non-Linux) for raw `TcpStream` pairs such as Trojan plaintext fallback and kTLS offload.
pub async fn relay_tcp_zero_copy<FL, FR>(
    left: &mut TcpStream,
    right: &mut TcpStream,
    on_left_to_right: FL,
    on_right_to_left: FR,
) -> io::Result<()>
where
    FL: Fn(u64),
    FR: Fn(u64),
{
    let (mut left_r, mut left_w) = left.split();
    let (mut right_r, mut right_w) = right.split();
    let l2r_progress = AtomicBool::new(false);
    let r2l_progress = AtomicBool::new(false);
    relay_bidirectional_half_close(
        splice_imp::relay_one_way(&mut left_r, &mut right_w, &l2r_progress, on_left_to_right),
        &l2r_progress,
        splice_imp::relay_one_way(&mut right_r, &mut left_w, &r2l_progress, on_right_to_left),
        &r2l_progress,
        DEFAULT_HALF_CLOSE_DRAIN_TIMEOUT,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::timeout;

    #[tokio::test]
    async fn relay_preserves_response_after_client_half_close() {
        let (mut client, proxy_left) = tokio::io::duplex(128);
        let (proxy_right, mut upstream) = tokio::io::duplex(128);
        let relay = tokio::spawn(relay_tcp(proxy_left, proxy_right, 8 * 1024));

        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap();

        let mut request = Vec::new();
        timeout(Duration::from_secs(2), upstream.read_to_end(&mut request))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(request, b"request");

        upstream.write_all(b"response").await.unwrap();
        upstream.shutdown().await.unwrap();

        let mut response = Vec::new();
        timeout(Duration::from_secs(2), client.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response, b"response");
        relay.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn adaptive_relay_transfers_bulk_payloads_faithfully() {
        let (mut client, proxy_left) = tokio::io::duplex(32 * 1024);
        let (proxy_right, mut upstream) = tokio::io::duplex(32 * 1024);
        let relay = tokio::spawn(relay_tcp(proxy_left, proxy_right, 64 * 1024));

        let req_payload: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 251) as u8).collect();
        let resp_payload: Vec<u8> = (0..(192 * 1024)).map(|i| ((i * 7) % 251) as u8).collect();

        let expected_req = req_payload.clone();
        let expected_resp = resp_payload.clone();

        let upstream_task = tokio::spawn(async move {
            let mut got = Vec::with_capacity(expected_req.len());
            upstream.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, expected_req);
            upstream.write_all(&resp_payload).await.unwrap();
            upstream.shutdown().await.unwrap();
        });

        client.write_all(&req_payload).await.unwrap();
        client.shutdown().await.unwrap();

        let mut got_resp = Vec::with_capacity(expected_resp.len());
        timeout(Duration::from_secs(5), client.read_to_end(&mut got_resp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got_resp, expected_resp);

        upstream_task.await.unwrap();
        relay.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn half_close_drain_timeout_reclaims_zombie_stream_promptly() {
        let (mut client, proxy_left) = tokio::io::duplex(256);
        let (proxy_right, mut upstream) = tokio::io::duplex(256);
        let relay = tokio::spawn(relay_tcp_with_half_close_timeout(
            proxy_left,
            proxy_right,
            8 * 1024,
            Duration::from_millis(80),
        ));

        upstream.write_all(b"done").await.unwrap();
        upstream.shutdown().await.unwrap();
        let mut buf = [0u8; 4];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"done");

        timeout(Duration::from_secs(1), relay)
            .await
            .expect("zombie half-closed relay must terminate within drain timeout")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn active_slow_download_survives_past_half_close_idle_timeout() {
        let (mut client, proxy_left) = tokio::io::duplex(256);
        let (proxy_right, mut upstream) = tokio::io::duplex(256);
        let relay = tokio::spawn(relay_tcp_with_half_close_timeout(
            proxy_left,
            proxy_right,
            8 * 1024,
            Duration::from_millis(140),
        ));

        client.write_all(b"GET /large").await.unwrap();
        client.shutdown().await.unwrap();

        let mut req = Vec::new();
        timeout(Duration::from_secs(1), upstream.read_to_end(&mut req))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(req, b"GET /large");

        let upstream_task = tokio::spawn(async move {
            for i in 0..7u8 {
                tokio::time::sleep(Duration::from_millis(40)).await;
                upstream.write_all(&[b'a' + i; 16]).await.unwrap();
            }
            upstream.shutdown().await.unwrap();
        });

        let mut got = Vec::new();
        timeout(Duration::from_secs(2), client.read_to_end(&mut got))
            .await
            .unwrap()
            .unwrap();
        let expected: Vec<u8> = (0..7u8).flat_map(|i| [b'a' + i; 16]).collect();
        assert_eq!(got, expected);

        upstream_task.await.unwrap();
        relay.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn stalled_download_after_initial_progress_is_still_reclaimed() {
        let (mut client, proxy_left) = tokio::io::duplex(256);
        let (proxy_right, mut upstream) = tokio::io::duplex(256);
        let relay = tokio::spawn(relay_tcp_with_half_close_timeout(
            proxy_left,
            proxy_right,
            8 * 1024,
            Duration::from_millis(70),
        ));

        client.write_all(b"GET /stall").await.unwrap();
        client.shutdown().await.unwrap();

        let mut req = Vec::new();
        upstream.read_to_end(&mut req).await.unwrap();
        assert_eq!(req, b"GET /stall");

        tokio::time::sleep(Duration::from_millis(20)).await;
        upstream.write_all(b"partial").await.unwrap();

        let mut buf = [0u8; 7];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"partial");

        timeout(Duration::from_secs(1), relay)
            .await
            .expect("stalled stream after initial progress must be reclaimed")
            .unwrap()
            .unwrap();
        drop(upstream);
    }

    #[tokio::test]
    async fn drain_with_idle_timeout_allows_active_slow_stream_past_single_window() {
        let progress = AtomicBool::new(false);
        let fut = async {
            for _ in 0..6 {
                tokio::time::sleep(Duration::from_millis(35)).await;
                progress.store(true, Ordering::Relaxed);
            }
            anyhow::Ok(6u64)
        };

        let result = drain_with_idle_timeout(fut, &progress, Duration::from_millis(120)).await;
        assert_eq!(result.unwrap().unwrap(), 6);
    }

    #[tokio::test]
    async fn drain_with_idle_timeout_reclaims_stalled_stream() {
        let progress = AtomicBool::new(true);
        let fut = std::future::pending::<anyhow::Result<u64>>();

        let result = tokio::time::timeout(
            Duration::from_secs(1),
            drain_with_idle_timeout(fut, &progress, Duration::from_millis(60)),
        )
        .await
        .expect("stalled drain must time out promptly");
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn drain_with_idle_timeout_propagates_inner_error_distinctly() {
        let progress = AtomicBool::new(false);
        let fut = async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            Err::<u64, _>(anyhow::anyhow!("upstream TCP reset"))
        };

        let result = drain_with_idle_timeout(fut, &progress, Duration::from_millis(200)).await;
        assert!(matches!(result, Some(Err(_))));
    }

    #[tokio::test]
    async fn relay_tcp_zero_copy_preserves_half_close_and_counts_bytes() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();

        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream_listener.accept().await.unwrap();
            let mut req = Vec::new();
            sock.read_to_end(&mut req).await.unwrap();
            assert_eq!(req, b"hello zero copy");
            sock.write_all(b"world response").await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let client_task = tokio::spawn(async move {
            let mut client = TcpStream::connect(proxy_addr).await.unwrap();
            client.write_all(b"hello zero copy").await.unwrap();
            client.shutdown().await.unwrap();
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await.unwrap();
            resp
        });

        let (mut left, _) = proxy_listener.accept().await.unwrap();
        let mut right = TcpStream::connect(upstream_addr).await.unwrap();

        let l2r = std::sync::atomic::AtomicU64::new(0);
        let r2l = std::sync::atomic::AtomicU64::new(0);
        timeout(
            Duration::from_secs(2),
            relay_tcp_zero_copy(
                &mut left,
                &mut right,
                |n| {
                    l2r.fetch_add(n, Ordering::Relaxed);
                },
                |n| {
                    r2l.fetch_add(n, Ordering::Relaxed);
                },
            ),
        )
        .await
        .unwrap()
        .unwrap();

        let resp = client_task.await.unwrap();
        upstream_task.await.unwrap();
        assert_eq!(resp, b"world response");
        assert_eq!(l2r.load(Ordering::Relaxed), 15);
        assert_eq!(r2l.load(Ordering::Relaxed), 14);
    }

    #[tokio::test]
    async fn buffered_writer_slow_flush_survives_half_close_idle_timeout() {
        // Simulate `TlsStream`'s 1 MiB write buffer: a 64 KiB `BufWriter` over a tiny 512 B
        // duplex accepts the entire 4 KiB upstream response synchronously in `poll_write`, then
        // drains solely inside `poll_flush` over ~240ms (> 100ms half_close_timeout).
        let (mut client, proxy_left_raw) = tokio::io::duplex(512);
        let proxy_left = tokio::io::BufWriter::with_capacity(64 * 1024, proxy_left_raw);
        let (proxy_right, mut upstream) = tokio::io::duplex(8 * 1024);

        let relay = tokio::spawn(relay_tcp_with_half_close_timeout(
            proxy_left,
            proxy_right,
            8 * 1024,
            Duration::from_millis(100),
        ));

        client.write_all(b"GET /slow").await.unwrap();
        client.shutdown().await.unwrap();

        let mut req = Vec::new();
        upstream.read_to_end(&mut req).await.unwrap();
        assert_eq!(req, b"GET /slow");

        let payload: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
        upstream.write_all(&payload).await.unwrap();
        upstream.shutdown().await.unwrap();

        let mut received = Vec::with_capacity(payload.len());
        let mut chunk = [0u8; 512];
        loop {
            tokio::time::sleep(Duration::from_millis(30)).await;
            let n = timeout(Duration::from_secs(2), client.read(&mut chunk))
                .await
                .unwrap()
                .unwrap();
            if n == 0 {
                break;
            }
            received.extend_from_slice(&chunk[..n]);
        }

        assert_eq!(received, payload);
        timeout(Duration::from_secs(2), relay)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn backpressured_wan_download_pipelines_upstream_readahead_intact() {
        // Fast upstream (64 KiB pipe sending 1.5 MiB in small & bulk bursts) -> narrow 4 KiB
        // client WAN pipe that drains slowly in 3 KiB steps, exercising `AdaptiveCopyBuf`
        // backpressure read-ahead + prefix compaction without reordering or truncation.
        let (mut client, proxy_left) = tokio::io::duplex(4 * 1024);
        let (proxy_right, mut upstream) = tokio::io::duplex(64 * 1024);

        let relay = tokio::spawn(relay_tcp(proxy_left, proxy_right, 512 * 1024));
        let payload: Vec<u8> = (0..(1536 * 1024))
            .map(|i| ((i * 17 + 3) % 251) as u8)
            .collect();
        let expected = payload.clone();

        let upstream_task = tokio::spawn(async move {
            let mut offset = 0usize;
            for (step, &chunk_len) in [1448usize, 4096, 14_480, 65_536, 131_072]
                .iter()
                .cycle()
                .enumerate()
            {
                if offset >= payload.len() {
                    break;
                }
                let end = (offset + chunk_len).min(payload.len());
                upstream.write_all(&payload[offset..end]).await.unwrap();
                offset = end;
                if step % 4 == 0 {
                    tokio::task::yield_now().await;
                }
            }
            upstream.shutdown().await.unwrap();
        });

        let mut received = Vec::with_capacity(expected.len());
        let mut read_chunk = [0u8; 3072];
        loop {
            let n = timeout(Duration::from_secs(5), client.read(&mut read_chunk))
                .await
                .unwrap()
                .unwrap();
            if n == 0 {
                break;
            }
            received.extend_from_slice(&read_chunk[..n]);
        }
        client.shutdown().await.unwrap();

        upstream_task.await.unwrap();
        timeout(Duration::from_secs(2), relay)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(received.len(), expected.len());
        assert_eq!(received, expected);
    }
}
