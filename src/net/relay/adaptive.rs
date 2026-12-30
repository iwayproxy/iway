use std::io;
use std::pin::Pin;
#[cfg(not(target_os = "linux"))]
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
#[cfg(not(target_os = "linux"))]
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::DEFAULT_HALF_CLOSE_DRAIN_TIMEOUT;

const RELAY_BUF_POOL_MAX_PER_THREAD: usize = 8;
/// Minimum capacity required to enter `RELAY_BUF_POOL` so small spillover buffers (e.g.
/// `FastTlsStream::rx_plain`) cannot pollute the 512 KiB bulk relay slab pool.
const RELAY_BUF_POOL_MIN_CAP: usize = 64 * 1024;
pub(crate) const RELAY_BUF_POOL_MAX_CAP: usize = 512 * 1024;
const READAHEAD_MIN_FREE_BYTES: usize = 64 * 1024;
const TLS_RECORD_MAX_PLAINTEXT: usize = 16 * 1024;
thread_local! {
    static RELAY_BUF_POOL: std::cell::RefCell<Vec<Vec<u8>>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

#[inline]
pub(crate) fn acquire_relay_buf(min_cap: usize) -> Vec<u8> {
    crate::common::buf_pool::acquire_cap(&RELAY_BUF_POOL, min_cap)
}

#[inline]
pub(crate) fn release_relay_buf(buf: Vec<u8>) {
    crate::common::buf_pool::release_cap(
        &RELAY_BUF_POOL,
        buf,
        RELAY_BUF_POOL_MIN_CAP,
        RELAY_BUF_POOL_MAX_CAP,
        RELAY_BUF_POOL_MAX_PER_THREAD,
    );
}

pub(super) struct PooledRelayBuf(pub(super) Vec<u8>);

impl PooledRelayBuf {
    #[inline]
    pub(super) fn acquire(min_cap: usize) -> Self {
        Self(acquire_relay_buf(min_cap))
    }
}

impl Drop for PooledRelayBuf {
    fn drop(&mut self) {
        release_relay_buf(std::mem::take(&mut self.0));
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CopyBufPool {
    RelayUninit,
    TlsUploadPreInit,
}

pub(crate) struct AdaptiveCopyBuf {
    buf: Vec<u8>,
    pool: CopyBufPool,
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
        self.release_buf();
    }
}

impl AdaptiveCopyBuf {
    pub(crate) fn new(max_cap: usize) -> Self {
        Self::with_pool(max_cap, CopyBufPool::RelayUninit)
    }

    /// Variant backed by pre-initialized pooled upload slabs (`TLS_UPLOAD_SLAB_POOL`) so
    /// out-of-place AEAD decryption writes directly into `&mut buf[cap..max_cap]` with zero
    /// `memcpy` and zero `memset` on pool hit. Reserves +64 B scratch tail so the 1-byte TLS 1.3
    /// inner content-type byte on the final 16 KiB record fits without clipping at 15 records.
    pub(crate) fn new_pre_init_upload(max_cap: usize) -> Self {
        let padded = if max_cap >= TLS_RECORD_MAX_PLAINTEXT {
            max_cap.saturating_add(64)
        } else {
            max_cap
        };
        Self::with_pool(padded, CopyBufPool::TlsUploadPreInit)
    }

    fn with_pool(max_cap: usize, pool: CopyBufPool) -> Self {
        Self {
            // Acquire lazily on first read so unidirectional/idle directions hold 0 bytes,
            // then borrow a full `max_cap` buffer directly from the thread-local pool so
            // bulk flows never pay mid-stream reallocations.
            buf: Vec::new(),
            pool,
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

    #[inline]
    fn release_buf(&mut self) {
        let buf = std::mem::take(&mut self.buf);
        match self.pool {
            CopyBufPool::RelayUninit => release_relay_buf(buf),
            CopyBufPool::TlsUploadPreInit => crate::net::fast_tls::release_upload_slab(buf),
        }
    }

    #[inline(always)]
    fn prepare_empty_buf<const PRE_INIT: bool>(&mut self) {
        self.pos = 0;
        self.cap = 0;
        if PRE_INIT {
            if self.buf.len() < self.max_cap {
                if self.buf.is_empty() {
                    self.buf = crate::net::fast_tls::acquire_upload_slab(self.max_cap);
                } else {
                    self.buf.resize(self.max_cap, 0);
                }
            }
        } else {
            self.buf.clear();
            if self.buf.capacity() < self.max_cap {
                if self.buf.capacity() == 0 {
                    self.buf = acquire_relay_buf(self.max_cap);
                } else {
                    self.buf.reserve(self.max_cap - self.buf.len());
                }
            }
        }
    }

    #[inline(always)]
    fn poll_copy_with<const PRE_INIT: bool, W, F>(
        &mut self,
        cx: &mut Context<'_>,
        writer: &mut W,
        mut read_once: F,
    ) -> Poll<io::Result<()>>
    where
        W: AsyncWrite + Unpin,
        F: FnMut(&mut Context<'_>, &mut Vec<u8>, usize, usize) -> Poll<io::Result<usize>>,
    {
        self.flushing = false;
        loop {
            if self.pos == self.cap && !self.read_done {
                if let Some(err) = self.pending_read_err.take() {
                    if self.need_flush {
                        match Pin::new(&mut *writer).poll_flush(cx) {
                            Poll::Ready(Ok(())) => {
                                self.need_flush = false;
                            }
                            Poll::Ready(Err(write_err)) => {
                                self.need_flush = false;
                                return Poll::Ready(Err(write_err));
                            }
                            Poll::Pending => {
                                self.pending_read_err = Some(err);
                                self.flushing = true;
                                return Poll::Pending;
                            }
                        }
                    }
                    return Poll::Ready(Err(err));
                }
                self.prepare_empty_buf::<PRE_INIT>();
                // Coalesce immediately-ready small/TLS-record reads (<= 16 KiB) into a single larger
                // write, while skipping speculative extra reads once a > 16 KiB chunk arrived
                // (avoids guaranteed `EAGAIN` syscalls and clearing Tokio's READABLE bit on TCP).
                while self.cap < self.max_cap {
                    match read_once(cx, &mut self.buf, self.cap, self.max_cap) {
                        Poll::Ready(Ok(0)) => {
                            self.read_done = true;
                            break;
                        }
                        Poll::Ready(Ok(n)) => {
                            self.cap += n;
                            self.bytes_copied = self.bytes_copied.wrapping_add(n as u64);
                            if n > TLS_RECORD_MAX_PLAINTEXT {
                                break;
                            }
                        }
                        Poll::Ready(Err(err)) => {
                            if self.cap == 0 && !self.need_flush {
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
                                if !PRE_INIT {
                                    self.buf.truncate(rem);
                                }
                                self.pos = 0;
                                self.cap = rem;
                            }
                            while !self.read_done
                                && self.max_cap - self.cap >= READAHEAD_MIN_FREE_BYTES
                            {
                                match read_once(cx, &mut self.buf, self.cap, self.max_cap) {
                                    Poll::Ready(Ok(0)) => {
                                        self.read_done = true;
                                        break;
                                    }
                                    Poll::Ready(Ok(n)) => {
                                        self.cap += n;
                                        self.bytes_copied =
                                            self.bytes_copied.wrapping_add(n as u64);
                                        continue;
                                    }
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
                        self.release_buf();
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                }
            }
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
        self.poll_copy_with::<false, _, _>(cx, writer, |cx, buf, cap, max_cap| {
            let remaining = max_cap - cap;
            let spare = &mut buf.spare_capacity_mut()[..remaining];
            let mut read_buf = ReadBuf::uninit(spare);
            match Pin::new(&mut *reader).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) => {
                    let n = read_buf.filled().len();
                    if n > 0 {
                        // SAFETY: `poll_read` initialized the first `n` bytes of `spare`,
                        // immediately following `buf[..cap]`.
                        unsafe {
                            buf.set_len(cap + n);
                        }
                    }
                    Poll::Ready(Ok(n))
                }
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                Poll::Pending => Poll::Pending,
            }
        })
    }

    /// Drives the shared copy state machine using a slice-based zero-copy decryptor callback
    /// writing directly into the pre-initialized pooled upload slab `&mut buf[cap..max_cap]`.
    pub(crate) fn poll_copy_into_slice<W, F>(
        &mut self,
        cx: &mut Context<'_>,
        writer: &mut W,
        mut read_into_slice: F,
    ) -> Poll<io::Result<()>>
    where
        W: AsyncWrite + Unpin,
        F: FnMut(&mut Context<'_>, &mut [u8]) -> Poll<io::Result<usize>>,
    {
        self.poll_copy_with::<true, _, _>(cx, writer, |cx, buf, cap, max_cap| {
            read_into_slice(cx, &mut buf[cap..max_cap])
        })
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

pub(super) async fn relay_tcp_with_half_close_timeout(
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

#[cfg(not(target_os = "linux"))]
pub(super) async fn copy_one_way<F>(
    reader: &mut tokio::net::tcp::ReadHalf<'_>,
    writer: &mut tokio::net::tcp::WriteHalf<'_>,
    progress: &AtomicBool,
    user_pace: Option<&std::sync::Arc<crate::metrics::UserStats>>,
    on_bytes: F,
) -> io::Result<()>
where
    F: Fn(u64),
{
    use bytes::BufMut;

    let mut pooled = PooledRelayBuf::acquire(256 * 1024);
    loop {
        pooled.0.clear();
        let cap = pooled.0.capacity();
        let read_limit = user_pace.map_or(cap, |u| u.max_paced_chunk(cap));
        let n = reader
            .read_buf(&mut (&mut pooled.0).limit(read_limit))
            .await?;
        if n == 0 {
            let _ = writer.shutdown().await;
            return Ok(());
        }
        progress.store(true, Ordering::Relaxed);
        writer.write_all(&pooled.0[..n]).await?;
        progress.store(true, Ordering::Relaxed);
        let delta = n as u64;
        on_bytes(delta);
        if let Some(u) = user_pace {
            u.pace(delta).await;
        }
    }
}
