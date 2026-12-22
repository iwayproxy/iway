use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::DEFAULT_HALF_CLOSE_DRAIN_TIMEOUT;

const RELAY_BUF_POOL_MAX_PER_THREAD: usize = 8;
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
        1,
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
                // write, while skipping speculative extra reads once a > 16 KiB chunk arrived
                // (avoids guaranteed `EAGAIN` syscalls and clearing Tokio's READABLE bit on TCP).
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

pub(super) async fn copy_one_way<F>(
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
