use std::io::IoSlice;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::net::util::ShardedCounter;

const COUNTER_FLUSH_THRESHOLD: u64 = 256 * 1024;
const INTERACTIVE_CHUNK_THRESHOLD: u64 = 8 * 1024;

#[derive(Default)]
struct DirectionCounters {
    atomic: Option<Arc<AtomicU64>>,
    sharded: Option<Arc<ShardedCounter>>,
    extra: Option<Arc<AtomicU64>>,
    parent: Option<Arc<AtomicU64>>,
    pending: u64,
}

impl DirectionCounters {
    fn with_atomic(counter: Arc<AtomicU64>) -> Self {
        Self {
            atomic: Some(counter),
            ..Self::default()
        }
    }

    fn with_sharded(counter: Arc<ShardedCounter>) -> Self {
        Self {
            sharded: Some(counter),
            ..Self::default()
        }
    }

    fn for_connection(extra: Arc<AtomicU64>, parent: Option<Arc<AtomicU64>>) -> Self {
        Self {
            extra: Some(extra),
            parent,
            ..Self::default()
        }
    }

    #[inline]
    fn record(&mut self, delta: u64) {
        self.pending += delta;
        if self.pending >= COUNTER_FLUSH_THRESHOLD || delta < INTERACTIVE_CHUNK_THRESHOLD {
            self.flush();
        }
    }

    #[inline]
    fn flush(&mut self) {
        let delta = self.pending;
        if delta == 0 {
            return;
        }
        self.pending = 0;
        if let Some(c) = &self.atomic {
            c.fetch_add(delta, Ordering::Relaxed);
        }
        if let Some(c) = &self.sharded {
            c.add(delta);
        }
        if let Some(c) = &self.extra {
            c.fetch_add(delta, Ordering::Relaxed);
        }
        if let Some(c) = &self.parent {
            c.fetch_add(delta, Ordering::Relaxed);
        }
    }
}

/// Zero-allocation `AsyncRead`/`AsyncWrite` wrapper that batches atomic byte counter
/// updates during bulk transfers while flushing small/interactive transfers immediately
/// and flushing any remainder on idle, shutdown, or drop.
/// `read_bytes` counts bytes read from the inner stream; `write_bytes` counts bytes written to it.
pub struct CountingStream<S> {
    inner: S,
    read: DirectionCounters,
    write: DirectionCounters,
}

impl<S> CountingStream<S> {
    pub fn new(inner: S, read_bytes: Arc<AtomicU64>, write_bytes: Arc<AtomicU64>) -> Self {
        Self {
            inner,
            read: DirectionCounters::with_atomic(read_bytes),
            write: DirectionCounters::with_atomic(write_bytes),
        }
    }

    /// Creates a `CountingStream` backed by cache-line-sharded global counters to avoid
    /// cross-core MESI contention under multi-gigabit concurrent traffic.
    pub fn with_sharded(
        inner: S,
        read_bytes: Arc<ShardedCounter>,
        write_bytes: Arc<ShardedCounter>,
    ) -> Self {
        Self {
            inner,
            read: DirectionCounters::with_sharded(read_bytes),
            write: DirectionCounters::with_sharded(write_bytes),
        }
    }

    /// Creates a `CountingStream` that tracks only per-connection (and optional parent)
    /// byte counters without allocating placeholder global atomics.
    pub fn for_connection(
        inner: S,
        read_bytes: Arc<AtomicU64>,
        write_bytes: Arc<AtomicU64>,
        parent_read: Option<Arc<AtomicU64>>,
        parent_write: Option<Arc<AtomicU64>>,
    ) -> Self {
        Self {
            inner,
            read: DirectionCounters::for_connection(read_bytes, parent_read),
            write: DirectionCounters::for_connection(write_bytes, parent_write),
        }
    }

    pub fn with_connection_counters(
        mut self,
        read_bytes: Arc<AtomicU64>,
        write_bytes: Arc<AtomicU64>,
        parent_read: Option<Arc<AtomicU64>>,
        parent_write: Option<Arc<AtomicU64>>,
    ) -> Self {
        self.read.extra = Some(read_bytes);
        self.write.extra = Some(write_bytes);
        self.read.parent = parent_read;
        self.write.parent = parent_write;
        self
    }
}

impl<S> Drop for CountingStream<S> {
    fn drop(&mut self) {
        self.read.flush();
        self.write.flush();
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for CountingStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        match &res {
            Poll::Ready(Ok(())) => {
                let delta = buf.filled().len().saturating_sub(before) as u64;
                if delta > 0 {
                    self.read.record(delta);
                } else {
                    self.read.flush();
                }
            }
            Poll::Ready(Err(_)) | Poll::Pending => self.read.flush(),
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountingStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        match &res {
            Poll::Ready(Ok(n)) if *n > 0 => self.write.record(*n as u64),
            Poll::Ready(_) | Poll::Pending => self.write.flush(),
        }
        res
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        match &res {
            Poll::Ready(Ok(n)) if *n > 0 => self.write.record(*n as u64),
            Poll::Ready(_) | Poll::Pending => self.write.flush(),
        }
        res
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.write.flush();
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.write.flush();
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
