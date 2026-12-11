use std::io::IoSlice;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::net::util::ShardedCounter;

const COUNTER_FLUSH_THRESHOLD: u64 = 256 * 1024;
const INTERACTIVE_CHUNK_THRESHOLD: u64 = 8 * 1024;

/// Zero-allocation `AsyncRead`/`AsyncWrite` wrapper that batches atomic byte counter
/// updates during bulk transfers while flushing small/interactive transfers immediately
/// and flushing any remainder on idle, shutdown, or drop.
/// `read_bytes` counts bytes read from the inner stream; `write_bytes` counts bytes written to it.
pub struct CountingStream<S> {
    inner: S,
    read_bytes: Option<Arc<AtomicU64>>,
    write_bytes: Option<Arc<AtomicU64>>,
    sharded_read: Option<Arc<ShardedCounter>>,
    sharded_write: Option<Arc<ShardedCounter>>,
    extra_read: Option<Arc<AtomicU64>>,
    extra_write: Option<Arc<AtomicU64>>,
    parent_read: Option<Arc<AtomicU64>>,
    parent_write: Option<Arc<AtomicU64>>,
    pending_read: u64,
    pending_write: u64,
}

impl<S> CountingStream<S> {
    pub fn new(inner: S, read_bytes: Arc<AtomicU64>, write_bytes: Arc<AtomicU64>) -> Self {
        Self {
            inner,
            read_bytes: Some(read_bytes),
            write_bytes: Some(write_bytes),
            sharded_read: None,
            sharded_write: None,
            extra_read: None,
            extra_write: None,
            parent_read: None,
            parent_write: None,
            pending_read: 0,
            pending_write: 0,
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
            read_bytes: None,
            write_bytes: None,
            sharded_read: Some(read_bytes),
            sharded_write: Some(write_bytes),
            extra_read: None,
            extra_write: None,
            parent_read: None,
            parent_write: None,
            pending_read: 0,
            pending_write: 0,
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
            read_bytes: None,
            write_bytes: None,
            sharded_read: None,
            sharded_write: None,
            extra_read: Some(read_bytes),
            extra_write: Some(write_bytes),
            parent_read,
            parent_write,
            pending_read: 0,
            pending_write: 0,
        }
    }

    pub fn with_connection_counters(
        mut self,
        read_bytes: Arc<AtomicU64>,
        write_bytes: Arc<AtomicU64>,
        parent_read: Option<Arc<AtomicU64>>,
        parent_write: Option<Arc<AtomicU64>>,
    ) -> Self {
        self.extra_read = Some(read_bytes);
        self.extra_write = Some(write_bytes);
        self.parent_read = parent_read;
        self.parent_write = parent_write;
        self
    }

    #[inline]
    fn record_read(&mut self, delta: u64) {
        self.pending_read += delta;
        if self.pending_read >= COUNTER_FLUSH_THRESHOLD || delta < INTERACTIVE_CHUNK_THRESHOLD {
            self.flush_read_counters();
        }
    }

    #[inline]
    fn record_write(&mut self, delta: u64) {
        self.pending_write += delta;
        if self.pending_write >= COUNTER_FLUSH_THRESHOLD || delta < INTERACTIVE_CHUNK_THRESHOLD {
            self.flush_write_counters();
        }
    }

    #[inline]
    fn flush_read_counters(&mut self) {
        let delta = self.pending_read;
        if delta == 0 {
            return;
        }
        self.pending_read = 0;
        if let Some(c) = &self.read_bytes {
            c.fetch_add(delta, Ordering::Relaxed);
        }
        if let Some(c) = &self.sharded_read {
            c.add(delta);
        }
        if let Some(c) = &self.extra_read {
            c.fetch_add(delta, Ordering::Relaxed);
        }
        if let Some(c) = &self.parent_read {
            c.fetch_add(delta, Ordering::Relaxed);
        }
    }

    #[inline]
    fn flush_write_counters(&mut self) {
        let delta = self.pending_write;
        if delta == 0 {
            return;
        }
        self.pending_write = 0;
        if let Some(c) = &self.write_bytes {
            c.fetch_add(delta, Ordering::Relaxed);
        }
        if let Some(c) = &self.sharded_write {
            c.add(delta);
        }
        if let Some(c) = &self.extra_write {
            c.fetch_add(delta, Ordering::Relaxed);
        }
        if let Some(c) = &self.parent_write {
            c.fetch_add(delta, Ordering::Relaxed);
        }
    }
}

impl<S> Drop for CountingStream<S> {
    fn drop(&mut self) {
        self.flush_read_counters();
        self.flush_write_counters();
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
                    self.record_read(delta);
                } else {
                    self.flush_read_counters();
                }
            }
            Poll::Ready(Err(_)) | Poll::Pending => {
                self.flush_read_counters();
            }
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
            Poll::Ready(Ok(n)) if *n > 0 => self.record_write(*n as u64),
            Poll::Ready(_) | Poll::Pending => self.flush_write_counters(),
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
            Poll::Ready(Ok(n)) if *n > 0 => self.record_write(*n as u64),
            Poll::Ready(_) | Poll::Pending => self.flush_write_counters(),
        }
        res
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.flush_write_counters();
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.flush_write_counters();
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
