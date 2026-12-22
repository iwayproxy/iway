use std::io::IoSlice;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::common::ShardedCounter;
use crate::metrics::{IncomingConnEntry, OutgoingConnEntry, OutgoingConnGuard};

const COUNTER_FLUSH_THRESHOLD: u64 = 256 * 1024;
const INTERACTIVE_CHUNK_THRESHOLD: u64 = 8 * 1024;
const BULK_INTERACTIVE_THRESHOLD: u64 = 1400;

#[derive(Default)]
enum PrimaryCounter {
    #[default]
    None,
    Atomic(Arc<AtomicU64>),
    Sharded(Arc<ShardedCounter>),
}

#[derive(Clone, Copy, Default)]
enum CounterDirection {
    #[default]
    Tx,
    Rx,
}

/// Batched byte counter that coalesces bulk atomic updates (>= 256 KiB) while flushing
/// small/interactive chunks (< 8 KiB) immediately and flushing any remainder on drop.
#[derive(Default)]
pub(crate) struct BatchedByteCounter {
    primary: PrimaryCounter,
    outgoing: Option<Arc<OutgoingConnEntry>>,
    parent: Option<Arc<IncomingConnEntry>>,
    direction: CounterDirection,
    pending: u64,
}

impl BatchedByteCounter {
    fn build(
        primary: PrimaryCounter,
        outgoing: Option<Arc<OutgoingConnEntry>>,
        parent: Option<Arc<IncomingConnEntry>>,
        direction: CounterDirection,
    ) -> Self {
        Self {
            primary,
            outgoing,
            parent,
            direction,
            pending: 0,
        }
    }

    pub(crate) fn with_atomic(counter: Arc<AtomicU64>) -> Self {
        Self::build(
            PrimaryCounter::Atomic(counter),
            None,
            None,
            CounterDirection::Tx,
        )
    }

    pub(crate) fn with_sharded(counter: Arc<ShardedCounter>) -> Self {
        Self::build(
            PrimaryCounter::Sharded(counter),
            None,
            None,
            CounterDirection::Tx,
        )
    }

    pub(crate) fn with_sharded_tx(
        primary: Arc<ShardedCounter>,
        outgoing: &OutgoingConnGuard,
    ) -> Self {
        Self::build(
            PrimaryCounter::Sharded(primary),
            Some(outgoing.entry()),
            outgoing.parent(),
            CounterDirection::Tx,
        )
    }

    pub(crate) fn with_sharded_rx(
        primary: Arc<ShardedCounter>,
        outgoing: &OutgoingConnGuard,
    ) -> Self {
        Self::build(
            PrimaryCounter::Sharded(primary),
            Some(outgoing.entry()),
            outgoing.parent(),
            CounterDirection::Rx,
        )
    }

    #[inline(always)]
    pub(crate) fn record(&mut self, delta: u64) {
        self.pending += delta;
        if self.pending >= COUNTER_FLUSH_THRESHOLD || delta < INTERACTIVE_CHUNK_THRESHOLD {
            self.flush_slow();
        }
    }

    /// Bulk-stream variant for TUIC QUIC loops where 1.4–7 KiB packet bursts arrive continuously;
    /// avoids flushing shared per-connection atomics on every QUIC read while still flushing
    /// single-packet interactive traffic (`< 1400 B`) promptly.
    #[inline(always)]
    pub(crate) fn record_bulk(&mut self, delta: u64) {
        self.pending += delta;
        if self.pending >= COUNTER_FLUSH_THRESHOLD || delta < BULK_INTERACTIVE_THRESHOLD {
            self.flush_slow();
        }
    }

    #[inline(always)]
    pub(crate) fn flush(&mut self) {
        if self.pending != 0 {
            self.flush_slow();
        }
    }

    #[cold]
    #[inline(never)]
    fn flush_slow(&mut self) {
        let delta = self.pending;
        if delta == 0 {
            return;
        }
        self.pending = 0;
        match &self.primary {
            PrimaryCounter::None => {}
            PrimaryCounter::Atomic(c) => {
                c.fetch_add(delta, Ordering::Relaxed);
            }
            PrimaryCounter::Sharded(c) => c.add(delta),
        }
        match self.direction {
            CounterDirection::Tx => {
                if let Some(c) = &self.outgoing {
                    c.add_tx(delta);
                }
                if let Some(p) = &self.parent {
                    p.add_tx(delta);
                }
            }
            CounterDirection::Rx => {
                if let Some(c) = &self.outgoing {
                    c.add_rx(delta);
                }
                if let Some(p) = &self.parent {
                    p.add_rx(delta);
                }
            }
        }
    }

    #[inline]
    fn record_write_poll(&mut self, res: &Poll<std::io::Result<usize>>) {
        match res {
            Poll::Ready(Ok(n)) if *n > 0 => self.record(*n as u64),
            Poll::Ready(_) | Poll::Pending => self.flush(),
        }
    }
}

impl Drop for BatchedByteCounter {
    fn drop(&mut self) {
        self.flush();
    }
}

/// Zero-allocation `AsyncRead`/`AsyncWrite` wrapper that batches atomic byte counter
/// updates during bulk transfers while flushing small/interactive transfers immediately
/// and flushing any remainder on idle, shutdown, or drop.
/// `read_bytes` counts bytes read from the inner stream; `write_bytes` counts bytes written to it.
pub struct CountingStream<S> {
    inner: S,
    read: BatchedByteCounter,
    write: BatchedByteCounter,
}

impl<S> CountingStream<S> {
    pub fn new(inner: S, read_bytes: Arc<AtomicU64>, write_bytes: Arc<AtomicU64>) -> Self {
        Self {
            inner,
            read: BatchedByteCounter::with_atomic(read_bytes),
            write: BatchedByteCounter::with_atomic(write_bytes),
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
            read: BatchedByteCounter::with_sharded(read_bytes),
            write: BatchedByteCounter::with_sharded(write_bytes),
        }
    }

    /// Creates a `CountingStream` that tracks only per-connection (and optional parent)
    /// byte counters for an upstream socket where reads count as `rx` and writes count as `tx`.
    pub fn for_outgoing(inner: S, outgoing: &OutgoingConnGuard) -> Self {
        let entry = outgoing.entry();
        let parent = outgoing.parent();
        Self {
            inner,
            read: BatchedByteCounter::build(
                PrimaryCounter::None,
                Some(Arc::clone(&entry)),
                parent.as_ref().map(Arc::clone),
                CounterDirection::Rx,
            ),
            write: BatchedByteCounter::build(
                PrimaryCounter::None,
                Some(entry),
                parent,
                CounterDirection::Tx,
            ),
        }
    }

    /// Attaches per-connection (and optional parent) byte counters for an upstream socket
    /// where reads count as `rx` (download) and writes count as `tx` (upload).
    pub fn with_outgoing(mut self, outgoing: &OutgoingConnGuard) -> Self {
        let entry = outgoing.entry();
        let parent = outgoing.parent();
        self.read.direction = CounterDirection::Rx;
        self.read.outgoing = Some(Arc::clone(&entry));
        self.read.parent = parent.as_ref().map(Arc::clone);
        self.write.direction = CounterDirection::Tx;
        self.write.outgoing = Some(entry);
        self.write.parent = parent;
        self
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for CountingStream<S> {
    #[inline]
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
    #[inline]
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.write.record_write_poll(&res);
        res
    }

    #[inline]
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        self.write.record_write_poll(&res);
        res
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    #[inline]
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.write.flush();
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    #[inline]
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.write.flush();
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn counting_stream_tracks_read_and_write_bytes() {
        let (mut peer, local) = tokio::io::duplex(128);
        let read_bytes = Arc::new(AtomicU64::new(0));
        let write_bytes = Arc::new(AtomicU64::new(0));
        let mut counted =
            CountingStream::new(local, Arc::clone(&read_bytes), Arc::clone(&write_bytes));

        peer.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        counted.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");

        counted.write_all(b"world!").await.unwrap();
        let mut reply = [0u8; 6];
        peer.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"world!");

        assert_eq!(read_bytes.load(Ordering::Relaxed), 5);
        assert_eq!(write_bytes.load(Ordering::Relaxed), 6);
    }
}
