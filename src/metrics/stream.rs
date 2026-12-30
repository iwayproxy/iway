use std::io::IoSlice;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::common::ShardedCounter;
use crate::metrics::{IncomingConnEntry, OutgoingConnEntry, OutgoingConnGuard, UserStats};

const COUNTER_FLUSH_THRESHOLD: u64 = 256 * 1024;
const INTERACTIVE_CHUNK_THRESHOLD: u64 = 512;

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
/// small/interactive chunks (< 512 B) immediately and flushing any remainder on idle/drop.
#[derive(Default)]
pub(crate) struct BatchedByteCounter {
    primary: PrimaryCounter,
    outgoing: Option<Arc<OutgoingConnEntry>>,
    parent: Option<Arc<IncomingConnEntry>>,
    user: Option<Arc<UserStats>>,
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
            user: None,
            direction,
            pending: 0,
        }
    }

    pub(crate) fn with_user(mut self, user: Option<Arc<UserStats>>) -> Self {
        self.user = user;
        self
    }

    #[inline(always)]
    pub(crate) async fn pace_user(&mut self, bytes: u64) {
        if let Some(deadline_ns) = self
            .user
            .as_ref()
            .and_then(|u| u.consume_deadline_ns(bytes))
        {
            self.flush();
            if let Some(u) = &self.user {
                u.pace_until(deadline_ns).await;
            }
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
            outgoing.entry_opt(),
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
            outgoing.entry_opt(),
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

    #[inline(always)]
    pub(crate) fn has_pending(&self) -> bool {
        self.pending != 0
    }

    #[inline(always)]
    pub(crate) fn has_user_rate_limit(&self) -> bool {
        self.user.as_ref().is_some_and(|u| u.has_rate_limit())
    }

    #[inline(always)]
    pub(crate) fn user_max_paced_chunk(&self, default_max: usize) -> usize {
        self.user
            .as_ref()
            .map_or(default_max, |u| u.max_paced_chunk(default_max))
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
                if let Some(u) = &self.user {
                    u.add_tx(delta);
                }
            }
            CounterDirection::Rx => {
                if let Some(c) = &self.outgoing {
                    c.add_rx(delta);
                }
                if let Some(p) = &self.parent {
                    p.add_rx(delta);
                }
                if let Some(u) = &self.user {
                    u.add_rx(delta);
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
type PacingState = Option<(u64, Pin<Box<tokio::time::Sleep>>)>;

pub struct CountingStream<S> {
    inner: S,
    read: BatchedByteCounter,
    write: BatchedByteCounter,
    read_pace: PacingState,
    write_pace: PacingState,
}

impl<S> CountingStream<S> {
    pub fn new(inner: S, read_bytes: Arc<AtomicU64>, write_bytes: Arc<AtomicU64>) -> Self {
        Self {
            inner,
            read: BatchedByteCounter::with_atomic(read_bytes),
            write: BatchedByteCounter::with_atomic(write_bytes),
            read_pace: None,
            write_pace: None,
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
            read_pace: None,
            write_pace: None,
        }
    }

    /// Creates a `CountingStream` that tracks only per-connection (and optional parent)
    /// byte counters for an upstream socket where reads count as `rx` and writes count as `tx`.
    pub fn for_outgoing(inner: S, outgoing: &OutgoingConnGuard) -> Self {
        let entry = outgoing.entry_opt();
        let parent = outgoing.parent();
        Self {
            inner,
            read: BatchedByteCounter::build(
                PrimaryCounter::None,
                entry.as_ref().map(Arc::clone),
                parent.as_ref().map(Arc::clone),
                CounterDirection::Rx,
            ),
            write: BatchedByteCounter::build(
                PrimaryCounter::None,
                entry,
                parent,
                CounterDirection::Tx,
            ),
            read_pace: None,
            write_pace: None,
        }
    }

    /// Attaches per-connection (and optional parent) byte counters for an upstream socket
    /// where reads count as `rx` (download) and writes count as `tx` (upload).
    pub fn with_outgoing(mut self, outgoing: &OutgoingConnGuard) -> Self {
        let entry = outgoing.entry_opt();
        let parent = outgoing.parent();
        self.read.direction = CounterDirection::Rx;
        self.read.outgoing = entry.as_ref().map(Arc::clone);
        self.read.parent = parent.as_ref().map(Arc::clone);
        self.write.direction = CounterDirection::Tx;
        self.write.outgoing = entry;
        self.write.parent = parent;
        self
    }

    /// Attaches per-user traffic accounting and optional lock-free GCRA bandwidth pacing.
    pub fn with_user(mut self, user: Option<Arc<UserStats>>) -> Self {
        self.read.user = user.as_ref().map(Arc::clone);
        self.write.user = user;
        self
    }
}

#[inline(always)]
fn is_pacing_armed(sleep_slot: &PacingState) -> bool {
    sleep_slot
        .as_ref()
        .is_some_and(|(deadline_ns, _)| *deadline_ns != 0)
}

#[inline]
fn poll_pacing(
    sleep_slot: &mut PacingState,
    user: Option<&Arc<UserStats>>,
    cx: &mut Context<'_>,
) -> Poll<()> {
    loop {
        let Some((deadline_ns, sleep)) = sleep_slot.as_mut() else {
            return Poll::Ready(());
        };
        if *deadline_ns == 0 {
            return Poll::Ready(());
        }
        if std::future::Future::poll(sleep.as_mut(), cx).is_pending() {
            return Poll::Pending;
        }
        let next_delay = user
            .map(|u| u.remaining_delay(*deadline_ns))
            .unwrap_or(std::time::Duration::ZERO);
        if next_delay.is_zero() {
            // Keep the boxed `Sleep` timer allocated and mark it disarmed (`0`) so subsequent
            // paced chunks reset it in place with zero per-chunk heap allocations.
            *deadline_ns = 0;
            return Poll::Ready(());
        }
        sleep
            .as_mut()
            .reset(tokio::time::Instant::now() + next_delay);
    }
}

#[inline]
fn arm_pacing(sleep_slot: &mut PacingState, user: Option<&Arc<UserStats>>, delta: u64) {
    if let Some(u) = user
        && let Some(deadline_ns) = u.consume_deadline_ns(delta)
    {
        let delay = u.remaining_delay(deadline_ns);
        if !delay.is_zero() {
            let target = tokio::time::Instant::now() + delay;
            if let Some((slot_deadline, sleep)) = sleep_slot.as_mut() {
                *slot_deadline = deadline_ns;
                sleep.as_mut().reset(target);
            } else {
                *sleep_slot = Some((deadline_ns, Box::pin(tokio::time::sleep_until(target))));
            }
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for CountingStream<S> {
    #[inline]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.as_mut().get_mut();
        if is_pacing_armed(&this.read_pace)
            && poll_pacing(&mut this.read_pace, this.read.user.as_ref(), cx).is_pending()
        {
            this.read.flush();
            return Poll::Pending;
        }
        let (max_len, rate_limited) = this
            .read
            .user
            .as_ref()
            .map_or((buf.remaining(), false), |u| {
                u.max_paced_chunk_with_flag(buf.remaining())
            });
        let before = buf.filled().len();
        let res = if max_len < buf.remaining() {
            let mut capped = buf.take(max_len);
            let r = Pin::new(&mut this.inner).poll_read(cx, &mut capped);
            let n = capped.filled().len();
            if n > 0 {
                // SAFETY: `capped` initialized the next `n` bytes of `buf`'s unfilled slice.
                unsafe { buf.assume_init(n) };
                buf.advance(n);
            }
            r
        } else {
            Pin::new(&mut this.inner).poll_read(cx, buf)
        };
        match &res {
            Poll::Ready(Ok(())) => {
                let delta = buf.filled().len().saturating_sub(before) as u64;
                if delta > 0 {
                    this.read.record(delta);
                    if rate_limited {
                        arm_pacing(&mut this.read_pace, this.read.user.as_ref(), delta);
                    }
                } else {
                    this.read.flush();
                }
            }
            Poll::Ready(Err(_)) | Poll::Pending => this.read.flush(),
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
        let this = self.as_mut().get_mut();
        if is_pacing_armed(&this.write_pace)
            && poll_pacing(&mut this.write_pace, this.write.user.as_ref(), cx).is_pending()
        {
            this.write.flush();
            return Poll::Pending;
        }
        let (max_len, rate_limited) = this.write.user.as_ref().map_or((buf.len(), false), |u| {
            u.max_paced_chunk_with_flag(buf.len())
        });
        let res = Pin::new(&mut this.inner).poll_write(cx, &buf[..max_len]);
        this.write.record_write_poll(&res);
        if rate_limited
            && let Poll::Ready(Ok(n)) = &res
            && *n > 0
        {
            arm_pacing(&mut this.write_pace, this.write.user.as_ref(), *n as u64);
        }
        res
    }

    #[inline]
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if is_pacing_armed(&this.write_pace)
            && poll_pacing(&mut this.write_pace, this.write.user.as_ref(), cx).is_pending()
        {
            this.write.flush();
            return Poll::Pending;
        }
        let rate_limited = this.write.user.as_ref().is_some_and(|u| u.has_rate_limit());
        let res = if rate_limited {
            // Fall back to capped single-slice write when rate-limited so oversized vectored
            // writes cannot bypass `max_paced_chunk`.
            let first = bufs.iter().find(|s| !s.is_empty()).map_or(&[][..], |s| s);
            let max_len = this
                .write
                .user
                .as_ref()
                .map_or(first.len(), |u| u.max_paced_chunk(first.len()));
            Pin::new(&mut this.inner).poll_write(cx, &first[..max_len])
        } else {
            Pin::new(&mut this.inner).poll_write_vectored(cx, bufs)
        };
        this.write.record_write_poll(&res);
        if rate_limited
            && let Poll::Ready(Ok(n)) = &res
            && *n > 0
        {
            arm_pacing(&mut this.write_pace, this.write.user.as_ref(), *n as u64);
        }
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

    #[test]
    fn batched_byte_counter_coalesces_bulk_and_flushes_on_threshold_and_drop() {
        let total = Arc::new(AtomicU64::new(0));
        {
            let mut counter = BatchedByteCounter::with_atomic(Arc::clone(&total));
            // Chunks >= INTERACTIVE_CHUNK_THRESHOLD (512 B) coalesce until 256 KiB.
            counter.record(16 * 1024);
            assert_eq!(total.load(Ordering::Relaxed), 0);

            // Crossing COUNTER_FLUSH_THRESHOLD (256 KiB) flushes immediately.
            counter.record(240 * 1024);
            assert_eq!(total.load(Ordering::Relaxed), 256 * 1024);

            // 2 KiB bursts coalesce while interactive chunks (< 512 B) flush immediately.
            counter.record(2048);
            assert_eq!(total.load(Ordering::Relaxed), 256 * 1024);
            counter.record(500);
            assert_eq!(total.load(Ordering::Relaxed), 256 * 1024 + 2548);

            // Pending remainder is flushed automatically on drop.
            counter.record(32 * 1024);
            assert_eq!(total.load(Ordering::Relaxed), 256 * 1024 + 2548);
        }
        assert_eq!(total.load(Ordering::Relaxed), 256 * 1024 + 2548 + 32 * 1024);
    }

    #[tokio::test]
    async fn counting_stream_vectored_writes_and_outgoing_parent_propagation() {
        let metrics = Arc::new(crate::metrics::ServerMetrics::new());
        metrics.set_detailed_tracking(true);
        let incoming =
            metrics.track_incoming("Trojan", "198.51.100.10:50000".parse().unwrap(), "Active");
        let outgoing = metrics.track_outgoing(
            "Trojan TCP",
            "198.51.100.10:50000",
            "example.com:443",
            "Relaying",
            Some(incoming.entry()),
        );

        let (mut peer, local) = tokio::io::duplex(256);
        let global_rx = Arc::new(ShardedCounter::new());
        let global_tx = Arc::new(ShardedCounter::new());
        let mut stream =
            CountingStream::with_sharded(local, Arc::clone(&global_rx), Arc::clone(&global_tx))
                .with_outgoing(&outgoing);

        // Vectored write counts as outgoing TX + parent TX + global TX.
        let slices = [IoSlice::new(b"hello "), IoSlice::new(b"vectored")];
        let written =
            std::future::poll_fn(|cx| Pin::new(&mut stream).poll_write_vectored(cx, &slices))
                .await
                .unwrap();
        assert!(written > 0);
        stream.flush().await.unwrap();

        let mut received = vec![0u8; written];
        peer.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, &b"hello vectored"[..written]);

        // Read from upstream counts as outgoing RX + parent RX + global RX.
        peer.write_all(b"reply-bytes").await.unwrap();
        let mut rbuf = [0u8; 11];
        stream.read_exact(&mut rbuf).await.unwrap();
        assert_eq!(&rbuf, b"reply-bytes");

        drop(stream);

        // Also exercise `for_outgoing` without a primary counter.
        let (mut peer2, local2) = tokio::io::duplex(64);
        let mut outgoing_only = CountingStream::for_outgoing(local2, &outgoing);
        outgoing_only.write_all(b"ping").await.unwrap();
        let mut pbuf = [0u8; 4];
        peer2.read_exact(&mut pbuf).await.unwrap();
        assert_eq!(&pbuf, b"ping");
        drop(outgoing_only);

        assert_eq!(global_tx.load(), written as u64);
        assert_eq!(global_rx.load(), 11);
        let snap = metrics.snapshot();
        assert_eq!(snap.outgoing_connections[0].bytes_tx, written as u64 + 4);
        assert_eq!(snap.outgoing_connections[0].bytes_rx, 11);
        assert_eq!(snap.incoming_connections[0].bytes_tx, written as u64 + 4);
        assert_eq!(snap.incoming_connections[0].bytes_rx, 11);
    }

    #[tokio::test]
    async fn counting_stream_reuses_pacing_sleep_across_chunks() {
        let registry = crate::metrics::UserRegistry::new();
        // 100 KiB/s gives a 100 KiB 1-second burst allowance; subsequent 4 KiB reads each arm
        // the pacing timer for ~40ms so the test completes quickly while exercising reuse.
        registry.configure_limits([(
            "pace-user".to_string(),
            crate::metrics::UserLimits {
                max_bytes_per_sec: Some(100 * 1024),
                ..Default::default()
            },
        )]);
        let guard = registry
            .try_acquire_connection("pace-user", "Trojan", 1)
            .unwrap();
        let user = Arc::clone(guard.stats());

        let (mut peer, local) = tokio::io::duplex(256 * 1024);
        let mut counted = CountingStream::with_sharded(
            local,
            Arc::new(ShardedCounter::new()),
            Arc::new(ShardedCounter::new()),
        )
        .with_user(Some(user));

        peer.write_all(&vec![0xAB; 116 * 1024]).await.unwrap();
        let mut buf = [0u8; 4096];
        let mut ptrs = Vec::new();
        let mut total = 0usize;
        while total < 116 * 1024 {
            let n = counted.read(&mut buf).await.unwrap();
            assert!(n > 0);
            total += n;
            if let Some((_, sleep)) = counted.read_pace.as_ref() {
                ptrs.push(&**sleep as *const tokio::time::Sleep as usize);
            }
        }
        assert!(
            ptrs.len() >= 2,
            "expected pacing timer to be armed across rate-limited reads (ptrs={ptrs:?})"
        );
        assert!(
            ptrs.windows(2).all(|w| w[0] == w[1]),
            "CountingStream must reuse one Box<Sleep> allocation across paced chunks (ptrs={ptrs:?})"
        );
    }
}
