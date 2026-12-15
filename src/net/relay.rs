//! High-throughput bidirectional stream relay and half-close idle-drain helpers.

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Maximum idle time (with zero bytes transferred) to wait for the sibling direction
/// to close once one half of a bidirectional relay has reached EOF.
/// Active slow downloads reset this timer.
pub const DEFAULT_HALF_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

const RELAY_BUF_POOL_MAX_PER_THREAD: usize = 8;
const RELAY_BUF_POOL_MAX_CAP: usize = 256 * 1024;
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
    RELAY_BUF_POOL.with(|pool| {
        let mut pool = pool.borrow_mut();
        if let Some(idx) = pool.iter().position(|b| b.capacity() >= min_cap) {
            let mut buf = pool.swap_remove(idx);
            buf.clear();
            return buf;
        }
        if let Some(mut buf) = pool.pop() {
            buf.clear();
            buf.reserve(min_cap);
            return buf;
        }
        Vec::with_capacity(min_cap)
    })
}

#[inline]
fn release_relay_buf(mut buf: Vec<u8>) {
    if buf.capacity() == 0 || buf.capacity() > RELAY_BUF_POOL_MAX_CAP {
        return;
    }
    buf.clear();
    let _ = RELAY_BUF_POOL.try_with(|pool| {
        if let Ok(mut pool) = pool.try_borrow_mut()
            && pool.len() < RELAY_BUF_POOL_MAX_PER_THREAD
        {
            pool.push(buf);
        }
    });
}

struct AdaptiveCopyBuf {
    buf: Vec<u8>,
    max_cap: usize,
    pos: usize,
    cap: usize,
    bytes_copied: u64,
    read_done: bool,
    pending_read_err: Option<io::Error>,
    need_flush: bool,
    shutdown_done: bool,
}

impl Drop for AdaptiveCopyBuf {
    fn drop(&mut self) {
        release_relay_buf(std::mem::take(&mut self.buf));
    }
}

impl AdaptiveCopyBuf {
    fn new(max_cap: usize) -> Self {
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
            shutdown_done: false,
        }
    }

    fn poll_copy<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut R,
        writer: &mut W,
    ) -> Poll<io::Result<()>>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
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
                // Coalesce immediately-ready small/TLS-record reads (<= 16 KiB, such as multiple
                // decrypted TLS 1.3 records sitting in rustls) into a single larger write, while
                // skipping speculative extra `poll_read` calls when a full >16 KiB chunk arrived.
                while self.cap < self.max_cap {
                    let remaining = self.max_cap - self.cap;
                    let spare = &mut self.buf.spare_capacity_mut()[..remaining];
                    let mut read_buf = ReadBuf::uninit(spare);
                    match Pin::new(&mut *reader).poll_read(cx, &mut read_buf) {
                        Poll::Ready(Ok(())) => {
                            let n = read_buf.filled().len();
                            if n == 0 {
                                self.read_done = true;
                                break;
                            }
                            // SAFETY: `poll_read` initialized the first `n` bytes of `spare`,
                            // immediately following `self.buf[..self.cap]`.
                            unsafe {
                                self.buf.set_len(self.cap + n);
                            }
                            self.cap += n;
                            self.bytes_copied = self.bytes_copied.wrapping_add(n as u64);
                            if n > TLS_RECORD_MAX_PLAINTEXT {
                                break;
                            }
                        }
                        Poll::Ready(Err(err)) => {
                            if self.cap == 0 {
                                return Poll::Ready(Err(err));
                            }
                            // Deliver already-read bytes to the writer before surfacing the read error.
                            self.pending_read_err = Some(err);
                            break;
                        }
                        Poll::Pending => {
                            if self.cap == 0 {
                                if self.need_flush {
                                    match Pin::new(&mut *writer).poll_flush(cx) {
                                        Poll::Ready(Ok(())) => self.need_flush = false,
                                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                                        Poll::Pending => return Poll::Pending,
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
                    Poll::Pending => return Poll::Pending,
                }
            }

            if self.pos == self.cap && self.read_done {
                if self.need_flush {
                    match Pin::new(&mut *writer).poll_flush(cx) {
                        Poll::Ready(Ok(())) => self.need_flush = false,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Pending => return Poll::Pending,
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

async fn relay_tcp_with_half_close_timeout(
    mut left: impl AsyncRead + AsyncWrite + Unpin,
    mut right: impl AsyncRead + AsyncWrite + Unpin,
    buf_size: usize,
    half_close_timeout: Duration,
) -> anyhow::Result<()> {
    let max_buf = buf_size.clamp(1024, RELAY_BUF_POOL_MAX_CAP);
    let mut left_to_right = AdaptiveCopyBuf::new(max_buf);
    let mut right_to_left = AdaptiveCopyBuf::new(max_buf);
    let mut half_close_sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;
    let mut progress_since_half_close_check = false;

    std::future::poll_fn(|cx| {
        let before = left_to_right
            .bytes_copied
            .wrapping_add(right_to_left.bytes_copied);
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
            if let Some(sleep) = half_close_sleep.as_mut() {
                if after != before {
                    progress_since_half_close_check = true;
                }
                if sleep.as_mut().poll(cx).is_ready() {
                    if progress_since_half_close_check {
                        progress_since_half_close_check = false;
                        sleep
                            .as_mut()
                            .reset(tokio::time::Instant::now() + half_close_timeout);
                        // Re-poll immediately so the current task waker is registered
                        // with the timer wheel for the new deadline.
                        if sleep.as_mut().poll(cx).is_ready() {
                            return Poll::Ready(Ok(()));
                        }
                    } else {
                        return Poll::Ready(Ok(()));
                    }
                }
            } else {
                let mut sleep = Box::pin(tokio::time::sleep(half_close_timeout));
                if sleep.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Ok(()));
                }
                half_close_sleep = Some(sleep);
            }
        }
        Poll::Pending
    })
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
}
