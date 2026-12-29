//! High-throughput bidirectional stream relay and half-close idle-drain helpers.

mod adaptive;
pub(crate) mod splice;

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::net::TcpStream;

pub use adaptive::relay_tcp;
#[cfg(test)]
use adaptive::relay_tcp_with_half_close_timeout;
pub(crate) use adaptive::{
    AdaptiveCopyBuf, HalfCloseDrainTimer, RELAY_BUF_POOL_MAX_CAP, acquire_relay_buf,
    release_relay_buf,
};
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

/// Total bytes transferred via Linux kernel `splice(2)` zero-copy TCP relays.
#[cfg(all(target_os = "linux", feature = "monitor"))]
#[inline]
pub fn splice_bytes_total() -> u64 {
    splice::total_bytes()
}

/// Zero-copy bidirectional TCP relay (`splice(2)` on Linux, `copy_one_way` fallback on
/// non-Linux) for raw `TcpStream` pairs such as Trojan plaintext fallback.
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
        splice::relay_one_way(
            &mut left_r,
            &mut right_w,
            &l2r_progress,
            false,
            None,
            on_left_to_right,
        ),
        &l2r_progress,
        splice::relay_one_way(
            &mut right_r,
            &mut left_w,
            &r2l_progress,
            false,
            None,
            on_right_to_left,
        ),
        &r2l_progress,
        DEFAULT_HALF_CLOSE_DRAIN_TIMEOUT,
    )
    .await
}

/// Zero-copy bidirectional relay between a Linux kTLS-offloaded client `TcpStream` (`client_ktls`)
/// and a plain upstream `TcpStream` (`upstream`).
///
/// - When `client_peer_closed` is `true` (client pipelined a TLS 1.3 `close_notify` during
///   handshake), half-closes `upstream` immediately instead of stalling on kTLS RX.
/// - On upstream EOF, emits an explicit TLS 1.3 `close_notify` alert via `SOL_TLS` before
///   `shutdown(SHUT_WR)` so strict TLS 1.3 clients do not report `UnexpectedEof`.
/// - When `user_stats` has a per-user bandwidth cap, paces both directions in-place while
///   preserving full `SOL_TLS` control-record and `close_notify` semantics.
#[cfg(any(target_os = "linux", test))]
pub async fn relay_tcp_zero_copy_ktls<FL, FR>(
    client_ktls: &mut TcpStream,
    upstream: &mut TcpStream,
    client_peer_closed: bool,
    user_stats: Option<&std::sync::Arc<crate::metrics::UserStats>>,
    on_client_to_upstream: FL,
    on_upstream_to_client: FR,
) -> io::Result<()>
where
    FL: Fn(u64),
    FR: Fn(u64),
{
    use tokio::io::AsyncWriteExt;

    let (mut left_r, mut left_w) = client_ktls.split();
    let (mut right_r, mut right_w) = upstream.split();
    let l2r_progress = AtomicBool::new(false);
    let r2l_progress = AtomicBool::new(false);
    let c2u = async {
        if client_peer_closed {
            let _ = right_w.shutdown().await;
            Ok(())
        } else {
            splice::relay_one_way(
                &mut left_r,
                &mut right_w,
                &l2r_progress,
                false,
                user_stats,
                on_client_to_upstream,
            )
            .await
        }
    };
    relay_bidirectional_half_close(
        c2u,
        &l2r_progress,
        splice::relay_one_way(
            &mut right_r,
            &mut left_w,
            &r2l_progress,
            true,
            user_stats,
            on_upstream_to_client,
        ),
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
