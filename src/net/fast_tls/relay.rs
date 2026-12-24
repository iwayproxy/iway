use std::task::Poll;

use tokio::io::{AsyncRead, AsyncWrite};

use super::FastTlsStream;

/// High-throughput zero-copy bidirectional relay between a [`FastTlsStream`] and an upstream stream.
///
/// Combines three data-plane wins:
/// 1. **Lazy zero-slab idle upload**: on download-only connections, probes `tls.poll_read_cipher`
///    directly without acquiring a 256 KiB upload slab until the client actually sends upload
///    ciphertext (keeping download working sets L2-cache-hot).
/// 2. **Zero-copy out-of-place AEAD upload**: decrypts directly from `rx_cipher` into a
///    pre-initialized pooled upload slab (`open_separate_gather`, zero `memcpy` and zero `memset`
///    on pool hit) via the shared `AdaptiveCopyBuf` state machine.
/// 3. **Zero-copy out-of-place AEAD download**: encrypts upstream reads directly from the
///    download slab into `tx_cipher` (`seal_out_of_place_scatter`, zero `PrefixedPayload`
///    allocations and zero `memcpy`), flushing pending ciphertext immediately on wakeup.
pub async fn relay_fast_tls<S, U>(
    mut tls: FastTlsStream<S>,
    mut upstream: U,
    buf_size: usize,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let max_buf = buf_size.clamp(1024, crate::net::relay::RELAY_BUF_POOL_MAX_CAP);
    let mut upload = crate::net::relay::AdaptiveCopyBuf::new_pre_init_upload(max_buf);
    let mut download = crate::net::relay::AdaptiveCopyBuf::new(max_buf);
    let mut half_close = crate::net::relay::HalfCloseDrainTimer::new(
        crate::net::relay::DEFAULT_HALF_CLOSE_DRAIN_TIMEOUT,
    );
    let mut upload_active = tls.rx_pos < tls.rx_cipher.len()
        || tls.rx_plain_pos < tls.rx_plain.len()
        || tls.peer_closed;

    std::future::poll_fn(|cx| {
        let before = upload.bytes_copied.wrapping_add(download.bytes_copied);
        let was_flushing = upload.flushing || download.flushing;

        // Flush any pending encrypted TX ciphertext immediately on wakeup before polling
        // upload or reading more from upstream so the peer's decryptor never starves.
        let mut flushed_tx = 0u64;
        if tls.tx_pos < tls.tx_filled {
            let pending_before = tls.tx_filled - tls.tx_pos;
            match tls.poll_flush_tx(cx) {
                Poll::Ready(Ok(())) => flushed_tx = pending_before as u64,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => {
                    flushed_tx = pending_before.saturating_sub(tls.tx_filled - tls.tx_pos) as u64;
                }
            }
        }

        if !upload.shutdown_done {
            if !upload_active {
                if tls.rx_pos < tls.rx_cipher.len()
                    || tls.rx_plain_pos < tls.rx_plain.len()
                    || tls.peer_closed
                    || tls.peer_eof
                {
                    upload_active = true;
                } else {
                    match tls.poll_read_cipher(cx) {
                        Poll::Ready(Ok(0)) => {
                            tls.peer_eof = true;
                            upload_active = true;
                        }
                        Poll::Ready(Ok(_)) => {
                            upload_active = true;
                        }
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Pending => {}
                    }
                }
            }
            if upload_active
                && let Poll::Ready(Err(err)) =
                    upload.poll_copy_into_slice(cx, &mut upstream, |cx, dst| {
                        tls.poll_read_into_slice(cx, dst)
                    })
            {
                return Poll::Ready(Err(err));
            }
        }

        if !download.shutdown_done
            && let Poll::Ready(Err(err)) = download.poll_copy(cx, &mut upstream, &mut tls)
        {
            return Poll::Ready(Err(err));
        }

        if upload.shutdown_done && download.shutdown_done {
            return Poll::Ready(Ok(()));
        }
        if upload.shutdown_done || download.shutdown_done {
            let after = upload.bytes_copied.wrapping_add(download.bytes_copied);
            return half_close.poll_drain(cx, after != before || flushed_tx > 0, was_flushing);
        }
        Poll::Pending
    })
    .await?;
    Ok(())
}
