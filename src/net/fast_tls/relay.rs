use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite};

use super::{FastTlsStream, TLS_RECORD_MAX_PLAINTEXT, acquire_upload_slab, release_upload_slab};

const READAHEAD_MIN_FREE_BYTES: usize = 64 * 1024;

/// Zero-copy upload copier backed by a lazily-acquired pre-initialized pooled slab so
/// `FastTlsStream::poll_read_into_slice` decrypts directly from `rx_cipher` into `buf`
/// via `LessSafeKey::open_separate_gather` (0 `memcpy`, 0 `memset` on pool hit) and writes
/// the contiguous decrypted batch to `upstream` in a single `write(2)` syscall.
struct DirectUploadBuf {
    buf: Vec<u8>,
    max_cap: usize,
    pos: usize,
    cap: usize,
    bytes_copied: u64,
    read_done: bool,
    pending_read_err: Option<io::Error>,
    need_flush: bool,
    flushing: bool,
    shutdown_done: bool,
}

impl Drop for DirectUploadBuf {
    fn drop(&mut self) {
        release_upload_slab(std::mem::take(&mut self.buf));
    }
}

impl DirectUploadBuf {
    fn new(max_cap: usize) -> Self {
        Self {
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

    #[inline]
    fn poll_decrypt_once<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        tls: &mut FastTlsStream<S>,
    ) -> Poll<io::Result<usize>> {
        match tls.poll_read_into_slice(cx, &mut self.buf[self.cap..self.max_cap]) {
            Poll::Ready(Ok(0)) => {
                self.read_done = true;
                Poll::Ready(Ok(0))
            }
            Poll::Ready(Ok(n)) => {
                self.cap += n;
                self.bytes_copied = self.bytes_copied.wrapping_add(n as u64);
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_copy<S, U>(
        &mut self,
        cx: &mut Context<'_>,
        tls: &mut FastTlsStream<S>,
        upstream: &mut U,
    ) -> Poll<io::Result<()>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
        U: AsyncWrite + Unpin,
    {
        self.flushing = false;
        loop {
            if self.pos == self.cap && !self.read_done {
                if let Some(err) = self.pending_read_err.take() {
                    return Poll::Ready(Err(err));
                }
                self.pos = 0;
                self.cap = 0;
                if self.buf.len() < self.max_cap {
                    if self.buf.is_empty() {
                        self.buf = acquire_upload_slab(self.max_cap);
                    } else {
                        self.buf.resize(self.max_cap, 0);
                    }
                }
                while self.cap < self.max_cap {
                    match self.poll_decrypt_once(cx, tls) {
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
                                    match Pin::new(&mut *upstream).poll_flush(cx) {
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
                match Pin::new(&mut *upstream).poll_write(cx, &self.buf[self.pos..self.cap]) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "write zero byte into upstream",
                        )));
                    }
                    Poll::Ready(Ok(n)) => {
                        self.pos += n;
                        self.bytes_copied = self.bytes_copied.wrapping_add(n as u64);
                        self.need_flush = true;
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => {
                        if !self.read_done && self.pending_read_err.is_none() {
                            if self.pos > 0
                                && self.max_cap - self.cap < READAHEAD_MIN_FREE_BYTES
                                && self.pos >= self.max_cap / 2
                            {
                                let rem = self.cap - self.pos;
                                self.buf.copy_within(self.pos..self.cap, 0);
                                self.pos = 0;
                                self.cap = rem;
                            }
                            while !self.read_done
                                && self.max_cap - self.cap >= READAHEAD_MIN_FREE_BYTES
                            {
                                match self.poll_decrypt_once(cx, tls) {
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
                    match Pin::new(&mut *upstream).poll_flush(cx) {
                        Poll::Ready(Ok(())) => self.need_flush = false,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Pending => {
                            self.flushing = true;
                            return Poll::Pending;
                        }
                    }
                }
                match Pin::new(&mut *upstream).poll_shutdown(cx) {
                    Poll::Ready(Ok(())) => {
                        self.shutdown_done = true;
                        release_upload_slab(std::mem::take(&mut self.buf));
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                }
            }
        }
    }
}

/// High-throughput zero-copy bidirectional relay between a [`FastTlsStream`] and an upstream stream.
///
/// Combines three data-plane wins:
/// 1. **Lazy zero-slab idle upload**: on download-only connections, probes `tls.poll_read_cipher`
///    directly without acquiring a 256 KiB upload slab until the client actually sends upload
///    ciphertext (keeping download working sets L2-cache-hot).
/// 2. **Zero-copy out-of-place AEAD upload**: decrypts directly from `rx_cipher` into a
///    pre-initialized pooled upload slab (`open_separate_gather`, zero `memcpy` and zero `memset`
///    on pool hit) and writes via one contiguous `write(2)` syscall.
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
    let mut upload = DirectUploadBuf::new(max_buf);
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
                && let Poll::Ready(Err(err)) = upload.poll_copy(cx, &mut tls, &mut upstream)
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
