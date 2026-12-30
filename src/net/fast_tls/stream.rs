use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use rustls::server::UnbufferedServerConnection;
use rustls::unbuffered::{ConnectionState, EncodeError, EncryptError, UnbufferedStatus};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::direct::DirectTlsEngine;
use super::{
    BULK_PROMOTE_BYTES, BULK_RX_CIPHER_CAP, BULK_TX_CIPHER_CAP, TLS_RECORD_MAX_PLAINTEXT,
    TLS_RECORD_MAX_WIRE, TLS_RECORD_OVERHEAD, acquire_rx_slab, acquire_tx_slab,
    max_plaintext_for_cipher_space, release_hs_rx, release_hs_tx, release_rx_slab, release_tx_slab,
    tls_err,
};

pub(super) enum TlsEngine {
    Direct(Box<DirectTlsEngine>),
    Rustls(Box<UnbufferedServerConnection>),
}

/// High-throughput TLS 1.3 stream backed by a zero-copy `aws-lc-rs` record engine (extracted
/// from `rustls::server::UnbufferedServerConnection` after handshake, with automatic fallback
/// to `UnbufferedServerConnection` if secret extraction is disabled) and thread-local 256 KiB /
/// 320 KiB slab buffers.
pub struct FastTlsStream<S> {
    pub(super) io: S,
    pub(super) engine: TlsEngine,
    pub(super) rx_cipher: Vec<u8>,
    pub(super) rx_pos: usize,
    pub(super) tx_cipher: Vec<u8>,
    pub(super) tx_pos: usize,
    pub(super) tx_filled: usize,
    pub(super) rx_plain: Vec<u8>,
    pub(super) rx_plain_pos: usize,
    pub(super) rx_bytes: usize,
    pub(super) tx_bytes: usize,
    pub(super) peer_closed: bool,
    pub(super) peer_eof: bool,
    pub(super) rx_needs_more: bool,
    pub(super) close_notify_queued: bool,
    pub(super) bulk_rx_promoted: bool,
    pub(super) bulk_tx_promoted: bool,
    /// Tracks a parked writer task's waker while `tx_cipher` is backpressured so a concurrent
    /// `poll_read` under `tokio::io::split` never overwrites `self.io`'s WRITABLE waker and
    /// deadlocks the writer task.
    pub(super) tx_writer_waiting: Option<std::task::Waker>,
}

impl<S> Drop for FastTlsStream<S> {
    fn drop(&mut self) {
        let rx = std::mem::take(&mut self.rx_cipher);
        let tx = std::mem::take(&mut self.tx_cipher);
        let plain = std::mem::take(&mut self.rx_plain);
        if self.bulk_rx_promoted {
            release_rx_slab(rx);
        } else {
            release_hs_rx(rx);
        }
        if self.bulk_tx_promoted {
            release_tx_slab(tx);
        } else {
            release_hs_tx(tx);
        }
        if plain.capacity() > 0 {
            crate::net::relay::release_relay_buf(plain);
        }
    }
}

impl<S> FastTlsStream<S> {
    #[inline]
    pub fn negotiated_kx(&self) -> Option<rustls::NamedGroup> {
        match &self.engine {
            TlsEngine::Direct(d) => d.negotiated_kx(),
            TlsEngine::Rustls(c) => c.negotiated_key_exchange_group().map(|g| g.name()),
        }
    }

    #[inline]
    pub fn negotiated_cipher(&self) -> Option<rustls::CipherSuite> {
        match &self.engine {
            TlsEngine::Direct(d) => d.negotiated_cipher(),
            TlsEngine::Rustls(c) => c.negotiated_cipher_suite().map(|s| s.suite()),
        }
    }

    #[cfg(test)]
    pub(super) fn uses_direct_engine(&self) -> bool {
        matches!(self.engine, TlsEngine::Direct(_))
    }

    pub fn negotiated_kx_name(&self) -> String {
        self.negotiated_kx()
            .map(|g| format!("{g:?}"))
            .unwrap_or_else(|| "-".to_string())
    }

    pub fn negotiated_cipher_name(&self) -> String {
        self.negotiated_cipher()
            .map(|s| format!("{s:?}"))
            .unwrap_or_else(|| "-".to_string())
    }

    #[inline]
    pub(super) fn compact_rx_if_needed(&mut self) {
        if self.rx_pos == 0 {
            return;
        }
        let rem = self.rx_cipher.len() - self.rx_pos;
        if rem == 0 {
            self.rx_cipher.clear();
            self.rx_pos = 0;
        } else {
            let cap = self.rx_cipher.capacity();
            let free = cap - self.rx_cipher.len();
            // Keep a contiguous landing zone (>= 64 KiB on bulk slabs, >= 16 KiB on
            // handshake slabs) so `read(2)` never fragments into tiny tail chunks while
            // staying hot inside CPU L2 cache.
            let min_free = if self.bulk_rx_promoted {
                64 * 1024
            } else {
                16 * 1024
            };
            if free < min_free || (self.rx_pos >= cap / 2 && rem <= 32 * 1024) {
                self.rx_cipher.copy_within(self.rx_pos.., 0);
                self.rx_cipher.truncate(rem);
                self.rx_pos = 0;
            }
        }
    }

    #[inline]
    pub(super) fn ensure_bulk_rx_slab(&mut self) {
        if !self.bulk_rx_promoted {
            let mut slab = acquire_rx_slab(BULK_RX_CIPHER_CAP);
            if self.rx_pos < self.rx_cipher.len() {
                slab.extend_from_slice(&self.rx_cipher[self.rx_pos..]);
            }
            let old = std::mem::replace(&mut self.rx_cipher, slab);
            release_hs_rx(old);
            self.rx_pos = 0;
            self.bulk_rx_promoted = true;
        }
    }

    #[inline]
    pub(super) fn ensure_bulk_tx_slab(&mut self) {
        if !self.bulk_tx_promoted {
            let pending = self.tx_filled - self.tx_pos;
            let mut slab = acquire_tx_slab(BULK_TX_CIPHER_CAP.max(pending));
            if pending > 0 {
                slab[..pending].copy_from_slice(&self.tx_cipher[self.tx_pos..self.tx_filled]);
            }
            let old = std::mem::replace(&mut self.tx_cipher, slab);
            release_hs_tx(old);
            self.tx_pos = 0;
            self.tx_filled = pending;
            self.bulk_tx_promoted = true;
        }
    }
}

/// Hard ceiling on pending `tx_cipher` bytes (matches `TLS_SLAB_POOL_MAX_CAP`) so backpressured
/// post-handshake control records (e.g. `KeyUpdate` floods) cannot grow `tx_cipher` unboundedly.
const MAX_PENDING_TX_CIPHER_BYTES: usize = 1024 * 1024;

#[inline]
pub(super) fn reset_tx_if_empty(tx_pos: &mut usize, tx_filled: &mut usize) {
    if *tx_pos == *tx_filled {
        *tx_pos = 0;
        *tx_filled = 0;
    }
}

pub(super) fn encode_tls_into(
    tx_cipher: &mut Vec<u8>,
    tx_pos: &mut usize,
    tx_filled: &mut usize,
    mut encoder: rustls::unbuffered::EncodeTlsData<'_, rustls::server::ServerConnectionData>,
) -> io::Result<()> {
    reset_tx_if_empty(tx_pos, tx_filled);
    if *tx_pos > 0 && tx_cipher.len() - *tx_filled < 4096 {
        let rem = *tx_filled - *tx_pos;
        tx_cipher.copy_within(*tx_pos..*tx_filled, 0);
        *tx_pos = 0;
        *tx_filled = rem;
    }
    loop {
        if tx_cipher.len() < *tx_filled + 256 {
            let required = tx_filled.saturating_add(256);
            if required > MAX_PENDING_TX_CIPHER_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS TX control buffer limit exceeded",
                ));
            }
            let next = (*tx_filled + 4096)
                .max(tx_cipher.len().saturating_mul(2))
                .min(MAX_PENDING_TX_CIPHER_BYTES);
            tx_cipher.resize(next, 0);
        }
        match encoder.encode(&mut tx_cipher[*tx_filled..]) {
            Ok(written) => {
                *tx_filled += written;
                return Ok(());
            }
            Err(EncodeError::InsufficientSize(req)) => {
                let required = tx_filled.saturating_add(req.required_size);
                if required > MAX_PENDING_TX_CIPHER_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "TLS TX control buffer limit exceeded",
                    ));
                }
                tx_cipher.resize(required, 0);
            }
            Err(EncodeError::AlreadyEncoded) => return Ok(()),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> FastTlsStream<S> {
    #[inline]
    fn record_tx_writer_waker(&mut self, cx: &Context<'_>) {
        match &mut self.tx_writer_waiting {
            Some(existing) if existing.will_wake(cx.waker()) => {}
            Some(existing) => existing.clone_from(cx.waker()),
            None => self.tx_writer_waiting = Some(cx.waker().clone()),
        }
    }

    /// Best-effort TX flush invoked from `poll_read` paths. Skips touching `self.io.poll_write`
    /// when a different writer task (`tokio::io::split`) is already parked on `self.io`'s
    /// WRITABLE waker so we never clobber that writer's registration and cause a write deadlock.
    #[inline]
    fn poll_flush_tx_from_read(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self
            .tx_writer_waiting
            .as_ref()
            .is_some_and(|w| !w.will_wake(cx.waker()))
        {
            return Poll::Pending;
        }
        self.poll_flush_tx(cx)
    }

    /// Non-blocking drain of buffered `tx_cipher` into `self.io`.
    pub(super) fn poll_flush_tx(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.tx_pos < self.tx_filled {
            match Pin::new(&mut self.io)
                .poll_write(cx, &self.tx_cipher[self.tx_pos..self.tx_filled])
            {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero byte into TLS transport",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.tx_pos += n;
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.tx_pos = 0;
        self.tx_filled = 0;
        self.tx_writer_waiting = None;
        if let TlsEngine::Direct(direct) = &mut self.engine {
            direct.on_tx_flushed();
        }
        Poll::Ready(Ok(()))
    }

    /// Promotes to the bulk TX slab once cumulative TX >= 8 KiB, attempts to flush any leftover
    /// ciphertext from a prior partial write first so newly-writable sockets free the entire
    /// 320 KiB slab, and compacts already-sent prefix bytes when `self.io` is backpressured.
    fn prepare_tx_slab(
        &mut self,
        cx: &mut Context<'_>,
        incoming_plain: usize,
    ) -> Poll<io::Result<bool>> {
        if !self.bulk_tx_promoted {
            self.tx_bytes = self.tx_bytes.saturating_add(incoming_plain);
            if self.tx_bytes >= BULK_PROMOTE_BYTES {
                self.ensure_bulk_tx_slab();
            }
        }

        if self.tx_pos < self.tx_filled {
            const TX_BACKPRESSURE_LOW_WATER: usize = 64 * 1024;
            match self.poll_flush_tx(cx) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(false)),
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                Poll::Pending => {
                    let rem = self.tx_filled - self.tx_pos;
                    // Under socket backpressure, avoid compacting/re-filling a nearly-full
                    // 320 KiB slab on every partial `EPOLLOUT` (which causes 3.8x–8.7x `memmove`
                    // write amplification and unnecessary userspace bufferbloat). Wait until
                    // pending ciphertext drains below the 64 KiB low-water mark; `poll_flush_tx`
                    // already registered the WRITABLE waker on `self.io`.
                    if rem >= TX_BACKPRESSURE_LOW_WATER {
                        self.record_tx_writer_waker(cx);
                        return Poll::Pending;
                    }
                    if self.tx_pos > 0
                        && (self.tx_cipher.len() - self.tx_filled < TLS_RECORD_MAX_WIRE * 4
                            || self.tx_pos >= self.tx_filled / 2)
                    {
                        self.tx_cipher.copy_within(self.tx_pos..self.tx_filled, 0);
                        self.tx_pos = 0;
                        self.tx_filled = rem;
                    }
                    let min_needed = incoming_plain
                        .saturating_add(TLS_RECORD_OVERHEAD)
                        .min(TLS_RECORD_MAX_WIRE);
                    if self.tx_cipher.len() - self.tx_filled < min_needed {
                        self.record_tx_writer_waker(cx);
                        Poll::Pending
                    } else {
                        Poll::Ready(Ok(true))
                    }
                }
            }
        } else {
            self.tx_pos = 0;
            self.tx_filled = 0;
            Poll::Ready(Ok(false))
        }
    }

    /// Returns `true` when `rx_cipher[rx_pos..]` contains at least one complete TLS record
    /// (5-byte record header + declared payload length) or an oversized record header that
    /// should be handed to `rustls` immediately for `RecordOverflow` rejection.
    #[inline(always)]
    pub(super) fn has_complete_rx_record(&self) -> bool {
        let rem = self.rx_cipher.len() - self.rx_pos;
        if rem < 5 {
            return false;
        }
        let rec_len = u16::from_be_bytes([
            self.rx_cipher[self.rx_pos + 3],
            self.rx_cipher[self.rx_pos + 4],
        ]) as usize;
        rec_len > TLS_RECORD_MAX_WIRE + 256 || rem >= 5 + rec_len
    }

    /// Reads encrypted bytes from `self.io` directly into `rx_cipher`'s uninitialized spare
    /// capacity (up to 256 KiB in a single syscall).
    pub(super) fn poll_read_cipher(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        self.compact_rx_if_needed();
        if self.rx_cipher.len() == self.rx_cipher.capacity() {
            if !self.bulk_rx_promoted {
                self.ensure_bulk_rx_slab();
            } else {
                self.rx_cipher.reserve(64 * 1024);
            }
        }
        let spare = self.rx_cipher.spare_capacity_mut();
        let mut read_buf = ReadBuf::uninit(spare);
        match Pin::new(&mut self.io).poll_read(cx, &mut read_buf) {
            Poll::Ready(Ok(())) => {
                let n = read_buf.filled().len();
                if n > 0 {
                    let new_len = self.rx_cipher.len() + n;
                    // SAFETY: `poll_read` initialized the first `n` bytes of `spare`.
                    unsafe {
                        self.rx_cipher.set_len(new_len);
                    }
                    self.rx_needs_more = false;
                    if !self.bulk_rx_promoted {
                        self.rx_bytes = self.rx_bytes.saturating_add(n);
                        if self.rx_bytes >= BULK_PROMOTE_BYTES {
                            self.ensure_bulk_rx_slab();
                        }
                    }
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }

    /// Zero-copy read into an initialized contiguous output slice `dst` (used by
    /// `relay_fast_tls` with a pre-initialized pooled upload slab). When the direct
    /// `aws-lc-rs` engine is active, decrypts directly from `rx_cipher` into `dst` via
    /// `LessSafeKey::open_separate_gather` with zero `memcpy` and zero heap allocations.
    pub(super) fn poll_read_into_slice(
        &mut self,
        cx: &mut Context<'_>,
        dst: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if dst.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if matches!(self.engine, TlsEngine::Rustls(_)) {
            let mut rb = ReadBuf::new(dst);
            return match Pin::new(self).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(rb.filled().len())),
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                Poll::Pending => Poll::Pending,
            };
        }

        let mut written = 0usize;
        if self.rx_plain_pos < self.rx_plain.len() {
            let avail = &self.rx_plain[self.rx_plain_pos..];
            let take = avail.len().min(dst.len());
            dst[..take].copy_from_slice(&avail[..take]);
            self.rx_plain_pos += take;
            written += take;
            if self.rx_plain_pos >= self.rx_plain.len() {
                self.rx_plain.clear();
                self.rx_plain_pos = 0;
            }
            if written == dst.len() || (self.rx_pos >= self.rx_cipher.len() && !self.peer_closed) {
                return Poll::Ready(Ok(written));
            }
        }

        loop {
            if self.peer_closed {
                return Poll::Ready(Ok(written));
            }

            if self.rx_pos >= self.rx_cipher.len() || self.rx_needs_more {
                if self.tx_pos < self.tx_filled
                    && let Poll::Ready(Err(err)) = self.poll_flush_tx_from_read(cx)
                {
                    return Poll::Ready(Err(err));
                }
                if written > 0 {
                    return Poll::Ready(Ok(written));
                }
                if self.peer_eof {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "peer closed connection without sending TLS close_notify",
                    )));
                }
                match self.poll_read_cipher(cx) {
                    Poll::Ready(Ok(0)) => {
                        self.peer_eof = true;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "peer closed connection without sending TLS close_notify",
                        )));
                    }
                    Poll::Ready(Ok(_)) => {}
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                }
            }

            let TlsEngine::Direct(direct) = &mut self.engine else {
                unreachable!();
            };
            let n = match direct.decrypt_into_slice(
                &mut self.rx_cipher,
                &mut self.rx_pos,
                &mut dst[written..],
                &mut self.tx_cipher,
                &mut self.tx_pos,
                &mut self.tx_filled,
                &mut self.rx_plain,
                &mut self.peer_closed,
                &mut self.rx_needs_more,
            ) {
                Ok(n) => n,
                Err(err) => return Poll::Ready(Err(err)),
            };
            written += n;

            // Best-effort flush if a peer KeyUpdate queued a reply KeyUpdate in `tx_cipher`.
            if self.tx_pos < self.tx_filled
                && let Poll::Ready(Err(err)) = self.poll_flush_tx_from_read(cx)
            {
                return Poll::Ready(Err(err));
            }

            if written > 0 || self.peer_closed {
                return Poll::Ready(Ok(written));
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for FastTlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let initial_filled = buf.filled().len();

        // Fast path: drain any leftover decrypted plaintext from a prior large record, then
        // continue decrypting already-buffered `rx_cipher` records if `buf` still has space.
        if this.rx_plain_pos < this.rx_plain.len() {
            let avail = &this.rx_plain[this.rx_plain_pos..];
            let take = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..take]);
            this.rx_plain_pos += take;
            if this.rx_plain_pos >= this.rx_plain.len() {
                this.rx_plain.clear();
                this.rx_plain_pos = 0;
            }
            if buf.remaining() == 0 || (this.rx_pos >= this.rx_cipher.len() && !this.peer_closed) {
                return Poll::Ready(Ok(()));
            }
        }

        loop {
            if this.peer_closed {
                return Poll::Ready(Ok(()));
            }

            // Fast path: when `rx_cipher` is empty or holds only an already-known incomplete
            // trailing TLS record, pull fresh ciphertext from the socket immediately rather than
            // running a wasted `process_tls_records` pass.
            if this.rx_pos >= this.rx_cipher.len() || this.rx_needs_more {
                if this.tx_pos < this.tx_filled
                    && let Poll::Ready(Err(err)) = this.poll_flush_tx_from_read(cx)
                {
                    return Poll::Ready(Err(err));
                }
                if buf.filled().len() > initial_filled {
                    return Poll::Ready(Ok(()));
                }
                if this.peer_eof {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "peer closed connection without sending TLS close_notify",
                    )));
                }
                match this.poll_read_cipher(cx) {
                    Poll::Ready(Ok(0)) => {
                        this.peer_eof = true;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "peer closed connection without sending TLS close_notify",
                        )));
                    }
                    Poll::Ready(Ok(_)) => {}
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                }
            }

            if let TlsEngine::Direct(direct) = &mut this.engine {
                let n = match direct.decrypt_into_read_buf(
                    &mut this.rx_cipher,
                    &mut this.rx_pos,
                    buf,
                    &mut this.tx_cipher,
                    &mut this.tx_pos,
                    &mut this.tx_filled,
                    &mut this.rx_plain,
                    &mut this.peer_closed,
                    &mut this.rx_needs_more,
                ) {
                    Ok(n) => n,
                    Err(err) => return Poll::Ready(Err(err)),
                };
                if this.tx_pos < this.tx_filled
                    && let Poll::Ready(Err(err)) = this.poll_flush_tx_from_read(cx)
                {
                    return Poll::Ready(Err(err));
                }
                if n > 0 || buf.filled().len() > initial_filled || this.peer_closed {
                    return Poll::Ready(Ok(()));
                }
                continue;
            }

            let TlsEngine::Rustls(conn) = &mut this.engine else {
                unreachable!();
            };
            let UnbufferedStatus { mut discard, state } =
                conn.process_tls_records(&mut this.rx_cipher[this.rx_pos..]);
            let state = match state {
                Ok(state) => state,
                Err(err) => {
                    this.rx_pos += discard;
                    if this.rx_pos >= this.rx_cipher.len() {
                        this.rx_cipher.clear();
                        this.rx_pos = 0;
                    }
                    return Poll::Ready(Err(tls_err(err)));
                }
            };

            let mut need_more_cipher = false;
            match state {
                ConnectionState::ReadTraffic(mut reader) => {
                    while let Some(res) = reader.next_record() {
                        let rec = match res {
                            Ok(rec) => rec,
                            Err(err) => {
                                this.rx_pos += discard;
                                return Poll::Ready(Err(tls_err(err)));
                            }
                        };
                        discard += rec.discard;
                        let payload = rec.payload;
                        let take = payload.len().min(buf.remaining());
                        if take > 0 {
                            buf.put_slice(&payload[..take]);
                        }
                        if take < payload.len() {
                            this.rx_plain.extend_from_slice(&payload[take..]);
                        }
                    }
                }
                ConnectionState::ReadEarlyData(mut reader) => {
                    while let Some(res) = reader.next_record() {
                        let rec = match res {
                            Ok(rec) => rec,
                            Err(err) => {
                                this.rx_pos += discard;
                                return Poll::Ready(Err(tls_err(err)));
                            }
                        };
                        discard += rec.discard;
                        let payload = rec.payload;
                        let take = payload.len().min(buf.remaining());
                        if take > 0 {
                            buf.put_slice(&payload[..take]);
                        }
                        if take < payload.len() {
                            this.rx_plain.extend_from_slice(&payload[take..]);
                        }
                    }
                }
                ConnectionState::EncodeTlsData(encoder) => {
                    if let Err(err) = encode_tls_into(
                        &mut this.tx_cipher,
                        &mut this.tx_pos,
                        &mut this.tx_filled,
                        encoder,
                    ) {
                        return Poll::Ready(Err(err));
                    }
                }
                ConnectionState::TransmitTlsData(tx) => {
                    tx.done();
                    if let Poll::Ready(Err(err)) = this.poll_flush_tx_from_read(cx) {
                        return Poll::Ready(Err(err));
                    }
                }
                ConnectionState::PeerClosed | ConnectionState::Closed => {
                    this.peer_closed = true;
                }
                ConnectionState::WriteTraffic(_) | ConnectionState::BlockedHandshake => {
                    need_more_cipher = true;
                }
                _ => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Unsupported TLS stream state",
                    )));
                }
            }

            if discard > 0 {
                this.rx_pos += discard;
                if this.rx_pos >= this.rx_cipher.len() {
                    this.rx_cipher.clear();
                    this.rx_pos = 0;
                    this.rx_needs_more = false;
                } else if !this.has_complete_rx_record() {
                    this.rx_needs_more = true;
                }
            }

            // If caller's ReadBuf is nearly full, overflowed into `rx_plain`, or the remaining
            // ciphertext holds only a partial TLS record, return immediately so downstream writes
            // start without a wasted extra `process_tls_records` pass.
            if buf.filled().len() > initial_filled
                && (buf.remaining() < TLS_RECORD_MAX_PLAINTEXT
                    || !this.rx_plain.is_empty()
                    || this.rx_needs_more)
            {
                return Poll::Ready(Ok(()));
            }

            if this.peer_closed {
                return Poll::Ready(Ok(()));
            }

            if need_more_cipher {
                this.rx_needs_more = true;
                // Best-effort flush any post-handshake control records (NewSessionTicket/KeyUpdate).
                if this.tx_pos < this.tx_filled
                    && let Poll::Ready(Err(err)) = this.poll_flush_tx_from_read(cx)
                {
                    return Poll::Ready(Err(err));
                }
                if buf.filled().len() > initial_filled {
                    return Poll::Ready(Ok(()));
                }
                if this.peer_eof {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "peer closed connection without sending TLS close_notify",
                    )));
                }
                match this.poll_read_cipher(cx) {
                    Poll::Ready(Ok(0)) => {
                        this.peer_eof = true;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "peer closed connection without sending TLS close_notify",
                        )));
                    }
                    Poll::Ready(Ok(_)) => continue,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for FastTlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let io_would_block = match this.prepare_tx_slab(cx, buf.len()) {
            Poll::Ready(Ok(blocked)) => blocked,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Pending => return Poll::Pending,
        };

        let encrypted_plain = if let TlsEngine::Direct(direct) = &mut this.engine {
            reset_tx_if_empty(&mut this.tx_pos, &mut this.tx_filled);
            match direct.encrypt_app_data(buf, &mut this.tx_cipher, &mut this.tx_filled) {
                Ok(n) => n,
                Err(err) => return Poll::Ready(Err(err)),
            }
        } else {
            // Drive control states until we reach `WriteTraffic`.
            loop {
                let TlsEngine::Rustls(conn) = &mut this.engine else {
                    unreachable!();
                };
                // Note: we pass an empty slice so `poll_write` never silently consumes/drops RX bytes
                // that `poll_read` hasn't drained yet; we only drive TX / control states here.
                let UnbufferedStatus { discard, state } = conn.process_tls_records(&mut []);
                debug_assert_eq!(discard, 0);
                let state = match state {
                    Ok(state) => state,
                    Err(err) => return Poll::Ready(Err(tls_err(err))),
                };

                match state {
                    ConnectionState::WriteTraffic(mut writer) => {
                        reset_tx_if_empty(&mut this.tx_pos, &mut this.tx_filled);
                        let avail = this.tx_cipher.len() - this.tx_filled;
                        let max_plain = max_plaintext_for_cipher_space(avail);
                        if max_plain == 0 {
                            // Ensure slab has room for at least one full TLS record when empty.
                            this.tx_cipher
                                .resize(this.tx_filled + TLS_RECORD_MAX_WIRE, 0);
                        }
                        let avail = this.tx_cipher.len() - this.tx_filled;
                        let to_encrypt =
                            buf.len().min(max_plaintext_for_cipher_space(avail).max(1));
                        match writer
                            .encrypt(&buf[..to_encrypt], &mut this.tx_cipher[this.tx_filled..])
                        {
                            Ok(written) => {
                                this.tx_filled += written;
                                break to_encrypt;
                            }
                            Err(EncryptError::InsufficientSize(req)) => {
                                this.tx_cipher.resize(this.tx_filled + req.required_size, 0);
                                let written = writer
                                    .encrypt(
                                        &buf[..to_encrypt],
                                        &mut this.tx_cipher[this.tx_filled..],
                                    )
                                    .map_err(|e| io::Error::other(e.to_string()))?;
                                this.tx_filled += written;
                                break to_encrypt;
                            }
                            Err(EncryptError::EncryptExhausted) => {
                                return Poll::Ready(Err(io::Error::other(
                                    "TLS traffic encrypter exhausted",
                                )));
                            }
                        }
                    }
                    ConnectionState::EncodeTlsData(encoder) => {
                        if let Err(err) = encode_tls_into(
                            &mut this.tx_cipher,
                            &mut this.tx_pos,
                            &mut this.tx_filled,
                            encoder,
                        ) {
                            return Poll::Ready(Err(err));
                        }
                    }
                    ConnectionState::TransmitTlsData(tx) => {
                        tx.done();
                        if let Poll::Ready(Err(err)) = this.poll_flush_tx(cx) {
                            return Poll::Ready(Err(err));
                        }
                    }
                    ConnectionState::ReadTraffic(mut reader) => {
                        // Drain any already-decrypted plaintext sitting in `received_plaintext` into
                        // `rx_plain` so `process_tls_records` advances to `WriteTraffic`.
                        while let Some(res) = reader.next_record() {
                            let rec = res.map_err(tls_err)?;
                            this.rx_plain.extend_from_slice(rec.payload);
                        }
                    }
                    ConnectionState::PeerClosed => {
                        // Edge-triggered: client closed its write half, but server may continue
                        // writing application data on the next `process_tls_records` call.
                        this.peer_closed = true;
                    }
                    ConnectionState::Closed => {
                        this.peer_closed = true;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "TLS connection is fully closed",
                        )));
                    }
                    _ => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "TLS connection not ready for writing",
                        )));
                    }
                }
            }
        };

        if io_would_block {
            return Poll::Ready(Ok(encrypted_plain));
        }
        // Immediately write the contiguous encrypted slab to the transport in one syscall.
        match this.poll_flush_tx(cx) {
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(encrypted_plain)),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
        }
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let first_non_empty = match bufs.iter().position(|s| !s.is_empty()) {
            Some(idx) => idx,
            None => return Poll::Ready(Ok(0)),
        };
        if first_non_empty + 1 == bufs.len() {
            return self.poll_write(cx, &bufs[first_non_empty]);
        }

        let this = self.as_mut().get_mut();
        let total_plain: usize = bufs[first_non_empty..].iter().map(|s| s.len()).sum();
        let io_would_block = match this.prepare_tx_slab(cx, total_plain) {
            Poll::Ready(Ok(blocked)) => blocked,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Pending => return Poll::Pending,
        };

        // Pack multiple `IoSlice`s directly into `tx_cipher` before flushing once.
        let mut total_encrypted = 0usize;
        if let TlsEngine::Direct(direct) = &mut this.engine {
            reset_tx_if_empty(&mut this.tx_pos, &mut this.tx_filled);
            for slice in &bufs[first_non_empty..] {
                if slice.is_empty() {
                    continue;
                }
                if this.tx_cipher.len() - this.tx_filled < TLS_RECORD_MAX_WIRE
                    && total_encrypted > 0
                {
                    break;
                }
                let n = match direct.encrypt_app_data(
                    slice,
                    &mut this.tx_cipher,
                    &mut this.tx_filled,
                ) {
                    Ok(n) => n,
                    Err(err) => return Poll::Ready(Err(err)),
                };
                total_encrypted += n;
                if n < slice.len() {
                    break;
                }
            }
        } else {
            for slice in &bufs[first_non_empty..] {
                if slice.is_empty() {
                    continue;
                }
                if this.tx_cipher.len() - this.tx_filled < TLS_RECORD_MAX_WIRE
                    && total_encrypted > 0
                {
                    break;
                }
                let TlsEngine::Rustls(conn) = &mut this.engine else {
                    unreachable!();
                };
                let UnbufferedStatus { discard, state } = conn.process_tls_records(&mut []);
                debug_assert_eq!(discard, 0);
                match state {
                    Ok(ConnectionState::WriteTraffic(mut writer)) => {
                        reset_tx_if_empty(&mut this.tx_pos, &mut this.tx_filled);
                        let avail = this.tx_cipher.len() - this.tx_filled;
                        let max_plain = max_plaintext_for_cipher_space(avail);
                        if max_plain == 0 {
                            if total_encrypted > 0 {
                                break;
                            }
                            this.tx_cipher
                                .resize(this.tx_filled + TLS_RECORD_MAX_WIRE, 0);
                        }
                        let avail = this.tx_cipher.len() - this.tx_filled;
                        let to_encrypt = slice
                            .len()
                            .min(max_plaintext_for_cipher_space(avail).max(1));
                        match writer
                            .encrypt(&slice[..to_encrypt], &mut this.tx_cipher[this.tx_filled..])
                        {
                            Ok(written) => {
                                this.tx_filled += written;
                                total_encrypted += to_encrypt;
                            }
                            Err(EncryptError::InsufficientSize(req)) => {
                                this.tx_cipher.resize(this.tx_filled + req.required_size, 0);
                                let written = writer
                                    .encrypt(
                                        &slice[..to_encrypt],
                                        &mut this.tx_cipher[this.tx_filled..],
                                    )
                                    .map_err(|e| io::Error::other(e.to_string()))?;
                                this.tx_filled += written;
                                total_encrypted += to_encrypt;
                            }
                            Err(EncryptError::EncryptExhausted) => {
                                if total_encrypted > 0 {
                                    break;
                                }
                                return Poll::Ready(Err(io::Error::other(
                                    "TLS traffic encrypter exhausted",
                                )));
                            }
                        }
                        if to_encrypt < slice.len() {
                            break;
                        }
                    }
                    _ => {
                        if total_encrypted > 0 {
                            break;
                        }
                        return self.poll_write(cx, slice);
                    }
                }
            }
        }

        if io_would_block {
            return Poll::Ready(Ok(total_encrypted));
        }
        match this.poll_flush_tx(cx) {
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(total_encrypted)),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_tx(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.io).poll_flush(cx),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => {
                this.record_tx_writer_waker(cx);
                Poll::Pending
            }
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();

        match this.poll_flush_tx(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Pending => {
                this.record_tx_writer_waker(cx);
                return Poll::Pending;
            }
        }

        if !this.close_notify_queued {
            match &mut this.engine {
                TlsEngine::Direct(direct) => {
                    reset_tx_if_empty(&mut this.tx_pos, &mut this.tx_filled);
                    if let Err(err) =
                        direct.encrypt_close_notify(&mut this.tx_cipher, &mut this.tx_filled)
                    {
                        return Poll::Ready(Err(err));
                    }
                    this.close_notify_queued = true;
                }
                TlsEngine::Rustls(conn) => loop {
                    let UnbufferedStatus { discard, state } = conn.process_tls_records(&mut []);
                    debug_assert_eq!(discard, 0);
                    match state {
                        Ok(ConnectionState::WriteTraffic(mut writer)) => {
                            reset_tx_if_empty(&mut this.tx_pos, &mut this.tx_filled);
                            if this.tx_cipher.len() < this.tx_filled + 128 {
                                this.tx_cipher.resize(this.tx_filled + 128, 0);
                            }
                            match writer.queue_close_notify(&mut this.tx_cipher[this.tx_filled..]) {
                                Ok(written) => this.tx_filled += written,
                                Err(EncryptError::InsufficientSize(req)) => {
                                    this.tx_cipher.resize(this.tx_filled + req.required_size, 0);
                                    if let Ok(written) = writer
                                        .queue_close_notify(&mut this.tx_cipher[this.tx_filled..])
                                    {
                                        this.tx_filled += written;
                                    }
                                }
                                Err(_) => {}
                            }
                            this.close_notify_queued = true;
                            break;
                        }
                        Ok(ConnectionState::EncodeTlsData(encoder)) => {
                            if let Err(err) = encode_tls_into(
                                &mut this.tx_cipher,
                                &mut this.tx_pos,
                                &mut this.tx_filled,
                                encoder,
                            ) {
                                return Poll::Ready(Err(err));
                            }
                        }
                        Ok(ConnectionState::TransmitTlsData(tx)) => {
                            tx.done();
                        }
                        Ok(ConnectionState::ReadTraffic(mut reader)) => {
                            while let Some(Ok(rec)) = reader.next_record() {
                                this.rx_plain.extend_from_slice(rec.payload);
                            }
                        }
                        _ => {
                            this.close_notify_queued = true;
                            break;
                        }
                    }
                },
            }
        }

        match this.poll_flush_tx(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Pending => {
                this.record_tx_writer_waker(cx);
                return Poll::Pending;
            }
        }

        match Pin::new(&mut this.io).poll_shutdown(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::NotConnected => {
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }
}
