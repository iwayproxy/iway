//! High-throughput, zero-thrash TLS 1.3 server stream built directly on
//! `rustls::server::UnbufferedServerConnection`.
//!
//! Why this beats `tokio_rustls::TlsStream` (`rustls::ServerConnection`) by 2–4x on bulk relays:
//! 1. Standard `rustls::ServerConnection` uses `DeframerVecBuffer::READ_SIZE = 4096` and calls
//!    `shrink_to(4096)` after every record — causing 5 `read(2)` syscalls + 5 reallocs/zero-fills
//!    per 16 KiB TLS record. `FastTlsStream` reads up to 256 KiB (~16 TLS records) in a single
//!    syscall into a pooled slab buffer that is never shrunk.
//! 2. Standard `rustls` allocates a fresh `Vec<u8>` per 16 KiB encrypted record in `ChunkVecBuffer`.
//!    `FastTlsStream` encrypts entire 256 KiB batches directly into a single contiguous pooled
//!    320 KiB ciphertext slab (zero per-record heap allocations) and flushes in one `write(2)`.
//! 3. `poll_read` drains multiple decrypted records directly into the caller's `ReadBuf` without
//!    bouncing through an extra intermediate buffer when space is available.

use std::cell::RefCell;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use crate::common::buf_pool;
use rustls::server::UnbufferedServerConnection;
use rustls::unbuffered::{ConnectionState, EncodeError, EncryptError, UnbufferedStatus};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const HANDSHAKE_RX_CAP: usize = 16 * 1024;
const HANDSHAKE_TX_CAP: usize = 16 * 1024;
pub(crate) const MAX_HANDSHAKE_BUF: usize = 64 * 1024;

const BULK_RX_CIPHER_CAP: usize = 256 * 1024;
const BULK_TX_CIPHER_CAP: usize = 320 * 1024;
const TLS_RECORD_MAX_PLAINTEXT: usize = 16 * 1024;
const TLS_RECORD_OVERHEAD: usize = 22; // 5B header + 1B inner content type + 16B AEAD tag
const TLS_RECORD_MAX_WIRE: usize = TLS_RECORD_MAX_PLAINTEXT + TLS_RECORD_OVERHEAD;
const MAX_PLAIN_PER_ENCRYPT: usize = 256 * 1024;

const POOL_MAX_SLABS_PER_THREAD: usize = 8;
const MAX_POOLED_SLAB_CAP: usize = 1024 * 1024;
const BULK_PROMOTE_BYTES: usize = 8 * 1024;

thread_local! {
    static TLS_RX_SLAB_POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
    static TLS_TX_SLAB_POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
    static TLS_HS_RX_POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
    static TLS_HS_TX_POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

#[inline]
fn acquire_hs_rx() -> Vec<u8> {
    buf_pool::acquire_cap(&TLS_HS_RX_POOL, HANDSHAKE_RX_CAP)
}

#[inline]
fn acquire_hs_tx() -> Vec<u8> {
    buf_pool::acquire_len(&TLS_HS_TX_POOL, HANDSHAKE_TX_CAP)
}

#[inline]
fn release_hs_rx(buf: Vec<u8>) {
    buf_pool::release_cap(
        &TLS_HS_RX_POOL,
        buf,
        HANDSHAKE_RX_CAP,
        MAX_HANDSHAKE_BUF,
        POOL_MAX_SLABS_PER_THREAD,
    );
}

#[inline]
fn release_hs_tx(buf: Vec<u8>) {
    buf_pool::release_len(
        &TLS_HS_TX_POOL,
        buf,
        HANDSHAKE_TX_CAP,
        MAX_HANDSHAKE_BUF,
        POOL_MAX_SLABS_PER_THREAD,
    );
}

#[inline]
fn acquire_rx_slab(min_cap: usize) -> Vec<u8> {
    buf_pool::acquire_cap(&TLS_RX_SLAB_POOL, min_cap)
}

/// Acquires a pre-initialized TX slab (`len >= min_len`) with zero `memset(0)` on pool hit.
#[inline]
fn acquire_tx_slab(min_len: usize) -> Vec<u8> {
    buf_pool::acquire_len(&TLS_TX_SLAB_POOL, min_len)
}

#[inline]
fn release_rx_slab(buf: Vec<u8>) {
    buf_pool::release_cap(
        &TLS_RX_SLAB_POOL,
        buf,
        BULK_RX_CIPHER_CAP,
        MAX_POOLED_SLAB_CAP,
        POOL_MAX_SLABS_PER_THREAD,
    );
}

#[inline]
fn release_tx_slab(buf: Vec<u8>) {
    buf_pool::release_len(
        &TLS_TX_SLAB_POOL,
        buf,
        BULK_TX_CIPHER_CAP,
        MAX_POOLED_SLAB_CAP,
        POOL_MAX_SLABS_PER_THREAD,
    );
}

#[inline]
fn tls_err(err: rustls::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, err)
}

#[inline]
fn max_plaintext_for_cipher_space(avail_cipher: usize) -> usize {
    let full_records = avail_cipher / TLS_RECORD_MAX_WIRE;
    if full_records > 0 {
        (full_records * TLS_RECORD_MAX_PLAINTEXT).min(MAX_PLAIN_PER_ENCRYPT)
    } else {
        avail_cipher.saturating_sub(TLS_RECORD_OVERHEAD)
    }
}

/// RAII guard ensuring handshake buffers return to the shared thread-local pool on any early
/// exit (client abort, handshake error, timeout, or task cancellation). Shared across both
/// userspace `FastTlsAcceptor` and Linux kTLS handshakes to keep pooled pages warm and avoid
/// duplicate per-thread buffers.
pub(crate) struct HandshakeBufs {
    pub(crate) rx: Vec<u8>,
    pub(crate) tx: Vec<u8>,
}

impl HandshakeBufs {
    #[inline]
    pub(crate) fn acquire() -> Self {
        Self {
            rx: acquire_hs_rx(),
            tx: acquire_hs_tx(),
        }
    }

    #[inline]
    pub(crate) fn into_parts(mut self) -> (Vec<u8>, Vec<u8>) {
        (std::mem::take(&mut self.rx), std::mem::take(&mut self.tx))
    }
}

/// Encodes a single rustls handshake message into `tx[tx_filled..]`, growing the buffer only
/// if `EncodeError::InsufficientSize` is returned.
#[inline]
pub(crate) fn encode_handshake_tls_data(
    tx: &mut Vec<u8>,
    tx_filled: &mut usize,
    mut encoder: rustls::unbuffered::EncodeTlsData<'_, rustls::server::ServerConnectionData>,
) {
    loop {
        match encoder.encode(&mut tx[*tx_filled..]) {
            Ok(written) => {
                *tx_filled += written;
                return;
            }
            Err(EncodeError::InsufficientSize(req)) => {
                tx.resize(*tx_filled + req.required_size, 0);
            }
            Err(EncodeError::AlreadyEncoded) => return,
        }
    }
}

impl Drop for HandshakeBufs {
    fn drop(&mut self) {
        release_hs_rx(std::mem::take(&mut self.rx));
        release_hs_tx(std::mem::take(&mut self.tx));
    }
}

/// High-throughput TLS 1.3 server acceptor producing [`FastTlsStream`]s.
#[derive(Clone)]
pub struct FastTlsAcceptor {
    config: Arc<rustls::ServerConfig>,
}

impl FastTlsAcceptor {
    pub fn new(config: Arc<rustls::ServerConfig>) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &Arc<rustls::ServerConfig> {
        &self.config
    }

    /// Performs the TLS 1.3 server handshake over `io` using `UnbufferedServerConnection`
    /// and returns a ready-to-stream [`FastTlsStream`].
    pub async fn accept<S>(&self, mut io: S) -> io::Result<FastTlsStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut conn =
            UnbufferedServerConnection::new(Arc::clone(&self.config)).map_err(tls_err)?;
        let mut bufs = HandshakeBufs::acquire();
        let mut rx_pos = 0usize;
        let mut tx_pos = 0usize;
        let mut tx_filled = 0usize;
        let mut rx_plain = Vec::new();
        let mut peer_closed = false;

        loop {
            let UnbufferedStatus { mut discard, state } =
                conn.process_tls_records(&mut bufs.rx[rx_pos..]);
            let state = match state {
                Ok(state) => state,
                Err(err) => {
                    rx_pos += discard;
                    // Best-effort flush any fatal TLS alert queued by rustls before returning.
                    let _ = flush_slice(&mut io, &bufs.tx[tx_pos..tx_filled]).await;
                    let _ = rx_pos;
                    return Err(tls_err(err));
                }
            };

            let mut need_flush = false;
            let mut need_read = false;
            let mut handshake_done = false;

            match state {
                ConnectionState::EncodeTlsData(encoder) => {
                    encode_handshake_tls_data(&mut bufs.tx, &mut tx_filled, encoder);
                }
                ConnectionState::TransmitTlsData(tx) => {
                    // Coalesce consecutive handshake records (ServerHello..ServerFinished) in
                    // `bufs.tx` and flush once when waiting on peer input or completing the flight.
                    tx.done();
                }
                ConnectionState::BlockedHandshake => {
                    need_flush = true;
                    need_read = true;
                }
                ConnectionState::ReadTraffic(mut reader) => {
                    while let Some(res) = reader.next_record() {
                        let rec = res.map_err(tls_err)?;
                        discard += rec.discard;
                        rx_plain.extend_from_slice(rec.payload);
                    }
                    handshake_done = true;
                }
                ConnectionState::ReadEarlyData(mut reader) => {
                    while let Some(res) = reader.next_record() {
                        let rec = res.map_err(tls_err)?;
                        discard += rec.discard;
                        rx_plain.extend_from_slice(rec.payload);
                    }
                }
                ConnectionState::WriteTraffic(_) => {
                    handshake_done = true;
                }
                ConnectionState::PeerClosed | ConnectionState::Closed => {
                    peer_closed = true;
                    handshake_done = true;
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Unsupported TLS handshake state",
                    ));
                }
            }

            if discard > 0 {
                rx_pos += discard;
                if rx_pos >= bufs.rx.len() {
                    bufs.rx.clear();
                    rx_pos = 0;
                }
            }

            if need_flush && tx_pos < tx_filled {
                flush_slice(&mut io, &bufs.tx[tx_pos..tx_filled]).await?;
                tx_pos = 0;
                tx_filled = 0;
            }

            if handshake_done {
                if tx_pos < tx_filled {
                    flush_slice(&mut io, &bufs.tx[tx_pos..tx_filled]).await?;
                    tx_pos = 0;
                    tx_filled = 0;
                }
                // Compact any unread pipelined ciphertext to index 0 before entering data mode.
                if rx_pos > 0 {
                    let rem = bufs.rx.len() - rx_pos;
                    bufs.rx.copy_within(rx_pos.., 0);
                    bufs.rx.truncate(rem);
                    rx_pos = 0;
                }
                let (rx_cipher, tx_cipher) = bufs.into_parts();
                return Ok(FastTlsStream {
                    io,
                    conn,
                    rx_cipher,
                    rx_pos,
                    tx_cipher,
                    tx_pos,
                    tx_filled,
                    rx_plain,
                    rx_plain_pos: 0,
                    rx_bytes: 0,
                    tx_bytes: 0,
                    peer_closed,
                    peer_eof: false,
                    rx_needs_more: false,
                    close_notify_queued: false,
                    bulk_rx_promoted: false,
                    bulk_tx_promoted: false,
                });
            }

            if need_read {
                if rx_pos > 0 {
                    let rem = bufs.rx.len() - rx_pos;
                    bufs.rx.copy_within(rx_pos.., 0);
                    bufs.rx.truncate(rem);
                    rx_pos = 0;
                }
                if bufs.rx.len() >= MAX_HANDSHAKE_BUF {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "TLS handshake exceeded maximum buffer size",
                    ));
                }
                if bufs.rx.capacity() == bufs.rx.len() {
                    bufs.rx.reserve(4096);
                }
                let n = io.read_buf(&mut bufs.rx).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "TLS handshake EOF",
                    ));
                }
            }
        }
    }
}

async fn flush_slice<S: AsyncWrite + Unpin>(io: &mut S, data: &[u8]) -> io::Result<()> {
    if !data.is_empty() {
        io.write_all(data).await?;
        io.flush().await?;
    }
    Ok(())
}

/// High-throughput TLS 1.3 stream backed by `rustls::server::UnbufferedServerConnection`
/// and thread-local 256 KiB / 320 KiB slab buffers.
pub struct FastTlsStream<S> {
    io: S,
    conn: UnbufferedServerConnection,
    rx_cipher: Vec<u8>,
    rx_pos: usize,
    tx_cipher: Vec<u8>,
    tx_pos: usize,
    tx_filled: usize,
    rx_plain: Vec<u8>,
    rx_plain_pos: usize,
    rx_bytes: usize,
    tx_bytes: usize,
    peer_closed: bool,
    peer_eof: bool,
    rx_needs_more: bool,
    close_notify_queued: bool,
    bulk_rx_promoted: bool,
    bulk_tx_promoted: bool,
}

impl<S> Drop for FastTlsStream<S> {
    fn drop(&mut self) {
        let rx = std::mem::take(&mut self.rx_cipher);
        let tx = std::mem::take(&mut self.tx_cipher);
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
    }
}

impl<S> FastTlsStream<S> {
    #[inline]
    pub fn negotiated_kx(&self) -> Option<rustls::NamedGroup> {
        self.conn.negotiated_key_exchange_group().map(|g| g.name())
    }

    #[inline]
    pub fn negotiated_cipher(&self) -> Option<rustls::CipherSuite> {
        self.conn.negotiated_cipher_suite().map(|s| s.suite())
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
    fn compact_rx_if_needed(&mut self) {
        if self.rx_pos == 0 {
            return;
        }
        let rem = self.rx_cipher.len() - self.rx_pos;
        if rem == 0 {
            self.rx_cipher.clear();
            self.rx_pos = 0;
        } else if self.rx_cipher.capacity() - self.rx_cipher.len() < 32 * 1024 {
            self.rx_cipher.copy_within(self.rx_pos.., 0);
            self.rx_cipher.truncate(rem);
            self.rx_pos = 0;
        }
    }

    #[inline]
    fn ensure_bulk_rx_slab(&mut self) {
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
    fn ensure_bulk_tx_slab(&mut self) {
        if !self.bulk_tx_promoted {
            let mut slab = acquire_tx_slab(BULK_TX_CIPHER_CAP);
            let pending = self.tx_filled - self.tx_pos;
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

#[inline]
fn reset_tx_if_empty(tx_pos: &mut usize, tx_filled: &mut usize) {
    if *tx_pos == *tx_filled {
        *tx_pos = 0;
        *tx_filled = 0;
    }
}

fn encode_tls_into(
    tx_cipher: &mut Vec<u8>,
    tx_pos: &mut usize,
    tx_filled: &mut usize,
    mut encoder: rustls::unbuffered::EncodeTlsData<'_, rustls::server::ServerConnectionData>,
) {
    reset_tx_if_empty(tx_pos, tx_filled);
    loop {
        if tx_cipher.len() < *tx_filled + 256 {
            let next = (*tx_filled + 4096).max(tx_cipher.len() * 2);
            tx_cipher.resize(next, 0);
        }
        match encoder.encode(&mut tx_cipher[*tx_filled..]) {
            Ok(written) => {
                *tx_filled += written;
                return;
            }
            Err(EncodeError::InsufficientSize(req)) => {
                tx_cipher.resize(*tx_filled + req.required_size, 0);
            }
            Err(EncodeError::AlreadyEncoded) => return,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> FastTlsStream<S> {
    /// Non-blocking drain of buffered `tx_cipher` into `self.io`.
    fn poll_flush_tx(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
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
            match self.poll_flush_tx(cx) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(false)),
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                Poll::Pending => {
                    if self.tx_pos > 0
                        && (self.tx_cipher.len() - self.tx_filled < TLS_RECORD_MAX_WIRE * 4
                            || self.tx_pos >= self.tx_filled / 2)
                    {
                        let rem = self.tx_filled - self.tx_pos;
                        self.tx_cipher.copy_within(self.tx_pos..self.tx_filled, 0);
                        self.tx_pos = 0;
                        self.tx_filled = rem;
                    }
                    let min_needed = incoming_plain
                        .saturating_add(TLS_RECORD_OVERHEAD)
                        .min(TLS_RECORD_MAX_WIRE);
                    if self.tx_cipher.len() - self.tx_filled < min_needed {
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
    fn has_complete_rx_record(&self) -> bool {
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
    fn poll_read_cipher(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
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
                    && let Poll::Ready(Err(err)) = this.poll_flush_tx(cx)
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

            let UnbufferedStatus { mut discard, state } = this
                .conn
                .process_tls_records(&mut this.rx_cipher[this.rx_pos..]);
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
                    encode_tls_into(
                        &mut this.tx_cipher,
                        &mut this.tx_pos,
                        &mut this.tx_filled,
                        encoder,
                    );
                }
                ConnectionState::TransmitTlsData(tx) => {
                    tx.done();
                    let _ = this.poll_flush_tx(cx);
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
                    && let Poll::Ready(Err(err)) = this.poll_flush_tx(cx)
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

        // Drive control states until we reach `WriteTraffic`.
        let encrypted_plain = loop {
            // Note: we pass an empty slice so `poll_write` never silently consumes/drops RX bytes
            // that `poll_read` hasn't drained yet; we only drive TX / control states here.
            let UnbufferedStatus { discard, state } = this.conn.process_tls_records(&mut []);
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
                    let to_encrypt = buf.len().min(max_plaintext_for_cipher_space(avail).max(1));
                    match writer.encrypt(&buf[..to_encrypt], &mut this.tx_cipher[this.tx_filled..])
                    {
                        Ok(written) => {
                            this.tx_filled += written;
                            break to_encrypt;
                        }
                        Err(EncryptError::InsufficientSize(req)) => {
                            this.tx_cipher.resize(this.tx_filled + req.required_size, 0);
                            let written = writer
                                .encrypt(&buf[..to_encrypt], &mut this.tx_cipher[this.tx_filled..])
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
                    encode_tls_into(
                        &mut this.tx_cipher,
                        &mut this.tx_pos,
                        &mut this.tx_filled,
                        encoder,
                    );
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
        for slice in &bufs[first_non_empty..] {
            if slice.is_empty() {
                continue;
            }
            if this.tx_cipher.len() - this.tx_filled < TLS_RECORD_MAX_WIRE && total_encrypted > 0 {
                break;
            }
            let UnbufferedStatus { discard, state } = this.conn.process_tls_records(&mut []);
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
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();

        match this.poll_flush_tx(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Pending => return Poll::Pending,
        }

        if !this.close_notify_queued {
            loop {
                let UnbufferedStatus { discard, state } = this.conn.process_tls_records(&mut []);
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
                                if let Ok(written) =
                                    writer.queue_close_notify(&mut this.tx_cipher[this.tx_filled..])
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
                        encode_tls_into(
                            &mut this.tx_cipher,
                            &mut this.tx_pos,
                            &mut this.tx_filled,
                            encoder,
                        );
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
            }
        }

        match this.poll_flush_tx(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Pending => return Poll::Pending,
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum FlushOutcome {
    /// All slices were accepted by `upstream` immediately.
    Complete,
    /// `upstream` accepted a partial write (`Poll::Ready(Ok(n))`) and the remainder was
    /// spilled to `rx_plain`. No waker was registered yet; caller must continue and poll
    /// `upstream` again before returning `Poll::Pending`.
    PartialSpilled,
    /// `upstream` returned `Poll::Pending` (waker registered) and slices were spilled to
    /// `rx_plain`.
    PendingSpilled,
}

/// Flushes a batch of in-place decrypted TLS record slices directly into `upstream` via a
/// single `write_vectored` (`writev(2)`) syscall, spilling only any unwritten tail on
/// backpressure into `rx_plain`.
fn flush_decrypted_slices_to_upstream<U: AsyncWrite + Unpin>(
    cx: &mut Context<'_>,
    upstream: &mut U,
    slices: &[io::IoSlice<'_>],
    rx_plain: &mut Vec<u8>,
    bytes_forwarded: &mut u64,
    need_flush: &mut bool,
) -> io::Result<FlushOutcome> {
    if slices.is_empty() {
        return Ok(FlushOutcome::Complete);
    }
    let write_res = if slices.len() == 1 {
        Pin::new(&mut *upstream).poll_write(cx, &slices[0])
    } else {
        Pin::new(&mut *upstream).poll_write_vectored(cx, slices)
    };
    match write_res {
        Poll::Ready(Ok(0)) => Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "write zero byte into upstream during FastTls relay",
        )),
        Poll::Ready(Ok(n)) => {
            *bytes_forwarded = bytes_forwarded.wrapping_add(n as u64);
            *need_flush = true;
            let mut skip = n;
            let mut spilled = false;
            for slice in slices {
                let len = slice.len();
                if skip >= len {
                    skip -= len;
                } else {
                    rx_plain.extend_from_slice(&slice[skip..]);
                    skip = 0;
                    spilled = true;
                }
            }
            Ok(if spilled {
                FlushOutcome::PartialSpilled
            } else {
                FlushOutcome::Complete
            })
        }
        Poll::Ready(Err(err)) => Err(err),
        Poll::Pending => {
            for slice in slices {
                rx_plain.extend_from_slice(slice);
            }
            Ok(FlushOutcome::PendingSpilled)
        }
    }
}

struct FastTlsUploadState {
    bytes_forwarded: u64,
    need_flush: bool,
    flushing: bool,
    shutdown_done: bool,
}

impl FastTlsUploadState {
    fn new() -> Self {
        Self {
            bytes_forwarded: 0,
            need_flush: false,
            flushing: false,
            shutdown_done: false,
        }
    }

    fn poll_forward<S, U>(
        &mut self,
        cx: &mut Context<'_>,
        tls: &mut FastTlsStream<S>,
        upstream: &mut U,
    ) -> Poll<io::Result<()>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
        U: AsyncWrite + Unpin,
    {
        const MAX_IOV: usize = 32;
        self.flushing = false;

        loop {
            // 1. Drain any spillover plaintext from a prior partial write or handshake pipelining.
            while tls.rx_plain_pos < tls.rx_plain.len() {
                match Pin::new(&mut *upstream).poll_write(cx, &tls.rx_plain[tls.rx_plain_pos..]) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "write zero byte into upstream during FastTls relay",
                        )));
                    }
                    Poll::Ready(Ok(n)) => {
                        tls.rx_plain_pos += n;
                        self.bytes_forwarded = self.bytes_forwarded.wrapping_add(n as u64);
                        self.need_flush = true;
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            if tls.rx_plain_pos > 0 {
                tls.rx_plain.clear();
                tls.rx_plain_pos = 0;
            }

            if tls.peer_closed {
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
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                }
            }

            // 2. Pull fresh ciphertext from client TCP if rx_cipher is empty or holds only an
            //    already-known incomplete trailing TLS record.
            if tls.rx_pos >= tls.rx_cipher.len() || tls.rx_needs_more {
                if tls.tx_pos < tls.tx_filled
                    && let Poll::Ready(Err(err)) = tls.poll_flush_tx(cx)
                {
                    return Poll::Ready(Err(err));
                }
                if tls.peer_eof {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "peer closed connection without sending TLS close_notify",
                    )));
                }
                match tls.poll_read_cipher(cx) {
                    Poll::Ready(Ok(0)) => {
                        tls.peer_eof = true;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "peer closed connection without sending TLS close_notify",
                        )));
                    }
                    Poll::Ready(Ok(_)) => {}
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => {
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
                }
            }

            // 3. Decrypt in-place inside `tls.rx_cipher` and record `(offset, len)` spans
            //    without borrowing `reader`, then writev directly from `tls.rx_cipher` into
            //    `upstream` with zero intermediate plaintext buffer allocation or memcpy.
            //    If rustls yields a payload outside `tls.rx_cipher` (e.g. an internal buffer),
            //    write it directly to `upstream` (zero-copy when no prior spans are queued) or
            //    preserve exact byte ordering via `external_buf`.
            #[derive(Clone, Copy)]
            enum DecryptedSpan {
                Cipher(usize, usize),
                External(usize, usize),
            }

            let base_ptr = tls.rx_cipher.as_ptr() as usize;
            let base_end = base_ptr + tls.rx_cipher.len();
            let mut spans = [DecryptedSpan::Cipher(0, 0); MAX_IOV];
            let mut span_count = 0usize;
            let mut overflow_spans: Vec<DecryptedSpan> = Vec::new();
            let mut external_buf: Vec<u8> = Vec::new();
            let mut flush_outcome = FlushOutcome::Complete;
            let mut write_err: Option<io::Error> = None;

            let UnbufferedStatus { mut discard, state } = tls
                .conn
                .process_tls_records(&mut tls.rx_cipher[tls.rx_pos..]);
            let state = match state {
                Ok(state) => state,
                Err(err) => {
                    tls.rx_pos += discard;
                    if tls.rx_pos >= tls.rx_cipher.len() {
                        tls.rx_cipher.clear();
                        tls.rx_pos = 0;
                    }
                    return Poll::Ready(Err(tls_err(err)));
                }
            };

            let mut handle_payload = |payload: &[u8]| -> bool {
                if payload.is_empty() {
                    return true;
                }
                let ptr = payload.as_ptr() as usize;
                let in_rx_cipher = ptr >= base_ptr
                    && ptr
                        .checked_add(payload.len())
                        .is_some_and(|end| end <= base_end);
                if in_rx_cipher && flush_outcome == FlushOutcome::Complete {
                    let span = DecryptedSpan::Cipher(ptr - base_ptr, payload.len());
                    if span_count < MAX_IOV {
                        spans[span_count] = span;
                        span_count += 1;
                    } else {
                        overflow_spans.push(span);
                    }
                } else if span_count == 0 {
                    if flush_outcome != FlushOutcome::Complete {
                        tls.rx_plain.extend_from_slice(payload);
                    } else {
                        match flush_decrypted_slices_to_upstream(
                            cx,
                            upstream,
                            &[io::IoSlice::new(payload)],
                            &mut tls.rx_plain,
                            &mut self.bytes_forwarded,
                            &mut self.need_flush,
                        ) {
                            Ok(outcome) => flush_outcome = outcome,
                            Err(err) => {
                                write_err = Some(err);
                                return false;
                            }
                        }
                    }
                } else {
                    let off = external_buf.len();
                    external_buf.extend_from_slice(payload);
                    let span = DecryptedSpan::External(off, payload.len());
                    if span_count < MAX_IOV {
                        spans[span_count] = span;
                        span_count += 1;
                    } else {
                        overflow_spans.push(span);
                    }
                }
                true
            };

            let mut need_more_cipher = false;
            match state {
                ConnectionState::ReadTraffic(mut reader) => {
                    while let Some(res) = reader.next_record() {
                        let rec = match res {
                            Ok(rec) => rec,
                            Err(err) => {
                                tls.rx_pos += discard;
                                return Poll::Ready(Err(tls_err(err)));
                            }
                        };
                        discard += rec.discard;
                        if !handle_payload(rec.payload) {
                            break;
                        }
                    }
                }
                ConnectionState::ReadEarlyData(mut reader) => {
                    while let Some(res) = reader.next_record() {
                        let rec = match res {
                            Ok(rec) => rec,
                            Err(err) => {
                                tls.rx_pos += discard;
                                return Poll::Ready(Err(tls_err(err)));
                            }
                        };
                        discard += rec.discard;
                        if !handle_payload(rec.payload) {
                            break;
                        }
                    }
                }
                ConnectionState::EncodeTlsData(encoder) => {
                    encode_tls_into(
                        &mut tls.tx_cipher,
                        &mut tls.tx_pos,
                        &mut tls.tx_filled,
                        encoder,
                    );
                }
                ConnectionState::TransmitTlsData(tx) => {
                    tx.done();
                    let _ = tls.poll_flush_tx(cx);
                }
                ConnectionState::PeerClosed | ConnectionState::Closed => {
                    tls.peer_closed = true;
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

            if let Some(err) = write_err {
                tls.rx_pos += discard;
                return Poll::Ready(Err(err));
            }

            if span_count > 0 {
                let mut slices = [io::IoSlice::new(&[]); MAX_IOV];
                for (dst, &span) in slices.iter_mut().zip(&spans[..span_count]) {
                    *dst = match span {
                        DecryptedSpan::Cipher(off, len) => {
                            io::IoSlice::new(&tls.rx_cipher[off..off + len])
                        }
                        DecryptedSpan::External(off, len) => {
                            io::IoSlice::new(&external_buf[off..off + len])
                        }
                    };
                }
                match flush_decrypted_slices_to_upstream(
                    cx,
                    upstream,
                    &slices[..span_count],
                    &mut tls.rx_plain,
                    &mut self.bytes_forwarded,
                    &mut self.need_flush,
                ) {
                    Ok(outcome) => flush_outcome = outcome,
                    Err(err) => {
                        tls.rx_pos += discard;
                        return Poll::Ready(Err(err));
                    }
                }
            }
            if !overflow_spans.is_empty() {
                for chunk in overflow_spans.chunks(MAX_IOV) {
                    if flush_outcome != FlushOutcome::Complete {
                        for &span in chunk {
                            let bytes = match span {
                                DecryptedSpan::Cipher(off, len) => &tls.rx_cipher[off..off + len],
                                DecryptedSpan::External(off, len) => &external_buf[off..off + len],
                            };
                            tls.rx_plain.extend_from_slice(bytes);
                        }
                    } else {
                        let mut slices = [io::IoSlice::new(&[]); MAX_IOV];
                        for (dst, &span) in slices.iter_mut().zip(chunk) {
                            *dst = match span {
                                DecryptedSpan::Cipher(off, len) => {
                                    io::IoSlice::new(&tls.rx_cipher[off..off + len])
                                }
                                DecryptedSpan::External(off, len) => {
                                    io::IoSlice::new(&external_buf[off..off + len])
                                }
                            };
                        }
                        match flush_decrypted_slices_to_upstream(
                            cx,
                            upstream,
                            &slices[..chunk.len()],
                            &mut tls.rx_plain,
                            &mut self.bytes_forwarded,
                            &mut self.need_flush,
                        ) {
                            Ok(outcome) => flush_outcome = outcome,
                            Err(err) => {
                                tls.rx_pos += discard;
                                return Poll::Ready(Err(err));
                            }
                        }
                    }
                }
            }

            if discard > 0 {
                tls.rx_pos += discard;
                if tls.rx_pos >= tls.rx_cipher.len() {
                    tls.rx_cipher.clear();
                    tls.rx_pos = 0;
                    tls.rx_needs_more = false;
                } else if !tls.has_complete_rx_record() {
                    tls.rx_needs_more = true;
                }
            }

            match flush_outcome {
                FlushOutcome::PendingSpilled => return Poll::Pending,
                FlushOutcome::PartialSpilled => continue,
                FlushOutcome::Complete => {}
            }
            if tls.peer_closed {
                continue;
            }
            if need_more_cipher {
                tls.rx_needs_more = true;
                if tls.tx_pos < tls.tx_filled
                    && let Poll::Ready(Err(err)) = tls.poll_flush_tx(cx)
                {
                    return Poll::Ready(Err(err));
                }
                if tls.peer_eof {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "peer closed connection without sending TLS close_notify",
                    )));
                }
                match tls.poll_read_cipher(cx) {
                    Poll::Ready(Ok(0)) => {
                        tls.peer_eof = true;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "peer closed connection without sending TLS close_notify",
                        )));
                    }
                    Poll::Ready(Ok(_)) => continue,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => {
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
                }
            }
        }
    }
}

/// Zero-copy-upload bidirectional relay between a [`FastTlsStream`] and an upstream stream.
/// Decrypts incoming TLS 1.3 records in-place inside `tls.rx_cipher` and writes them directly
/// to `upstream` via `write_vectored` (`writev(2)`), eliminating the intermediate upload buffer
/// and memcpy while reusing pooled `AdaptiveCopyBuf` for the download direction.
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
    let mut upload = FastTlsUploadState::new();
    let mut download = crate::net::relay::AdaptiveCopyBuf::new(max_buf);
    let mut half_close = crate::net::relay::HalfCloseDrainTimer::new(
        crate::net::relay::DEFAULT_HALF_CLOSE_DRAIN_TIMEOUT,
    );

    std::future::poll_fn(|cx| {
        let before = upload.bytes_forwarded.wrapping_add(download.bytes_copied);
        let was_flushing = upload.flushing || download.flushing;
        if !upload.shutdown_done
            && let Poll::Ready(Err(err)) = upload.poll_forward(cx, &mut tls, &mut upstream)
        {
            return Poll::Ready(Err(err));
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
            let after = upload.bytes_forwarded.wrapping_add(download.bytes_copied);
            return half_close.poll_drain(cx, after != before, was_flushing);
        }
        Poll::Pending
    })
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::resolver::PeerAwareCertResolver;
    use crate::server::tls::{
        TLS_PROTOCOL_VERSIONS, build_certified_key, build_tls_provider, build_tls_server_config,
        load_certs, load_key,
    };
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use std::path::Path;

    #[derive(Debug)]
    struct AcceptAnyCert(Arc<rustls::crypto::CryptoProvider>);

    impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    fn test_configs() -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let certs = load_certs(&dir.join("server.crt")).unwrap();
        let key = load_key(&dir.join("server.key")).unwrap();
        let resolver = Arc::new(PeerAwareCertResolver::new(
            build_certified_key(certs, key).unwrap(),
        ));
        let server_cfg = Arc::new(build_tls_server_config(resolver).unwrap());
        let provider = build_tls_provider();
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(TLS_PROTOCOL_VERSIONS)
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnyCert(provider)))
                .with_no_client_auth(),
        );
        (server_cfg, client_cfg)
    }

    #[tokio::test]
    async fn fast_tls_stream_round_trips_bulk_bidirectional_and_half_close() {
        let (server_cfg, client_cfg) = test_configs();
        let acceptor = FastTlsAcceptor::new(server_cfg);
        let connector = tokio_rustls::TlsConnector::from(client_cfg);

        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let upload: Vec<u8> = (0..(512 * 1024)).map(|i| (i % 251) as u8).collect();
        let download: Vec<u8> = (0..(512 * 1024)).map(|i| ((i * 7) % 251) as u8).collect();

        let expected_up = upload.clone();
        let send_down = download.clone();
        let server_task = tokio::spawn(async move {
            let mut tls = acceptor.accept(server_io).await.unwrap();
            let mut got = Vec::new();
            tls.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, expected_up);
            tls.write_all(&send_down).await.unwrap();
            tls.shutdown().await.unwrap();
        });

        let mut client = connector
            .connect(ServerName::try_from("localhost").unwrap(), client_io)
            .await
            .unwrap();
        client.write_all(&upload).await.unwrap();
        client.shutdown().await.unwrap();
        let mut got_down = Vec::new();
        client.read_to_end(&mut got_down).await.unwrap();

        server_task.await.unwrap();
        assert_eq!(got_down, download);
    }

    #[tokio::test]
    async fn fast_tls_stream_write_vectored_round_trips_multi_slice_batches() {
        let (server_cfg, client_cfg) = test_configs();
        let acceptor = FastTlsAcceptor::new(server_cfg);
        let connector = tokio_rustls::TlsConnector::from(client_cfg);

        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let part_a = b"HTTP/1.1 200 OK\r\nContent-Length: 98304\r\n\r\n".to_vec();
        let part_b: Vec<u8> = (0..(32 * 1024)).map(|i| (i % 251) as u8).collect();
        let part_c: Vec<u8> = (0..(64 * 1024)).map(|i| ((i * 13) % 251) as u8).collect();

        let mut expected = Vec::with_capacity(part_a.len() + part_b.len() + part_c.len());
        expected.extend_from_slice(&part_a);
        expected.extend_from_slice(&part_b);
        expected.extend_from_slice(&part_c);

        let server_task = tokio::spawn(async move {
            let mut tls = acceptor.accept(server_io).await.unwrap();
            assert!(tls.is_write_vectored());

            let mut slices_storage = [
                io::IoSlice::new(&part_a),
                io::IoSlice::new(&part_b),
                io::IoSlice::new(&part_c),
            ];
            let mut slices: &mut [io::IoSlice<'_>] = &mut slices_storage;
            while !slices.is_empty() {
                let n =
                    std::future::poll_fn(|cx| Pin::new(&mut tls).poll_write_vectored(cx, slices))
                        .await
                        .unwrap();
                assert!(n > 0);
                io::IoSlice::advance_slices(&mut slices, n);
            }
            tls.shutdown().await.unwrap();
        });

        let mut client = connector
            .connect(ServerName::try_from("localhost").unwrap(), client_io)
            .await
            .unwrap();
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();

        server_task.await.unwrap();
        assert_eq!(got, expected);
    }

    #[tokio::test]
    async fn fast_tls_download_over_narrow_backpressured_pipe_transfers_intact() {
        let (server_cfg, client_cfg) = test_configs();
        let acceptor = FastTlsAcceptor::new(server_cfg);
        let connector = tokio_rustls::TlsConnector::from(client_cfg);

        // 4 KiB client transport pipe forces frequent `WouldBlock` partial writes inside
        // `FastTlsStream::prepare_tx_slab` while upstream feeds 1.5 MiB into `relay_tcp`.
        let (client_io, server_io) = tokio::io::duplex(4 * 1024);
        let (proxy_right, mut upstream) = tokio::io::duplex(128 * 1024);
        let download: Vec<u8> = (0..(1536 * 1024))
            .map(|i| ((i * 19 + 5) % 251) as u8)
            .collect();
        let expected = download.clone();

        let upstream_task = tokio::spawn(async move {
            upstream.write_all(&download).await.unwrap();
            upstream.shutdown().await.unwrap();
        });

        let server_task = tokio::spawn(async move {
            let tls = acceptor.accept(server_io).await.unwrap();
            crate::net::relay::relay_tcp(tls, proxy_right, 512 * 1024)
                .await
                .unwrap();
        });

        let mut client = connector
            .connect(ServerName::try_from("localhost").unwrap(), client_io)
            .await
            .unwrap();
        let mut got = Vec::with_capacity(expected.len());
        let mut buf = [0u8; 3000];
        loop {
            let n = client.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        client.shutdown().await.unwrap();

        upstream_task.await.unwrap();
        server_task.await.unwrap();
        assert_eq!(got.len(), expected.len());
        assert_eq!(got, expected);
    }

    #[tokio::test]
    async fn relay_fast_tls_zero_copy_upload_and_download_under_backpressure() {
        let (server_cfg, client_cfg) = test_configs();
        let acceptor = FastTlsAcceptor::new(server_cfg);
        let connector = tokio_rustls::TlsConnector::from(client_cfg);

        // Narrow 4 KiB upstream pipe forces partial vectored writes and spillover into rx_plain.
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (proxy_right, mut upstream) = tokio::io::duplex(4 * 1024);
        let upload: Vec<u8> = (0..(1024 * 1024))
            .map(|i| ((i * 23 + 7) % 251) as u8)
            .collect();
        let download: Vec<u8> = (0..(512 * 1024))
            .map(|i| ((i * 31 + 11) % 251) as u8)
            .collect();
        let expected_up = upload.clone();
        let send_down = download.clone();

        let upstream_task = tokio::spawn(async move {
            let mut got_up = Vec::with_capacity(expected_up.len());
            let mut buf = [0u8; 3000];
            loop {
                let n = upstream.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                got_up.extend_from_slice(&buf[..n]);
            }
            assert_eq!(got_up, expected_up);
            upstream.write_all(&send_down).await.unwrap();
            upstream.shutdown().await.unwrap();
        });

        let server_task = tokio::spawn(async move {
            let tls = acceptor.accept(server_io).await.unwrap();
            relay_fast_tls(tls, proxy_right, 256 * 1024).await.unwrap();
        });

        let mut client = connector
            .connect(ServerName::try_from("localhost").unwrap(), client_io)
            .await
            .unwrap();
        client.write_all(&upload).await.unwrap();
        client.shutdown().await.unwrap();
        let mut got_down = Vec::with_capacity(download.len());
        client.read_to_end(&mut got_down).await.unwrap();

        upstream_task.await.unwrap();
        server_task.await.unwrap();
        assert_eq!(got_down, download);
    }
}
