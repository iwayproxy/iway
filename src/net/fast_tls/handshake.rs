use std::io;
use std::sync::Arc;

use rustls::server::UnbufferedServerConnection;
use rustls::unbuffered::{ConnectionState, EncodeError, UnbufferedStatus};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::direct::DirectTlsEngine;
use super::stream::TlsEngine;
use super::{
    FastTlsStream, MAX_HANDSHAKE_BUF, acquire_hs_rx, acquire_hs_tx, release_hs_rx, release_hs_tx,
    tls_err,
};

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
                ConnectionState::PeerClosed => {
                    if conn.is_handshaking() {
                        let _ = flush_slice(&mut io, &bufs.tx[tx_pos..tx_filled]).await;
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "TLS peer closed during handshake",
                        ));
                    }
                    peer_closed = true;
                    handshake_done = true;
                }
                ConnectionState::Closed => {
                    let _ = flush_slice(&mut io, &bufs.tx[tx_pos..tx_filled]).await;
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "TLS connection closed during handshake",
                    ));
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
                // Drain any post-handshake server messages (such as TLS 1.3 NewSessionTicket)
                // before flushing and handing off to `DirectTlsEngine` so `sendable_tls` is
                // guaranteed empty for `dangerous_into_kernel_connection()`.
                loop {
                    let UnbufferedStatus {
                        discard: d,
                        state: post,
                    } = conn.process_tls_records(&mut []);
                    debug_assert_eq!(d, 0);
                    match post.map_err(tls_err)? {
                        ConnectionState::EncodeTlsData(encoder) => {
                            encode_handshake_tls_data(&mut bufs.tx, &mut tx_filled, encoder);
                        }
                        ConnectionState::TransmitTlsData(tx) => {
                            tx.done();
                        }
                        ConnectionState::ReadTraffic(mut reader) => {
                            while let Some(res) = reader.next_record() {
                                let rec = res.map_err(tls_err)?;
                                rx_plain.extend_from_slice(rec.payload);
                            }
                        }
                        ConnectionState::PeerClosed | ConnectionState::Closed => {
                            peer_closed = true;
                            break;
                        }
                        ConnectionState::WriteTraffic(_) => break,
                        _ => break,
                    }
                }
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
                let engine = if !peer_closed {
                    match DirectTlsEngine::try_extract(conn, self.config.enable_secret_extraction)?
                    {
                        Ok(direct) => TlsEngine::Direct(Box::new(direct)),
                        Err(rustls_conn) => TlsEngine::Rustls(Box::new(rustls_conn)),
                    }
                } else {
                    TlsEngine::Rustls(Box::new(conn))
                };
                let (rx_cipher, tx_cipher) = bufs.into_parts();
                return Ok(FastTlsStream {
                    io,
                    engine,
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
                    tx_writer_waiting: None,
                });
            }

            if need_read {
                if rx_pos > 0 {
                    let rem = bufs.rx.len() - rx_pos;
                    bufs.rx.copy_within(rx_pos.., 0);
                    bufs.rx.truncate(rem);
                    rx_pos = 0;
                }
                let max_read = MAX_HANDSHAKE_BUF.saturating_sub(bufs.rx.len());
                if max_read == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "TLS handshake exceeded maximum buffer size",
                    ));
                }
                if bufs.rx.capacity() == bufs.rx.len() {
                    bufs.rx.reserve_exact(max_read.min(4096));
                }
                let n = (&mut io)
                    .take(max_read as u64)
                    .read_buf(&mut bufs.rx)
                    .await?;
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
