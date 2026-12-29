use std::io;

use aws_lc_rs::aead::{
    self, AES_128_GCM, AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey,
};
use rustls::kernel::KernelConnection;
use rustls::server::{ServerConnectionData, UnbufferedServerConnection};
use rustls::{CipherSuite, ConnectionTrafficSecrets, NamedGroup};
use tokio::io::ReadBuf;
use zeroize::ZeroizeOnDrop;

use super::{
    TLS_RECORD_MAX_PLAINTEXT, TLS_RECORD_MAX_WIRE, TLS_RECORD_OVERHEAD,
    max_plaintext_for_cipher_space, tls_err,
};

const CONTENT_TYPE_ALERT: u8 = 0x15;
const CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
const CONTENT_TYPE_APPLICATION_DATA: u8 = 0x17;
const TLS_ALERT_LEVEL_WARNING: u8 = 1;
const TLS_ALERT_CLOSE_NOTIFY: u8 = 0;
const TLS_ALERT_USER_CANCELED: u8 = 90;
const TLS_TAG_LEN: usize = 16;
const TLS_HEADER_LEN: usize = 5;
/// RFC 8446 §5.2: TLSCiphertext.length MUST NOT exceed 2^14 + 256.
const TLS13_MAX_CIPHERTEXT_LEN: usize = TLS_RECORD_MAX_PLAINTEXT + 256;
const HANDSHAKE_KEY_UPDATE: u8 = 24;
const KEY_UPDATE_NOT_REQUESTED: [u8; 5] = [HANDSHAKE_KEY_UPDATE, 0, 0, 1, 0];
const ALERT_CLOSE_NOTIFY: [u8; 2] = [1, 0];
/// Maximum peer-requested `KeyUpdate` replies queued without draining `tx_cipher`,
/// preventing unthrottled OOM / HKDF-CPU exhaustion from a stalled-reader peer.
const MAX_UNFLUSHED_KEY_UPDATES: u8 = 8;
/// Maximum consecutive peer `KeyUpdate` messages (including `update_not_requested`) without
/// receiving any non-empty application data, preventing pre-auth HKDF CPU starvation.
const MAX_CONSECUTIVE_KEY_UPDATES: u16 = 32;
/// Maximum consecutive non-data records (control records or 0-length application-data records)
/// without receiving any non-empty application data.
const MAX_CONSECUTIVE_NON_DATA_RECORDS: u16 = 64;
/// Hard ceiling on pending `tx_cipher` bytes (matches `TLS_SLAB_POOL_MAX_CAP`).
const MAX_TX_CIPHER_BYTES: usize = 1024 * 1024;

#[derive(ZeroizeOnDrop)]
struct RecordIv {
    hi: [u8; 4],
    lo: u64,
}

struct RecordCipher {
    key: LessSafeKey,
    iv: RecordIv,
    seq: u64,
}

impl RecordCipher {
    fn from_rustls(seq: u64, secrets: &ConnectionTrafficSecrets) -> Option<Self> {
        let (alg, key_bytes, iv_bytes): (&'static aead::Algorithm, &[u8], &[u8]) = match secrets {
            ConnectionTrafficSecrets::Aes128Gcm { key, iv } => {
                (&AES_128_GCM, key.as_ref(), iv.as_ref())
            }
            ConnectionTrafficSecrets::Aes256Gcm { key, iv } => {
                (&AES_256_GCM, key.as_ref(), iv.as_ref())
            }
            ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => {
                (&CHACHA20_POLY1305, key.as_ref(), iv.as_ref())
            }
            _ => return None,
        };
        let iv: [u8; 12] = iv_bytes.try_into().ok()?;
        let hi: [u8; 4] = [iv[0], iv[1], iv[2], iv[3]];
        let lo = u64::from_be_bytes([iv[4], iv[5], iv[6], iv[7], iv[8], iv[9], iv[10], iv[11]]);
        let unbound = UnboundKey::new(alg, key_bytes).ok()?;
        Some(Self {
            key: LessSafeKey::new(unbound),
            iv: RecordIv { hi, lo },
            seq,
        })
    }

    #[inline(always)]
    fn next_nonce(&mut self) -> io::Result<Nonce> {
        let seq = self.seq;
        if seq == u64::MAX {
            return Err(io::Error::other("TLS 1.3 record sequence number exhausted"));
        }
        self.seq = seq + 1;
        let lo_be = (self.iv.lo ^ seq).to_be_bytes();
        let hi = self.iv.hi;
        Ok(Nonce::assume_unique_for_key([
            hi[0], hi[1], hi[2], hi[3], lo_be[0], lo_be[1], lo_be[2], lo_be[3], lo_be[4], lo_be[5],
            lo_be[6], lo_be[7],
        ]))
    }
}

/// Zero-copy, zero-allocation TLS 1.3 record engine backed directly by `aws-lc-rs`
/// `LessSafeKey::{seal_out_of_place_scatter, open_separate_gather}` and `rustls::kernel::KernelConnection`
/// (for RFC 8446 §4.6.3 `KeyUpdate` secret derivation).
///
/// Eliminates `rustls`'s per-record 16 KiB `PrefixedPayload` `malloc`/`bzero`/`free` and double
/// `memmove` on TX, and decrypts directly into the caller's contiguous output slab on RX.
pub(super) struct DirectTlsEngine {
    tx: RecordCipher,
    rx: RecordCipher,
    kernel: KernelConnection<ServerConnectionData>,
    tx_limit: u64,
    negotiated_kx: Option<NamedGroup>,
    negotiated_cipher: Option<CipherSuite>,
    pending_hs: Vec<u8>,
    unflushed_key_updates: u8,
    consecutive_key_updates: u16,
    consecutive_non_data_records: u16,
}

impl DirectTlsEngine {
    /// Converts a completed `UnbufferedServerConnection` (drained to `WriteTraffic` with no
    /// pending TX data) into a zero-copy `DirectTlsEngine` when `secret_extraction_enabled` is
    /// true and the negotiated cipher suite is supported. Returns `Ok(None)` (leaving `conn`
    /// untouched) when secret extraction is disabled or the suite is unsupported.
    pub(super) fn try_extract(
        conn: UnbufferedServerConnection,
        secret_extraction_enabled: bool,
    ) -> io::Result<Result<Self, UnbufferedServerConnection>> {
        if !secret_extraction_enabled {
            return Ok(Err(conn));
        }
        let negotiated_kx = conn.negotiated_key_exchange_group().map(|g| g.name());
        let Some(suite) = conn.negotiated_cipher_suite() else {
            return Ok(Err(conn));
        };
        let negotiated_cipher = Some(suite.suite());
        let supported = matches!(
            suite.suite(),
            CipherSuite::TLS13_AES_128_GCM_SHA256
                | CipherSuite::TLS13_AES_256_GCM_SHA384
                | CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
        );
        if !supported {
            return Ok(Err(conn));
        }
        #[allow(irrefutable_let_patterns)]
        let rustls::SupportedCipherSuite::Tls13(tls13_suite) = suite else {
            return Ok(Err(conn));
        };
        let tx_limit = tls13_suite.common.confidentiality_limit;
        let (secrets, kernel) = conn.dangerous_into_kernel_connection().map_err(tls_err)?;
        let tx = RecordCipher::from_rustls(secrets.tx.0, &secrets.tx.1)
            .ok_or_else(|| io::Error::other("Unsupported TLS 1.3 TX cipher suite"))?;
        let rx = RecordCipher::from_rustls(secrets.rx.0, &secrets.rx.1)
            .ok_or_else(|| io::Error::other("Unsupported TLS 1.3 RX cipher suite"))?;
        Ok(Ok(Self {
            tx,
            rx,
            kernel,
            tx_limit,
            negotiated_kx,
            negotiated_cipher,
            pending_hs: Vec::new(),
            unflushed_key_updates: 0,
            consecutive_key_updates: 0,
            consecutive_non_data_records: 0,
        }))
    }

    #[inline]
    pub(super) fn negotiated_kx(&self) -> Option<NamedGroup> {
        self.negotiated_kx
    }

    #[inline]
    pub(super) fn negotiated_cipher(&self) -> Option<CipherSuite> {
        self.negotiated_cipher
    }

    #[inline(always)]
    pub(super) fn on_tx_flushed(&mut self) {
        self.unflushed_key_updates = 0;
    }

    /// Encrypts a single TLS 1.3 record into `tx_cipher[*tx_filled..]` assuming caller already
    /// ensured `tx_cipher.len() >= *tx_filled + TLS_HEADER_LEN + plain.len() + 1 + TLS_TAG_LEN`.
    #[inline(always)]
    fn seal_record_unchecked_cap(
        &mut self,
        inner_type: u8,
        plain: &[u8],
        tx_cipher: &mut [u8],
        tx_filled: &mut usize,
    ) -> io::Result<()> {
        debug_assert!(plain.len() <= TLS_RECORD_MAX_PLAINTEXT);
        let wire_payload_len = plain.len() + 1 + TLS_TAG_LEN;
        let total_wire = TLS_HEADER_LEN + wire_payload_len;
        let hdr = [
            CONTENT_TYPE_APPLICATION_DATA,
            0x03,
            0x03,
            (wire_payload_len >> 8) as u8,
            wire_payload_len as u8,
        ];
        let nonce = self.tx.next_nonce()?;
        let out = &mut tx_cipher[*tx_filled..*tx_filled + total_wire];
        out[..TLS_HEADER_LEN].copy_from_slice(&hdr);
        let (out_ct, extra_out_and_tag) = out[TLS_HEADER_LEN..].split_at_mut(plain.len());
        self.tx
            .key
            .seal_out_of_place_scatter(
                nonce,
                Aad::from(hdr),
                plain,
                out_ct,
                &[inner_type],
                extra_out_and_tag,
            )
            .map_err(|_| io::Error::other("TLS 1.3 record encryption failed"))?;
        *tx_filled += total_wire;
        Ok(())
    }

    /// Encrypts a single TLS 1.3 record (`plain` + 1-byte `inner_type` + 16-byte AEAD tag)
    /// directly into `tx_cipher[*tx_filled..]` with zero allocations and zero intermediate copies.
    #[inline]
    fn seal_record_into(
        &mut self,
        inner_type: u8,
        plain: &[u8],
        tx_cipher: &mut Vec<u8>,
        tx_filled: &mut usize,
    ) -> io::Result<()> {
        debug_assert!(plain.len() <= TLS_RECORD_MAX_PLAINTEXT);
        let total_wire = TLS_HEADER_LEN + plain.len() + 1 + TLS_TAG_LEN;
        let required = tx_filled.saturating_add(total_wire);
        if required > MAX_TX_CIPHER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS 1.3 TX ciphertext buffer limit exceeded",
            ));
        }
        if tx_cipher.len() < required {
            tx_cipher.resize(required, 0);
        }
        self.seal_record_unchecked_cap(inner_type, plain, tx_cipher, tx_filled)
    }

    /// Emits a TLS 1.3 `KeyUpdate(update_not_requested)` handshake record and advances TX keys.
    #[cold]
    #[inline(never)]
    fn rotate_tx_keys(&mut self, tx_cipher: &mut Vec<u8>, tx_filled: &mut usize) -> io::Result<()> {
        self.seal_record_into(
            CONTENT_TYPE_HANDSHAKE,
            &KEY_UPDATE_NOT_REQUESTED,
            tx_cipher,
            tx_filled,
        )?;
        let (seq, secrets) = self.kernel.update_tx_secret().map_err(tls_err)?;
        self.tx = RecordCipher::from_rustls(seq, &secrets)
            .ok_or_else(|| io::Error::other("Unsupported TLS 1.3 TX cipher on KeyUpdate"))?;
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn rotate_rx_keys(&mut self) -> io::Result<()> {
        let (seq, secrets) = self.kernel.update_rx_secret().map_err(tls_err)?;
        self.rx = RecordCipher::from_rustls(seq, &secrets)
            .ok_or_else(|| io::Error::other("Unsupported TLS 1.3 RX cipher on KeyUpdate"))?;
        Ok(())
    }

    /// Encrypts as much of `plain` as fits into `tx_cipher[*tx_filled..]` (at least one record
    /// when `tx_cipher` is empty), returning the number of plaintext bytes consumed.
    #[inline]
    pub(super) fn encrypt_app_data(
        &mut self,
        plain: &[u8],
        tx_cipher: &mut Vec<u8>,
        tx_filled: &mut usize,
    ) -> io::Result<usize> {
        if plain.is_empty() {
            return Ok(0);
        }
        let avail = tx_cipher.len() - *tx_filled;
        let max_plain = max_plaintext_for_cipher_space(avail);
        if max_plain == 0 {
            let required = tx_filled.saturating_add(TLS_RECORD_MAX_WIRE);
            if required > MAX_TX_CIPHER_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS 1.3 TX ciphertext buffer limit exceeded",
                ));
            }
            tx_cipher.resize(required, 0);
        }
        let avail = tx_cipher.len() - *tx_filled;
        let budget = plain
            .len()
            .min(max_plaintext_for_cipher_space(avail).max(1));

        let mut offset = 0usize;
        while offset < budget {
            if self.tx.seq >= self.tx_limit {
                self.rotate_tx_keys(tx_cipher, tx_filled)?;
            }
            let chunk_len = (budget - offset).min(TLS_RECORD_MAX_PLAINTEXT);
            let remaining_space = tx_cipher.len() - *tx_filled;
            if remaining_space < chunk_len + TLS_RECORD_OVERHEAD {
                if offset > 0 {
                    break;
                }
                self.seal_record_into(
                    CONTENT_TYPE_APPLICATION_DATA,
                    &plain[offset..offset + chunk_len],
                    tx_cipher,
                    tx_filled,
                )?;
            } else {
                self.seal_record_unchecked_cap(
                    CONTENT_TYPE_APPLICATION_DATA,
                    &plain[offset..offset + chunk_len],
                    tx_cipher,
                    tx_filled,
                )?;
            }
            offset += chunk_len;
        }
        Ok(offset)
    }

    /// Encrypts a TLS 1.3 `close_notify` warning alert directly into `tx_cipher`.
    pub(super) fn encrypt_close_notify(
        &mut self,
        tx_cipher: &mut Vec<u8>,
        tx_filled: &mut usize,
    ) -> io::Result<()> {
        if self.tx.seq >= self.tx_limit {
            self.rotate_tx_keys(tx_cipher, tx_filled)?;
        }
        self.seal_record_into(
            CONTENT_TYPE_ALERT,
            &ALERT_CLOSE_NOTIFY,
            tx_cipher,
            tx_filled,
        )
    }

    /// Strips RFC 8446 §5.4 trailing zero padding and extracts `(inner_content_type, payload_len)`.
    #[inline(always)]
    pub(super) fn strip_inner_plaintext(decrypted: &[u8]) -> io::Result<(u8, usize)> {
        let len = decrypted.len();
        if len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS 1.3 inner plaintext missing content type",
            ));
        }
        // Fast path (99.999% of TLS 1.3 records): no trailing zero padding.
        let last = len - 1;
        let b = decrypted[last];
        if b != 0 {
            if last > TLS_RECORD_MAX_PLAINTEXT {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS 1.3 inner plaintext exceeds maximum record size",
                ));
            }
            return Ok((b, last));
        }
        let mut idx = last;
        while idx > 0 {
            idx -= 1;
            let b = decrypted[idx];
            if b != 0 {
                if idx > TLS_RECORD_MAX_PLAINTEXT {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "TLS 1.3 inner plaintext exceeds maximum record size",
                    ));
                }
                return Ok((b, idx));
            }
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TLS 1.3 inner plaintext missing content type",
        ))
    }

    #[cold]
    #[inline(never)]
    fn note_non_data_record(&mut self) -> io::Result<()> {
        self.consecutive_non_data_records = self.consecutive_non_data_records.saturating_add(1);
        if self.consecutive_non_data_records > MAX_CONSECUTIVE_NON_DATA_RECORDS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Too many consecutive non-data TLS 1.3 records",
            ));
        }
        Ok(())
    }

    #[inline(always)]
    fn check_app_data_record(&mut self, plain_len: usize) -> io::Result<()> {
        if !self.pending_hs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS 1.3 application data interleaved with fragmented handshake message",
            ));
        }
        if plain_len > 0 {
            self.consecutive_key_updates = 0;
            self.consecutive_non_data_records = 0;
            Ok(())
        } else {
            self.note_non_data_record()
        }
    }

    #[cold]
    #[inline(never)]
    fn handle_control_record(
        &mut self,
        inner_type: u8,
        payload: &[u8],
        tx_cipher: &mut Vec<u8>,
        tx_pos: &mut usize,
        tx_filled: &mut usize,
        peer_closed: &mut bool,
    ) -> io::Result<()> {
        match inner_type {
            CONTENT_TYPE_ALERT => {
                if !self.pending_hs.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "TLS 1.3 alert interleaved with fragmented handshake message",
                    ));
                }
                if payload.len() != 2 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Malformed TLS 1.3 alert record",
                    ));
                }
                let (level, desc) = (payload[0], payload[1]);
                if level == TLS_ALERT_LEVEL_WARNING && desc == TLS_ALERT_CLOSE_NOTIFY {
                    *peer_closed = true;
                    Ok(())
                } else if level == TLS_ALERT_LEVEL_WARNING && desc == TLS_ALERT_USER_CANCELED {
                    // RFC 8446 §6.1: `user_canceled` warning alert MUST be ignored.
                    self.note_non_data_record()
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("TLS 1.3 peer alert (level={level}, desc={desc})"),
                    ))
                }
            }
            CONTENT_TYPE_HANDSHAKE => {
                self.note_non_data_record()?;
                let (rotate_rx, reply_key_update) =
                    parse_post_handshake_control(&mut self.pending_hs, payload)?;
                if rotate_rx {
                    self.consecutive_key_updates = self.consecutive_key_updates.saturating_add(1);
                    if self.consecutive_key_updates > MAX_CONSECUTIVE_KEY_UPDATES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Too many consecutive TLS 1.3 KeyUpdate messages",
                        ));
                    }
                    self.rotate_rx_keys()?;
                }
                if reply_key_update {
                    super::stream::reset_tx_if_empty(tx_pos, tx_filled);
                    if *tx_filled == 0 {
                        self.unflushed_key_updates = 0;
                    }
                    if self.unflushed_key_updates >= MAX_UNFLUSHED_KEY_UPDATES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Too many unflushed TLS 1.3 KeyUpdate requests",
                        ));
                    }
                    self.unflushed_key_updates += 1;
                    self.rotate_tx_keys(tx_cipher, tx_filled)?;
                }
                Ok(())
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Unexpected TLS 1.3 inner content type {other}"),
            )),
        }
    }

    /// Validates the 5-byte TLS 1.3 record header at `rx_cipher[*rx_pos..]`.
    /// Post-handshake `ChangeCipherSpec` records are rejected per RFC 8446 §5.
    /// Returns `Ok(Some((hdr, rec_len)))` when a complete ciphertext record is ready, or
    /// `Ok(None)` when more ciphertext bytes are needed.
    #[inline(always)]
    fn next_complete_record(
        rx_cipher: &[u8],
        rx_pos: &mut usize,
        rx_needs_more: &mut bool,
    ) -> io::Result<Option<([u8; 5], usize)>> {
        let rem = rx_cipher.len() - *rx_pos;
        if rem < TLS_HEADER_LEN {
            if rem > 0 {
                *rx_needs_more = true;
            }
            return Ok(None);
        }
        let h = &rx_cipher[*rx_pos..*rx_pos + TLS_HEADER_LEN];
        let hdr = [h[0], h[1], h[2], h[3], h[4]];
        let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if hdr[0] != CONTENT_TYPE_APPLICATION_DATA {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Unexpected TLS 1.3 outer content type {}", hdr[0]),
            ));
        }
        if hdr[1] != 0x03 || (hdr[2] != 0x03 && hdr[2] != 0x01) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid TLS 1.3 record version",
            ));
        }
        if rec_len > TLS13_MAX_CIPHERTEXT_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS 1.3 record overflow",
            ));
        }
        if rec_len < 1 + TLS_TAG_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS 1.3 ciphertext record too short",
            ));
        }
        if rem < TLS_HEADER_LEN + rec_len {
            *rx_needs_more = true;
            return Ok(None);
        }
        Ok(Some((hdr, rec_len)))
    }

    /// Dispatches an in-place decrypted control record slice from `rx_cipher` without aliasing
    /// `rx_cipher` and `tx_cipher`, avoiding heap allocation for all <= 64 B control payloads.
    #[cold]
    #[inline(never)]
    fn handle_in_place_control(
        &mut self,
        inner_type: u8,
        payload: &[u8],
        tx_cipher: &mut Vec<u8>,
        tx_pos: &mut usize,
        tx_filled: &mut usize,
        peer_closed: &mut bool,
    ) -> io::Result<()> {
        let mut ctrl = [0u8; 64];
        if payload.len() <= ctrl.len() {
            ctrl[..payload.len()].copy_from_slice(payload);
            self.handle_control_record(
                inner_type,
                &ctrl[..payload.len()],
                tx_cipher,
                tx_pos,
                tx_filled,
                peer_closed,
            )
        } else {
            let owned = payload.to_vec();
            self.handle_control_record(
                inner_type,
                &owned,
                tx_cipher,
                tx_pos,
                tx_filled,
                peer_closed,
            )
        }
    }

    /// Zero-copy decryption from `rx_cipher` directly into an initialized contiguous output
    /// slice `dst` (e.g., `relay_fast_tls`'s pre-initialized pooled upload slab) via
    /// `LessSafeKey::open_separate_gather` — zero `memcpy`, zero heap allocations.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn decrypt_into_slice(
        &mut self,
        rx_cipher: &mut Vec<u8>,
        rx_pos: &mut usize,
        dst: &mut [u8],
        tx_cipher: &mut Vec<u8>,
        tx_pos: &mut usize,
        tx_filled: &mut usize,
        rx_plain: &mut Vec<u8>,
        peer_closed: &mut bool,
        rx_needs_more: &mut bool,
    ) -> io::Result<usize> {
        let mut written = 0usize;
        while !*peer_closed {
            let Some((hdr, rec_len)) =
                Self::next_complete_record(rx_cipher, rx_pos, rx_needs_more)?
            else {
                break;
            };
            let ct_len = rec_len - TLS_TAG_LEN;
            let dst_rem = dst.len() - written;

            if dst_rem >= ct_len {
                let nonce = self.rx.next_nonce()?;
                let body_start = *rx_pos + TLS_HEADER_LEN;
                let ct = &rx_cipher[body_start..body_start + ct_len];
                let tag = &rx_cipher[body_start + ct_len..body_start + rec_len];
                let out_slot = &mut dst[written..written + ct_len];
                self.rx
                    .key
                    .open_separate_gather(nonce, Aad::from(hdr), ct, tag, out_slot)
                    .map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "TLS 1.3 record decryption failed",
                        )
                    })?;
                *rx_pos += TLS_HEADER_LEN + rec_len;

                let (inner_type, plain_len) = Self::strip_inner_plaintext(out_slot)?;
                if inner_type == CONTENT_TYPE_APPLICATION_DATA {
                    self.check_app_data_record(plain_len)?;
                    written += plain_len;
                } else {
                    self.handle_control_record(
                        inner_type,
                        &out_slot[..plain_len],
                        tx_cipher,
                        tx_pos,
                        tx_filled,
                        peer_closed,
                    )?;
                }
            } else if written > 0 {
                // Output slab is nearly full; return the decrypted bytes immediately so downstream
                // writes start without spilling into `rx_plain`.
                break;
            } else {
                // Caller provided a buffer smaller than one record: decrypt in-place inside
                // `rx_cipher`, copy the prefix into `dst`, and stash the remainder in `rx_plain`.
                let nonce = self.rx.next_nonce()?;
                let body_start = *rx_pos + TLS_HEADER_LEN;
                let decrypted = self
                    .rx
                    .key
                    .open_in_place(
                        nonce,
                        Aad::from(hdr),
                        &mut rx_cipher[body_start..body_start + rec_len],
                    )
                    .map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "TLS 1.3 record decryption failed",
                        )
                    })?;
                let (inner_type, plain_len) = Self::strip_inner_plaintext(decrypted)?;
                *rx_pos += TLS_HEADER_LEN + rec_len;
                if inner_type == CONTENT_TYPE_APPLICATION_DATA {
                    self.check_app_data_record(plain_len)?;
                    let payload = &rx_cipher[body_start..body_start + plain_len];
                    let take = payload.len().min(dst.len());
                    dst[..take].copy_from_slice(&payload[..take]);
                    written += take;
                    if take < payload.len() {
                        rx_plain.extend_from_slice(&payload[take..]);
                    }
                } else {
                    self.handle_in_place_control(
                        inner_type,
                        &rx_cipher[body_start..body_start + plain_len],
                        tx_cipher,
                        tx_pos,
                        tx_filled,
                        peer_closed,
                    )?;
                }
                break;
            }
        }

        if *rx_pos >= rx_cipher.len() {
            rx_cipher.clear();
            *rx_pos = 0;
            *rx_needs_more = false;
        }
        Ok(written)
    }

    /// Decrypts complete records from `rx_cipher` into a generic `tokio::io::ReadBuf`
    /// (in-place decrypt inside `rx_cipher` with zero allocations).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn decrypt_into_read_buf(
        &mut self,
        rx_cipher: &mut Vec<u8>,
        rx_pos: &mut usize,
        buf: &mut ReadBuf<'_>,
        tx_cipher: &mut Vec<u8>,
        tx_pos: &mut usize,
        tx_filled: &mut usize,
        rx_plain: &mut Vec<u8>,
        peer_closed: &mut bool,
        rx_needs_more: &mut bool,
    ) -> io::Result<usize> {
        let mut written = 0usize;
        while !*peer_closed {
            let Some((hdr, rec_len)) =
                Self::next_complete_record(rx_cipher, rx_pos, rx_needs_more)?
            else {
                break;
            };
            let ct_len = rec_len - TLS_TAG_LEN;
            if written > 0 && buf.remaining() < ct_len {
                break;
            }
            let nonce = self.rx.next_nonce()?;
            let body_start = *rx_pos + TLS_HEADER_LEN;
            // Zero-copy fast path for callers with pre-initialized `ReadBuf`s (e.g. `BufReader`
            // in Trojan UDP and `AdaptiveCopyBuf` in TLS fallback): decrypt directly into `buf`'s
            // initialized tail via `open_separate_gather` with zero `memset` and zero `memcpy`.
            let init_unfilled = buf.initialized().len() - buf.filled().len();
            if init_unfilled >= ct_len {
                let ct = &rx_cipher[body_start..body_start + ct_len];
                let tag = &rx_cipher[body_start + ct_len..body_start + rec_len];
                let out_slot = buf.initialize_unfilled_to(ct_len);
                self.rx
                    .key
                    .open_separate_gather(nonce, Aad::from(hdr), ct, tag, out_slot)
                    .map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "TLS 1.3 record decryption failed",
                        )
                    })?;
                let (inner_type, plain_len) = Self::strip_inner_plaintext(out_slot)?;
                *rx_pos += TLS_HEADER_LEN + rec_len;

                if inner_type == CONTENT_TYPE_APPLICATION_DATA {
                    self.check_app_data_record(plain_len)?;
                    buf.advance(plain_len);
                    written += plain_len;
                } else {
                    self.handle_in_place_control(
                        inner_type,
                        &out_slot[..plain_len],
                        tx_cipher,
                        tx_pos,
                        tx_filled,
                        peer_closed,
                    )?;
                }
                continue;
            }
            let decrypted = self
                .rx
                .key
                .open_in_place(
                    nonce,
                    Aad::from(hdr),
                    &mut rx_cipher[body_start..body_start + rec_len],
                )
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "TLS 1.3 record decryption failed",
                    )
                })?;
            let (inner_type, plain_len) = Self::strip_inner_plaintext(decrypted)?;
            *rx_pos += TLS_HEADER_LEN + rec_len;

            if inner_type == CONTENT_TYPE_APPLICATION_DATA {
                self.check_app_data_record(plain_len)?;
                let payload = &rx_cipher[body_start..body_start + plain_len];
                let take = payload.len().min(buf.remaining());
                if take > 0 {
                    buf.put_slice(&payload[..take]);
                    written += take;
                }
                if take < payload.len() {
                    rx_plain.extend_from_slice(&payload[take..]);
                    break;
                }
            } else {
                self.handle_in_place_control(
                    inner_type,
                    &rx_cipher[body_start..body_start + plain_len],
                    tx_cipher,
                    tx_pos,
                    tx_filled,
                    peer_closed,
                )?;
            }
        }

        if *rx_pos >= rx_cipher.len() {
            rx_cipher.clear();
            *rx_pos = 0;
            *rx_needs_more = false;
        }
        Ok(written)
    }
}

/// Parses a post-handshake TLS 1.3 handshake record (such as `KeyUpdate`), enforcing RFC 8446
/// §5.1 framing and key-boundary alignment: empty handshake fragments are rejected, invalid
/// message headers are rejected eagerly without buffering, and a `KeyUpdate` must end cleanly at
/// the record boundary with no trailing handshake bytes from the same record.
fn parse_post_handshake_control(
    pending_hs: &mut Vec<u8>,
    payload: &[u8],
) -> io::Result<(bool, bool)> {
    // RFC 8446 §5.1: Implementations MUST NOT send zero-length fragments of Handshake types.
    if payload.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Empty TLS 1.3 handshake record",
        ));
    }
    if pending_hs.len() + payload.len() > 5 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Post-handshake TLS 1.3 control message too large",
        ));
    }
    let slice: &[u8] = if pending_hs.is_empty() {
        payload
    } else {
        pending_hs.extend_from_slice(payload);
        pending_hs
    };
    if slice[0] != HANDSHAKE_KEY_UPDATE {
        let msg_type = slice[0];
        pending_hs.clear();
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Unexpected post-handshake TLS 1.3 message type {msg_type}"),
        ));
    }
    if slice.len() >= 4 {
        let msg_len =
            ((slice[1] as usize) << 16) | ((slice[2] as usize) << 8) | (slice[3] as usize);
        if msg_len != 1 {
            pending_hs.clear();
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Invalid TLS 1.3 KeyUpdate length {msg_len}"),
            ));
        }
    }
    let mut pos = 0usize;
    let mut rotate_rx = false;
    let mut reply_key_update = false;
    while slice.len() - pos >= 4 {
        let msg_type = slice[pos];
        let msg_len = ((slice[pos + 1] as usize) << 16)
            | ((slice[pos + 2] as usize) << 8)
            | (slice[pos + 3] as usize);
        if slice.len() - pos < 4 + msg_len {
            break;
        }
        let body = &slice[pos + 4..pos + 4 + msg_len];
        pos += 4 + msg_len;
        if msg_type != HANDSHAKE_KEY_UPDATE || body.len() != 1 || body[0] > 1 {
            pending_hs.clear();
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Unexpected post-handshake TLS 1.3 message type {msg_type}"),
            ));
        }
        if rotate_rx {
            pending_hs.clear();
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Multiple TLS 1.3 KeyUpdate messages coalesced in one record",
            ));
        }
        rotate_rx = true;
        if body[0] == 1 {
            reply_key_update = true;
        }
    }
    if rotate_rx && pos < slice.len() {
        pending_hs.clear();
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TLS 1.3 KeyUpdate must not share a record with trailing handshake bytes",
        ));
    }
    if pending_hs.is_empty() {
        if pos < payload.len() {
            pending_hs.extend_from_slice(&payload[pos..]);
        }
    } else if pos == pending_hs.len() {
        pending_hs.clear();
    } else if pos > 0 {
        pending_hs.drain(..pos);
    }
    Ok((rotate_rx, reply_key_update))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_update_rejects_trailing_handshake_bytes_in_same_record() {
        let mut pending = Vec::new();
        // Valid 5-byte KeyUpdate (update_requested = 1) alone succeeds.
        assert_eq!(
            parse_post_handshake_control(&mut pending, &[HANDSHAKE_KEY_UPDATE, 0, 0, 1, 1])
                .unwrap(),
            (true, true)
        );
        assert!(pending.is_empty());

        // KeyUpdate followed by partial trailing handshake header in the same record MUST fail
        // per RFC 8446 §5.1 (cannot carry bytes across key-rotation boundary).
        let err = parse_post_handshake_control(
            &mut pending,
            &[HANDSHAKE_KEY_UPDATE, 0, 0, 1, 0, HANDSHAKE_KEY_UPDATE, 0],
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(pending.is_empty());
    }

    #[test]
    fn post_handshake_control_enforces_rfc8446_framing() {
        let mut pending = Vec::new();
        // RFC 8446 §5.1: empty handshake fragments MUST be rejected.
        assert_eq!(
            parse_post_handshake_control(&mut pending, &[])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );

        // Unexpected message type must be rejected immediately on first byte without buffering.
        assert_eq!(
            parse_post_handshake_control(&mut pending, &[4])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert!(pending.is_empty());

        // Invalid KeyUpdate length header must be rejected eagerly before body arrives.
        assert_eq!(
            parse_post_handshake_control(&mut pending, &[HANDSHAKE_KEY_UPDATE, 0, 0, 2])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert!(pending.is_empty());

        // Split valid 5-byte KeyUpdate across two records succeeds when not interleaved.
        assert_eq!(
            parse_post_handshake_control(&mut pending, &[HANDSHAKE_KEY_UPDATE, 0, 0]).unwrap(),
            (false, false)
        );
        assert_eq!(pending.len(), 3);
        assert_eq!(
            parse_post_handshake_control(&mut pending, &[1, 0]).unwrap(),
            (true, false)
        );
        assert!(pending.is_empty());
    }
}
