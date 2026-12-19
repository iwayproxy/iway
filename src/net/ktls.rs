//! Optional Linux Kernel TLS 1.3 (`kTLS`) offload for Trojan TCP relays.
//!
//! - On **Linux** (kernel 5.10+ with `CONFIG_TLS=y` / `tls` module loaded), drives the
//!   TLS 1.3 handshake via `rustls::server::UnbufferedServerConnection`, extracts the
//!   negotiated `AES-128-GCM` / `AES-256-GCM` / `ChaCha20-Poly1305` traffic secrets and
//!   64-bit record sequence numbers via `dangerous_into_kernel_connection()`, and installs
//!   `TCP_ULP = "tls"` + `SOL_TLS` (`TLS_TX` and `TLS_RX`) on the underlying `TcpStream`.
//! - Once offloaded, Trojan TCP forwarding runs through kernel-to-kernel `splice(2)` pipes
//!   with zero userspace copies and zero userspace AES-GCM/ChaCha20 encryption.
//! - On **non-Linux** platforms or kernels without the `tls` ULP module, probes cleanly to
//!   `enabled = false` at startup and falls back transparently to userspace `tokio-rustls`.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[cfg(any(target_os = "linux", test))]
use rustls::ConnectionTrafficSecrets;
#[cfg(any(target_os = "linux", test))]
use zeroize::ZeroizeOnDrop;

#[derive(Debug, Clone, Copy, Default)]
pub struct KtlsStats {
    pub enabled: bool,
    pub offloaded_connections: u64,
}

static KTLS_AVAILABLE: AtomicBool = AtomicBool::new(false);
static KTLS_OFFLOADED_CONNS: AtomicU64 = AtomicU64::new(0);

/// Linux `<linux/tls.h>` wire-format constants (identical across glibc and musl).
#[cfg(any(target_os = "linux", test))]
pub(crate) const TLS_1_3_VERSION: u16 = 0x0304;
#[cfg(any(target_os = "linux", test))]
pub(crate) const TLS_CIPHER_AES_GCM_128: u16 = 51;
#[cfg(any(target_os = "linux", test))]
pub(crate) const TLS_CIPHER_AES_GCM_256: u16 = 52;
#[cfg(any(target_os = "linux", test))]
pub(crate) const TLS_CIPHER_CHACHA20_POLY1305: u16 = 54;

#[cfg(any(target_os = "linux", test))]
#[repr(C)]
#[derive(Clone, ZeroizeOnDrop)]
pub(crate) struct TlsCryptoInfoAesGcm<const KEY_LEN: usize> {
    pub version: u16,
    pub cipher_type: u16,
    pub iv: [u8; 8],
    pub key: [u8; KEY_LEN],
    pub salt: [u8; 4],
    pub rec_seq: [u8; 8],
}

#[cfg(any(target_os = "linux", test))]
impl<const KEY_LEN: usize> TlsCryptoInfoAesGcm<KEY_LEN> {
    fn from_secret(cipher_type: u16, key: &[u8], iv: &[u8], rec_seq: [u8; 8]) -> Option<Self> {
        let key: [u8; KEY_LEN] = key.try_into().ok()?;
        let iv_all: [u8; 12] = iv.try_into().ok()?;
        Some(Self {
            version: TLS_1_3_VERSION,
            cipher_type,
            iv: iv_all[4..12].try_into().expect("8 bytes"),
            key,
            salt: iv_all[..4].try_into().expect("4 bytes"),
            rec_seq,
        })
    }

    #[cfg(target_os = "linux")]
    const fn zeroed(cipher_type: u16) -> Self {
        Self {
            version: TLS_1_3_VERSION,
            cipher_type,
            iv: [0u8; 8],
            key: [0u8; KEY_LEN],
            salt: [0u8; 4],
            rec_seq: [0u8; 8],
        }
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) type TlsCryptoInfoAesGcm128 = TlsCryptoInfoAesGcm<16>;
#[cfg(any(target_os = "linux", test))]
pub(crate) type TlsCryptoInfoAesGcm256 = TlsCryptoInfoAesGcm<32>;

#[cfg(any(target_os = "linux", test))]
#[repr(C)]
#[derive(Clone, ZeroizeOnDrop)]
pub(crate) struct TlsCryptoInfoChacha20Poly1305 {
    pub version: u16,
    pub cipher_type: u16,
    pub iv: [u8; 12],
    pub key: [u8; 32],
    pub rec_seq: [u8; 8],
}

#[cfg(any(target_os = "linux", test))]
pub(crate) enum KernelCryptoInfo {
    Aes128Gcm(TlsCryptoInfoAesGcm128),
    Aes256Gcm(TlsCryptoInfoAesGcm256),
    Chacha20Poly1305(TlsCryptoInfoChacha20Poly1305),
}

/// # Safety
/// `T` must be a `#[repr(C)]` plain-old-data struct with no uninitialized padding bytes.
#[cfg(any(target_os = "linux", test))]
unsafe fn pod_as_bytes<T>(val: &T) -> &[u8] {
    unsafe { std::slice::from_raw_parts((val as *const T).cast::<u8>(), std::mem::size_of::<T>()) }
}

#[cfg(any(target_os = "linux", test))]
impl KernelCryptoInfo {
    /// Converts `rustls` TLS 1.3 `(seq, ConnectionTrafficSecrets)` into the exact Linux
    /// `<linux/tls.h>` `tls12_crypto_info_*` C ABI layout (with `ZeroizeOnDrop`).
    ///
    /// For AES-GCM in TLS 1.3, Linux splits the 12-byte IV into `salt = iv[0..4]` and
    /// `iv = iv[4..12]`. For ChaCha20-Poly1305, Linux takes all 12 bytes in `iv[0..12]`.
    pub(crate) fn from_rustls(seq: u64, secrets: &ConnectionTrafficSecrets) -> Option<Self> {
        let rec_seq = seq.to_be_bytes();
        match secrets {
            ConnectionTrafficSecrets::Aes128Gcm { key, iv } => TlsCryptoInfoAesGcm128::from_secret(
                TLS_CIPHER_AES_GCM_128,
                key.as_ref(),
                iv.as_ref(),
                rec_seq,
            )
            .map(Self::Aes128Gcm),
            ConnectionTrafficSecrets::Aes256Gcm { key, iv } => TlsCryptoInfoAesGcm256::from_secret(
                TLS_CIPHER_AES_GCM_256,
                key.as_ref(),
                iv.as_ref(),
                rec_seq,
            )
            .map(Self::Aes256Gcm),
            ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => {
                Some(Self::Chacha20Poly1305(TlsCryptoInfoChacha20Poly1305 {
                    version: TLS_1_3_VERSION,
                    cipher_type: TLS_CIPHER_CHACHA20_POLY1305,
                    iv: iv.as_ref().try_into().ok()?,
                    key: key.as_ref().try_into().ok()?,
                    rec_seq,
                }))
            }
            _ => None,
        }
    }

    #[cfg(target_os = "linux")]
    fn probe_configs() -> [Self; 3] {
        [
            Self::Aes128Gcm(TlsCryptoInfoAesGcm128::zeroed(TLS_CIPHER_AES_GCM_128)),
            Self::Aes256Gcm(TlsCryptoInfoAesGcm256::zeroed(TLS_CIPHER_AES_GCM_256)),
            Self::Chacha20Poly1305(TlsCryptoInfoChacha20Poly1305 {
                version: TLS_1_3_VERSION,
                cipher_type: TLS_CIPHER_CHACHA20_POLY1305,
                iv: [0u8; 12],
                key: [0u8; 32],
                rec_seq: [0u8; 8],
            }),
        ]
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        // SAFETY: All three structs are `#[repr(C)]` with no padding bytes
        // (AES-128: 40B, AES-256: 56B, ChaCha20: 56B; verified by unit test).
        unsafe {
            match self {
                Self::Aes128Gcm(info) => pod_as_bytes(info),
                Self::Aes256Gcm(info) => pod_as_bytes(info),
                Self::Chacha20Poly1305(info) => pod_as_bytes(info),
            }
        }
    }
}

/// Returns the exact remaining byte count needed to finish the single partial TLS record
/// currently buffered in `incoming` (5-byte header first, then exact payload length), so we
/// never overshoot into subsequent pipelined records during kTLS handoff.
#[cfg(any(target_os = "linux", test))]
fn partial_record_remaining(incoming: &[u8]) -> Option<usize> {
    if incoming.is_empty() {
        return None;
    }
    if incoming.len() < 5 {
        return Some(5 - incoming.len());
    }
    let body_len = u16::from_be_bytes([incoming[3], incoming[4]]) as usize;
    let total_record_len = 5 + body_len;
    total_record_len
        .checked_sub(incoming.len())
        .filter(|&n| n > 0)
}

/// Thread-local pooled handshake buffers for Linux kTLS handshakes so repeated connections
/// and aborted handshakes pay zero heap allocations and zero 16 KiB zero-fills.
#[cfg(any(target_os = "linux", test))]
mod hs_pool {
    use std::cell::RefCell;

    pub(super) const HS_RX_CAP: usize = 16 * 1024;
    pub(super) const HS_TX_CAP: usize = 16 * 1024;
    pub(super) const MAX_HANDSHAKE_BUF: usize = 64 * 1024;
    const MAX_POOLED_PER_THREAD: usize = 8;

    thread_local! {
        static RX_POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
        static TX_POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
    }

    pub(super) struct KtlsHandshakeBufs {
        pub(super) rx: Vec<u8>,
        pub(super) tx: Vec<u8>,
    }

    impl KtlsHandshakeBufs {
        pub(super) fn acquire() -> Self {
            let rx = RX_POOL.with(|p| {
                if let Some(mut b) = p.borrow_mut().pop() {
                    b.clear();
                    b
                } else {
                    Vec::with_capacity(HS_RX_CAP)
                }
            });
            let tx = TX_POOL.with(|p| p.borrow_mut().pop().unwrap_or_else(|| vec![0u8; HS_TX_CAP]));
            Self { rx, tx }
        }
    }

    impl Drop for KtlsHandshakeBufs {
        fn drop(&mut self) {
            let mut rx = std::mem::take(&mut self.rx);
            if rx.capacity() >= HS_RX_CAP && rx.capacity() <= MAX_HANDSHAKE_BUF {
                rx.clear();
                let _ = RX_POOL.try_with(|p| {
                    if let Ok(mut pool) = p.try_borrow_mut()
                        && pool.len() < MAX_POOLED_PER_THREAD
                    {
                        pool.push(rx);
                    }
                });
            }
            let tx = std::mem::take(&mut self.tx);
            if tx.len() >= HS_TX_CAP && tx.capacity() <= MAX_HANDSHAKE_BUF {
                let _ = TX_POOL.try_with(|p| {
                    if let Ok(mut pool) = p.try_borrow_mut()
                        && pool.len() < MAX_POOLED_PER_THREAD
                    {
                        pool.push(tx);
                    }
                });
            }
        }
    }
}

/// Drives a `rustls::server::UnbufferedServerConnection` TLS 1.3 handshake over `stream`
/// until `WriteTraffic` is reached with zero leftover encrypted bytes in the input buffer,
/// then extracts `(ExtractedSecrets, initial_plaintext, kx_group, cipher_suite)`.
///
/// Any TLS 1.3 ApplicationData records pipelined by the client right behind `ClientFinished`
/// are decrypted and returned in `initial_plaintext` so zero bytes are lost on kTLS handoff.
#[cfg(any(target_os = "linux", test))]
pub(crate) async fn handshake_and_extract_secrets<S>(
    stream: &mut S,
    config: std::sync::Arc<rustls::ServerConfig>,
) -> anyhow::Result<(
    rustls::ExtractedSecrets,
    Vec<u8>,
    Option<rustls::NamedGroup>,
    Option<rustls::CipherSuite>,
)>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use anyhow::{Context, bail};
    use hs_pool::{KtlsHandshakeBufs, MAX_HANDSHAKE_BUF};
    use rustls::server::UnbufferedServerConnection;
    use rustls::unbuffered::{ConnectionState, EncodeError, UnbufferedStatus};
    use tokio::io::{AsyncWriteExt, ReadBuf};

    let mut conn = UnbufferedServerConnection::new(config)
        .context("Failed to initialize UnbufferedServerConnection")?;
    let mut bufs = KtlsHandshakeBufs::acquire();
    let mut rx_pos = 0usize;
    let mut out_len = 0usize;
    let mut initial_plaintext = Vec::new();
    let mut draining_partial_record = false;

    loop {
        let UnbufferedStatus { mut discard, state } =
            conn.process_tls_records(&mut bufs.rx[rx_pos..]);
        let state = state.context("TLS 1.3 handshake failed")?;

        let mut need_flush = false;
        let mut need_read = false;
        let mut ready_for_ktls = false;

        match state {
            ConnectionState::EncodeTlsData(mut encoder) => loop {
                match encoder.encode(&mut bufs.tx[out_len..]) {
                    Ok(written) => {
                        out_len += written;
                        break;
                    }
                    Err(EncodeError::InsufficientSize(req)) => {
                        bufs.tx.resize(out_len + req.required_size, 0);
                    }
                    Err(EncodeError::AlreadyEncoded) => break,
                }
            },
            ConnectionState::TransmitTlsData(tx) => {
                // Keep coalescing consecutive handshake records (ServerHello..ServerFinished)
                // inside `bufs.tx` and flush once when waiting on peer I/O or entering data mode.
                tx.done();
            }
            ConnectionState::BlockedHandshake => {
                need_flush = true;
                need_read = true;
            }
            ConnectionState::ReadTraffic(mut reader) => {
                while let Some(res) = reader.next_record() {
                    let record = res.context("Failed to decrypt pipelined TLS 1.3 record")?;
                    discard += record.discard;
                    initial_plaintext.extend_from_slice(record.payload);
                }
            }
            ConnectionState::ReadEarlyData(mut reader) => {
                while let Some(res) = reader.next_record() {
                    let record = res.context("Failed to decrypt early data record")?;
                    discard += record.discard;
                    initial_plaintext.extend_from_slice(record.payload);
                }
            }
            ConnectionState::WriteTraffic(_) => {
                need_flush = true;
                if bufs.rx.len() - rx_pos == discard {
                    ready_for_ktls = true;
                } else {
                    // A partial encrypted record remains in `bufs.rx`; read ONLY the exact
                    // remaining bytes of this single TLS record so kTLS RX starts on an exact
                    // record boundary even when the client pipelines a continuous upload.
                    draining_partial_record = true;
                    need_read = true;
                }
            }
            ConnectionState::PeerClosed => {
                need_flush = true;
                if conn.negotiated_cipher_suite().is_some() && bufs.rx.len() - rx_pos == discard {
                    ready_for_ktls = true;
                } else {
                    bail!("Peer closed connection during TLS 1.3 handshake");
                }
            }
            ConnectionState::Closed => {
                bail!("Peer closed connection during TLS 1.3 handshake");
            }
            _ => bail!("Unsupported rustls unbuffered connection state"),
        }

        if need_flush && out_len > 0 {
            stream.write_all(&bufs.tx[..out_len]).await?;
            stream.flush().await?;
            out_len = 0;
        }

        if discard > 0 {
            rx_pos += discard;
            if rx_pos >= bufs.rx.len() {
                bufs.rx.clear();
                rx_pos = 0;
            }
        }

        if ready_for_ktls {
            let kx = conn.negotiated_key_exchange_group().map(|g| g.name());
            let suite = conn.negotiated_cipher_suite().map(|s| s.suite());
            let (secrets, _kernel_conn) = conn
                .dangerous_into_kernel_connection()
                .context("Failed to extract TLS 1.3 traffic secrets for kTLS")?;
            return Ok((secrets, initial_plaintext, kx, suite));
        }

        if need_read {
            if rx_pos > 0 {
                let rem = bufs.rx.len() - rx_pos;
                bufs.rx.copy_within(rx_pos.., 0);
                bufs.rx.truncate(rem);
                rx_pos = 0;
            }
            if bufs.rx.len() >= MAX_HANDSHAKE_BUF {
                bail!("TLS 1.3 handshake buffer limit exceeded");
            }
            let mut max_chunk = (MAX_HANDSHAKE_BUF - bufs.rx.len()).min(8192);
            if draining_partial_record {
                match partial_record_remaining(&bufs.rx) {
                    Some(rem) => max_chunk = (MAX_HANDSHAKE_BUF - bufs.rx.len()).min(rem),
                    None => continue,
                }
            }
            if bufs.rx.capacity() - bufs.rx.len() < max_chunk {
                bufs.rx.reserve(max_chunk);
            }
            let avail = (bufs.rx.capacity() - bufs.rx.len()).min(max_chunk);
            let n = std::future::poll_fn(|cx| {
                let spare = &mut bufs.rx.spare_capacity_mut()[..avail];
                let mut read_buf = ReadBuf::uninit(spare);
                match std::pin::Pin::new(&mut *stream).poll_read(cx, &mut read_buf) {
                    std::task::Poll::Ready(Ok(())) => {
                        let filled = read_buf.filled().len();
                        if filled > 0 {
                            let new_len = bufs.rx.len() + filled;
                            // SAFETY: `poll_read` initialized `filled` bytes of `spare`.
                            unsafe { bufs.rx.set_len(new_len) };
                        }
                        std::task::Poll::Ready(Ok(filled))
                    }
                    std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Err(e)),
                    std::task::Poll::Pending => std::task::Poll::Pending,
                }
            })
            .await?;
            if n == 0 {
                bail!("Unexpected EOF during TLS 1.3 handshake");
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::{
        KTLS_AVAILABLE, KTLS_OFFLOADED_CONNS, KernelCryptoInfo, handshake_and_extract_secrets,
    };
    use anyhow::{Context, Result};
    use std::io;
    use std::net::{TcpListener as StdTcpListener, TcpStream as StdTcpStream};
    use std::os::fd::AsRawFd;
    use std::sync::{Arc, OnceLock};
    use tokio::net::TcpStream;
    use tracing::info;

    const TCP_ULP: libc::c_int = 31;
    const SOL_TLS: libc::c_int = 282;
    const TLS_TX: libc::c_int = 1;
    const TLS_RX: libc::c_int = 2;

    static PROBED: OnceLock<bool> = OnceLock::new();

    pub(super) fn init(enabled: bool) -> bool {
        if !enabled {
            KTLS_AVAILABLE.store(false, std::sync::atomic::Ordering::Release);
            info!("[kTLS] Disabled by configuration (ktls=false); using userspace rustls TLS 1.3");
            return false;
        }
        let ok = *PROBED.get_or_init(probe_kernel_ktls);
        KTLS_AVAILABLE.store(ok, std::sync::atomic::Ordering::Release);
        if ok {
            info!(
                "[kTLS] Enabled: Linux kernel TLS 1.3 offload active (SOL_TLS TX+RX + zero-copy splice)"
            );
        } else {
            info!(
                "[kTLS] Enabled in config (ktls=true), but Linux kernel TLS module is unavailable; falling back to userspace rustls TLS 1.3"
            );
        }
        ok
    }

    fn probe_cipher_on_listener(
        listener: &StdTcpListener,
        addr: std::net::SocketAddr,
        info: &KernelCryptoInfo,
    ) -> bool {
        let Ok(client) = StdTcpStream::connect(addr) else {
            return false;
        };
        let Ok((_server, _)) = listener.accept() else {
            return false;
        };
        let fd = client.as_raw_fd();
        set_tcp_ulp_tls(fd).is_ok()
            && set_tls_direction(fd, TLS_TX, info).is_ok()
            && set_tls_direction(fd, TLS_RX, info).is_ok()
    }

    fn probe_kernel_ktls() -> bool {
        let Ok(listener) = StdTcpListener::bind("127.0.0.1:0") else {
            return false;
        };
        let Ok(addr) = listener.local_addr() else {
            return false;
        };
        // Verify TX+RX offload for every TLS 1.3 cipher suite advertised by `build_tls_provider()`
        // so no client handshake can ever fail `setsockopt(SOL_TLS)` due to an older kernel.
        KernelCryptoInfo::probe_configs()
            .iter()
            .all(|info| probe_cipher_on_listener(&listener, addr, info))
    }

    fn set_tcp_ulp_tls(fd: std::os::fd::RawFd) -> io::Result<()> {
        crate::net::util::setsockopt_bytes(fd, libc::SOL_TCP, TCP_ULP, b"tls\0")
    }

    fn set_tls_direction(
        fd: std::os::fd::RawFd,
        dir: libc::c_int,
        info: &KernelCryptoInfo,
    ) -> io::Result<()> {
        crate::net::util::setsockopt_bytes(fd, SOL_TLS, dir, info.as_bytes())
    }

    pub struct KtlsAccepted {
        pub stream: TcpStream,
        pub initial_plaintext: Vec<u8>,
        pub kx: Option<rustls::NamedGroup>,
        pub suite: Option<rustls::CipherSuite>,
    }

    pub async fn accept_ktls(
        mut stream: TcpStream,
        config: Arc<rustls::ServerConfig>,
    ) -> Result<KtlsAccepted> {
        let (secrets, initial_plaintext, kx, suite) =
            handshake_and_extract_secrets(&mut stream, config).await?;

        let tx_info = KernelCryptoInfo::from_rustls(secrets.tx.0, &secrets.tx.1)
            .context("Unsupported TLS 1.3 TX cipher for Linux kTLS")?;
        let rx_info = KernelCryptoInfo::from_rustls(secrets.rx.0, &secrets.rx.1)
            .context("Unsupported TLS 1.3 RX cipher for Linux kTLS")?;

        let fd = stream.as_raw_fd();
        set_tcp_ulp_tls(fd).context("Failed to attach Linux TCP_ULP=tls")?;
        set_tls_direction(fd, TLS_TX, &tx_info).context("Failed to configure Linux kTLS TLS_TX")?;
        set_tls_direction(fd, TLS_RX, &rx_info).context("Failed to configure Linux kTLS TLS_RX")?;

        KTLS_OFFLOADED_CONNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(KtlsAccepted {
            stream,
            initial_plaintext,
            kx,
            suite,
        })
    }
}

/// Probes Linux kernel TLS 1.3 offload support once at startup when `enabled` is true.
/// Returns `true` when `SOL_TLS` TX+RX offload is active.
pub fn init(enabled: bool) -> bool {
    #[cfg(target_os = "linux")]
    {
        imp::init(enabled)
    }
    #[cfg(not(target_os = "linux"))]
    {
        if enabled {
            tracing::info!(
                "[kTLS] Requested in config (ktls=true), but Linux kTLS is unsupported on this OS; using userspace rustls TLS 1.3"
            );
        } else {
            tracing::info!(
                "[kTLS] Disabled by configuration (ktls=false); using userspace rustls TLS 1.3"
            );
        }
        false
    }
}

#[inline]
pub fn is_available() -> bool {
    KTLS_AVAILABLE.load(Ordering::Acquire)
}

pub fn stats() -> KtlsStats {
    KtlsStats {
        enabled: KTLS_AVAILABLE.load(Ordering::Relaxed),
        offloaded_connections: KTLS_OFFLOADED_CONNS.load(Ordering::Relaxed),
    }
}

#[cfg(target_os = "linux")]
pub use imp::{KtlsAccepted, accept_ktls};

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
    use std::sync::Arc;
    use tokio::io::AsyncWriteExt;

    #[test]
    fn kernel_crypto_info_abi_sizes_and_iv_salt_splitting_match_linux_uapi() {
        // Exact sizes defined in Linux <linux/tls.h>:
        assert_eq!(std::mem::size_of::<TlsCryptoInfoAesGcm128>(), 40);
        assert_eq!(std::mem::size_of::<TlsCryptoInfoAesGcm256>(), 56);
        assert_eq!(std::mem::size_of::<TlsCryptoInfoChacha20Poly1305>(), 56);

        let key32_aes = rustls::crypto::cipher::AeadKey::from([0x11u8; 32]);
        let iv12 = rustls::crypto::cipher::Iv::from([
            0xA0, 0xA1, 0xA2, 0xA3, 0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7,
        ]);
        let info = KernelCryptoInfo::from_rustls(
            0x0102_0304_0506_0708,
            &ConnectionTrafficSecrets::Aes256Gcm {
                key: key32_aes,
                iv: iv12,
            },
        )
        .unwrap();
        assert_eq!(info.as_bytes().len(), 56);
        match &info {
            KernelCryptoInfo::Aes256Gcm(c) => {
                assert_eq!(c.version, TLS_1_3_VERSION);
                assert_eq!(c.cipher_type, TLS_CIPHER_AES_GCM_256);
                assert_eq!(c.salt, [0xA0, 0xA1, 0xA2, 0xA3]);
                assert_eq!(c.iv, [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7]);
                assert_eq!(c.key, [0x11u8; 32]);
                assert_eq!(c.rec_seq, [1, 2, 3, 4, 5, 6, 7, 8]);
            }
            _ => panic!("expected Aes256Gcm"),
        }

        let key32 = rustls::crypto::cipher::AeadKey::from([0x22u8; 32]);
        let iv12_cc = rustls::crypto::cipher::Iv::from([0xC0u8; 12]);
        let info_cc = KernelCryptoInfo::from_rustls(
            42,
            &ConnectionTrafficSecrets::Chacha20Poly1305 {
                key: key32,
                iv: iv12_cc,
            },
        )
        .unwrap();
        assert_eq!(info_cc.as_bytes().len(), 56);
        match &info_cc {
            KernelCryptoInfo::Chacha20Poly1305(c) => {
                assert_eq!(c.version, TLS_1_3_VERSION);
                assert_eq!(c.cipher_type, TLS_CIPHER_CHACHA20_POLY1305);
                assert_eq!(c.iv, [0xC0u8; 12]);
                assert_eq!(c.key, [0x22u8; 32]);
                assert_eq!(c.rec_seq, 42u64.to_be_bytes());
            }
            _ => panic!("expected Chacha20Poly1305"),
        }
    }

    #[derive(Debug)]
    struct TestAcceptAny(Arc<rustls::crypto::CryptoProvider>);

    impl rustls::client::danger::ServerCertVerifier for TestAcceptAny {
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
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(
                m,
                c,
                d,
                &self.0.signature_verification_algorithms,
            )
        }
        fn verify_tls13_signature(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                m,
                c,
                d,
                &self.0.signature_verification_algorithms,
            )
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    #[tokio::test]
    async fn unbuffered_tls13_handshake_extracts_secrets_and_drains_pipelined_plaintext() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let certs = load_certs(&manifest_dir.join("server.crt")).unwrap();
        let key = load_key(&manifest_dir.join("server.key")).unwrap();
        let resolver = Arc::new(PeerAwareCertResolver::new(
            build_certified_key(certs, key).unwrap(),
        ));
        let mut server_cfg = build_tls_server_config(resolver).unwrap();
        server_cfg.enable_secret_extraction = true;
        let server_cfg = Arc::new(server_cfg);

        let provider = build_tls_provider();
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(TLS_PROTOCOL_VERSIONS)
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(TestAcceptAny(provider)))
                .with_no_client_auth(),
        );
        let connector = tokio_rustls::TlsConnector::from(client_cfg);

        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let client_task = tokio::spawn(async move {
            let mut tls = connector
                .connect(ServerName::try_from("localhost").unwrap(), client_io)
                .await
                .unwrap();
            tls.write_all(b"pipelined-trojan-request").await.unwrap();
            tls.flush().await.unwrap();
            tls
        });

        let (secrets, plaintext, kx, suite) =
            handshake_and_extract_secrets(&mut server_io, server_cfg)
                .await
                .unwrap();
        let _client = client_task.await.unwrap();

        let tx_info = KernelCryptoInfo::from_rustls(secrets.tx.0, &secrets.tx.1).unwrap();
        let rx_info = KernelCryptoInfo::from_rustls(secrets.rx.0, &secrets.rx.1).unwrap();
        assert_eq!(tx_info.as_bytes().len(), 40);
        assert_eq!(rx_info.as_bytes().len(), 40);
        let kx_dbg = format!("{kx:?}");
        let suite_dbg = format!("{suite:?}");
        assert!(kx_dbg.contains("X25519MLKEM768"), "unexpected kx: {kx_dbg}");
        assert!(
            suite_dbg.contains("AES_128_GCM"),
            "unexpected suite: {suite_dbg}"
        );
        // Pipelined bytes (if they arrived with Finished) are preserved intact, never dropped.
        assert!(plaintext.is_empty() || plaintext == b"pipelined-trojan-request");
    }

    #[tokio::test]
    async fn unbuffered_tls13_handshake_does_not_trap_continuous_pipelined_upload() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let certs = load_certs(&manifest_dir.join("server.crt")).unwrap();
        let key = load_key(&manifest_dir.join("server.key")).unwrap();
        let resolver = Arc::new(PeerAwareCertResolver::new(
            build_certified_key(certs, key).unwrap(),
        ));
        let mut server_cfg = build_tls_server_config(resolver).unwrap();
        server_cfg.enable_secret_extraction = true;
        let server_cfg = Arc::new(server_cfg);

        let provider = build_tls_provider();
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(TLS_PROTOCOL_VERSIONS)
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(TestAcceptAny(provider)))
                .with_no_client_auth(),
        );
        let connector = tokio_rustls::TlsConnector::from(client_cfg);

        // Large buffer so the client can pipeline odd-sized header + many 16 KiB records at once.
        let (client_io, mut server_io) = tokio::io::duplex(512 * 1024);
        let client_task = tokio::spawn(async move {
            let mut tls = connector
                .connect(ServerName::try_from("localhost").unwrap(), client_io)
                .await
                .unwrap();
            // Odd-length header (75 bytes) followed by 10x 16 KiB records (previously guaranteed
            // parity mismatch on every 4096-byte read, trapping handshake_and_extract_secrets).
            tls.write_all(&[0x41u8; 75]).await.unwrap();
            let bulk = vec![0x5Au8; 16 * 1024 * 10];
            tls.write_all(&bulk).await.unwrap();
            tls.flush().await.unwrap();
            tls
        });

        let (_secrets, plaintext, _kx, _suite) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            handshake_and_extract_secrets(&mut server_io, server_cfg),
        )
        .await
        .expect("kTLS handoff must stop on exact first record boundary without trapping upload")
        .unwrap();
        // Must have stopped after at most the header + 1 partial 16 KiB record (never buffering all 160 KiB).
        assert!(
            plaintext.len() <= 75 + 16 * 1024 + 64,
            "buffered too much pipelined upload during kTLS handoff: {} bytes",
            plaintext.len()
        );
        let _client = client_task.await.unwrap();
    }
}
