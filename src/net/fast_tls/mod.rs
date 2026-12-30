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

mod direct;
mod handshake;
mod relay;
mod stream;

use std::cell::RefCell;
use std::io;

use crate::common::buf_pool;

pub use handshake::FastTlsAcceptor;
#[cfg(any(target_os = "linux", test))]
pub(crate) use handshake::{HandshakeBufs, encode_handshake_tls_data};
pub use relay::relay_fast_tls;
pub use stream::FastTlsStream;

pub(super) const HANDSHAKE_RX_CAP: usize = 20 * 1024;
pub(super) const HANDSHAKE_TX_CAP: usize = 16 * 1024;
pub(crate) const MAX_HANDSHAKE_BUF: usize = 64 * 1024;

// Sized to hold 16 complete 16 KiB TLS 1.3 records (`16 * 16,406 = 262,496 B`) in a single
// `read(2)` without clipping the 16th record by 352 bytes.
pub(super) const BULK_RX_CIPHER_CAP: usize = 264 * 1024;
pub(super) const BULK_TX_CIPHER_CAP: usize = 320 * 1024;
pub(super) const TLS_RECORD_MAX_PLAINTEXT: usize = 16 * 1024;
pub(super) const TLS_RECORD_OVERHEAD: usize = 22; // 5B header + 1B inner content type + 16B AEAD tag
pub(super) const TLS_RECORD_MAX_WIRE: usize = TLS_RECORD_MAX_PLAINTEXT + TLS_RECORD_OVERHEAD;
pub(super) const MAX_PLAIN_PER_ENCRYPT: usize = 256 * 1024;

const POOL_MAX_SLABS_PER_THREAD: usize = 8;
const MAX_POOLED_SLAB_CAP: usize = 1024 * 1024;
pub(super) const BULK_PROMOTE_BYTES: usize = 8 * 1024;

thread_local! {
    static TLS_RX_SLAB_POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
    static TLS_TX_SLAB_POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
    static TLS_UPLOAD_SLAB_POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
    static TLS_HS_RX_POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
    static TLS_HS_TX_POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

#[inline]
pub(super) fn acquire_hs_rx() -> Vec<u8> {
    buf_pool::acquire_cap(&TLS_HS_RX_POOL, HANDSHAKE_RX_CAP)
}

#[inline]
pub(super) fn acquire_hs_tx() -> Vec<u8> {
    buf_pool::acquire_len(&TLS_HS_TX_POOL, HANDSHAKE_TX_CAP)
}

#[inline]
pub(super) fn release_hs_rx(buf: Vec<u8>) {
    buf_pool::release_cap(
        &TLS_HS_RX_POOL,
        buf,
        HANDSHAKE_RX_CAP,
        MAX_HANDSHAKE_BUF,
        POOL_MAX_SLABS_PER_THREAD,
    );
}

#[inline]
pub(super) fn release_hs_tx(buf: Vec<u8>) {
    buf_pool::release_len(
        &TLS_HS_TX_POOL,
        buf,
        HANDSHAKE_TX_CAP,
        MAX_HANDSHAKE_BUF,
        POOL_MAX_SLABS_PER_THREAD,
    );
}

#[inline]
pub(super) fn acquire_rx_slab(min_cap: usize) -> Vec<u8> {
    buf_pool::acquire_cap(&TLS_RX_SLAB_POOL, min_cap)
}

/// Acquires a pre-initialized TX slab (`len >= min_len`) with zero `memset(0)` on pool hit.
#[inline]
pub(super) fn acquire_tx_slab(min_len: usize) -> Vec<u8> {
    buf_pool::acquire_len(&TLS_TX_SLAB_POOL, min_len)
}

#[inline]
pub(super) fn release_rx_slab(buf: Vec<u8>) {
    buf_pool::release_cap(
        &TLS_RX_SLAB_POOL,
        buf,
        BULK_RX_CIPHER_CAP,
        MAX_POOLED_SLAB_CAP,
        POOL_MAX_SLABS_PER_THREAD,
    );
}

#[inline]
pub(super) fn release_tx_slab(buf: Vec<u8>) {
    buf_pool::release_len(
        &TLS_TX_SLAB_POOL,
        buf,
        BULK_TX_CIPHER_CAP,
        MAX_POOLED_SLAB_CAP,
        POOL_MAX_SLABS_PER_THREAD,
    );
}

/// Acquires a pre-initialized upload plaintext slab (`len >= min_len`) with zero `memset(0)`
/// on pool hit, allowing `LessSafeKey::open_separate_gather` to decrypt directly from
/// `rx_cipher` into the contiguous upload slab with zero `memcpy`.
#[inline]
pub(crate) fn acquire_upload_slab(min_len: usize) -> Vec<u8> {
    buf_pool::acquire_len(&TLS_UPLOAD_SLAB_POOL, min_len)
}

#[inline]
pub(crate) fn release_upload_slab(buf: Vec<u8>) {
    buf_pool::release_len(
        &TLS_UPLOAD_SLAB_POOL,
        buf,
        64 * 1024,
        MAX_POOLED_SLAB_CAP,
        POOL_MAX_SLABS_PER_THREAD,
    );
}

#[inline]
pub(super) fn tls_err(err: rustls::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, err)
}

#[inline]
pub(super) fn max_plaintext_for_cipher_space(avail_cipher: usize) -> usize {
    let full_records = avail_cipher / TLS_RECORD_MAX_WIRE;
    if full_records > 0 {
        (full_records * TLS_RECORD_MAX_PLAINTEXT).min(MAX_PLAIN_PER_ENCRYPT)
    } else {
        avail_cipher.saturating_sub(TLS_RECORD_OVERHEAD)
    }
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
    use std::pin::Pin;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};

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

    #[tokio::test]
    async fn direct_tls_engine_handles_all_cipher_suites_and_key_update() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let certs = load_certs(&dir.join("server.crt")).unwrap();
        let key = load_key(&dir.join("server.key")).unwrap();
        let resolver = Arc::new(PeerAwareCertResolver::new(
            build_certified_key(certs, key).unwrap(),
        ));
        let server_cfg = Arc::new(build_tls_server_config(resolver).unwrap());
        let acceptor = FastTlsAcceptor::new(server_cfg);

        for suite in [
            rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
            rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
            rustls::crypto::aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ] {
            let mut prov = rustls::crypto::aws_lc_rs::default_provider();
            prov.cipher_suites = vec![suite];
            let prov = Arc::new(prov);
            let client_cfg = Arc::new(
                rustls::ClientConfig::builder_with_provider(Arc::clone(&prov))
                    .with_protocol_versions(TLS_PROTOCOL_VERSIONS)
                    .unwrap()
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(AcceptAnyCert(prov)))
                    .with_no_client_auth(),
            );
            let connector = tokio_rustls::TlsConnector::from(client_cfg);

            let (client_io, server_io) = tokio::io::duplex(256 * 1024);
            let (proxy_right, mut upstream) = tokio::io::duplex(256 * 1024);
            let part1: Vec<u8> = (0..(96 * 1024)).map(|i| (i % 251) as u8).collect();
            let part2: Vec<u8> = (0..(96 * 1024))
                .map(|i| ((i * 7 + 3) % 251) as u8)
                .collect();
            let reply: Vec<u8> = (0..(128 * 1024))
                .map(|i| ((i * 11 + 5) % 251) as u8)
                .collect();

            let mut expected_up = Vec::with_capacity(part1.len() + part2.len());
            expected_up.extend_from_slice(&part1);
            expected_up.extend_from_slice(&part2);
            let send_reply = reply.clone();

            let upstream_task = tokio::spawn(async move {
                let mut got = Vec::new();
                upstream.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, expected_up);
                upstream.write_all(&send_reply).await.unwrap();
                upstream.shutdown().await.unwrap();
            });

            let acc = acceptor.clone();
            let expected_suite = suite.suite();
            let server_task = tokio::spawn(async move {
                let tls = acc.accept(server_io).await.unwrap();
                assert!(tls.uses_direct_engine(), "DirectTlsEngine must be active");
                assert_eq!(tls.negotiated_cipher(), Some(expected_suite));
                relay_fast_tls(tls, proxy_right, 256 * 1024).await.unwrap();
            });

            let mut client = connector
                .connect(ServerName::try_from("localhost").unwrap(), client_io)
                .await
                .unwrap();
            client.write_all(&part1).await.unwrap();
            client.flush().await.unwrap();
            // Trigger a peer-initiated TLS 1.3 KeyUpdate mid-stream!
            client.get_mut().1.refresh_traffic_keys().unwrap();
            client.write_all(&part2).await.unwrap();
            client.shutdown().await.unwrap();

            let mut got_down = Vec::new();
            client.read_to_end(&mut got_down).await.unwrap();

            upstream_task.await.unwrap();
            server_task.await.unwrap();
            assert_eq!(got_down, reply);
        }
    }

    #[test]
    fn direct_tls_rejects_oversized_inner_plaintext() {
        let mut exact = vec![0xAB; TLS_RECORD_MAX_PLAINTEXT + 1];
        exact[TLS_RECORD_MAX_PLAINTEXT] = 0x17;
        assert_eq!(
            direct::DirectTlsEngine::strip_inner_plaintext(&exact).unwrap(),
            (0x17, TLS_RECORD_MAX_PLAINTEXT)
        );

        let mut oversized = vec![0xAB; TLS_RECORD_MAX_PLAINTEXT + 2];
        oversized[TLS_RECORD_MAX_PLAINTEXT + 1] = 0x17;
        let err = direct::DirectTlsEngine::strip_inner_plaintext(&oversized).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn direct_tls_rejects_unflushed_key_update_flood() {
        use std::pin::Pin;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::task::{Context, Poll};
        use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

        struct GateWriteIo<S> {
            inner: S,
            stall_writes: Arc<AtomicBool>,
        }

        impl<S: AsyncRead + Unpin> AsyncRead for GateWriteIo<S> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }

        impl<S: AsyncWrite + Unpin> AsyncWrite for GateWriteIo<S> {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                if self.stall_writes.load(Ordering::Acquire) {
                    return Poll::Pending;
                }
                Pin::new(&mut self.inner).poll_write(cx, buf)
            }

            fn poll_flush(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                if self.stall_writes.load(Ordering::Acquire) {
                    return Poll::Pending;
                }
                Pin::new(&mut self.inner).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let certs = load_certs(&dir.join("server.crt")).unwrap();
        let key = load_key(&dir.join("server.key")).unwrap();
        let resolver = Arc::new(PeerAwareCertResolver::new(
            build_certified_key(certs, key).unwrap(),
        ));
        let server_cfg = Arc::new(build_tls_server_config(resolver).unwrap());
        let acceptor = FastTlsAcceptor::new(server_cfg);

        let prov = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::clone(&prov))
                .with_protocol_versions(TLS_PROTOCOL_VERSIONS)
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnyCert(prov)))
                .with_no_client_auth(),
        );
        let connector = tokio_rustls::TlsConnector::from(client_cfg);

        let (client_io, server_raw) = tokio::io::duplex(64 * 1024);
        let stall_writes = Arc::new(AtomicBool::new(false));
        let server_io = GateWriteIo {
            inner: server_raw,
            stall_writes: Arc::clone(&stall_writes),
        };

        let stall_for_server = Arc::clone(&stall_writes);
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let server_task = tokio::spawn(async move {
            let mut tls = acceptor.accept(server_io).await.unwrap();
            assert!(tls.uses_direct_engine());
            // Simulate a peer that stops reading from TCP so KeyUpdate replies cannot flush.
            stall_for_server.store(true, Ordering::Release);
            let _ = ready_tx.send(());
            let mut buf = [0u8; 64];
            loop {
                match tls.read(&mut buf).await {
                    Ok(0) => return Ok(()),
                    Ok(_) => continue,
                    Err(err) => return Err(err),
                }
            }
        });

        let mut client = connector
            .connect(ServerName::try_from("localhost").unwrap(), client_io)
            .await
            .unwrap();
        ready_rx.await.unwrap();

        // Trigger > MAX_UNFLUSHED_KEY_UPDATES KeyUpdate(update_requested=1) records.
        for _ in 0..16 {
            client.get_mut().1.refresh_traffic_keys().unwrap();
            if client.write_all(b"x").await.is_err() {
                break;
            }
            if client.flush().await.is_err() {
                break;
            }
        }

        let server_err = tokio::time::timeout(std::time::Duration::from_secs(5), server_task)
            .await
            .expect("server_task timed out")
            .unwrap()
            .unwrap_err();
        drop(client);
        assert_eq!(server_err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn fast_tls_accept_rejects_mid_handshake_close_notify() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let certs = load_certs(&dir.join("server.crt")).unwrap();
        let key = load_key(&dir.join("server.key")).unwrap();
        let resolver = Arc::new(PeerAwareCertResolver::new(
            build_certified_key(certs, key).unwrap(),
        ));
        let server_cfg = Arc::new(build_tls_server_config(resolver).unwrap());
        let acceptor = FastTlsAcceptor::new(server_cfg);

        let prov = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::clone(&prov))
                .with_protocol_versions(TLS_PROTOCOL_VERSIONS)
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnyCert(prov)))
                .with_no_client_auth(),
        );
        let (mut client_io, server_io) = tokio::io::duplex(64 * 1024);

        let server_task = tokio::spawn(async move { acceptor.accept(server_io).await });

        // Send ClientHello, read ServerHello, then send a genuine TLS close_notify before
        // ClientFinished so rustls observes `close_notify` while `conn.is_handshaking()`.
        let mut client_conn =
            rustls::ClientConnection::new(client_cfg, ServerName::try_from("localhost").unwrap())
                .unwrap();
        let mut out = Vec::new();
        client_conn.write_tls(&mut out).unwrap();
        client_io.write_all(&out).await.unwrap();
        let mut srv_buf = [0u8; 4096];
        let n = client_io.read(&mut srv_buf).await.unwrap();
        assert!(n > 0);
        client_conn.send_close_notify();
        out.clear();
        client_conn.write_tls(&mut out).unwrap();
        client_io.write_all(&out).await.unwrap();
        client_io.shutdown().await.unwrap();

        let err = match tokio::time::timeout(std::time::Duration::from_secs(5), server_task)
            .await
            .expect("server_task timed out")
            .unwrap()
        {
            Ok(_) => panic!("mid-handshake close_notify must fail accept()"),
            Err(err) => err,
        };
        assert!(
            matches!(
                err.kind(),
                std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::InvalidData
            ),
            "expected UnexpectedEof or InvalidData, got {err:?}"
        );
    }

    #[tokio::test]
    async fn fast_tls_split_poll_read_does_not_clobber_parked_writer_waker() {
        let (server_cfg, client_cfg) = test_configs();
        let acceptor = FastTlsAcceptor::new(server_cfg);
        let connector = tokio_rustls::TlsConnector::from(client_cfg);

        // Tiny duplex buffer forces `FastTlsStream::poll_write` + `flush()` to park on WRITABLE.
        let (client_io, server_io) = tokio::io::duplex(2048);
        let server_task = tokio::spawn(async move {
            let tls = acceptor.accept(server_io).await.unwrap();
            let (mut reader, mut writer) = tokio::io::split(tls);
            let read_task = tokio::spawn(async move {
                let mut buf = [0u8; 64];
                let _ = reader.read(&mut buf).await;
            });
            let payload = vec![0x5Au8; 16 * 1024];
            writer.write_all(&payload).await.unwrap();
            writer.flush().await.unwrap();
            read_task.abort();
        });

        let mut client = connector
            .connect(ServerName::try_from("localhost").unwrap(), client_io)
            .await
            .unwrap();
        // Yield briefly so server's writer parks in `flush()` and reader polls `poll_read`.
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        let mut received = vec![0u8; 16 * 1024];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.read_exact(&mut received),
        )
        .await
        .expect("client read must not hang")
        .unwrap();
        assert!(received.iter().all(|&b| b == 0x5A));
        tokio::time::timeout(std::time::Duration::from_secs(2), server_task)
            .await
            .expect("split writer.flush() must wake and complete without deadlocking")
            .unwrap();
    }

    #[tokio::test]
    async fn relay_fast_tls_flushes_buffered_tx_cipher_on_upstream_reset() {
        use std::task::{Context, Poll};
        use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

        struct DataThenResetStream {
            chunks: Vec<Vec<u8>>,
            idx: usize,
        }
        impl AsyncRead for DataThenResetStream {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if self.idx < self.chunks.len() {
                    let chunk = &self.chunks[self.idx];
                    let take = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk[..take]);
                    self.idx += 1;
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "upstream RST right after response",
                    )))
                }
            }
        }
        impl AsyncWrite for DataThenResetStream {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let (server_cfg, client_cfg) = test_configs();
        let acceptor = FastTlsAcceptor::new(server_cfg);
        let connector = tokio_rustls::TlsConnector::from(client_cfg);
        let (client_io, server_io) = tokio::io::duplex(4 * 1024);
        let expected_len = 40 * 1024;
        let upstream = DataThenResetStream {
            chunks: vec![vec![0x41u8; 20 * 1024], vec![0x42u8; 20 * 1024]],
            idx: 0,
        };
        let server_task = tokio::spawn(async move {
            let tls = acceptor.accept(server_io).await.unwrap();
            let _ = relay_fast_tls(tls, upstream, 64 * 1024).await;
        });

        let mut client = connector
            .connect(ServerName::try_from("localhost").unwrap(), client_io)
            .await
            .unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match client.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => got.extend_from_slice(&buf[..n]),
            }
        }
        server_task.await.unwrap();
        assert_eq!(got.len(), expected_len);
        assert!(got[..20 * 1024].iter().all(|&b| b == 0x41));
        assert!(got[20 * 1024..].iter().all(|&b| b == 0x42));
    }
}
