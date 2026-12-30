#![allow(linker_messages)]

#[cfg(all(feature = "allocator", target_os = "windows"))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(all(feature = "allocator", any(target_os = "linux", target_os = "macos")))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::hint::black_box;
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha224};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use uuid::Uuid;

use iway::authenticate::trojan::TrojanAuthenticationManager;
use iway::authenticate::tuic::{SecretBytes, TuicAuthenticationManager};
use iway::config::Config;
use iway::metrics::{CountingStream, ServerMetrics};
use iway::net::dns::{DnsResolver, lookup_cached, resolve_host};
use iway::net::util::bind_tuned_udp_socket;
use iway::processor::trojan::relay_tcp;
use iway::processor::tuic::session::UdpSession;
use iway::protocol::trojan::address::{Address as TrojanAddress, AddressType as TrojanAddressType};
use iway::protocol::trojan::command::{
    CommandType as TrojanCommandType, ReadTrojanRequest, TrojanRequest,
};
use iway::protocol::tuic::address::Address as TuicAddress;
use iway::protocol::tuic::command::packet::Packet as TuicPacket;
use iway::protocol::tuic::command::{Command as TuicCommand, CommandType as TuicCommandType};
use iway::protocol::tuic::header::Header as TuicHeader;
use iway::server::resolver::PeerAwareCertResolver;
use iway::server::tls::{
    FastTlsAcceptor, TLS_PROTOCOL_VERSIONS, build_certified_key, build_tls_provider,
    build_tls_server_config, load_certs, load_key, relay_fast_tls,
};
use iway::server::{
    ServerManager, build_tuic_endpoint_config, build_tuic_transport_config,
    wrap_fast_quic_udp_socket,
};

fn bench_tuic_packet_codecs(c: &mut Criterion) {
    let mut group = c.benchmark_group("tuic_packet_codec");
    let src: SocketAddr = "198.51.100.7:5353".parse().unwrap();

    for payload_size in [1200usize, 8192usize] {
        let payload = vec![0xABu8; payload_size];
        group.throughput(Throughput::Bytes(payload_size as u64));
        group.bench_with_input(
            BenchmarkId::new("encode_slab", payload_size),
            &payload,
            |b, data| {
                let mut slab = BytesMut::with_capacity(64 * 1024);
                let mut pkt_id = 0u16;
                b.iter(|| {
                    pkt_id = pkt_id.wrapping_add(1);
                    let mut frames = 0usize;
                    TuicPacket::encode_socket_packets_into(
                        black_box(data),
                        1,
                        pkt_id,
                        src,
                        Some(1280),
                        &mut slab,
                        |frame| {
                            black_box(frame);
                            frames += 1;
                        },
                    )
                    .unwrap();
                    black_box(frames)
                });
            },
        );
    }

    // Pre-encode a single 1200B IPv4 datagram for zero-copy parse benchmarking.
    let mut slab = BytesMut::with_capacity(4096);
    let mut single_frame = Bytes::new();
    TuicPacket::encode_socket_packets_into(
        &vec![0xCDu8; 1180],
        7,
        42,
        src,
        Some(1280),
        &mut slab,
        |frame| single_frame = frame,
    )
    .unwrap();

    group.throughput(Throughput::Bytes(single_frame.len() as u64));
    group.bench_function("parse_bytes_1200b_ipv4", |b| {
        b.iter(|| {
            let cmd = TuicCommand::parse_bytes(black_box(single_frame.clone())).unwrap();
            black_box(cmd)
        });
    });

    // Fragment reassembly of a 4-fragment 4800B UDP datagram.
    let large_payload = vec![0xEFu8; 4800];
    let mut frag_frames = Vec::new();
    TuicPacket::encode_socket_packets_into(
        &large_payload,
        9,
        100,
        src,
        Some(1280),
        &mut slab,
        |frame| frag_frames.push(frame),
    )
    .unwrap();

    let session = UdpSession::new();
    group.throughput(Throughput::Bytes(large_payload.len() as u64));
    group.bench_function("reassemble_4800b_udp", |b| {
        let mut pkt_id = 0u16;
        b.iter(|| {
            pkt_id = pkt_id.wrapping_add(1);
            let mut completed = None;
            for frame in &frag_frames {
                let TuicCommand::Packet(mut pkt) = TuicCommand::parse_bytes(frame.clone()).unwrap()
                else {
                    unreachable!();
                };
                pkt.pkt_id = pkt_id;
                completed = session.accept(pkt).unwrap();
            }
            let assembled = session.take_fragmented_packet(completed.unwrap()).unwrap();
            black_box(assembled)
        });
    });

    // TUIC address slice parsing (IPv4 vs Domain).
    let mut ipv4_buf = BytesMut::new();
    TuicAddress::Socket(src).write_to_buf(&mut ipv4_buf);
    let ipv4_bytes = ipv4_buf.freeze();
    group.throughput(Throughput::Elements(1));
    group.bench_function("address_parse_slice_ipv4", |b| {
        b.iter(|| black_box(TuicAddress::parse_slice(black_box(&ipv4_bytes)).unwrap()));
    });

    let mut domain_buf = BytesMut::new();
    TuicAddress::Domain("api.example.com".to_string(), 443).write_to_buf(&mut domain_buf);
    let domain_bytes = domain_buf.freeze();
    group.bench_function("address_parse_slice_domain", |b| {
        b.iter(|| black_box(TuicAddress::parse_slice(black_box(&domain_bytes)).unwrap()));
    });

    group.finish();
}

fn bench_auth_and_dns(c: &mut Criterion) {
    let mut group = c.benchmark_group("auth_and_dns");

    // Trojan constant-time auth across 10 configured users.
    let passwords: Vec<String> = (0..10).map(|i| format!("trojan-secret-{i}")).collect();
    let trojan_auth = TrojanAuthenticationManager::new(passwords);
    let mut hasher = Sha224::new();
    hasher.update(b"trojan-secret-7");
    let valid_hash = hex::encode(hasher.finalize());

    group.bench_function("trojan_auth_verify_10_users", |b| {
        b.iter(|| {
            black_box(trojan_auth.verify_password_hash_bytes(black_box(valid_hash.as_bytes())))
        });
    });

    // TUIC ArcSwap<FlatUuidTable> UUID lookup across 100 users.
    let mut uuids = Vec::with_capacity(100);
    let entries: Vec<(Uuid, Arc<SecretBytes>)> = (0..100)
        .map(|i| {
            let id = Uuid::from_u128(0x1000 + i as u128);
            uuids.push(id);
            (id, Arc::new(SecretBytes::from_slice(b"tuic-password")))
        })
        .collect();
    let tuic_auth = TuicAuthenticationManager::new(entries);
    let target_uuid = uuids[73];

    group.bench_function("tuic_auth_lookup_100_users", |b| {
        b.iter(|| black_box(tuic_auth.password(black_box(&target_uuid)).unwrap()));
    });

    // Synchronous IP-literal and cached-domain DNS lookups.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let _ = resolve_host("localhost", 443).await;
    });

    group.bench_function("dns_lookup_cached_ip_literal", |b| {
        b.iter(|| black_box(lookup_cached(black_box("203.0.113.9"), 443)));
    });

    group.bench_function("dns_lookup_cached_domain_hit", |b| {
        b.iter(|| black_box(lookup_cached(black_box("localhost"), 443)));
    });

    group.bench_function("dns_resolve_host_cached_async", |b| {
        b.to_async(&rt)
            .iter(|| async { black_box(resolve_host(black_box("localhost"), 443).await.unwrap()) });
    });

    // Dual-stack 6-IP CDN host (3 IPv4 + 3 IPv6): exercises raised TLS_DNS_INLINE_IPS = 8 L1 hit.
    let cdn_resolver = DnsResolver::new();
    let cdn_ips: [IpAddr; 6] = [
        "198.51.100.10".parse().unwrap(),
        "198.51.100.11".parse().unwrap(),
        "198.51.100.12".parse().unwrap(),
        "2001:db8::10".parse().unwrap(),
        "2001:db8::11".parse().unwrap(),
        "2001:db8::12".parse().unwrap(),
    ];
    cdn_resolver.seed_cached_ips("cdn.example.net", &cdn_ips);
    // Warm thread-local L1 slot once before measurement.
    let _ = cdn_resolver.lookup_cached("cdn.example.net", 443);
    group.bench_function("dns_lookup_cached_6ip_cdn_hit", |b| {
        b.iter(|| black_box(cdn_resolver.lookup_cached(black_box("cdn.example.net"), 443)));
    });
    group.bench_function("dns_lookup_cached_all_6ip_cdn", |b| {
        b.iter(|| black_box(cdn_resolver.lookup_cached_all(black_box("cdn.example.net"), 443)));
    });

    // Trojan wire request parsing with initial payload.
    let mut wire = Vec::new();
    wire.extend_from_slice(valid_hash.as_bytes());
    wire.extend_from_slice(b"\r\n");
    wire.push(TrojanCommandType::Connect as u8);
    wire.push(TrojanAddressType::DomainName as u8);
    wire.push(11);
    wire.extend_from_slice(b"example.com");
    wire.extend_from_slice(&443u16.to_be_bytes());
    wire.extend_from_slice(b"\r\n");
    wire.extend_from_slice(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");

    group.bench_function("trojan_request_parse_with_fallback", |b| {
        b.to_async(&rt).iter(|| async {
            let mut cursor = Cursor::new(black_box(wire.as_slice()));
            let parsed = TrojanRequest::read_from_with_verifier(&mut cursor, |hash| {
                trojan_auth.verify_password_hash_bytes(hash)
            })
            .await
            .unwrap();
            assert!(matches!(parsed, ReadTrojanRequest::Request { .. }));
            black_box(parsed)
        });
    });

    group.finish();
}

#[derive(Debug)]
struct BenchAcceptAnyCert(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for BenchAcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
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

fn load_bench_resolver() -> Arc<PeerAwareCertResolver> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let certs = load_certs(&manifest_dir.join("server.crt")).unwrap();
    let key = load_key(&manifest_dir.join("server.key")).unwrap();
    Arc::new(PeerAwareCertResolver::new(
        build_certified_key(certs, key).unwrap(),
    ))
}

fn run_tls_handshake(
    server_cfg: &Arc<rustls::ServerConfig>,
    client_cfg: &Arc<rustls::ClientConfig>,
    buf: &mut Vec<u8>,
) -> rustls::NamedGroup {
    let server_name = ServerName::try_from("localhost").unwrap();
    let mut client = rustls::ClientConnection::new(Arc::clone(client_cfg), server_name).unwrap();
    let mut server = rustls::ServerConnection::new(Arc::clone(server_cfg)).unwrap();

    while client.is_handshaking() || server.is_handshaking() {
        buf.clear();
        while client.wants_write() {
            client.write_tls(buf).unwrap();
        }
        if !buf.is_empty() {
            let mut slice = buf.as_slice();
            server.read_tls(&mut slice).unwrap();
            server.process_new_packets().unwrap();
        }
        buf.clear();
        while server.wants_write() {
            server.write_tls(buf).unwrap();
        }
        if !buf.is_empty() {
            let mut slice = buf.as_slice();
            client.read_tls(&mut slice).unwrap();
            client.process_new_packets().unwrap();
        }
    }
    server.negotiated_key_exchange_group().unwrap().name()
}

fn bench_tls13_handshakes(c: &mut Criterion) {
    let mut group = c.benchmark_group("tls13_handshake");
    group.sample_size(50);

    let server_cfg = Arc::new(build_tls_server_config(load_bench_resolver()).unwrap());

    let pq_provider = build_tls_provider();
    let pq_client_cfg = Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::clone(&pq_provider))
            .with_protocol_versions(TLS_PROTOCOL_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(BenchAcceptAnyCert(pq_provider)))
            .with_no_client_auth(),
    );

    let mut classical = rustls::crypto::aws_lc_rs::default_provider();
    classical.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    let classical_provider = Arc::new(classical);
    let classical_client_cfg = Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::clone(&classical_provider))
            .with_protocol_versions(TLS_PROTOCOL_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(BenchAcceptAnyCert(classical_provider)))
            .with_no_client_auth(),
    );

    group.bench_function("x25519mlkem768_pq", |b| {
        let mut buf = Vec::with_capacity(8192);
        b.iter(|| {
            let kx = run_tls_handshake(&server_cfg, &pq_client_cfg, &mut buf);
            debug_assert_eq!(kx, rustls::NamedGroup::X25519MLKEM768);
            black_box(kx)
        });
    });

    group.bench_function("x25519_classical", |b| {
        let mut buf = Vec::with_capacity(8192);
        b.iter(|| {
            let kx = run_tls_handshake(&server_cfg, &classical_client_cfg, &mut buf);
            debug_assert_eq!(kx, rustls::NamedGroup::X25519);
            black_box(kx)
        });
    });

    group.finish();
}

fn bench_relay_throughput(c: &mut Criterion) {
    let mut group = c.benchmark_group("relay_throughput");
    const TRANSFER_BYTES: usize = 1024 * 1024;
    let payload = Arc::new(vec![0x5Au8; TRANSFER_BYTES]);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    group.throughput(Throughput::Bytes(TRANSFER_BYTES as u64));
    group.sample_size(30);

    // Trojan bidirectional TCP relay + CountingStream over in-memory duplex (1 MiB).
    group.bench_function("trojan_tcp_relay_1mib", |b| {
        b.to_async(&rt).iter(|| {
            let payload = Arc::clone(&payload);
            async move {
                let (mut client, proxy_left) = tokio::io::duplex(64 * 1024);
                let (proxy_right, mut upstream) = tokio::io::duplex(64 * 1024);

                let rx_counter = Arc::new(AtomicU64::new(0));
                let tx_counter = Arc::new(AtomicU64::new(0));
                let counted = CountingStream::new(
                    proxy_right,
                    Arc::clone(&rx_counter),
                    Arc::clone(&tx_counter),
                );

                let relay_task = tokio::spawn(relay_tcp(proxy_left, counted, 64 * 1024));
                let sink_task = tokio::spawn(async move {
                    let mut buf = vec![0u8; 64 * 1024];
                    let mut total = 0usize;
                    loop {
                        let n = upstream.read(&mut buf).await.unwrap();
                        if n == 0 {
                            break;
                        }
                        total += n;
                    }
                    total
                });

                client.write_all(&payload).await.unwrap();
                client.shutdown().await.unwrap();
                let received = sink_task.await.unwrap();
                relay_task.await.unwrap().unwrap();
                assert_eq!(received, TRANSFER_BYTES);
                black_box(tx_counter.load(std::sync::atomic::Ordering::Relaxed))
            }
        });
    });

    // Real end-to-end TLS 1.3 (X25519MLKEM768 + AES-128-GCM) Trojan TCP relay over loopback (4 MiB).
    const TLS_TRANSFER_BYTES: usize = 4 * 1024 * 1024;
    let tls_payload = Arc::new(vec![0x3Cu8; TLS_TRANSFER_BYTES]);
    let server_tls_cfg = Arc::new(build_tls_server_config(load_bench_resolver()).unwrap());
    let tls_acceptor = FastTlsAcceptor::new(server_tls_cfg);
    let client_provider = build_tls_provider();
    let client_tls_cfg = Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::clone(&client_provider))
            .with_protocol_versions(TLS_PROTOCOL_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(BenchAcceptAnyCert(client_provider)))
            .with_no_client_auth(),
    );
    let tls_connector = tokio_rustls::TlsConnector::from(client_tls_cfg);
    group.throughput(Throughput::Bytes(TLS_TRANSFER_BYTES as u64));
    group.bench_function("trojan_tls13_tcp_relay_4mib", |b| {
        b.to_async(&rt).iter(|| {
            let payload = Arc::clone(&tls_payload);
            let acceptor = tls_acceptor.clone();
            let connector = tls_connector.clone();
            async move {
                let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let proxy_addr = proxy_listener.local_addr().unwrap();
                let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let upstream_addr = upstream_listener.local_addr().unwrap();

                let upstream_task = tokio::spawn(async move {
                    let (mut sock, _) = upstream_listener.accept().await.unwrap();
                    let _ = sock.set_nodelay(true);
                    let mut buf = vec![0u8; 256 * 1024];
                    let mut total = 0usize;
                    loop {
                        let n = sock.read(&mut buf).await.unwrap();
                        if n == 0 {
                            break;
                        }
                        total += n;
                    }
                    total
                });

                let proxy_task = tokio::spawn(async move {
                    let (client_tcp, _) = proxy_listener.accept().await.unwrap();
                    let _ = client_tcp.set_nodelay(true);
                    let tls_stream = acceptor.accept(client_tcp).await.unwrap();
                    let upstream_tcp = tokio::net::TcpStream::connect(upstream_addr).await.unwrap();
                    let _ = upstream_tcp.set_nodelay(true);
                    let rx_counter = Arc::new(iway::net::util::ShardedCounter::new());
                    let tx_counter = Arc::new(iway::net::util::ShardedCounter::new());
                    let counted = CountingStream::with_sharded(
                        upstream_tcp,
                        Arc::clone(&rx_counter),
                        Arc::clone(&tx_counter),
                    );
                    relay_fast_tls(tls_stream, counted, 256 * 1024)
                        .await
                        .unwrap();
                    tx_counter.load()
                });

                let client_tcp = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
                let _ = client_tcp.set_nodelay(true);
                let mut client_tls = connector
                    .connect(ServerName::try_from("localhost").unwrap(), client_tcp)
                    .await
                    .unwrap();
                client_tls.write_all(&payload).await.unwrap();
                client_tls.shutdown().await.unwrap();

                let received = upstream_task.await.unwrap();
                let counted_tx = proxy_task.await.unwrap();
                assert_eq!(received, TLS_TRANSFER_BYTES);
                black_box(counted_tx)
            }
        });
    });

    // Primary download path: upstream TCP -> proxy TLS 1.3 TX (1 MiB writev) -> client.
    group.bench_function("trojan_tls13_download_4mib", |b| {
        b.to_async(&rt).iter(|| {
            let payload = Arc::clone(&tls_payload);
            let acceptor = tls_acceptor.clone();
            let connector = tls_connector.clone();
            async move {
                let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let proxy_addr = proxy_listener.local_addr().unwrap();
                let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let upstream_addr = upstream_listener.local_addr().unwrap();

                let upstream_task = tokio::spawn(async move {
                    let (mut sock, _) = upstream_listener.accept().await.unwrap();
                    let _ = sock.set_nodelay(true);
                    sock.write_all(&payload).await.unwrap();
                    sock.shutdown().await.unwrap();
                });

                let proxy_task = tokio::spawn(async move {
                    let (client_tcp, _) = proxy_listener.accept().await.unwrap();
                    let _ = client_tcp.set_nodelay(true);
                    let tls_stream = acceptor.accept(client_tcp).await.unwrap();
                    let upstream_tcp = tokio::net::TcpStream::connect(upstream_addr).await.unwrap();
                    let _ = upstream_tcp.set_nodelay(true);
                    let rx_counter = Arc::new(iway::net::util::ShardedCounter::new());
                    let tx_counter = Arc::new(iway::net::util::ShardedCounter::new());
                    let counted = CountingStream::with_sharded(
                        upstream_tcp,
                        Arc::clone(&rx_counter),
                        Arc::clone(&tx_counter),
                    );
                    relay_fast_tls(tls_stream, counted, 256 * 1024)
                        .await
                        .unwrap();
                    rx_counter.load()
                });

                let client_tcp = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
                let _ = client_tcp.set_nodelay(true);
                let mut client_tls = connector
                    .connect(ServerName::try_from("localhost").unwrap(), client_tcp)
                    .await
                    .unwrap();
                let mut buf = vec![0u8; 256 * 1024];
                let mut total = 0usize;
                loop {
                    let n = client_tls.read(&mut buf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    total += n;
                }
                client_tls.shutdown().await.unwrap();
                upstream_task.await.unwrap();
                let counted_rx = proxy_task.await.unwrap();
                assert_eq!(total, TLS_TRANSFER_BYTES);
                black_box(counted_rx)
            }
        });
    });

    let rt_multi = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    const MULTI_CONNS: usize = 4;
    group.throughput(Throughput::Bytes((TLS_TRANSFER_BYTES * MULTI_CONNS) as u64));
    group.bench_function("trojan_tls13_4conns_16mib", |b| {
        b.to_async(&rt_multi).iter(|| {
            let payload = Arc::clone(&tls_payload);
            let acceptor = tls_acceptor.clone();
            let connector = tls_connector.clone();
            async move {
                let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let proxy_addr = proxy_listener.local_addr().unwrap();
                let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let upstream_addr = upstream_listener.local_addr().unwrap();

                let rx_counter = Arc::new(iway::net::util::ShardedCounter::new());
                let tx_counter = Arc::new(iway::net::util::ShardedCounter::new());

                let mut upstream_handles = Vec::with_capacity(MULTI_CONNS);
                let mut proxy_handles = Vec::with_capacity(MULTI_CONNS);
                let mut client_handles = Vec::with_capacity(MULTI_CONNS);

                let upstream_accept = tokio::spawn(async move {
                    let mut handles = Vec::with_capacity(MULTI_CONNS);
                    for _ in 0..MULTI_CONNS {
                        let (mut sock, _) = upstream_listener.accept().await.unwrap();
                        let _ = sock.set_nodelay(true);
                        handles.push(tokio::spawn(async move {
                            let mut buf = vec![0u8; 256 * 1024];
                            let mut total = 0usize;
                            loop {
                                let n = sock.read(&mut buf).await.unwrap();
                                if n == 0 {
                                    break;
                                }
                                total += n;
                            }
                            total
                        }));
                    }
                    handles
                });

                let proxy_accept = tokio::spawn({
                    let rx_counter = Arc::clone(&rx_counter);
                    let tx_counter = Arc::clone(&tx_counter);
                    async move {
                        let mut handles = Vec::with_capacity(MULTI_CONNS);
                        for _ in 0..MULTI_CONNS {
                            let (client_tcp, _) = proxy_listener.accept().await.unwrap();
                            let _ = client_tcp.set_nodelay(true);
                            let acc = acceptor.clone();
                            let rx = Arc::clone(&rx_counter);
                            let tx = Arc::clone(&tx_counter);
                            handles.push(tokio::spawn(async move {
                                let tls_stream = acc.accept(client_tcp).await.unwrap();
                                let upstream_tcp =
                                    tokio::net::TcpStream::connect(upstream_addr).await.unwrap();
                                let _ = upstream_tcp.set_nodelay(true);
                                let counted = CountingStream::with_sharded(upstream_tcp, rx, tx);
                                relay_fast_tls(tls_stream, counted, 256 * 1024)
                                    .await
                                    .unwrap();
                            }));
                        }
                        handles
                    }
                });

                for _ in 0..MULTI_CONNS {
                    let payload = Arc::clone(&payload);
                    let connector = connector.clone();
                    client_handles.push(tokio::spawn(async move {
                        let client_tcp = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
                        let _ = client_tcp.set_nodelay(true);
                        let mut client_tls = connector
                            .connect(ServerName::try_from("localhost").unwrap(), client_tcp)
                            .await
                            .unwrap();
                        client_tls.write_all(&payload).await.unwrap();
                        client_tls.shutdown().await.unwrap();
                        client_tls
                    }));
                }

                let mut live_clients = Vec::with_capacity(MULTI_CONNS);
                for h in client_handles {
                    live_clients.push(h.await.unwrap());
                }
                proxy_handles.extend(proxy_accept.await.unwrap());
                for h in proxy_handles {
                    h.await.unwrap();
                }
                upstream_handles.extend(upstream_accept.await.unwrap());
                let mut total_received = 0usize;
                for h in upstream_handles {
                    total_received += h.await.unwrap();
                }
                drop(live_clients);
                assert_eq!(total_received, TLS_TRANSFER_BYTES * MULTI_CONNS);
                black_box(tx_counter.load())
            }
        });
    });

    group.finish();
}

fn bench_quic_throughput(c: &mut Criterion) {
    let mut group = c.benchmark_group("relay_throughput");
    const TRANSFER_BYTES: usize = 1024 * 1024;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    group.throughput(Throughput::Bytes(TRANSFER_BYTES as u64));
    group.sample_size(30);

    // Real loopback QUIC post-quantum stream throughput using iWay's production
    // `build_tuic_transport_config()` (jumbo PLPMTUD + 64 MiB BDP windows + BBR) and
    // 16 MiB tuned UDP sockets.
    let (server_ep, client_ep, client_conns, server_accept_handle) = rt.block_on(async {
        let mut server_tls = build_tls_server_config(load_bench_resolver()).unwrap();
        server_tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_server = quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap();
        let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_server));
        server_cfg.transport_config(Arc::new(build_tuic_transport_config().unwrap()));

        let server_sock =
            bind_tuned_udp_socket("127.0.0.1:0".parse().unwrap(), 16 * 1024 * 1024).unwrap();
        let server_ep = quinn::Endpoint::new_with_abstract_socket(
            build_tuic_endpoint_config().unwrap(),
            Some(server_cfg),
            wrap_fast_quic_udp_socket(server_sock).unwrap(),
            quinn::default_runtime().unwrap(),
        )
        .unwrap();
        let server_addr = server_ep.local_addr().unwrap();

        let accept_handle = tokio::spawn({
            let server_ep = server_ep.clone();
            async move {
                while let Some(incoming) = server_ep.accept().await {
                    tokio::spawn(async move {
                        let Ok(conn) = incoming.await else {
                            return;
                        };
                        while let Ok(mut recv) = conn.accept_uni().await {
                            tokio::spawn(async move {
                                let mut chunks = [const { Bytes::new() }; 128];
                                while let Ok(Some(_)) = recv.read_chunks(&mut chunks).await {}
                            });
                        }
                    });
                }
            }
        });

        let client_provider = build_tls_provider();
        let mut client_tls =
            rustls::ClientConfig::builder_with_provider(Arc::clone(&client_provider))
                .with_protocol_versions(TLS_PROTOCOL_VERSIONS)
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(BenchAcceptAnyCert(client_provider)))
                .with_no_client_auth();
        client_tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_client = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap();
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_client));
        client_cfg.transport_config(Arc::new(build_tuic_transport_config().unwrap()));

        let client_sock =
            bind_tuned_udp_socket("127.0.0.1:0".parse().unwrap(), 16 * 1024 * 1024).unwrap();
        let mut client_ep = quinn::Endpoint::new_with_abstract_socket(
            build_tuic_endpoint_config().unwrap(),
            None,
            wrap_fast_quic_udp_socket(client_sock).unwrap(),
            quinn::default_runtime().unwrap(),
        )
        .unwrap();
        client_ep.set_default_client_config(client_cfg);
        let mut conns = Vec::with_capacity(4);
        let warmup_chunk = Bytes::from(vec![0x55u8; 64 * 1024]);
        for _ in 0..4 {
            let conn = client_ep
                .connect(server_addr, "localhost")
                .unwrap()
                .await
                .unwrap();
            // Prime PLPMTUD + BBR window once before measurement.
            for _ in 0..4 {
                let mut s = conn.open_uni().await.unwrap();
                for _ in 0..8 {
                    s.write_chunk(warmup_chunk.clone()).await.unwrap();
                }
                s.finish().unwrap();
                let _ = s.stopped().await;
            }
            conns.push(conn);
        }
        (server_ep, client_ep, conns, accept_handle)
    });

    let chunk_bytes = Bytes::from(vec![0x77u8; 64 * 1024]);
    group.measurement_time(Duration::from_secs(5));
    group.bench_function("quic_pq_uni_stream_1mib", |b| {
        b.to_async(&rt).iter(|| {
            let conn = client_conns[0].clone();
            let chunk = chunk_bytes.clone();
            async move {
                let mut send = conn.open_uni().await.unwrap();
                for _ in 0..(TRANSFER_BYTES / (64 * 1024)) {
                    send.write_chunk(chunk.clone()).await.unwrap();
                }
                send.finish().unwrap();
                let _ = send.stopped().await;
            }
        });
    });

    const QUIC_STREAMS: usize = 4;
    group.throughput(Throughput::Bytes((TRANSFER_BYTES * QUIC_STREAMS) as u64));
    group.bench_function("quic_pq_4streams_4mib", |b| {
        b.to_async(&rt).iter(|| {
            let conn = client_conns[0].clone();
            let chunk = chunk_bytes.clone();
            async move {
                let mut handles = Vec::with_capacity(QUIC_STREAMS);
                for _ in 0..QUIC_STREAMS {
                    let conn = conn.clone();
                    let chunk = chunk.clone();
                    handles.push(tokio::spawn(async move {
                        let mut send = conn.open_uni().await.unwrap();
                        for _ in 0..(TRANSFER_BYTES / (64 * 1024)) {
                            send.write_chunk(chunk.clone()).await.unwrap();
                        }
                        send.finish().unwrap();
                        let _ = send.stopped().await;
                    }));
                }
                for h in handles {
                    h.await.unwrap();
                }
            }
        });
    });

    const MULTI_CONN_BYTES: usize = 4 * 1024 * 1024;
    group.throughput(Throughput::Bytes((MULTI_CONN_BYTES * 4) as u64));
    group.bench_function("quic_pq_4conns_16mib", |b| {
        b.to_async(&rt).iter(|| {
            let conns = client_conns.clone();
            let chunk = chunk_bytes.clone();
            async move {
                let mut handles = Vec::with_capacity(conns.len());
                for conn in conns {
                    let chunk = chunk.clone();
                    handles.push(tokio::spawn(async move {
                        let mut send = conn.open_uni().await.unwrap();
                        for _ in 0..(MULTI_CONN_BYTES / (64 * 1024)) {
                            send.write_chunk(chunk.clone()).await.unwrap();
                        }
                        send.finish().unwrap();
                        let _ = send.stopped().await;
                    }));
                }
                for h in handles {
                    h.await.unwrap();
                }
            }
        });
    });

    // Multi-endpoint sharded QUIC throughput (4 independent server+client EndpointDrivers across
    // 4 worker threads, matching `udp_endpoints = 4` SO_REUSEPORT sharding on multi-core Linux).
    let (sharded_servers, sharded_clients, sharded_conns, sharded_handles) = rt.block_on(async {
        let mut server_tls = build_tls_server_config(load_bench_resolver()).unwrap();
        server_tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_server = quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap();
        let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_server));
        server_cfg.transport_config(Arc::new(build_tuic_transport_config().unwrap()));

        let client_provider = build_tls_provider();
        let mut client_tls =
            rustls::ClientConfig::builder_with_provider(Arc::clone(&client_provider))
                .with_protocol_versions(TLS_PROTOCOL_VERSIONS)
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(BenchAcceptAnyCert(client_provider)))
                .with_no_client_auth();
        client_tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_client = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap();
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_client));
        client_cfg.transport_config(Arc::new(build_tuic_transport_config().unwrap()));

        let mut servers = Vec::with_capacity(4);
        let mut clients = Vec::with_capacity(4);
        let mut conns = Vec::with_capacity(4);
        let mut handles = Vec::with_capacity(4);
        let warmup_chunk = Bytes::from(vec![0x55u8; 64 * 1024]);

        for _ in 0..4 {
            let s_sock =
                bind_tuned_udp_socket("127.0.0.1:0".parse().unwrap(), 16 * 1024 * 1024).unwrap();
            let s_ep = quinn::Endpoint::new_with_abstract_socket(
                build_tuic_endpoint_config().unwrap(),
                Some(server_cfg.clone()),
                wrap_fast_quic_udp_socket(s_sock).unwrap(),
                quinn::default_runtime().unwrap(),
            )
            .unwrap();
            let s_addr = s_ep.local_addr().unwrap();
            let h = tokio::spawn({
                let s_ep = s_ep.clone();
                async move {
                    while let Some(incoming) = s_ep.accept().await {
                        tokio::spawn(async move {
                            let Ok(conn) = incoming.await else {
                                return;
                            };
                            while let Ok(mut recv) = conn.accept_uni().await {
                                tokio::spawn(async move {
                                    let mut chunks = [const { Bytes::new() }; 128];
                                    while let Ok(Some(_)) = recv.read_chunks(&mut chunks).await {}
                                });
                            }
                        });
                    }
                }
            });

            let c_sock =
                bind_tuned_udp_socket("127.0.0.1:0".parse().unwrap(), 16 * 1024 * 1024).unwrap();
            let mut c_ep = quinn::Endpoint::new_with_abstract_socket(
                build_tuic_endpoint_config().unwrap(),
                None,
                wrap_fast_quic_udp_socket(c_sock).unwrap(),
                quinn::default_runtime().unwrap(),
            )
            .unwrap();
            c_ep.set_default_client_config(client_cfg.clone());
            let conn = c_ep.connect(s_addr, "localhost").unwrap().await.unwrap();
            for _ in 0..4 {
                let mut s = conn.open_uni().await.unwrap();
                for _ in 0..8 {
                    s.write_chunk(warmup_chunk.clone()).await.unwrap();
                }
                s.finish().unwrap();
                let _ = s.stopped().await;
            }
            servers.push(s_ep);
            clients.push(c_ep);
            conns.push(conn);
            handles.push(h);
        }
        (servers, clients, conns, handles)
    });

    group.throughput(Throughput::Bytes((MULTI_CONN_BYTES * 4) as u64));
    group.bench_function("quic_pq_4eps_4conns_16mib", |b| {
        b.to_async(&rt).iter(|| {
            let conns = sharded_conns.clone();
            let chunk = chunk_bytes.clone();
            async move {
                let mut handles = Vec::with_capacity(conns.len());
                for conn in conns {
                    let chunk = chunk.clone();
                    handles.push(tokio::spawn(async move {
                        let mut send = conn.open_uni().await.unwrap();
                        for _ in 0..(MULTI_CONN_BYTES / (64 * 1024)) {
                            send.write_chunk(chunk.clone()).await.unwrap();
                        }
                        send.finish().unwrap();
                        let _ = send.stopped().await;
                    }));
                }
                for h in handles {
                    h.await.unwrap();
                }
            }
        });
    });

    // Real server -> client TUIC download path (4 MiB): server packets carry `src_ip = Some(...)`,
    // exercising `FastQuicUdpSocket`'s zero-`bzero` `sendmsg_x` / `sendto` / Linux GSO path on both
    // specific (`127.0.0.1:0`) and wildcard (`0.0.0.0:0`, `IP_PKTINFO` / `IPV6_PKTINFO`) binds.
    const SERVER_DOWNLOAD_BYTES: usize = 4 * 1024 * 1024;
    let spawn_server_download_pair = |bind_addr: SocketAddr| {
        let dl_chunk = chunk_bytes.clone();
        rt.block_on(async move {
            let mut server_tls = build_tls_server_config(load_bench_resolver()).unwrap();
            server_tls.alpn_protocols = vec![b"h3".to_vec()];
            let quic_server =
                quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap();
            let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_server));
            server_cfg.transport_config(Arc::new(build_tuic_transport_config().unwrap()));

            let server_sock = bind_tuned_udp_socket(bind_addr, 16 * 1024 * 1024).unwrap();
            let server_ep = quinn::Endpoint::new_with_abstract_socket(
                build_tuic_endpoint_config().unwrap(),
                Some(server_cfg),
                wrap_fast_quic_udp_socket(server_sock).unwrap(),
                quinn::default_runtime().unwrap(),
            )
            .unwrap();
            let server_port = server_ep.local_addr().unwrap().port();
            let connect_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), server_port);

            let accept_handle = tokio::spawn({
                let server_ep = server_ep.clone();
                let dl_chunk = dl_chunk.clone();
                async move {
                    while let Some(incoming) = server_ep.accept().await {
                        let dl_chunk = dl_chunk.clone();
                        tokio::spawn(async move {
                            let Ok(conn) = incoming.await else {
                                return;
                            };
                            while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                                let dl_chunk = dl_chunk.clone();
                                tokio::spawn(async move {
                                    let mut req = [0u8; 1];
                                    let _ = recv.read_exact(&mut req).await;
                                    for _ in 0..(SERVER_DOWNLOAD_BYTES / (64 * 1024)) {
                                        if send.write_chunk(dl_chunk.clone()).await.is_err() {
                                            return;
                                        }
                                    }
                                    let _ = send.finish();
                                    let _ = send.stopped().await;
                                });
                            }
                        });
                    }
                }
            });

            let client_provider = build_tls_provider();
            let mut client_tls =
                rustls::ClientConfig::builder_with_provider(Arc::clone(&client_provider))
                    .with_protocol_versions(TLS_PROTOCOL_VERSIONS)
                    .unwrap()
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(BenchAcceptAnyCert(client_provider)))
                    .with_no_client_auth();
            client_tls.alpn_protocols = vec![b"h3".to_vec()];
            let quic_client =
                quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap();
            let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_client));
            client_cfg.transport_config(Arc::new(build_tuic_transport_config().unwrap()));

            let client_sock =
                bind_tuned_udp_socket("127.0.0.1:0".parse().unwrap(), 16 * 1024 * 1024).unwrap();
            let mut client_ep = quinn::Endpoint::new_with_abstract_socket(
                build_tuic_endpoint_config().unwrap(),
                None,
                wrap_fast_quic_udp_socket(client_sock).unwrap(),
                quinn::default_runtime().unwrap(),
            )
            .unwrap();
            client_ep.set_default_client_config(client_cfg);
            let conn = client_ep
                .connect(connect_addr, "localhost")
                .unwrap()
                .await
                .unwrap();

            // Prime server-side PLPMTUD + BBR pacing window before measurement.
            for _ in 0..2 {
                let (mut send, mut recv) = conn.open_bi().await.unwrap();
                send.write_all(&[1u8]).await.unwrap();
                send.finish().unwrap();
                let mut chunks = [const { Bytes::new() }; 128];
                while let Ok(Some(_)) = recv.read_chunks(&mut chunks).await {}
            }
            (server_ep, client_ep, conn, accept_handle)
        })
    };

    let (dl_spec_server, dl_spec_client, dl_spec_conn, dl_spec_handle) =
        spawn_server_download_pair("127.0.0.1:0".parse().unwrap());
    let (dl_wild_server, dl_wild_client, dl_wild_conn, dl_wild_handle) =
        spawn_server_download_pair("0.0.0.0:0".parse().unwrap());

    group.throughput(Throughput::Bytes(SERVER_DOWNLOAD_BYTES as u64));
    group.bench_function("quic_pq_server_download_4mib", |b| {
        b.to_async(&rt).iter(|| {
            let conn = dl_spec_conn.clone();
            async move {
                let (mut send, mut recv) = conn.open_bi().await.unwrap();
                send.write_all(&[1u8]).await.unwrap();
                send.finish().unwrap();
                let mut chunks = [const { Bytes::new() }; 128];
                let mut total = 0usize;
                while let Some(n) = recv.read_chunks(&mut chunks).await.unwrap() {
                    for chunk in &chunks[..n] {
                        total += chunk.len();
                    }
                }
                assert_eq!(total, SERVER_DOWNLOAD_BYTES);
                black_box(total)
            }
        });
    });
    group.bench_function("quic_pq_wildcard_server_download_4mib", |b| {
        b.to_async(&rt).iter(|| {
            let conn = dl_wild_conn.clone();
            async move {
                let (mut send, mut recv) = conn.open_bi().await.unwrap();
                send.write_all(&[1u8]).await.unwrap();
                send.finish().unwrap();
                let mut chunks = [const { Bytes::new() }; 128];
                let mut total = 0usize;
                while let Some(n) = recv.read_chunks(&mut chunks).await.unwrap() {
                    for chunk in &chunks[..n] {
                        total += chunk.len();
                    }
                }
                assert_eq!(total, SERVER_DOWNLOAD_BYTES);
                black_box(total)
            }
        });
    });

    rt.block_on(async {
        for conn in &client_conns {
            conn.close(0u32.into(), b"bench done");
        }
        client_ep.wait_idle().await;
        server_ep.close(0u32.into(), b"bench done");
        server_ep.wait_idle().await;
        let _ = server_accept_handle.await;

        for conn in &sharded_conns {
            conn.close(0u32.into(), b"bench done");
        }
        for c_ep in &sharded_clients {
            c_ep.wait_idle().await;
        }
        for s_ep in &sharded_servers {
            s_ep.close(0u32.into(), b"bench done");
            s_ep.wait_idle().await;
        }
        for h in sharded_handles {
            let _ = h.await;
        }

        for (s_ep, c_ep, conn, handle) in [
            (dl_spec_server, dl_spec_client, dl_spec_conn, dl_spec_handle),
            (dl_wild_server, dl_wild_client, dl_wild_conn, dl_wild_handle),
        ] {
            conn.close(0u32.into(), b"bench done");
            c_ep.wait_idle().await;
            s_ep.close(0u32.into(), b"bench done");
            s_ep.wait_idle().await;
            let _ = handle.await;
        }
    });

    group.finish();
}

fn bench_connection_lifecycle(c: &mut Criterion) {
    let mut group = c.benchmark_group("connection_lifecycle");
    let metrics = Arc::new(ServerMetrics::new());
    let peer: SocketAddr = "198.51.100.42:54321".parse().unwrap();
    let target: SocketAddr = "203.0.113.9:443".parse().unwrap();

    // Warm up the client entry first to measure steady-state repeat-client accept overhead.
    metrics.record_client_connection(peer.ip(), "TUIC v5");
    group.bench_function("record_client_connection_warm", |b| {
        b.iter(|| metrics.record_client_connection(black_box(peer.ip()), "TUIC v5"));
    });

    let incoming = metrics.track_incoming("TUIC v5", peer, "Active");
    let parent_entry = incoming.entry();
    let parent = Some(Arc::clone(&parent_entry));
    group.bench_function("track_outgoing_stream_lifecycle", |b| {
        b.iter(|| {
            let guard = metrics.track_outgoing(
                "TUIC TCP",
                Arc::clone(&parent_entry.peer_addr),
                "example.com:443",
                "Connecting",
                parent.clone(),
            );
            guard.set_resolved_addr(target);
            guard.set_state("Relaying");
            black_box(guard.id());
        });
    });
    drop(incoming);

    // Headless / monitor-disabled lazy `track_outgoing_with` path (zero heap alloc, zero Arc clone).
    let headless_metrics = Arc::new(ServerMetrics::new());
    headless_metrics.set_detailed_tracking(false);
    group.bench_function("track_outgoing_with_headless", |b| {
        b.iter(|| {
            let guard = headless_metrics.track_outgoing_with("TUIC TCP", None, || {
                (
                    Arc::<str>::from("198.51.100.42:54321"),
                    "example.com:443",
                    "Connecting",
                )
            });
            guard.set_resolved_addr(target);
            guard.set_state("Relaying");
            black_box(guard.id());
        });
    });

    let target_v6: SocketAddr = "[2001:4860:4860::8888]:443".parse().unwrap();
    let loopback: SocketAddr = "127.0.0.1:9090".parse().unwrap();
    group.bench_function("outbound_allow_v4_public_non_admin", |b| {
        b.iter(|| {
            black_box(iway::net::acl::allow_and_normalize_outbound(
                black_box(target),
                false,
            ))
        });
    });
    group.bench_function("outbound_allow_v6_public_non_admin", |b| {
        b.iter(|| {
            black_box(iway::net::acl::allow_and_normalize_outbound(
                black_box(target_v6),
                false,
            ))
        });
    });
    group.bench_function("outbound_allow_loopback_admin", |b| {
        b.iter(|| {
            black_box(iway::net::acl::allow_and_normalize_outbound(
                black_box(loopback),
                true,
            ))
        });
    });

    // Compare lightweight Prometheus scrape vs full dashboard snapshot under 256 active connections.
    let loaded = Arc::new(ServerMetrics::new());
    let mut active_in = Vec::with_capacity(256);
    let mut active_out = Vec::with_capacity(256);
    for i in 0..256u16 {
        let p: SocketAddr = format!("198.51.100.{}:{}", (i % 250) + 1, 20000 + i)
            .parse()
            .unwrap();
        loaded.record_client_connection(p.ip(), "TUIC v5");
        let inc = loaded.track_incoming("TUIC v5", p, "Active");
        let out = loaded.track_outgoing(
            "TUIC TCP",
            Arc::clone(&inc.entry().peer_addr),
            "example.com:443",
            "Relaying",
            Some(inc.entry()),
        );
        active_in.push(inc);
        active_out.push(out);
    }
    group.bench_function("prometheus_snapshot_256_conns", |b| {
        b.iter(|| black_box(loaded.prometheus_snapshot()));
    });
    group.bench_function("full_dashboard_snapshot_256_conns", |b| {
        b.iter(|| black_box(loaded.snapshot()));
    });
    drop(active_out);
    drop(active_in);

    group.finish();
}

fn bench_bound_addr(manager: &ServerManager, server_name: &str) -> SocketAddr {
    let snap = manager.metrics().snapshot();
    snap.servers
        .iter()
        .find(|s| s.name == server_name)
        .unwrap_or_else(|| panic!("server {server_name} not registered"))
        .listen_addr
        .parse()
        .unwrap()
}

fn bench_sha224_hex(password: &str) -> String {
    let digest = Sha224::digest(password.as_bytes());
    let mut out = String::with_capacity(56);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn bench_build_tuic_native_frame(
    assoc_id: u16,
    pkt_id: u16,
    frag_total: u8,
    frag_id: u8,
    addr: Option<SocketAddr>,
    payload: &[u8],
) -> Bytes {
    let mut buf = BytesMut::with_capacity(32 + payload.len());
    TuicHeader::new(TuicCommandType::Packet).write_to(&mut buf);
    buf.put_u16(assoc_id);
    buf.put_u16(pkt_id);
    buf.put_u8(frag_total);
    buf.put_u8(frag_id);
    buf.put_u16(payload.len() as u16);
    match addr {
        Some(a) => TuicAddress::Socket(a).write_to_buf(&mut buf),
        None => TuicAddress::None.write_to_buf(&mut buf),
    }
    buf.put_slice(payload);
    buf.freeze()
}

fn bench_udp_relay_throughput(c: &mut Criterion) {
    let mut group = c.benchmark_group("udp_relay_throughput");
    group.sample_size(20);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();

    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let cert_path = manifest_dir
        .join("server.crt")
        .display()
        .to_string()
        .replace('\\', "/");
    let key_path = manifest_dir
        .join("server.key")
        .display()
        .to_string()
        .replace('\\', "/");
    let tuic_uuid = Uuid::parse_str("a1b2c3d4-e5f6-4789-abcd-ef0123456789").unwrap();
    let tuic_password = "bench-tuic-udp-password";
    let trojan_password = "bench-trojan-udp-password";
    let trojan_hash = bench_sha224_hex(trojan_password);

    let toml_cfg = format!(
        r#"
[tuic]
enabled = true
server_addr = "127.0.0.1:0"
cert_path = "{cert_path}"
key_path = "{key_path}"

[[tuic.users]]
uuid = "{tuic_uuid}"
password = "{tuic_password}"
admin = true

[trojan]
enabled = true
server_addr = "127.0.0.1:0"
cert_path = "{cert_path}"
key_path = "{key_path}"

[[trojan.users]]
uuid = "{tuic_uuid}"
password = "{trojan_password}"
admin = true
"#
    );

    let (_stop_tx, stop_rx) = watch::channel(());
    let (manager, tuic_addr, trojan_addr) = rt.block_on(async {
        let cfg: Config = toml::from_str(&toml_cfg).unwrap();
        let mgr = Arc::new(ServerManager::new_with_config(Arc::new(cfg), Some(stop_rx)).unwrap());
        mgr.init().await.unwrap();
        mgr.start().await.unwrap();
        let tuic_addr = bench_bound_addr(&mgr, "TUIC v5");
        let trojan_addr = bench_bound_addr(&mgr, "Trojan");
        (mgr, tuic_addr, trojan_addr)
    });

    // Shared authenticated TUIC v5 QUIC connection with large datagram buffers.
    let (_tuic_ep, tuic_conn) = rt.block_on(async {
        let provider = build_tls_provider();
        let mut client_tls = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(TLS_PROTOCOL_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(BenchAcceptAnyCert(provider)))
            .with_no_client_auth();
        client_tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_client = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap();
        let mut cfg = quinn::ClientConfig::new(Arc::new(quic_client));
        let mut transport = quinn::TransportConfig::default();
        transport.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
        transport.datagram_send_buffer_size(4 * 1024 * 1024);
        cfg.transport_config(Arc::new(transport));

        let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        ep.set_default_client_config(cfg);
        let conn = ep.connect(tuic_addr, "localhost").unwrap().await.unwrap();

        let mut token = [0u8; 32];
        conn.export_keying_material(&mut token, tuic_uuid.as_bytes(), tuic_password.as_bytes())
            .unwrap();
        let mut auth_buf = BytesMut::with_capacity(50);
        TuicHeader::new(TuicCommandType::Authenticate).write_to(&mut auth_buf);
        auth_buf.put_slice(tuic_uuid.as_bytes());
        auth_buf.put_slice(&token);
        let mut auth_uni = conn.open_uni().await.unwrap();
        auth_uni.write_all(&auth_buf).await.unwrap();
        auth_uni.finish().unwrap();
        // Wait briefly so auth completes before steady-state UDP bursts.
        tokio::time::sleep(Duration::from_millis(20)).await;
        (ep, conn)
    });

    // 1. TUIC Native single-fragment 1024 B echo (128 packets in 16-packet windows).
    {
        const PKTS: usize = 128;
        const PAYLOAD_LEN: usize = 1024;
        const WINDOW: usize = 16;
        let (echo_addr, echo_task) = rt.block_on(async {
            let sock = UdpSocket::from_std(
                bind_tuned_udp_socket("127.0.0.1:0".parse().unwrap(), 4 * 1024 * 1024).unwrap(),
            )
            .unwrap();
            let addr = sock.local_addr().unwrap();
            let task = tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                    let _ = sock.send_to(&buf[..n], peer).await;
                }
            });
            // Prime TUIC UDP session assoc_id = 1.
            let warmup = bench_build_tuic_native_frame(1, 0, 1, 0, Some(addr), b"warmup");
            tuic_conn.send_datagram(warmup).unwrap();
            let _ = tokio::time::timeout(Duration::from_secs(3), tuic_conn.read_datagram())
                .await
                .unwrap()
                .unwrap();
            (addr, task)
        });

        let frames: Arc<Vec<Bytes>> = Arc::new(
            (0..PKTS)
                .map(|i| {
                    let mut p = vec![0x42u8; PAYLOAD_LEN];
                    p[0..2].copy_from_slice(&(i as u16).to_be_bytes());
                    bench_build_tuic_native_frame(1, (i + 1) as u16, 1, 0, Some(echo_addr), &p)
                })
                .collect(),
        );
        group.throughput(Throughput::Bytes((PKTS * PAYLOAD_LEN * 2) as u64));
        group.bench_function("tuic_udp_native_single_1024b_x128", |b| {
            b.to_async(&rt).iter(|| {
                let conn = tuic_conn.clone();
                let frames = Arc::clone(&frames);
                async move {
                    let mut rx_bytes = 0usize;
                    for chunk in frames.chunks(WINDOW) {
                        for f in chunk {
                            conn.send_datagram_wait(f.clone()).await.unwrap();
                        }
                        for _ in 0..chunk.len() {
                            let dgram =
                                tokio::time::timeout(Duration::from_secs(3), conn.read_datagram())
                                    .await
                                    .unwrap()
                                    .unwrap();
                            rx_bytes += dgram.len();
                        }
                    }
                    assert!(rx_bytes >= PKTS * PAYLOAD_LEN);
                    black_box(rx_bytes)
                }
            });
        });
        echo_task.abort();
    }

    // 2. TUIC Native fragmented 2800 B (3 fragments each = 192 QUIC datagrams) -> upstream sink.
    {
        const PKTS: usize = 64;
        const PAYLOAD_LEN: usize = 2800;
        const FRAG_LEN: usize = 1000; // 1000 + 1000 + 800 = 2800 (3 fragments per packet)
        const WINDOW: usize = 16;

        let (sink_addr, sink_rx, sink_task) = rt.block_on(async {
            let sock = UdpSocket::from_std(
                bind_tuned_udp_socket("127.0.0.1:0".parse().unwrap(), 4 * 1024 * 1024).unwrap(),
            )
            .unwrap();
            let addr = sock.local_addr().unwrap();
            let (tx, rx) = tokio::sync::mpsc::channel::<usize>(256);
            let task = tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok((n, _)) = sock.recv_from(&mut buf).await {
                    if tx.send(n).await.is_err() {
                        break;
                    }
                }
            });
            // Prime TUIC UDP session assoc_id = 2.
            let warmup = bench_build_tuic_native_frame(2, 0, 1, 0, Some(addr), b"warm2");
            tuic_conn.send_datagram(warmup).unwrap();
            (addr, Arc::new(tokio::sync::Mutex::new(rx)), task)
        });
        // Drain warmup token.
        rt.block_on(async {
            let mut rx = sink_rx.lock().await;
            let got = tokio::time::timeout(Duration::from_secs(3), rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(got, 5);
        });

        let pkt_id_seq = Arc::new(AtomicU64::new(10));
        let payload = Arc::new(vec![0x7Du8; PAYLOAD_LEN]);
        group.throughput(Throughput::Bytes((PKTS * PAYLOAD_LEN) as u64));
        group.bench_function("tuic_udp_native_frag3_2800b_x64", |b| {
            b.to_async(&rt).iter(|| {
                let conn = tuic_conn.clone();
                let sink_rx = Arc::clone(&sink_rx);
                let payload = Arc::clone(&payload);
                let pkt_id_seq = Arc::clone(&pkt_id_seq);
                async move {
                    let mut rx = sink_rx.lock().await;
                    let mut total = 0usize;
                    let base =
                        pkt_id_seq.fetch_add(PKTS as u64, std::sync::atomic::Ordering::Relaxed);
                    for chunk_start in (0..PKTS).step_by(WINDOW) {
                        let chunk_end = (chunk_start + WINDOW).min(PKTS);
                        for i in chunk_start..chunk_end {
                            let pid = (base + i as u64) as u16;
                            let f0 = bench_build_tuic_native_frame(
                                2,
                                pid,
                                3,
                                0,
                                Some(sink_addr),
                                &payload[0..FRAG_LEN],
                            );
                            let f1 = bench_build_tuic_native_frame(
                                2,
                                pid,
                                3,
                                1,
                                None,
                                &payload[FRAG_LEN..FRAG_LEN * 2],
                            );
                            let f2 = bench_build_tuic_native_frame(
                                2,
                                pid,
                                3,
                                2,
                                None,
                                &payload[FRAG_LEN * 2..PAYLOAD_LEN],
                            );
                            conn.send_datagram_wait(f0).await.unwrap();
                            conn.send_datagram_wait(f1).await.unwrap();
                            conn.send_datagram_wait(f2).await.unwrap();
                        }
                        for _ in chunk_start..chunk_end {
                            let n = tokio::time::timeout(Duration::from_secs(3), rx.recv())
                                .await
                                .unwrap()
                                .unwrap();
                            assert_eq!(n, PAYLOAD_LEN);
                            total += n;
                        }
                    }
                    assert_eq!(total, PKTS * PAYLOAD_LEN);
                    black_box(total)
                }
            });
        });
        sink_task.abort();
    }

    // 3. TUIC Native multi-peer IPv6 alternating destinations (16 IPv6 sinks, 128 packets).
    {
        const PEERS: usize = 16;
        const PKTS: usize = 128;
        const PAYLOAD_LEN: usize = 512;
        const WINDOW: usize = 32;

        let (peer_addrs, sink_rx, sink_tasks) = rt.block_on(async {
            let use_v6 = UdpSocket::bind("[::1]:0").await.is_ok();
            let bind_str = if use_v6 { "[::1]:0" } else { "127.0.0.1:0" };
            let (tx, mut rx) = tokio::sync::mpsc::channel::<usize>(512);
            let mut addrs = Vec::with_capacity(PEERS);
            let mut tasks = Vec::with_capacity(PEERS);
            for _ in 0..PEERS {
                let sock = UdpSocket::from_std(
                    bind_tuned_udp_socket(bind_str.parse().unwrap(), 1024 * 1024).unwrap(),
                )
                .unwrap();
                addrs.push(sock.local_addr().unwrap());
                let tx_i = tx.clone();
                tasks.push(tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    while let Ok((n, _)) = sock.recv_from(&mut buf).await {
                        if tx_i.send(n).await.is_err() {
                            break;
                        }
                    }
                }));
            }
            // Prime TUIC UDP session assoc_id = 3.
            let warmup = bench_build_tuic_native_frame(3, 0, 1, 0, Some(addrs[0]), b"warm3");
            tuic_conn.send_datagram(warmup).unwrap();
            let got = tokio::time::timeout(Duration::from_secs(3), rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(got, 5);
            (addrs, Arc::new(tokio::sync::Mutex::new(rx)), tasks)
        });

        let frames: Arc<Vec<Bytes>> = Arc::new(
            (0..PKTS)
                .map(|i| {
                    let addr = peer_addrs[i % PEERS];
                    let p = vec![0x33u8; PAYLOAD_LEN];
                    bench_build_tuic_native_frame(3, (i + 1) as u16, 1, 0, Some(addr), &p)
                })
                .collect(),
        );
        group.throughput(Throughput::Bytes((PKTS * PAYLOAD_LEN) as u64));
        group.bench_function("tuic_udp_native_multi_peer_v6_x128", |b| {
            b.to_async(&rt).iter(|| {
                let conn = tuic_conn.clone();
                let frames = Arc::clone(&frames);
                let sink_rx = Arc::clone(&sink_rx);
                async move {
                    let mut rx = sink_rx.lock().await;
                    let mut total = 0usize;
                    for chunk in frames.chunks(WINDOW) {
                        for f in chunk {
                            conn.send_datagram_wait(f.clone()).await.unwrap();
                        }
                        for _ in 0..chunk.len() {
                            let n = tokio::time::timeout(Duration::from_secs(3), rx.recv())
                                .await
                                .unwrap()
                                .unwrap();
                            assert_eq!(n, PAYLOAD_LEN);
                            total += n;
                        }
                    }
                    assert_eq!(total, PKTS * PAYLOAD_LEN);
                    black_box(total)
                }
            });
        });
        for t in sink_tasks {
            t.abort();
        }
    }

    // 4. Trojan UDP_ASSOCIATE full-duplex echo (256 x 1024 B = 256 KiB, crossing 128 KiB read buffer).
    {
        const PKTS: usize = 256;
        const PAYLOAD_LEN: usize = 1024;
        const BURST: usize = 32;

        let provider = build_tls_provider();
        let client_tls = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(TLS_PROTOCOL_VERSIONS)
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(BenchAcceptAnyCert(provider)))
                .with_no_client_auth(),
        );
        let connector = tokio_rustls::TlsConnector::from(client_tls);

        let (echo_addr, echo_task, tls_client) = rt.block_on(async {
            let sock = UdpSocket::from_std(
                bind_tuned_udp_socket("127.0.0.1:0".parse().unwrap(), 4 * 1024 * 1024).unwrap(),
            )
            .unwrap();
            let addr = sock.local_addr().unwrap();
            let task = tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                    let _ = sock.send_to(&buf[..n], peer).await;
                }
            });

            let tcp = tokio::net::TcpStream::connect(trojan_addr).await.unwrap();
            let _ = tcp.set_nodelay(true);
            let mut tls = connector
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .unwrap();
            let mut req = BytesMut::new();
            req.put_slice(trojan_hash.as_bytes());
            req.put_slice(b"\r\n");
            req.put_u8(TrojanCommandType::UdpAssociate as u8);
            TrojanAddress::Socket(addr).write_to_buf(&mut req).unwrap();
            req.put_slice(b"\r\n");
            // Warmup frame.
            TrojanAddress::Socket(addr).write_to_buf(&mut req).unwrap();
            req.put_u16(4);
            req.put_slice(b"\r\nwarm");
            tls.write_all(&req).await.unwrap();
            tls.flush().await.unwrap();
            let _ = TrojanAddress::read_from(&mut tls).await.unwrap();
            let mut h = [0u8; 4];
            tls.read_exact(&mut h).await.unwrap();
            let mut w = [0u8; 4];
            tls.read_exact(&mut w).await.unwrap();
            assert_eq!(&w, b"warm");
            (addr, task, Arc::new(tokio::sync::Mutex::new(tls)))
        });

        let mut burst_buf = BytesMut::with_capacity(BURST * (11 + PAYLOAD_LEN));
        let payload = vec![0x61u8; PAYLOAD_LEN];
        for _ in 0..BURST {
            TrojanAddress::Socket(echo_addr)
                .write_to_buf(&mut burst_buf)
                .unwrap();
            burst_buf.put_u16(PAYLOAD_LEN as u16);
            burst_buf.put_slice(b"\r\n");
            burst_buf.put_slice(&payload);
        }
        let burst_bytes = burst_buf.freeze();
        let expected_reply_bytes = BURST * (11 + PAYLOAD_LEN);

        group.throughput(Throughput::Bytes((PKTS * PAYLOAD_LEN * 2) as u64));
        group.bench_function("trojan_udp_duplex_1024b_x256", |b| {
            b.to_async(&rt).iter(|| {
                let tls_client = Arc::clone(&tls_client);
                let burst_bytes = burst_bytes.clone();
                async move {
                    let mut tls = tls_client.lock().await;
                    let (mut r, mut w) = tokio::io::split(&mut *tls);
                    let rounds = PKTS / BURST;
                    let send_fut = async {
                        for _ in 0..rounds {
                            w.write_all(&burst_bytes).await.unwrap();
                        }
                        w.flush().await.unwrap();
                    };
                    let recv_fut = async {
                        let mut got = 0usize;
                        let target = rounds * expected_reply_bytes;
                        let mut scratch = [0u8; 16 * 1024];
                        while got < target {
                            let n =
                                tokio::time::timeout(Duration::from_secs(3), r.read(&mut scratch))
                                    .await
                                    .unwrap()
                                    .unwrap();
                            assert!(n > 0);
                            got += n;
                        }
                        got
                    };
                    let ((), got) = tokio::join!(send_fut, recv_fut);
                    assert_eq!(got, rounds * expected_reply_bytes);
                    black_box(got)
                }
            });
        });
        echo_task.abort();
    }

    // 5. Trojan UDP_ASSOCIATE multi-destination burst (16 distinct loopback sinks, 256 packets).
    {
        const PEERS: usize = 16;
        const PKTS: usize = 256;
        const PAYLOAD_LEN: usize = 512;

        let provider = build_tls_provider();
        let client_tls = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(TLS_PROTOCOL_VERSIONS)
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(BenchAcceptAnyCert(provider)))
                .with_no_client_auth(),
        );
        let connector = tokio_rustls::TlsConnector::from(client_tls);

        let (peer_addrs, sink_rx, sink_tasks, tls_client) = rt.block_on(async {
            let (tx, mut rx) = tokio::sync::mpsc::channel::<usize>(512);
            let mut addrs = Vec::with_capacity(PEERS);
            let mut tasks = Vec::with_capacity(PEERS);
            for _ in 0..PEERS {
                let sock = UdpSocket::from_std(
                    bind_tuned_udp_socket("127.0.0.1:0".parse().unwrap(), 1024 * 1024).unwrap(),
                )
                .unwrap();
                addrs.push(sock.local_addr().unwrap());
                let tx_i = tx.clone();
                tasks.push(tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    while let Ok((n, _)) = sock.recv_from(&mut buf).await {
                        if tx_i.send(n).await.is_err() {
                            break;
                        }
                    }
                }));
            }

            let tcp = tokio::net::TcpStream::connect(trojan_addr).await.unwrap();
            let _ = tcp.set_nodelay(true);
            let mut tls = connector
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .unwrap();
            let mut req = BytesMut::new();
            req.put_slice(trojan_hash.as_bytes());
            req.put_slice(b"\r\n");
            req.put_u8(TrojanCommandType::UdpAssociate as u8);
            TrojanAddress::Socket(addrs[0])
                .write_to_buf(&mut req)
                .unwrap();
            req.put_slice(b"\r\n");
            // Warmup frame.
            TrojanAddress::Socket(addrs[0])
                .write_to_buf(&mut req)
                .unwrap();
            req.put_u16(5);
            req.put_slice(b"\r\nwarm5");
            tls.write_all(&req).await.unwrap();
            tls.flush().await.unwrap();
            let got = tokio::time::timeout(Duration::from_secs(3), rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(got, 5);
            (
                addrs,
                Arc::new(tokio::sync::Mutex::new(rx)),
                tasks,
                Arc::new(tokio::sync::Mutex::new(tls)),
            )
        });

        let mut all_frames = BytesMut::with_capacity(PKTS * (11 + PAYLOAD_LEN));
        let payload = vec![0x55u8; PAYLOAD_LEN];
        for i in 0..PKTS {
            TrojanAddress::Socket(peer_addrs[i % PEERS])
                .write_to_buf(&mut all_frames)
                .unwrap();
            all_frames.put_u16(PAYLOAD_LEN as u16);
            all_frames.put_slice(b"\r\n");
            all_frames.put_slice(&payload);
        }
        let all_frames = all_frames.freeze();

        group.throughput(Throughput::Bytes((PKTS * PAYLOAD_LEN) as u64));
        group.bench_function("trojan_udp_multi_dest_16peers_x256", |b| {
            b.to_async(&rt).iter(|| {
                let tls_client = Arc::clone(&tls_client);
                let sink_rx = Arc::clone(&sink_rx);
                let all_frames = all_frames.clone();
                async move {
                    let mut tls = tls_client.lock().await;
                    let mut rx = sink_rx.lock().await;
                    tls.write_all(&all_frames).await.unwrap();
                    tls.flush().await.unwrap();
                    let mut total = 0usize;
                    for _ in 0..PKTS {
                        let n = tokio::time::timeout(Duration::from_secs(3), rx.recv())
                            .await
                            .unwrap()
                            .unwrap();
                        assert_eq!(n, PAYLOAD_LEN);
                        total += n;
                    }
                    assert_eq!(total, PKTS * PAYLOAD_LEN);
                    black_box(total)
                }
            });
        });
        for t in sink_tasks {
            t.abort();
        }
    }

    rt.block_on(async {
        let _ = manager.stop().await;
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_tuic_packet_codecs,
    bench_auth_and_dns,
    bench_connection_lifecycle,
    bench_tls13_handshakes,
    bench_relay_throughput,
    bench_quic_throughput,
    bench_udp_relay_throughput
);
criterion_main!(benches);
