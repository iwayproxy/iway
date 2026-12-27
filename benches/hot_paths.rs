#![allow(linker_messages)]

use std::hint::black_box;
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha224};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

use iway::authenticate::trojan::TrojanAuthenticationManager;
use iway::authenticate::tuic::{SecretBytes, TuicAuthenticationManager};
use iway::metrics::{CountingStream, ServerMetrics};
use iway::net::dns::{DnsResolver, lookup_cached, resolve_host};
use iway::net::util::bind_tuned_udp_socket;
use iway::processor::trojan::relay_tcp;
use iway::processor::tuic::session::UdpSession;
use iway::protocol::trojan::address::AddressType as TrojanAddressType;
use iway::protocol::trojan::command::{
    CommandType as TrojanCommandType, ReadTrojanRequest, TrojanRequest,
};
use iway::protocol::tuic::address::Address as TuicAddress;
use iway::protocol::tuic::command::Command as TuicCommand;
use iway::protocol::tuic::command::packet::Packet as TuicPacket;
use iway::server::resolver::PeerAwareCertResolver;
use iway::server::tls::{
    FastTlsAcceptor, TLS_PROTOCOL_VERSIONS, build_certified_key, build_tls_provider,
    build_tls_server_config, load_certs, load_key, relay_fast_tls,
};
use iway::server::{
    build_tuic_endpoint_config, build_tuic_transport_config, wrap_fast_quic_udp_socket,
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

    // TUIC ArcSwap<HashMap> UUID lookup across 100 users.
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
            // Prime PLPMTUD + CUBIC window once before measurement.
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
    let security = iway::security::SecurityManager::new();
    let peer: SocketAddr = "198.51.100.42:54321".parse().unwrap();
    let target: SocketAddr = "203.0.113.9:443".parse().unwrap();

    group.bench_function("check_and_count_banned_empty", |b| {
        b.iter(|| black_box(security.check_and_count_banned(black_box(peer.ip()))));
    });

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

    let acl_slot = iway::net::acl::OutboundAclSlot::new();
    group.bench_function("acl_allow_and_normalize_permissive", |b| {
        b.iter(|| black_box(acl_slot.allow_and_normalize(black_box(target))));
    });

    // Default production ACL (`block_private = true`, no domain rules):
    // exercises single-atomic `has_domain_rules` fast path and IPv6 seqlock `LocalV6FastTable`.
    let default_private_acl = iway::net::acl::OutboundAclSlot::new();
    default_private_acl.install(iway::net::acl::OutboundAcl::from_raw(true, &[]).unwrap());
    let target_v6: SocketAddr = "[2001:4860:4860::8888]:443".parse().unwrap();
    group.bench_function("acl_is_domain_blocked_default_private", |b| {
        b.iter(|| black_box(default_private_acl.is_domain_blocked(black_box("www.youtube.com"))));
    });
    group.bench_function("acl_allow_and_normalize_v6_public", |b| {
        b.iter(|| black_box(default_private_acl.allow_and_normalize(black_box(target_v6))));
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

criterion_group!(
    benches,
    bench_tuic_packet_codecs,
    bench_auth_and_dns,
    bench_connection_lifecycle,
    bench_tls13_handshakes,
    bench_relay_throughput,
    bench_quic_throughput
);
criterion_main!(benches);
