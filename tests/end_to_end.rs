#![allow(linker_messages)]

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bytes::{BufMut, BytesMut};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha224};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use uuid::Uuid;

use iway::config::Config;
use iway::protocol::trojan::address::{Address as TrojanAddress, AddressType as TrojanAddressType};
use iway::protocol::trojan::command::CommandType as TrojanCommandType;
use iway::protocol::tuic::address::Address as TuicAddress;
use iway::protocol::tuic::command::{Command as TuicCommand, CommandType as TuicCommandType};
use iway::protocol::tuic::header::Header as TuicHeader;
use iway::server::ServerManager;
use iway::server::tls::{TLS_PROTOCOL_VERSIONS, build_tls_provider};

#[derive(Debug)]
struct TestAcceptAnyCert(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for TestAcceptAnyCert {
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

fn repo_cert_paths() -> (String, String) {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    (
        manifest_dir
            .join("server.crt")
            .display()
            .to_string()
            .replace('\\', "/"),
        manifest_dir
            .join("server.key")
            .display()
            .to_string()
            .replace('\\', "/"),
    )
}

fn bound_addr_for(manager: &ServerManager, server_name: &str) -> SocketAddr {
    let snap = manager.metrics().snapshot();
    snap.servers
        .iter()
        .find(|s| s.name == server_name)
        .unwrap_or_else(|| panic!("server {server_name} not registered"))
        .listen_addr
        .parse()
        .expect("bound listen_addr should parse as SocketAddr")
}

fn build_pq_tls_client_config(alpn: Vec<Vec<u8>>) -> Arc<rustls::ClientConfig> {
    let provider = build_tls_provider();
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(TLS_PROTOCOL_VERSIONS)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(TestAcceptAnyCert(provider)))
        .with_no_client_auth();
    cfg.alpn_protocols = alpn;
    Arc::new(cfg)
}

fn sha224_hex(password: &str) -> String {
    let mut hasher = Sha224::new();
    hasher.update(password.as_bytes());
    hex::encode(hasher.finalize())
}

async fn spawn_tcp_echo_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = sock.shutdown().await;
            });
        }
    });
    (addr, handle)
}

async fn spawn_udp_echo_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let _ = sock.send_to(&buf[..n], peer).await;
        }
    });
    (addr, handle)
}

#[tokio::test]
async fn tuic_v5_end_to_end_auth_tcp_and_native_udp_relay() {
    let (cert_path, key_path) = repo_cert_paths();
    let user_uuid = Uuid::parse_str("e3f1c2b4a5d6478e9f0b1c2d3e4f5a6b").unwrap();
    let password = "tuic-e2e-password";

    let toml_cfg = format!(
        r#"
[tuic]
enabled = true
server_addr = "127.0.0.1:0"
cert_path = "{cert_path}"
key_path = "{key_path}"

[[tuic.users]]
uuid = "{user_uuid}"
password = "{password}"
admin = true
"#
    );
    let config: Config = toml::from_str(&toml_cfg).unwrap();
    let (_tx, rx) = watch::channel(());
    let manager = ServerManager::new_with_config(Arc::new(config), Some(rx)).unwrap();
    manager.init().await.unwrap();
    manager.start().await.unwrap();

    let tuic_addr = bound_addr_for(&manager, "TUIC v5");
    let (tcp_echo_addr, tcp_echo_task) = spawn_tcp_echo_server().await;
    let (udp_echo_addr, udp_echo_task) = spawn_udp_echo_server().await;

    // Connect a real post-quantum QUIC client.
    let client_tls = build_pq_tls_client_config(vec![b"h3".to_vec()]);
    let quic_client =
        quinn::crypto::rustls::QuicClientConfig::try_from((*client_tls).clone()).unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_client)));

    let conn = tokio::time::timeout(
        Duration::from_secs(5),
        endpoint.connect(tuic_addr, "localhost").unwrap(),
    )
    .await
    .unwrap()
    .unwrap();

    // 1. Send TUIC v5 Authenticate command using real RFC 5705 keying material.
    let mut token = [0u8; 32];
    conn.export_keying_material(&mut token, user_uuid.as_bytes(), password.as_bytes())
        .unwrap();
    let mut auth_buf = BytesMut::with_capacity(50);
    TuicHeader::new(TuicCommandType::Authenticate).write_to(&mut auth_buf);
    auth_buf.put_slice(user_uuid.as_bytes());
    auth_buf.put_slice(&token);
    let mut auth_uni = conn.open_uni().await.unwrap();
    auth_uni.write_all(&auth_buf).await.unwrap();
    auth_uni.finish().unwrap();

    // 2. TCP Connect relay over a bidirectional QUIC stream.
    let (mut bi_send, mut bi_recv) = conn.open_bi().await.unwrap();
    let mut connect_buf = BytesMut::new();
    TuicHeader::new(TuicCommandType::Connect).write_to(&mut connect_buf);
    TuicAddress::Socket(tcp_echo_addr).write_to_buf(&mut connect_buf);
    connect_buf.put_slice(b"hello-tuic-tcp");
    bi_send.write_all(&connect_buf).await.unwrap();
    bi_send.finish().unwrap();

    let echoed = tokio::time::timeout(Duration::from_secs(5), bi_recv.read_to_end(1024))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echoed, b"hello-tuic-tcp");

    // 3. Native UDP datagram relay.
    let mut dgram_buf = BytesMut::new();
    TuicHeader::new(TuicCommandType::Packet).write_to(&mut dgram_buf);
    dgram_buf.put_u16(1); // assoc_id
    dgram_buf.put_u16(1); // pkt_id
    dgram_buf.put_u8(1); // frag_total
    dgram_buf.put_u8(0); // frag_id
    dgram_buf.put_u16(14); // size
    TuicAddress::Socket(udp_echo_addr).write_to_buf(&mut dgram_buf);
    dgram_buf.put_slice(b"hello-tuic-udp");
    conn.send_datagram(dgram_buf.freeze()).unwrap();

    let reply = tokio::time::timeout(Duration::from_secs(5), conn.read_datagram())
        .await
        .unwrap()
        .unwrap();
    let TuicCommand::Packet(pkt) = TuicCommand::parse_bytes(reply).unwrap() else {
        panic!("expected TUIC Packet datagram response");
    };
    assert_eq!(pkt.assoc_id, 1);
    assert_eq!(pkt.payload.as_ref(), b"hello-tuic-udp");
    assert_eq!(pkt.address, TuicAddress::Socket(udp_echo_addr));

    // 3b. Batched native UDP datagram burst (verifies burst draining & sendmmsg/io_uring batching).
    const BURST_COUNT: usize = 16;
    for i in 0..BURST_COUNT {
        let msg = format!("burst-pkt-{i:02}");
        let mut b = BytesMut::new();
        TuicHeader::new(TuicCommandType::Packet).write_to(&mut b);
        b.put_u16(1); // assoc_id
        b.put_u16((i + 2) as u16); // pkt_id
        b.put_u8(1); // frag_total
        b.put_u8(0); // frag_id
        b.put_u16(msg.len() as u16);
        TuicAddress::Socket(udp_echo_addr).write_to_buf(&mut b);
        b.put_slice(msg.as_bytes());
        conn.send_datagram(b.freeze()).unwrap();
    }
    let mut seen_burst = std::collections::HashSet::with_capacity(BURST_COUNT);
    for _ in 0..BURST_COUNT {
        let reply = tokio::time::timeout(Duration::from_secs(5), conn.read_datagram())
            .await
            .unwrap()
            .unwrap();
        let TuicCommand::Packet(pkt) = TuicCommand::parse_bytes(reply).unwrap() else {
            panic!("expected TUIC Packet datagram response");
        };
        assert_eq!(pkt.assoc_id, 1);
        seen_burst.insert(String::from_utf8(pkt.payload.to_vec()).unwrap());
    }
    assert_eq!(seen_burst.len(), BURST_COUNT);

    // 3d. Multi-fragment native UDP datagrams: in-order, out-of-order, and first-packet on a fresh
    // association (verifies inline arrival-order reassembly and `FallbackAssembled` socket init).
    let reassemble_native_reply =
        |conn: quinn::Connection, expected_assoc: u16, expected_len: usize| async move {
            let mut frags: Vec<Option<Vec<u8>>> = Vec::new();
            let mut received = 0usize;
            loop {
                let reply = tokio::time::timeout(Duration::from_secs(5), conn.read_datagram())
                    .await
                    .expect("timed out waiting for fragmented TUIC reply")
                    .unwrap();
                let TuicCommand::Packet(pkt) = TuicCommand::parse_bytes(reply).unwrap() else {
                    panic!("expected TUIC Packet datagram response");
                };
                assert_eq!(pkt.assoc_id, expected_assoc);
                if pkt.frag_total == 1 {
                    assert_eq!(pkt.payload.len(), expected_len);
                    return pkt.payload.to_vec();
                }
                if frags.is_empty() {
                    frags.resize(pkt.frag_total as usize, None);
                }
                if frags[pkt.frag_id as usize].is_none() {
                    frags[pkt.frag_id as usize] = Some(pkt.payload.to_vec());
                    received += 1;
                }
                if received == pkt.frag_total as usize {
                    let mut assembled = Vec::with_capacity(expected_len);
                    for f in frags {
                        assembled.extend_from_slice(&f.unwrap());
                    }
                    assert_eq!(assembled.len(), expected_len);
                    return assembled;
                }
            }
        };

    let frag_payload: Vec<u8> = (0..2600usize)
        .map(|i| ((i * 31 + 7) & 0xFF) as u8)
        .collect();
    let max_dgram = conn.max_datagram_size().unwrap_or(1200).min(1200);
    // In-order fragmented burst on warmed assoc_id = 1.
    let mut enc_buf = BytesMut::new();
    let mut in_order_frames = Vec::new();
    iway::protocol::tuic::command::packet::Packet::encode_socket_packets_into(
        &frag_payload,
        1,
        100,
        udp_echo_addr,
        Some(max_dgram),
        &mut enc_buf,
        |frame| in_order_frames.push(frame),
    )
    .unwrap();
    assert!(in_order_frames.len() >= 3, "expected >=3 TUIC fragments");
    for frame in in_order_frames {
        conn.send_datagram(frame).unwrap();
    }
    let echoed_in_order = reassemble_native_reply(conn.clone(), 1, frag_payload.len()).await;
    assert_eq!(echoed_in_order, frag_payload);

    // Out-of-order fragmented packet (last, first, middle...) on warmed assoc_id = 1.
    let mut ooo_frames = Vec::new();
    iway::protocol::tuic::command::packet::Packet::encode_socket_packets_into(
        &frag_payload,
        1,
        101,
        udp_echo_addr,
        Some(max_dgram),
        &mut enc_buf,
        |frame| ooo_frames.push(frame),
    )
    .unwrap();
    let last_frame = ooo_frames.pop().unwrap();
    conn.send_datagram(last_frame).unwrap();
    for frame in ooo_frames {
        conn.send_datagram(frame).unwrap();
    }
    let echoed_ooo = reassemble_native_reply(conn.clone(), 1, frag_payload.len()).await;
    assert_eq!(echoed_ooo, frag_payload);

    // First-packet fragmented datagram on a brand-new assoc_id = 3 (socket not yet initialized).
    let mut fresh_frames = Vec::new();
    iway::protocol::tuic::command::packet::Packet::encode_socket_packets_into(
        &frag_payload,
        3,
        102,
        udp_echo_addr,
        Some(max_dgram),
        &mut enc_buf,
        |frame| fresh_frames.push(frame),
    )
    .unwrap();
    for frame in fresh_frames {
        conn.send_datagram(frame).unwrap();
    }
    let echoed_fresh = reassemble_native_reply(conn.clone(), 3, frag_payload.len()).await;
    assert_eq!(echoed_fresh, frag_payload);

    // 3c. QUIC-mode UDP relay (`UdpRelayMode::Quic` over unidirectional QUIC streams).
    let mut quic_udp_buf = BytesMut::new();
    TuicHeader::new(TuicCommandType::Packet).write_to(&mut quic_udp_buf);
    quic_udp_buf.put_u16(2); // assoc_id = 2
    quic_udp_buf.put_u16(1); // pkt_id = 1
    quic_udp_buf.put_u8(1); // frag_total
    quic_udp_buf.put_u8(0); // frag_id
    quic_udp_buf.put_u16(19); // size
    TuicAddress::Socket(udp_echo_addr).write_to_buf(&mut quic_udp_buf);
    quic_udp_buf.put_slice(b"hello-tuic-quic-udp");
    let mut udp_uni_send = conn.open_uni().await.unwrap();
    udp_uni_send.write_all(&quic_udp_buf).await.unwrap();
    udp_uni_send.finish().unwrap();

    let mut udp_uni_recv = tokio::time::timeout(Duration::from_secs(5), conn.accept_uni())
        .await
        .expect("timed out waiting for TUIC QUIC-mode UDP reply uni-stream")
        .unwrap();
    let quic_udp_reply =
        tokio::time::timeout(Duration::from_secs(5), udp_uni_recv.read_to_end(2048))
            .await
            .unwrap()
            .unwrap();
    let TuicCommand::Packet(quic_pkt) =
        TuicCommand::parse_bytes(bytes::Bytes::from(quic_udp_reply)).unwrap()
    else {
        panic!("expected TUIC Packet on QUIC-mode UDP uni-stream");
    };
    assert_eq!(quic_pkt.assoc_id, 2);
    assert_eq!(quic_pkt.payload.as_ref(), b"hello-tuic-quic-udp");
    assert_eq!(quic_pkt.address, TuicAddress::Socket(udp_echo_addr));

    // 4. Failed TCP Connect must send QUIC RESET_STREAM promptly (not a clean 0-byte EOF or hang).
    let closed_port = {
        let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        tmp.local_addr().unwrap()
    };
    let (mut fail_send, mut fail_recv) = conn.open_bi().await.unwrap();
    let mut fail_buf = BytesMut::new();
    TuicHeader::new(TuicCommandType::Connect).write_to(&mut fail_buf);
    TuicAddress::Socket(closed_port).write_to_buf(&mut fail_buf);
    fail_send.write_all(&fail_buf).await.unwrap();
    let fail_res = tokio::time::timeout(Duration::from_secs(3), fail_recv.read_to_end(64))
        .await
        .expect("failed TUIC TCP Connect must not hang");
    assert!(
        matches!(
            fail_res,
            Err(quinn::ReadToEndError::Read(quinn::ReadError::Reset(_)))
        ),
        "expected QUIC stream Reset on dial failure, got {fail_res:?}"
    );

    // 5. Send Dissociate and shut down cleanly.
    let mut dissoc_buf = BytesMut::new();
    TuicHeader::new(TuicCommandType::Dissociate).write_to(&mut dissoc_buf);
    dissoc_buf.put_u16(1);
    conn.send_datagram(dissoc_buf.freeze()).unwrap();

    conn.close(0u32.into(), b"done");
    endpoint.wait_idle().await;
    manager.stop().await.unwrap();
    tcp_echo_task.abort();
    udp_echo_task.abort();
}

#[tokio::test]
async fn trojan_end_to_end_tcp_udp_and_fallback() {
    let (cert_path, key_path) = repo_cert_paths();
    let password = "trojan-e2e-password";

    // Local fallback HTTP server.
    let fb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fb_addr = fb_listener.local_addr().unwrap();
    let fb_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = fb_listener.accept().await {
            let mut req = [0u8; 512];
            let _ = sock.read(&mut req).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                .await;
            let _ = sock.shutdown().await;
        }
    });

    let toml_cfg = format!(
        r#"
[trojan]
enabled = true
server_addr = "127.0.0.1:0"
cert_path = "{cert_path}"
key_path = "{key_path}"
fallback_addr = "{fb_addr}"

[[trojan.users]]
uuid = "e3f1c2b4a5d6478e9f0b1c2d3e4f5a6b"
password = "{password}"
admin = true
"#
    );
    let config: Config = toml::from_str(&toml_cfg).unwrap();
    let (_tx, rx) = watch::channel(());
    let manager = ServerManager::new_with_config(Arc::new(config), Some(rx)).unwrap();
    manager.init().await.unwrap();
    manager.start().await.unwrap();

    let trojan_addr = bound_addr_for(&manager, "Trojan");
    let (tcp_echo_addr, tcp_echo_task) = spawn_tcp_echo_server().await;
    let (udp_echo_addr, udp_echo_task) = spawn_udp_echo_server().await;

    let connector = tokio_rustls::TlsConnector::from(build_pq_tls_client_config(vec![]));
    let hash = sha224_hex(password);

    // 1. Trojan CONNECT with post-quantum X25519MLKEM768 verification + TCP echo.
    let tcp = TcpStream::connect(trojan_addr).await.unwrap();
    let mut tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(
        tls.get_ref()
            .1
            .negotiated_key_exchange_group()
            .unwrap()
            .name(),
        rustls::NamedGroup::X25519MLKEM768
    );

    let mut req = BytesMut::new();
    req.put_slice(hash.as_bytes());
    req.put_slice(b"\r\n");
    req.put_u8(TrojanCommandType::Connect as u8);
    TrojanAddress::Socket(tcp_echo_addr)
        .write_to_buf(&mut req)
        .unwrap();
    req.put_slice(b"\r\n");
    req.put_slice(b"hello-trojan-tcp");
    tls.write_all(&req).await.unwrap();
    tls.flush().await.unwrap();

    let mut reply = [0u8; 16];
    tokio::time::timeout(Duration::from_secs(5), tls.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"hello-trojan-tcp");
    let _ = tls.shutdown().await;

    // 2. Trojan UDP_ASSOCIATE echo.
    let tcp = TcpStream::connect(trojan_addr).await.unwrap();
    let mut tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let mut udp_req = BytesMut::new();
    udp_req.put_slice(hash.as_bytes());
    udp_req.put_slice(b"\r\n");
    udp_req.put_u8(TrojanCommandType::UdpAssociate as u8);
    TrojanAddress::Socket(udp_echo_addr)
        .write_to_buf(&mut udp_req)
        .unwrap();
    udp_req.put_slice(b"\r\n");
    // Append first Trojan UDP frame directly as initial_payload
    TrojanAddress::Socket(udp_echo_addr)
        .write_to_buf(&mut udp_req)
        .unwrap();
    udp_req.put_u16(16);
    udp_req.put_slice(b"\r\n");
    udp_req.put_slice(b"hello-trojan-udp");
    tls.write_all(&udp_req).await.unwrap();
    tls.flush().await.unwrap();

    let resp_addr =
        tokio::time::timeout(Duration::from_secs(5), TrojanAddress::read_from(&mut tls))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(resp_addr, TrojanAddress::Socket(udp_echo_addr));
    let mut hdr = [0u8; 4];
    tls.read_exact(&mut hdr).await.unwrap();
    assert_eq!(&hdr[2..4], b"\r\n");
    let len = u16::from_be_bytes([hdr[0], hdr[1]]) as usize;
    let mut udp_reply = vec![0u8; len];
    tls.read_exact(&mut udp_reply).await.unwrap();
    assert_eq!(udp_reply, b"hello-trojan-udp");
    let _ = tls.shutdown().await;

    // 3. Non-Trojan HTTPS probe falls back transparently to fallback_addr.
    let tcp = TcpStream::connect(trojan_addr).await.unwrap();
    let mut tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    tls.flush().await.unwrap();
    let mut fb_resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), tls.read_to_end(&mut fb_resp))
        .await
        .unwrap()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&fb_resp).contains("200 OK"),
        "expected fallback response, got: {}",
        String::from_utf8_lossy(&fb_resp)
    );

    manager.stop().await.unwrap();
    fb_task.abort();
    tcp_echo_task.abort();
    udp_echo_task.abort();
}

#[tokio::test]
async fn admin_role_controls_local_access_and_hot_reloads() {
    let (cert_path, key_path) = repo_cert_paths();
    let trojan_password = "admin-trojan-password";
    let tuic_uuid = Uuid::parse_str("e3f1c2b4a5d6478e9f0b1c2d3e4f5a6b").unwrap();
    let tuic_password = "admin-tuic-password";

    #[cfg(feature = "monitor")]
    let monitor_section = r#"
[monitor]
enabled = true
listen_addr = "127.0.0.1:0"
"#;
    #[cfg(not(feature = "monitor"))]
    let monitor_section = "";

    let build_toml = |trojan_admin: bool, tuic_admin: bool| {
        format!(
            r#"
[trojan]
enabled = true
server_addr = "127.0.0.1:0"
cert_path = "{cert_path}"
key_path = "{key_path}"

[[trojan.users]]
uuid = "e3f1c2b4a5d6478e9f0b1c2d3e4f5a6b"
password = "{trojan_password}"
admin = {trojan_admin}

[tuic]
enabled = true
server_addr = "127.0.0.1:0"
cert_path = "{cert_path}"
key_path = "{key_path}"

[[tuic.users]]
uuid = "{tuic_uuid}"
password = "{tuic_password}"
admin = {tuic_admin}
{monitor_section}
"#
        )
    };

    let config: Config = toml::from_str(&build_toml(false, false)).unwrap();
    let (_tx, rx) = watch::channel(());
    let manager = ServerManager::new_with_config(Arc::new(config), Some(rx)).unwrap();
    manager.init().await.unwrap();
    manager.start().await.unwrap();

    let trojan_addr = bound_addr_for(&manager, "Trojan");
    let tuic_addr = bound_addr_for(&manager, "TUIC v5");
    #[cfg(feature = "monitor")]
    let monitor_addr = bound_addr_for(&manager, "Monitor");
    let (tcp_echo_addr, tcp_echo_task) = spawn_tcp_echo_server().await;
    let (udp_echo_addr, udp_echo_task) = spawn_udp_echo_server().await;
    let connector = tokio_rustls::TlsConnector::from(build_pq_tls_client_config(vec![]));
    let hash = sha224_hex(trojan_password);

    let mut req = BytesMut::new();
    req.put_slice(hash.as_bytes());
    req.put_slice(b"\r\n");
    req.put_u8(TrojanCommandType::Connect as u8);
    req.put_u8(TrojanAddressType::IPv4 as u8);
    req.put_slice(&[127, 0, 0, 1]);
    req.put_u16(tcp_echo_addr.port());
    req.put_slice(b"\r\nlocal-echo-data");

    // 1. Non-admin Trojan user attempting to reach 127.0.0.1 -> blocked.
    {
        let tcp = TcpStream::connect(trojan_addr).await.unwrap();
        let mut tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        tls.write_all(&req).await.unwrap();
        tls.flush().await.unwrap();

        let mut reply = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), tls.read_to_end(&mut reply)).await;
        assert!(
            reply.is_empty(),
            "non-admin user must not reach loopback services"
        );
        assert!(
            manager.metrics().snapshot().trojan.tcp_dial_failures >= 1,
            "blocked local outbound should increment tcp_dial_failures"
        );
    }

    // 2. Establish a long-lived TUIC connection as a non-admin user; loopback Connect is blocked.
    let client_tls = build_pq_tls_client_config(vec![b"h3".to_vec()]);
    let quic_client =
        quinn::crypto::rustls::QuicClientConfig::try_from((*client_tls).clone()).unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_client)));

    let conn = endpoint
        .connect(tuic_addr, "localhost")
        .unwrap()
        .await
        .unwrap();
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

    {
        let (mut s, mut r) = conn.open_bi().await.unwrap();
        let mut connect_buf = BytesMut::new();
        TuicHeader::new(TuicCommandType::Connect).write_to(&mut connect_buf);
        TuicAddress::Socket(tcp_echo_addr).write_to_buf(&mut connect_buf);
        connect_buf.put_slice(b"blocked");
        s.write_all(&connect_buf).await.unwrap();
        s.finish().unwrap();
        let res = tokio::time::timeout(Duration::from_secs(3), r.read_to_end(64))
            .await
            .unwrap();
        assert!(
            res.is_err(),
            "non-admin TUIC user must be rejected from loopback"
        );
    }

    // 2b. Cross-protocol isolation with identical UUID: granting admin ONLY to Trojan
    //     must allow Trojan TCP & UDP loopback access while STILL blocking TUIC TCP & UDP!
    let trojan_only_cfg: Config = toml::from_str(&build_toml(true, false)).unwrap();
    manager.reload_config(&trojan_only_cfg).await.unwrap();
    {
        let tcp = TcpStream::connect(trojan_addr).await.unwrap();
        let mut tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        tls.write_all(&req).await.unwrap();
        tls.flush().await.unwrap();

        let mut echoed = [0u8; 15];
        tokio::time::timeout(Duration::from_secs(5), tls.read_exact(&mut echoed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&echoed, b"local-echo-data");
    }
    // Trojan UDP_ASSOCIATE stays open across a hot-reload to verify live `is_trojan_admin()` revocation!
    let mut trojan_udp_tls = {
        let tcp = TcpStream::connect(trojan_addr).await.unwrap();
        let mut tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        let mut udp_req = BytesMut::new();
        udp_req.put_slice(hash.as_bytes());
        udp_req.put_slice(b"\r\n");
        udp_req.put_u8(TrojanCommandType::UdpAssociate as u8);
        TrojanAddress::Socket(udp_echo_addr)
            .write_to_buf(&mut udp_req)
            .unwrap();
        udp_req.put_slice(b"\r\n");
        TrojanAddress::Socket(udp_echo_addr)
            .write_to_buf(&mut udp_req)
            .unwrap();
        udp_req.put_u16(13);
        udp_req.put_slice(b"\r\nadmin-udp-ok!");
        tls.write_all(&udp_req).await.unwrap();
        tls.flush().await.unwrap();

        let resp_addr =
            tokio::time::timeout(Duration::from_secs(3), TrojanAddress::read_from(&mut tls))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(resp_addr, TrojanAddress::Socket(udp_echo_addr));
        let mut hdr = [0u8; 4];
        tls.read_exact(&mut hdr).await.unwrap();
        let len = u16::from_be_bytes([hdr[0], hdr[1]]) as usize;
        let mut payload = vec![0u8; len];
        tls.read_exact(&mut payload).await.unwrap();
        assert_eq!(payload, b"admin-udp-ok!");
        tls
    };
    {
        let (mut s, mut r) = conn.open_bi().await.unwrap();
        let mut connect_buf = BytesMut::new();
        TuicHeader::new(TuicCommandType::Connect).write_to(&mut connect_buf);
        TuicAddress::Socket(tcp_echo_addr).write_to_buf(&mut connect_buf);
        connect_buf.put_slice(b"still-blocked");
        s.write_all(&connect_buf).await.unwrap();
        s.finish().unwrap();
        let res = tokio::time::timeout(Duration::from_secs(3), r.read_to_end(64))
            .await
            .unwrap();
        assert!(
            res.is_err(),
            "Trojan admin = true must NOT leak admin to TUIC sharing the same UUID"
        );
    }
    // TUIC native UDP datagram to loopback must also be dropped while `tuic_admin = false`.
    {
        let mut dgram = BytesMut::new();
        TuicHeader::new(TuicCommandType::Packet).write_to(&mut dgram);
        dgram.put_u16(10);
        dgram.put_u16(1);
        dgram.put_u8(1);
        dgram.put_u8(0);
        dgram.put_u16(7);
        TuicAddress::Socket(udp_echo_addr).write_to_buf(&mut dgram);
        dgram.put_slice(b"blocked");
        conn.send_datagram(dgram.freeze()).unwrap();
        let reply = tokio::time::timeout(Duration::from_millis(200), conn.read_datagram()).await;
        assert!(
            reply.is_err(),
            "non-admin TUIC native UDP to loopback must be blocked"
        );
    }

    // 3. Hot-reload `tuic_admin = true, trojan_admin = false`:
    //    - Existing live Trojan UDP association immediately blocks loopback!
    //    - New Trojan TCP is blocked!
    //    - Existing live TUIC TCP & native UDP succeed!
    let tuic_only_cfg: Config = toml::from_str(&build_toml(false, true)).unwrap();
    manager.reload_config(&tuic_only_cfg).await.unwrap();

    {
        let mut frame = BytesMut::new();
        TrojanAddress::Socket(udp_echo_addr)
            .write_to_buf(&mut frame)
            .unwrap();
        frame.put_u16(11);
        frame.put_slice(b"\r\nrevoked-udp");
        trojan_udp_tls.write_all(&frame).await.unwrap();
        trojan_udp_tls.flush().await.unwrap();
        let mut probe = [0u8; 32];
        let res =
            tokio::time::timeout(Duration::from_millis(200), trojan_udp_tls.read(&mut probe)).await;
        assert!(
            res.is_err(),
            "live Trojan UDP association must immediately block loopback after trojan_admin=false"
        );
        let _ = trojan_udp_tls.shutdown().await;
    }

    {
        let tcp = TcpStream::connect(trojan_addr).await.unwrap();
        let mut tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        tls.write_all(&req).await.unwrap();
        tls.flush().await.unwrap();

        let mut reply = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), tls.read_to_end(&mut reply)).await;
        assert!(
            reply.is_empty(),
            "TUIC admin = true must NOT leak admin to Trojan sharing the same UUID"
        );
    }

    // TUIC native UDP to loopback now succeeds on the existing live connection!
    {
        let mut dgram = BytesMut::new();
        TuicHeader::new(TuicCommandType::Packet).write_to(&mut dgram);
        dgram.put_u16(10);
        dgram.put_u16(2);
        dgram.put_u8(1);
        dgram.put_u8(0);
        dgram.put_u16(12);
        TuicAddress::Socket(udp_echo_addr).write_to_buf(&mut dgram);
        dgram.put_slice(b"tuic-udp-ok!");
        conn.send_datagram(dgram.freeze()).unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(3), conn.read_datagram())
            .await
            .unwrap()
            .unwrap();
        let TuicCommand::Packet(pkt) = TuicCommand::parse_bytes(reply).unwrap() else {
            panic!("expected TUIC UDP reply");
        };
        assert_eq!(pkt.payload.as_ref(), b"tuic-udp-ok!");
    }

    {
        let (mut s, mut r) = conn.open_bi().await.unwrap();
        let mut connect_buf = BytesMut::new();
        TuicHeader::new(TuicCommandType::Connect).write_to(&mut connect_buf);
        TuicAddress::Socket(tcp_echo_addr).write_to_buf(&mut connect_buf);
        connect_buf.put_slice(b"admin-tuic-ok");
        s.write_all(&connect_buf).await.unwrap();
        s.finish().unwrap();
        let echoed = tokio::time::timeout(Duration::from_secs(5), r.read_to_end(1024))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(echoed, b"admin-tuic-ok");
    }

    // 3b. Admin TUIC user can proxy directly to Monitor bound on 127.0.0.1!
    #[cfg(feature = "monitor")]
    {
        let (mut s, mut r) = conn.open_bi().await.unwrap();
        let mut connect_buf = BytesMut::new();
        TuicHeader::new(TuicCommandType::Connect).write_to(&mut connect_buf);
        TuicAddress::Socket(monitor_addr).write_to_buf(&mut connect_buf);
        connect_buf
            .put_slice(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        s.write_all(&connect_buf).await.unwrap();
        // Do not half-close (`s.finish()`) before reading the HTTP/1.1 response: hyper's default
        // `http1_half_close(false)` treats an early TCP FIN as a client disconnect and aborts the
        // response without writing bytes (especially reproducible under Windows IOCP scheduling).
        let resp = tokio::time::timeout(Duration::from_secs(5), r.read_to_end(4096))
            .await
            .unwrap()
            .unwrap();
        let _ = s.finish();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 200") && resp_str.contains("\"status\":\"ok\""),
            "admin user must reach Monitor over proxy, got: {resp_str}"
        );
    }

    // 4. Hot-reload back to `admin = false`: live TUIC connection is immediately blocked again.
    let revoked_cfg: Config = toml::from_str(&build_toml(false, false)).unwrap();
    manager.reload_config(&revoked_cfg).await.unwrap();
    {
        let (mut s, mut r) = conn.open_bi().await.unwrap();
        let mut connect_buf = BytesMut::new();
        TuicHeader::new(TuicCommandType::Connect).write_to(&mut connect_buf);
        TuicAddress::Socket(tcp_echo_addr).write_to_buf(&mut connect_buf);
        connect_buf.put_slice(b"revoked");
        s.write_all(&connect_buf).await.unwrap();
        s.finish().unwrap();
        let res = tokio::time::timeout(Duration::from_secs(3), r.read_to_end(64))
            .await
            .unwrap();
        assert!(
            res.is_err(),
            "revoking admin via hot-reload must immediately block loopback on live TUIC connection"
        );
    }

    conn.close(0u32.into(), b"done");
    endpoint.wait_idle().await;
    manager.stop().await.unwrap();
    tcp_echo_task.abort();
    udp_echo_task.abort();
}

#[cfg(feature = "monitor")]
async fn http_get(addr: SocketAddr, path: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut buf))
        .await
        .unwrap()
        .unwrap();
    String::from_utf8_lossy(&buf).into_owned()
}

#[cfg(feature = "monitor")]
#[tokio::test]
async fn monitor_prometheus_metrics_and_live_theme_reload() {
    let initial_toml = r#"
[monitor]
enabled = true
listen_addr = "127.0.0.1:0"
theme = "midnight"
"#;
    let config: Config = toml::from_str(initial_toml).unwrap();
    let (_tx, rx) = watch::channel(());
    let manager = ServerManager::new_with_config(Arc::new(config), Some(rx)).unwrap();
    manager.init().await.unwrap();
    manager.start().await.unwrap();

    let monitor_addr = bound_addr_for(&manager, "Monitor");

    let resp = http_get(monitor_addr, "/metrics").await;
    assert!(
        resp.starts_with("HTTP/1.1 200"),
        "unexpected response: {resp}"
    );
    assert!(resp.contains("text/plain; version=0.0.4"));
    assert!(resp.contains("iway_info{"));
    assert!(resp.contains("iway_uptime_seconds"));
    assert!(resp.contains("iway_tuic_bytes_tx_total"));
    assert!(resp.contains("iway_trojan_bytes_tx_total"));

    let initial_html = http_get(monitor_addr, "/").await;
    assert!(initial_html.contains("data-theme=\"midnight\""));

    // Hot-reload theme and refresh interval
    let updated_toml = r#"
[monitor]
enabled = true
listen_addr = "127.0.0.1:0"
theme = "nord"
refresh_interval_ms = 500
"#;
    let updated_cfg: Config = toml::from_str(updated_toml).unwrap();
    manager.reload_config(&updated_cfg).await.unwrap();

    let updated_html = http_get(monitor_addr, "/").await;
    assert!(updated_html.starts_with("HTTP/1.1 200"));
    assert!(updated_html.contains("data-theme=\"nord\""));

    manager.stop().await.unwrap();
}

#[tokio::test]
async fn tuic_v5_zero_rtt_resumption_and_h3_probe_never_misreport_auth_timeout() {
    let (cert_path, key_path) = repo_cert_paths();
    let user_uuid = Uuid::parse_str("e3f1c2b4a5d6478e9f0b1c2d3e4f5a6b").unwrap();
    let password = "tuic-0rtt-password";

    let toml_cfg = format!(
        r#"
[tuic]
enabled = true
server_addr = "127.0.0.1:0"
cert_path = "{cert_path}"
key_path = "{key_path}"

[[tuic.users]]
uuid = "{user_uuid}"
password = "{password}"
admin = true
"#
    );
    let config: Config = toml::from_str(&toml_cfg).unwrap();
    let (_tx, rx) = watch::channel(());
    let manager = ServerManager::new_with_config(Arc::new(config), Some(rx)).unwrap();
    manager.init().await.unwrap();
    manager.start().await.unwrap();

    let tuic_addr = bound_addr_for(&manager, "TUIC v5");
    let (tcp_echo_addr, tcp_echo_task) = spawn_tcp_echo_server().await;

    // Build a client config with early_data enabled so the 2nd connection uses true 0-RTT.
    let provider = build_tls_provider();
    let mut client_tls = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(TLS_PROTOCOL_VERSIONS)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(TestAcceptAnyCert(provider)))
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"h3".to_vec()];
    client_tls.enable_early_data = true;

    let quic_client = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_client)));

    // 1. First connection (1-RTT) to acquire a stateless TLS 1.3 resumption ticket.
    let first_conn = tokio::time::timeout(
        Duration::from_secs(5),
        endpoint.connect(tuic_addr, "localhost").unwrap(),
    )
    .await
    .unwrap()
    .unwrap();
    let mut token = [0u8; 32];
    first_conn
        .export_keying_material(&mut token, user_uuid.as_bytes(), password.as_bytes())
        .unwrap();
    let mut auth_buf = BytesMut::with_capacity(50);
    TuicHeader::new(TuicCommandType::Authenticate).write_to(&mut auth_buf);
    auth_buf.put_slice(user_uuid.as_bytes());
    auth_buf.put_slice(&token);
    let mut auth_uni = first_conn.open_uni().await.unwrap();
    auth_uni.write_all(&auth_buf).await.unwrap();
    auth_uni.finish().unwrap();
    // Wait briefly for server's NewSessionTicket to arrive before closing.
    tokio::time::sleep(Duration::from_millis(50)).await;
    first_conn.close(0u32.into(), b"ticket acquired");

    // 2. Second connection using true 0-RTT: send Connect in 0-RTT, then Authenticate after handshake.
    let connecting = endpoint.connect(tuic_addr, "localhost").unwrap();
    let (conn, zero_rtt_accepted) = connecting
        .into_0rtt()
        .expect("second connection should have a cached 0-RTT ticket");

    let (mut bi_send, mut bi_recv) = conn.open_bi().await.unwrap();
    let mut connect_buf = BytesMut::new();
    TuicHeader::new(TuicCommandType::Connect).write_to(&mut connect_buf);
    TuicAddress::Socket(tcp_echo_addr).write_to_buf(&mut connect_buf);
    connect_buf.put_slice(b"hello-0rtt");
    bi_send.write_all(&connect_buf).await.unwrap();
    bi_send.finish().unwrap();

    assert!(
        tokio::time::timeout(Duration::from_secs(5), zero_rtt_accepted)
            .await
            .unwrap(),
        "0-RTT early data should be accepted by the server"
    );

    let mut token2 = [0u8; 32];
    conn.export_keying_material(&mut token2, user_uuid.as_bytes(), password.as_bytes())
        .unwrap();
    let mut auth_buf2 = BytesMut::with_capacity(50);
    TuicHeader::new(TuicCommandType::Authenticate).write_to(&mut auth_buf2);
    auth_buf2.put_slice(user_uuid.as_bytes());
    auth_buf2.put_slice(&token2);
    let mut auth_uni2 = conn.open_uni().await.unwrap();
    auth_uni2.write_all(&auth_buf2).await.unwrap();
    auth_uni2.finish().unwrap();

    let echoed = tokio::time::timeout(Duration::from_secs(5), bi_recv.read_to_end(1024))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echoed, b"hello-0rtt");
    conn.close(0u32.into(), b"done");

    // 3. Non-TUIC HTTP/3 probe uni stream must close immediately without logging auth timeout.
    let probe_conn = tokio::time::timeout(
        Duration::from_secs(5),
        endpoint.connect(tuic_addr, "localhost").unwrap(),
    )
    .await
    .unwrap()
    .unwrap();
    let mut h3_ctrl = probe_conn.open_uni().await.unwrap();
    h3_ctrl.write_all(&[0x00, 0x04, 0x00]).await.unwrap();
    h3_ctrl.finish().unwrap();

    tokio::time::timeout(Duration::from_secs(2), probe_conn.closed())
        .await
        .expect("non-TUIC probe should be closed immediately, not wait for auth_timeout");

    endpoint.wait_idle().await;
    let snap = manager.metrics().snapshot();
    assert_eq!(
        snap.tuic.auth_failures, 0,
        "valid 0-RTT and HTTP/3 probe must not record auth failures or auth timeouts"
    );
    assert!(
        !snap
            .recent_client_events
            .iter()
            .any(|e| e.detail.contains("Authentication timed out")),
        "must not emit bogus Authentication timed out events"
    );

    manager.stop().await.unwrap();
    tcp_echo_task.abort();
}

#[tokio::test]
async fn tuic_v5_auth_succeeds_under_global_task_saturation_and_pre_auth_stream_reset() {
    let (cert_path, key_path) = repo_cert_paths();
    let user_uuid = Uuid::parse_str("e3f1c2b4a5d6478e9f0b1c2d3e4f5a6b").unwrap();
    let password = "tuic-stress-password";

    // Tight global task limit (1) and short auth_timeout (2s) so any starvation fails fast.
    let toml_cfg = format!(
        r#"
[tuic]
enabled = true
server_addr = "127.0.0.1:0"
cert_path = "{cert_path}"
key_path = "{key_path}"

[[tuic.users]]
uuid = "{user_uuid}"
password = "{password}"
admin = true

[runtime]
max_connection_tasks = 1
max_tasks_per_connection = 1
auth_timeout = 2
"#
    );
    let config: Config = toml::from_str(&toml_cfg).unwrap();
    let (_tx, rx) = watch::channel(());
    let manager = ServerManager::new_with_config(Arc::new(config), Some(rx)).unwrap();
    manager.init().await.unwrap();
    manager.start().await.unwrap();

    let tuic_addr = bound_addr_for(&manager, "TUIC v5");
    let (tcp_echo_addr, tcp_echo_task) = spawn_tcp_echo_server().await;

    let client_tls = build_pq_tls_client_config(vec![b"h3".to_vec()]);
    let quic_client =
        quinn::crypto::rustls::QuicClientConfig::try_from((*client_tls).clone()).unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_client)));

    // Connection 1 authenticates and holds the ONLY global connection_tasks slot via an open TCP relay.
    let conn1 = endpoint
        .connect(tuic_addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let mut token1 = [0u8; 32];
    conn1
        .export_keying_material(&mut token1, user_uuid.as_bytes(), password.as_bytes())
        .unwrap();
    let mut auth1 = BytesMut::with_capacity(50);
    TuicHeader::new(TuicCommandType::Authenticate).write_to(&mut auth1);
    auth1.put_slice(user_uuid.as_bytes());
    auth1.put_slice(&token1);
    let mut uni1 = conn1.open_uni().await.unwrap();
    uni1.write_all(&auth1).await.unwrap();
    uni1.finish().unwrap();

    let (mut bi1_send, mut bi1_recv) = conn1.open_bi().await.unwrap();
    let mut connect1 = BytesMut::new();
    TuicHeader::new(TuicCommandType::Connect).write_to(&mut connect1);
    TuicAddress::Socket(tcp_echo_addr).write_to_buf(&mut connect1);
    connect1.put_slice(b"hold");
    bi1_send.write_all(&connect1).await.unwrap();
    let mut ack = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(3), bi1_recv.read_exact(&mut ack))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&ack, b"hold");

    // Connection 2 connects while global max_connection_tasks is 100% saturated,
    // resets a pre-auth uni stream, and THEN sends Authenticate -> must still authenticate cleanly!
    let conn2 = endpoint
        .connect(tuic_addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let mut aborted_uni = conn2.open_uni().await.unwrap();
    aborted_uni.reset(0u32.into()).unwrap();

    let mut token2 = [0u8; 32];
    conn2
        .export_keying_material(&mut token2, user_uuid.as_bytes(), password.as_bytes())
        .unwrap();
    let mut auth2 = BytesMut::with_capacity(50);
    TuicHeader::new(TuicCommandType::Authenticate).write_to(&mut auth2);
    auth2.put_slice(user_uuid.as_bytes());
    auth2.put_slice(&token2);
    let mut uni2 = conn2.open_uni().await.unwrap();
    uni2.write_all(&auth2).await.unwrap();
    uni2.finish().unwrap();

    // Wait past half of auth_timeout while conn1 still holds the sole task slot;
    // conn2 must have authenticated immediately via auth_probe_slots (auth_successes == 2).
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if manager.metrics().snapshot().tuic.auth_successes >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("connection 2 should authenticate even while global task pool is full");

    // Release conn1's slot and verify conn2's TCP relay works cleanly.
    bi1_send.finish().unwrap();
    conn1.close(0u32.into(), b"done");

    let (mut bi2_send, mut bi2_recv) = conn2.open_bi().await.unwrap();
    let mut connect2 = BytesMut::new();
    TuicHeader::new(TuicCommandType::Connect).write_to(&mut connect2);
    TuicAddress::Socket(tcp_echo_addr).write_to_buf(&mut connect2);
    connect2.put_slice(b"conn2-ok");
    bi2_send.write_all(&connect2).await.unwrap();
    bi2_send.finish().unwrap();

    let echoed = tokio::time::timeout(Duration::from_secs(3), bi2_recv.read_to_end(1024))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echoed, b"conn2-ok");

    let snap = manager.metrics().snapshot();
    assert_eq!(snap.tuic.auth_failures, 0);
    assert_eq!(snap.tuic.auth_successes, 2);

    conn2.close(0u32.into(), b"done");
    endpoint.wait_idle().await;
    manager.stop().await.unwrap();
    tcp_echo_task.abort();
}

#[tokio::test]
async fn tuic_v5_pre_auth_uni_burst_does_not_deadlock_authenticate() {
    let (cert_path, key_path) = repo_cert_paths();
    let user_uuid = Uuid::parse_str("e3f1c2b4a5d6478e9f0b1c2d3e4f5a6b").unwrap();
    let password = "tuic-burst-password";

    let toml_cfg = format!(
        r#"
[tuic]
enabled = true
server_addr = "127.0.0.1:0"
cert_path = "{cert_path}"
key_path = "{key_path}"

[[tuic.users]]
uuid = "{user_uuid}"
password = "{password}"
admin = true

[runtime]
auth_timeout = 3
"#
    );
    let config: Config = toml::from_str(&toml_cfg).unwrap();
    let (_tx, rx) = watch::channel(());
    let manager = ServerManager::new_with_config(Arc::new(config), Some(rx)).unwrap();
    manager.init().await.unwrap();
    manager.start().await.unwrap();

    let tuic_addr = bound_addr_for(&manager, "TUIC v5");
    let (tcp_echo_addr, tcp_echo_task) = spawn_tcp_echo_server().await;

    let client_tls = build_pq_tls_client_config(vec![b"h3".to_vec()]);
    let quic_client =
        quinn::crypto::rustls::QuicClientConfig::try_from((*client_tls).clone()).unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_client)));

    let conn = endpoint
        .connect(tuic_addr, "localhost")
        .unwrap()
        .await
        .unwrap();

    // Send 8 non-Authenticate uni streams BEFORE Authenticate (exceeding the 4 auth_probe_slots).
    // Without releasing auth_probe_slots before awaiting auth, this deterministically deadlocks.
    let mut hb_buf = BytesMut::with_capacity(2);
    TuicHeader::new(TuicCommandType::Heartbeat).write_to(&mut hb_buf);
    for _ in 0..8 {
        let mut uni = conn.open_uni().await.unwrap();
        uni.write_all(&hb_buf).await.unwrap();
        uni.finish().unwrap();
    }
    tokio::time::sleep(Duration::from_millis(30)).await;

    let mut token = [0u8; 32];
    conn.export_keying_material(&mut token, user_uuid.as_bytes(), password.as_bytes())
        .unwrap();
    let mut auth_buf = BytesMut::with_capacity(50);
    TuicHeader::new(TuicCommandType::Authenticate).write_to(&mut auth_buf);
    auth_buf.put_slice(user_uuid.as_bytes());
    auth_buf.put_slice(&token);
    let mut auth_uni = conn.open_uni().await.unwrap();
    auth_uni.write_all(&auth_buf).await.unwrap();
    auth_uni.finish().unwrap();

    let (mut bi_send, mut bi_recv) = conn.open_bi().await.unwrap();
    let mut connect_buf = BytesMut::new();
    TuicHeader::new(TuicCommandType::Connect).write_to(&mut connect_buf);
    TuicAddress::Socket(tcp_echo_addr).write_to_buf(&mut connect_buf);
    connect_buf.put_slice(b"no-deadlock");
    bi_send.write_all(&connect_buf).await.unwrap();
    bi_send.finish().unwrap();

    let echoed = tokio::time::timeout(Duration::from_secs(2), bi_recv.read_to_end(1024))
        .await
        .expect("Authenticate must not deadlock behind pre-auth uni-stream burst")
        .unwrap();
    assert_eq!(echoed, b"no-deadlock");
    assert_eq!(manager.metrics().snapshot().tuic.auth_successes, 1);
    assert_eq!(manager.metrics().snapshot().tuic.auth_failures, 0);

    conn.close(0u32.into(), b"done");
    endpoint.wait_idle().await;
    manager.stop().await.unwrap();
    tcp_echo_task.abort();
}

#[tokio::test]
async fn tuic_v5_invalid_auth_rejection_and_graceful_stop_mid_transfer() {
    let (cert_path, key_path) = repo_cert_paths();
    let user_uuid = Uuid::parse_str("e3f1c2b4a5d6478e9f0b1c2d3e4f5a6b").unwrap();
    let password = "tuic-auth-password";

    let toml_cfg = format!(
        r#"
[tuic]
enabled = true
server_addr = "127.0.0.1:0"
cert_path = "{cert_path}"
key_path = "{key_path}"

[[tuic.users]]
uuid = "{user_uuid}"
password = "{password}"
admin = true

[runtime]
auth_timeout = 3
shutdown_grace_period = 1
"#
    );
    let config: Config = toml::from_str(&toml_cfg).unwrap();
    let (_tx, rx) = watch::channel(());
    let manager = ServerManager::new_with_config(Arc::new(config), Some(rx)).unwrap();
    manager.init().await.unwrap();
    manager.start().await.unwrap();

    let tuic_addr = bound_addr_for(&manager, "TUIC v5");
    let (tcp_echo_addr, tcp_echo_task) = spawn_tcp_echo_server().await;

    let client_tls = build_pq_tls_client_config(vec![b"h3".to_vec()]);
    let quic_client =
        quinn::crypto::rustls::QuicClientConfig::try_from((*client_tls).clone()).unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_client)));

    // 1. Invalid auth attempts must be rejected and counted.
    for _ in 0..2 {
        let conn = endpoint
            .connect(tuic_addr, "localhost")
            .unwrap()
            .await
            .unwrap();
        let mut wrong_token = [0u8; 32];
        conn.export_keying_material(&mut wrong_token, user_uuid.as_bytes(), b"wrong-password")
            .unwrap();
        let mut auth_buf = BytesMut::with_capacity(50);
        TuicHeader::new(TuicCommandType::Authenticate).write_to(&mut auth_buf);
        auth_buf.put_slice(user_uuid.as_bytes());
        auth_buf.put_slice(&wrong_token);
        let mut auth_uni = conn.open_uni().await.unwrap();
        auth_uni.write_all(&auth_buf).await.unwrap();
        auth_uni.finish().unwrap();
        // Wait for server to close the rejected connection.
        let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
    }

    assert!(manager.metrics().snapshot().tuic.auth_failures >= 2);

    // 2. Open a live TCP relay, then trigger ServerManager::stop() mid-transfer.
    let conn = endpoint
        .connect(tuic_addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let mut token = [0u8; 32];
    conn.export_keying_material(&mut token, user_uuid.as_bytes(), password.as_bytes())
        .unwrap();
    let mut auth_buf = BytesMut::with_capacity(50);
    TuicHeader::new(TuicCommandType::Authenticate).write_to(&mut auth_buf);
    auth_buf.put_slice(user_uuid.as_bytes());
    auth_buf.put_slice(&token);
    let mut auth_uni = conn.open_uni().await.unwrap();
    auth_uni.write_all(&auth_buf).await.unwrap();
    auth_uni.finish().unwrap();

    let (mut bi_send, mut bi_recv) = conn.open_bi().await.unwrap();
    let mut connect_buf = BytesMut::new();
    TuicHeader::new(TuicCommandType::Connect).write_to(&mut connect_buf);
    TuicAddress::Socket(tcp_echo_addr).write_to_buf(&mut connect_buf);
    connect_buf.put_slice(b"mid-transfer");
    bi_send.write_all(&connect_buf).await.unwrap();

    let mut echo = [0u8; 12];
    tokio::time::timeout(Duration::from_secs(2), bi_recv.read_exact(&mut echo))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echo, b"mid-transfer");

    // Keep the relay stream open and verify graceful stop completes promptly.
    tokio::time::timeout(Duration::from_secs(3), manager.stop())
        .await
        .expect("ServerManager::stop must complete cleanly even with an active relay")
        .unwrap();

    tcp_echo_task.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn trojan_upgrade_drain_preserves_active_connection_while_new_listener_accepts() {
    use iway::server::ServerOptions;

    let (cert_path, key_path) = repo_cert_paths();
    let password = "trojan-drain-password";
    let (tcp_echo_addr, tcp_echo_task) = spawn_tcp_echo_server().await;

    let build_cfg = |addr: String| -> Config {
        let toml_cfg = format!(
            r#"
[trojan]
enabled = true
server_addr = "{addr}"
cert_path = "{cert_path}"
key_path = "{key_path}"

[[trojan.users]]
uuid = "e3f1c2b4a5d6478e9f0b1c2d3e4f5a6b"
password = "{password}"
admin = true
"#
        );
        toml::from_str(&toml_cfg).unwrap()
    };

    let reuse_opts = || ServerOptions {
        allow_reuse_port: true,
        ..ServerOptions::default()
    };

    let old_mgr = Arc::new(
        ServerManager::new_with_options(
            Arc::new(build_cfg("127.0.0.1:0".to_string())),
            None,
            reuse_opts(),
        )
        .unwrap(),
    );
    old_mgr.init().await.unwrap();
    old_mgr.start().await.unwrap();
    let trojan_addr = bound_addr_for(&old_mgr, "Trojan");

    let client_tls = build_pq_tls_client_config(vec![b"http/1.1".to_vec()]);
    let connector = tokio_rustls::TlsConnector::from(client_tls);

    // 1. Open an active Trojan TCP relay on the OLD worker and confirm round-trip data.
    let tcp1 = TcpStream::connect(trojan_addr).await.unwrap();
    let mut tls1 = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp1)
        .await
        .unwrap();
    let mut req1 = BytesMut::new();
    req1.put_slice(sha224_hex(password).as_bytes());
    req1.put_slice(b"\r\n");
    req1.put_u8(TrojanCommandType::Connect as u8);
    let SocketAddr::V4(v4) = tcp_echo_addr else {
        panic!("expected IPv4 echo address");
    };
    req1.put_u8(TrojanAddressType::IPv4 as u8);
    req1.put_slice(&v4.ip().octets());
    req1.put_u16(v4.port());
    req1.put_slice(b"\r\n");
    req1.put_slice(b"before-upgrade");
    tls1.write_all(&req1).await.unwrap();

    let mut buf1 = [0u8; 14];
    tokio::time::timeout(Duration::from_secs(3), tls1.read_exact(&mut buf1))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf1, b"before-upgrade");

    // 2. Start the NEW worker bound to the exact same SocketAddr via SO_REUSEPORT.
    let new_mgr = ServerManager::new_with_options(
        Arc::new(build_cfg(trojan_addr.to_string())),
        None,
        reuse_opts(),
    )
    .unwrap();
    new_mgr.init().await.unwrap();
    new_mgr.start().await.unwrap();

    // 3. Put the OLD worker into upgrade-draining mode (closes listeners, preserves active TCP).
    let drain_mgr = Arc::clone(&old_mgr);
    let drain_task =
        tokio::spawn(async move { drain_mgr.drain_for_upgrade(Duration::from_secs(5)).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !drain_task.is_finished(),
        "old worker must stay alive while existing Trojan TCP connection is open"
    );

    // 4. Existing connection on OLD worker MUST keep transferring without dropping!
    tls1.write_all(b"during-upgrade-drain").await.unwrap();
    let mut buf2 = [0u8; 20];
    tokio::time::timeout(Duration::from_secs(3), tls1.read_exact(&mut buf2))
        .await
        .expect("existing Trojan TCP connection must survive upgrade drain without dropping")
        .unwrap();
    assert_eq!(&buf2, b"during-upgrade-drain");

    // 5. New connection to the same SocketAddr MUST be accepted cleanly by the NEW worker!
    let tcp2 = TcpStream::connect(trojan_addr).await.unwrap();
    let mut tls2 = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp2)
        .await
        .unwrap();
    let mut req2 = BytesMut::new();
    req2.put_slice(sha224_hex(password).as_bytes());
    req2.put_slice(b"\r\n");
    req2.put_u8(TrojanCommandType::Connect as u8);
    req2.put_u8(TrojanAddressType::IPv4 as u8);
    req2.put_slice(&v4.ip().octets());
    req2.put_u16(v4.port());
    req2.put_slice(b"\r\n");
    req2.put_slice(b"on-new-worker");
    tls2.write_all(&req2).await.unwrap();
    let mut buf3 = [0u8; 13];
    tokio::time::timeout(Duration::from_secs(3), tls2.read_exact(&mut buf3))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf3, b"on-new-worker");
    assert_eq!(new_mgr.metrics().snapshot().trojan.auth_successes, 1);

    // 6. Closing the old client connection lets the old worker finish draining immediately.
    tls1.shutdown().await.unwrap();
    drop(tls1);
    tokio::time::timeout(Duration::from_secs(3), drain_task)
        .await
        .expect("old worker must finish draining promptly once active connections close")
        .unwrap()
        .unwrap();

    tls2.shutdown().await.unwrap();
    new_mgr.stop().await.unwrap();
    tcp_echo_task.abort();
}

#[tokio::test]
async fn per_user_limits_and_tuic_duplicate_auth_e2e() {
    let (cert_path, key_path) = repo_cert_paths();
    let (tcp_echo_addr, tcp_echo_task) = spawn_tcp_echo_server().await;
    let user_uuid = Uuid::parse_str("f4a1c2b4a5d6478e9f0b1c2d3e4f5a6c").unwrap();
    let tuic_password = "tuic-limit-password";
    let trojan_password = "trojan-limit-password";

    let toml_cfg = format!(
        r#"
[trojan]
enabled = true
server_addr = "127.0.0.1:0"
cert_path = "{cert_path}"
key_path = "{key_path}"

[[trojan.users]]
uuid = "trojan-capped"
password = "{trojan_password}"
admin = true
max_connections = 1

[tuic]
enabled = true
server_addr = "127.0.0.1:0"
cert_path = "{cert_path}"
key_path = "{key_path}"

[[tuic.users]]
uuid = "{user_uuid}"
password = "{tuic_password}"
admin = true
max_connections = 1
"#
    );
    let config: Config = toml::from_str(&toml_cfg).unwrap();
    let (_tx, rx) = watch::channel(());
    let manager = ServerManager::new_with_config(Arc::new(config), Some(rx)).unwrap();
    manager.init().await.unwrap();
    manager.start().await.unwrap();

    manager
        .dns()
        .seed_cached_ips("echo.local.test", &[tcp_echo_addr.ip()]);

    let trojan_addr = bound_addr_for(&manager, "Trojan");
    let tuic_addr = bound_addr_for(&manager, "TUIC v5");

    let client_tls = build_pq_tls_client_config(vec![b"http/1.1".to_vec()]);
    let connector = tokio_rustls::TlsConnector::from(client_tls);

    let build_trojan_domain_req = |host: &str, payload: &[u8]| {
        let mut req = BytesMut::new();
        req.put_slice(sha224_hex(trojan_password).as_bytes());
        req.put_slice(b"\r\n");
        req.put_u8(TrojanCommandType::Connect as u8);
        req.put_u8(TrojanAddressType::DomainName as u8);
        req.put_u8(host.len() as u8);
        req.put_slice(host.as_bytes());
        req.put_u16(tcp_echo_addr.port());
        req.put_slice(b"\r\n");
        req.put_slice(payload);
        req
    };

    // 1. Admin Trojan user reaches local echo server and `initial_payload` is accounted in `UserStats::bytes_tx`.
    let tcp1 = TcpStream::connect(trojan_addr).await.unwrap();
    let mut tls1 = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp1)
        .await
        .unwrap();
    tls1.write_all(&build_trojan_domain_req("echo.local.test", b"direct-ok"))
        .await
        .unwrap();
    let mut echoed = [0u8; 9];
    tokio::time::timeout(Duration::from_secs(3), tls1.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, b"direct-ok");

    // 2. While `tls1` holds Trojan's sole `max_connections = 1` slot, a 2nd connection is rejected.
    {
        let tcp2 = TcpStream::connect(trojan_addr).await.unwrap();
        let mut tls2 = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp2)
            .await
            .unwrap();
        tls2.write_all(&build_trojan_domain_req("echo.local.test", b"second"))
            .await
            .unwrap();
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(3), tls2.read(&mut buf))
            .await
            .unwrap()
            .unwrap_or(0);
        assert_eq!(
            n, 0,
            "2nd concurrent connection must be rejected by max_connections=1"
        );
    }

    tls1.shutdown().await.unwrap();
    drop(tls1);

    // Verify `initial_payload` bytes were recorded on the Trojan user's `bytes_tx`.
    let trojan_user = manager
        .metrics()
        .users()
        .snapshots()
        .into_iter()
        .find(|u| u.uuid == "trojan-capped")
        .expect("trojan-capped user stats missing");
    assert_eq!(trojan_user.admin_protocols, vec!["Trojan"]);
    #[cfg(feature = "monitor")]
    assert!(
        trojan_user.bytes_tx >= 9,
        "initial_payload must be accounted on UserStats::bytes_tx (got {})",
        trojan_user.bytes_tx
    );

    // 3. TUIC duplicate `Authenticate` on a `max_connections = 1` user must NOT evict the live
    //    session or inflate `total_connections`.
    let quic_tls = build_pq_tls_client_config(vec![b"h3".to_vec()]);
    let quic_client =
        quinn::crypto::rustls::QuicClientConfig::try_from((*quic_tls).clone()).unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_client)));

    let conn = endpoint
        .connect(tuic_addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let mut token = [0u8; 32];
    conn.export_keying_material(&mut token, user_uuid.as_bytes(), tuic_password.as_bytes())
        .unwrap();
    let mut auth = BytesMut::with_capacity(50);
    TuicHeader::new(TuicCommandType::Authenticate).write_to(&mut auth);
    auth.put_slice(user_uuid.as_bytes());
    auth.put_slice(&token);
    for _ in 0..2 {
        let mut uni = conn.open_uni().await.unwrap();
        uni.write_all(&auth).await.unwrap();
        uni.finish().unwrap();
    }

    // Stream must still succeed (proving duplicate Authenticate did NOT self-evict max_connections=1).
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let mut connect = BytesMut::new();
    TuicHeader::new(TuicCommandType::Connect).write_to(&mut connect);
    TuicAddress::Socket(tcp_echo_addr).write_to_buf(&mut connect);
    connect.put_slice(b"dup-auth-ok");
    send.write_all(&connect).await.unwrap();
    send.finish().unwrap();
    let got = tokio::time::timeout(Duration::from_secs(3), recv.read_to_end(1024))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, b"dup-auth-ok");

    let tuic_user = manager
        .metrics()
        .users()
        .snapshots()
        .into_iter()
        .find(|u| u.uuid == user_uuid.to_string())
        .expect("tuic user stats missing");
    assert_eq!(tuic_user.admin_protocols, vec!["TUIC v5"]);
    assert_eq!(
        tuic_user.total_connections, 1,
        "duplicate Authenticate must not inflate total_connections"
    );

    conn.close(0u32.into(), b"done");
    endpoint.wait_idle().await;
    manager.stop().await.unwrap();
    tcp_echo_task.abort();
}
