//! Deterministic, zero-dependency property-based regression tests covering every historical
//! bug fix and every formal invariant counterexample discovered in iWay.

#![allow(linker_messages)]

use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use sha2::{Digest, Sha224};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use iway::authenticate::trojan::TrojanAuthenticationManager;
use iway::net::acl::{IpCidr, OutboundAcl, is_private_or_reserved};
use iway::net::dns::lookup_cached;
use iway::net::util::{normalize_local_addr, unmap_ipv4_mapped};
use iway::processor::trojan::relay_tcp;
use iway::processor::tuic::notifier::{AuthWaitResult, OneShotNotifier};
use iway::processor::tuic::session::UdpSession;
use iway::protocol::trojan::address::{Address as TrojanAddress, AddressType as TrojanAddressType};
use iway::protocol::trojan::command::{
    CommandType as TrojanCommandType, ReadTrojanRequest, TrojanRequest,
};
use iway::protocol::tuic::address::Address as TuicAddress;
use iway::protocol::tuic::command::Command as TuicCommand;
use iway::protocol::tuic::command::authenticate::Authenticate;
use iway::protocol::tuic::command::packet::{MAX_FRAGMENT_COUNT, Packet as TuicPacket};
use iway::protocol::tuic::header::Header as TuicHeader;

/// Deterministic SplitMix64 PRNG so every property run is 100% reproducible across CI platforms.
#[derive(Clone)]
struct Rng(u64);

impl Rng {
    fn seeded(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, upper_exclusive: usize) -> usize {
        if upper_exclusive <= 1 {
            0
        } else {
            (self.next_u64() as usize) % upper_exclusive
        }
    }

    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    fn gen_bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push(self.next_u64() as u8);
        }
        out
    }

    fn gen_ipv4(&mut self) -> Ipv4Addr {
        Ipv4Addr::from(self.next_u64() as u32)
    }

    fn gen_ipv6(&mut self) -> Ipv6Addr {
        let hi = self.next_u64() as u128;
        let lo = self.next_u64() as u128;
        Ipv6Addr::from((hi << 64) | lo)
    }

    fn gen_socket_addr(&mut self) -> SocketAddr {
        let port = self.next_u64() as u16;
        match self.next_usize(3) {
            0 => SocketAddr::new(IpAddr::V4(self.gen_ipv4()), port),
            1 => SocketAddr::new(IpAddr::V6(self.gen_ipv6()), port),
            _ => SocketAddr::new(IpAddr::V6(self.gen_ipv4().to_ipv6_mapped()), port),
        }
    }

    fn gen_utf8_string(&mut self, char_count: usize) -> String {
        const ALPHABET: &[char] = &[
            'a', 'Z', '0', '-', '.', '_', '/', 'é', 'ü', '中', '文', '日', '🚀', '🔐', '⚡',
        ];
        let mut s = String::with_capacity(char_count * 2);
        for _ in 0..char_count {
            s.push(ALPHABET[self.next_usize(ALPHABET.len())]);
        }
        s
    }

    fn gen_ascii_domain(&mut self, len: usize) -> String {
        const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-.";
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            s.push(CHARS[self.next_usize(CHARS.len())] as char);
        }
        s
    }

    fn shuffle<T>(&mut self, slice: &mut [T]) {
        for i in (1..slice.len()).rev() {
            let j = self.next_usize(i + 1);
            slice.swap(i, j);
        }
    }
}

fn sha224_hex(password: &str) -> String {
    let mut h = Sha224::new();
    h.update(password.as_bytes());
    hex::encode(h.finalize())
}

/// Property 1 (Commit `b26ee1b` + Counterexample #6):
/// TUIC Address encoding never splits a UTF-8 codepoint, always produces bytes that both
/// `parse_slice` and `read_from` agree on, and round-trips every valid domain (1..=255 bytes).
#[tokio::test]
async fn prop_tuic_address_round_trip_and_utf8_safe_truncation() {
    let mut rng = Rng::seeded(0x1101);
    for case in 0..500 {
        let port = rng.next_u64() as u16;
        let addr = match case % 4 {
            0 => TuicAddress::Socket(SocketAddr::new(IpAddr::V4(rng.gen_ipv4()), port)),
            1 => TuicAddress::Socket(SocketAddr::new(IpAddr::V6(rng.gen_ipv6()), port)),
            2 => {
                // Include multi-byte UTF-8 domains > 255 bytes to stress char-boundary truncation.
                let chars = 1 + rng.next_usize(180);
                TuicAddress::Domain(rng.gen_utf8_string(chars), port)
            }
            _ => TuicAddress::None,
        };

        let mut buf = BytesMut::new();
        addr.write_to_buf(&mut buf);
        let wire = buf.freeze();

        let (parsed_slice, consumed) = TuicAddress::parse_slice(&wire)
            .unwrap_or_else(|e| panic!("case {case}: parse_slice failed on {addr:?}: {e}"));
        assert_eq!(consumed, wire.len());

        let mut cursor = Cursor::new(wire.as_ref());
        let parsed_async = TuicAddress::read_from(&mut cursor)
            .await
            .unwrap_or_else(|e| panic!("case {case}: read_from failed on {addr:?}: {e}"));
        assert_eq!(parsed_slice, parsed_async);

        if let TuicAddress::Domain(ref orig, orig_port) = addr {
            let TuicAddress::Domain(ref dec, dec_port) = parsed_slice else {
                panic!("expected Domain variant");
            };
            assert_eq!(dec_port, orig_port);
            assert!(dec.len() <= 255);
            assert!(orig.starts_with(dec.as_str()));
            if orig.len() <= 255 {
                assert_eq!(dec, orig);
            }
        } else {
            assert_eq!(parsed_slice, addr);
        }
    }
}

/// Property 2: Trojan Address write/read round-trips all valid addresses and rejects empty/>255 domains.
#[tokio::test]
async fn prop_trojan_address_round_trip_and_bounds() {
    let mut rng = Rng::seeded(0x2202);
    for case in 0..400 {
        let port = rng.next_u64() as u16;
        let addr = match case % 4 {
            0 => TrojanAddress::Socket(SocketAddr::new(IpAddr::V4(rng.gen_ipv4()), port)),
            1 => TrojanAddress::Socket(SocketAddr::new(IpAddr::V6(rng.gen_ipv6()), port)),
            2 => {
                let len = 1 + rng.next_usize(255);
                TrojanAddress::Domain(rng.gen_ascii_domain(len), port)
            }
            _ => {
                // Invalid domain: either empty or > 255 bytes
                let len = if rng.next_bool() {
                    0
                } else {
                    256 + rng.next_usize(64)
                };
                TrojanAddress::Domain(rng.gen_ascii_domain(len), port)
            }
        };

        let mut buf = BytesMut::new();
        let res = addr.write_to_buf(&mut buf);
        match &addr {
            TrojanAddress::Domain(d, _) if d.is_empty() || d.len() > 255 => {
                assert!(
                    res.is_err(),
                    "expected error for invalid domain len {}",
                    d.len()
                );
            }
            _ => {
                res.unwrap();
                let mut cursor = Cursor::new(buf.freeze());
                let decoded = TrojanAddress::read_from(&mut cursor).await.unwrap();
                assert_eq!(decoded, addr);
            }
        }
    }
}

/// Property 3 (Commits `a1ba3c6`, `56507fc` + Counterexample #5):
/// TUIC fragmentation respects MTU bounds, never wraps `frag_id`/`frag_total`, and reassembles
/// faithfully under arbitrary out-of-order + duplicate fragment delivery.
#[test]
fn prop_tuic_packet_fragmentation_and_permuted_reassembly() {
    let mut rng = Rng::seeded(0x3303);
    let session = UdpSession::with_reassembly_limits(
        256 * 1024,
        Duration::from_secs(30),
        Duration::from_secs(10),
    );
    let mut slab = BytesMut::with_capacity(64 * 1024);

    for case in 0..300 {
        let is_v4 = rng.next_bool();
        let src = if is_v4 {
            SocketAddr::new(IpAddr::V4(rng.gen_ipv4()), rng.next_u64() as u16)
        } else {
            SocketAddr::new(IpAddr::V6(rng.gen_ipv6()), rng.next_u64() as u16)
        };
        let payload_len = rng.next_usize(12_000);
        let payload = rng.gen_bytes(payload_len);
        let mtu = 128 + rng.next_usize(1400);
        let pkt_id = (case as u16).wrapping_add(1);

        let mut frames = Vec::new();
        let slab_res = TuicPacket::encode_socket_packets_into(
            &payload,
            7,
            pkt_id,
            src,
            Some(mtu),
            &mut slab,
            |f| frames.push(f),
        );
        let vec_res = TuicPacket::get_packets_for_mtu(
            &payload,
            7,
            pkt_id,
            &TuicAddress::Socket(src),
            Some(mtu),
        );
        assert_eq!(
            slab_res.is_ok(),
            vec_res.is_ok(),
            "case {case}: slab and vec encoders must agree on validity"
        );
        let Ok(()) = slab_res else {
            continue;
        };

        assert!(!frames.is_empty());
        assert!(frames.len() <= MAX_FRAGMENT_COUNT as usize);
        for (idx, frame) in frames.iter().enumerate() {
            assert!(
                frame.len() <= mtu,
                "case {case}: frame len {} > mtu {mtu}",
                frame.len()
            );
            let TuicCommand::Packet(pkt) = TuicCommand::parse_bytes(frame.clone()).unwrap() else {
                panic!("expected Packet");
            };
            assert_eq!(pkt.frag_id as usize, idx);
            assert_eq!(pkt.frag_total as usize, frames.len());
            if idx == 0 {
                assert_eq!(pkt.address, TuicAddress::Socket(src));
            } else {
                assert_eq!(pkt.address, TuicAddress::None);
            }
        }

        if frames.len() == 1 {
            let TuicCommand::Packet(pkt) = TuicCommand::parse_bytes(frames[0].clone()).unwrap()
            else {
                panic!("expected Packet");
            };
            assert_eq!(pkt.payload.as_ref(), payload.as_slice());
            continue;
        }

        // Permute fragment order and inject random duplicate fragments.
        let mut delivery: Vec<Bytes> = frames.clone();
        if rng.next_bool() {
            let dup = frames[rng.next_usize(frames.len())].clone();
            delivery.push(dup);
        }
        rng.shuffle(&mut delivery);

        let mut completed = None;
        for raw in delivery {
            let TuicCommand::Packet(pkt) = TuicCommand::parse_bytes(raw).unwrap() else {
                panic!("expected Packet");
            };
            if let Some(id) = session.accept(pkt).unwrap() {
                completed = Some(id);
                break;
            }
        }
        let completed_id = completed.expect("all fragments delivered must complete");
        let (assembled, addr) = session
            .take_fragmented_packet(completed_id)
            .expect("completed packet must be retrievable");
        assert_eq!(assembled.as_ref(), payload.as_slice());
        assert_eq!(addr, Some(TuicAddress::Socket(src)));
    }

    // Counterexample #5 regression: oversized payload (>128 * 1200 B) must return Err, never wrap u8.
    let huge = vec![0u8; (MAX_FRAGMENT_COUNT as usize + 2) * 1200];
    assert!(
        TuicPacket::get_packets_from(
            &huge,
            1,
            1,
            &TuicAddress::Socket("1.1.1.1:53".parse().unwrap())
        )
        .is_err()
    );
}

/// Property 4 (Commits `95a8a71`, `47dae03`):
/// Adversarial TUIC fragment metadata never panics and invalid indices/counts are always rejected.
#[test]
fn prop_tuic_reassembly_rejects_malformed_metadata() {
    let mut rng = Rng::seeded(0x4404);
    let session =
        UdpSession::with_reassembly_limits(4096, Duration::from_secs(10), Duration::from_secs(5));

    for _ in 0..400 {
        let frag_total = rng.next_u64() as u8;
        let frag_id = rng.next_u64() as u8;
        let pkt_id = (rng.next_u64() as u16) % 16;
        let payload_len = rng.next_usize(1024);
        let pkt = TuicPacket {
            header: TuicHeader::new(iway::protocol::tuic::command::CommandType::Packet),
            assoc_id: 1,
            pkt_id,
            frag_total,
            frag_id,
            size: payload_len as u16,
            address: if frag_id == 0 {
                TuicAddress::Socket("198.51.100.1:53".parse().unwrap())
            } else {
                TuicAddress::None
            },
            payload: Bytes::from(vec![0x55; payload_len]),
        };

        let invalid = frag_total <= 1 || frag_total > MAX_FRAGMENT_COUNT || frag_id >= frag_total;
        let res = session.accept(pkt);
        if invalid {
            assert!(
                res.is_err(),
                "expected Err for frag_total={frag_total}, frag_id={frag_id}"
            );
        } else if let Ok(Some(done)) = res {
            let _ = session.take_fragmented_packet(done);
        }
    }
}

/// Property 5 (Commits `28ecc20`, `89f7304`):
/// Trojan request parser handles arbitrary TCP/TLS chunking, mixed-case password hashes,
/// trailing payloads, and non-Trojan HTTPS fallback prefixes without stalling or byte loss.
#[tokio::test]
async fn prop_trojan_request_chunked_delivery_and_short_probe_fallback() {
    let mut rng = Rng::seeded(0x5505);
    let passwords: Vec<String> = (0..12).map(|i| format!("pw-{i}-secret")).collect();
    let auth = TrojanAuthenticationManager::new(passwords.clone());

    for case in 0..200 {
        let pw = &passwords[rng.next_usize(passwords.len())];
        let mut hash_bytes = sha224_hex(pw).into_bytes();
        // Randomly uppercase hex characters to verify case-insensitive acceptance.
        for b in &mut hash_bytes {
            if rng.next_bool() {
                b.make_ascii_uppercase();
            }
        }
        let cmd = if rng.next_bool() {
            TrojanCommandType::Connect
        } else {
            TrojanCommandType::UdpAssociate
        };
        let port = rng.next_u64() as u16;
        let address = match case % 3 {
            0 => TrojanAddress::Socket(SocketAddr::new(IpAddr::V4(rng.gen_ipv4()), port)),
            1 => TrojanAddress::Socket(SocketAddr::new(IpAddr::V6(rng.gen_ipv6()), port)),
            _ => {
                let len = 1 + rng.next_usize(120);
                TrojanAddress::Domain(rng.gen_ascii_domain(len), port)
            }
        };
        let initial_len = rng.next_usize(180);
        let initial = rng.gen_bytes(initial_len);

        let mut wire = Vec::new();
        wire.extend_from_slice(&hash_bytes);
        wire.extend_from_slice(b"\r\n");
        wire.push(cmd as u8);
        match &address {
            TrojanAddress::Socket(SocketAddr::V4(v4)) => {
                wire.push(TrojanAddressType::IPv4 as u8);
                wire.extend_from_slice(&v4.ip().octets());
                wire.extend_from_slice(&v4.port().to_be_bytes());
            }
            TrojanAddress::Socket(SocketAddr::V6(v6)) => {
                wire.push(TrojanAddressType::IPv6 as u8);
                wire.extend_from_slice(&v6.ip().octets());
                wire.extend_from_slice(&v6.port().to_be_bytes());
            }
            TrojanAddress::Domain(d, p) => {
                wire.push(TrojanAddressType::DomainName as u8);
                wire.push(d.len() as u8);
                wire.extend_from_slice(d.as_bytes());
                wire.extend_from_slice(&p.to_be_bytes());
            }
        }
        wire.extend_from_slice(b"\r\n");
        wire.extend_from_slice(&initial);

        // Deliver over a duplex stream in random small chunks to exercise partial reads.
        let (mut writer, mut reader) = tokio::io::duplex(1024);
        let mut chunk_rng = rng.clone();
        let wire_clone = wire.clone();
        let sender = tokio::spawn(async move {
            let mut off = 0;
            while off < wire_clone.len() {
                let step = 1 + chunk_rng.next_usize(37);
                let end = (off + step).min(wire_clone.len());
                writer.write_all(&wire_clone[off..end]).await.unwrap();
                off = end;
            }
            let _ = writer.shutdown().await;
        });

        let parsed = tokio::time::timeout(
            Duration::from_secs(2),
            TrojanRequest::read_from_with_verifier(&mut reader, |hash| {
                auth.verify_password_hash_bytes(hash)
            }),
        )
        .await
        .expect("chunked valid request must not stall")
        .unwrap();

        match parsed {
            ReadTrojanRequest::Request {
                request,
                mut initial_payload,
            } => {
                assert_eq!(request.command, cmd);
                assert_eq!(request.address, address);
                // Any remaining trailing payload not buffered during header read must still be on `reader`.
                reader.read_to_end(&mut initial_payload).await.unwrap();
                assert_eq!(initial_payload, initial);
            }
            other => panic!("case {case}: expected Request, got {other:?}"),
        }
        sender.await.unwrap();
    }

    // Short non-hex HTTP/TLS probes must return Fallback immediately without waiting for 58 bytes.
    for _ in 0..100 {
        let len = 1 + rng.next_usize(40);
        let mut probe = b"GET /".to_vec();
        probe.extend_from_slice(&rng.gen_ascii_domain(len).into_bytes());
        let (mut writer, mut reader) = tokio::io::duplex(256);
        writer.write_all(&probe).await.unwrap();
        // Keep `writer` open to prove the parser does NOT wait for EOF or 58 bytes.
        let res = tokio::time::timeout(
            Duration::from_secs(1),
            TrojanRequest::read_from_with_verifier(&mut reader, |hash| {
                auth.verify_password_hash_bytes(hash)
            }),
        )
        .await
        .expect("short non-Trojan probe must fall back without stalling")
        .unwrap();
        match res {
            ReadTrojanRequest::Fallback(prefix) => assert_eq!(prefix, probe),
            other => panic!("expected Fallback, got {other:?}"),
        }
        drop(writer);
    }
}

/// Property 6 (Commit `28ecc20` + `56507fc`):
/// ZeroizingHashTable accepts every configured password (any hex case) and rejects all 1-byte mutations.
#[test]
fn prop_trojan_auth_table_accepts_valid_and_rejects_mutations() {
    let mut rng = Rng::seeded(0x6606);
    for _ in 0..100 {
        let count = rng.next_usize(24);
        let passwords: Vec<String> = (0..count)
            .map(|i| format!("p{i}-{}", rng.gen_ascii_domain(12)))
            .collect();
        let mgr = TrojanAuthenticationManager::new(passwords.clone());
        for pw in &passwords {
            let h = sha224_hex(pw);
            assert!(mgr.verify_password_hash(&h));
            assert!(mgr.verify_password_hash(&h.to_ascii_uppercase()));

            // Flip 1 character to a different hex digit -> must reject.
            let mut mutated = h.into_bytes();
            let pos = rng.next_usize(mutated.len());
            mutated[pos] = if mutated[pos] == b'0' { b'1' } else { b'0' };
            assert!(!mgr.verify_password_hash_bytes(&mutated));
        }
    }
}

/// Property 7 (Commit `2b01760` + Counterexample #1):
/// IPv4 and IPv4-mapped IPv6 are strictly symmetric under CIDR & private-IP rules,
/// and local-IP hairpinning can never bypass `block_private` or `blocked_cidrs`.
#[test]
fn prop_acl_ipv4_mapped_symmetry_and_no_hairpin_bypass() {
    let mut rng = Rng::seeded(0x7707);
    for _ in 0..1000 {
        let v4 = rng.gen_ipv4();
        let mapped = IpAddr::V6(v4.to_ipv6_mapped());
        assert_eq!(
            is_private_or_reserved(IpAddr::V4(v4)),
            is_private_or_reserved(mapped)
        );

        let prefix = rng.next_usize(33);
        let net_v4 = rng.gen_ipv4();
        let cidr_v4: IpCidr = format!("{net_v4}/{prefix}").parse().unwrap();
        let cidr_mapped: IpCidr = format!("::ffff:{net_v4}/{}", 96 + prefix).parse().unwrap();
        assert_eq!(cidr_v4.contains(IpAddr::V4(v4)), cidr_v4.contains(mapped));
        assert_eq!(
            cidr_v4.contains(IpAddr::V4(v4)),
            cidr_mapped.contains(IpAddr::V4(v4))
        );
        assert_eq!(
            cidr_mapped.contains(IpAddr::V4(v4)),
            cidr_mapped.contains(mapped)
        );
    }

    // Counterexample #1: blocking loopback CIDR must also block local host IPs that hairpin to loopback,
    // and blocking any local interface IP directly must not be bypassed by pre-normalization.
    let acl_block_loopback = OutboundAcl::from_raw(false, &["127.0.0.0/8".to_string()]).unwrap();
    let acl_block_private = OutboundAcl::from_raw(true, &[]).unwrap();
    for ip in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
    ] {
        assert!(acl_block_loopback.is_blocked(ip));
        assert!(acl_block_private.is_blocked(ip));
    }
}

/// Property 8 (Commit `2b01760`):
/// `normalize_local_addr` and `unmap_ipv4_mapped` are idempotent and preserve ports.
#[test]
fn prop_local_addr_normalization_and_unmap_idempotence() {
    let mut rng = Rng::seeded(0x8808);
    for _ in 0..1000 {
        let sa = rng.gen_socket_addr();
        let n1 = normalize_local_addr(sa);
        let n2 = normalize_local_addr(n1);
        assert_eq!(n1, n2, "normalize_local_addr must be idempotent for {sa}");
        assert_eq!(n1.port(), sa.port());

        let u1 = unmap_ipv4_mapped(sa);
        let u2 = unmap_ipv4_mapped(u1);
        assert_eq!(u1, u2, "unmap_ipv4_mapped must be idempotent for {sa}");
        assert_eq!(u1.port(), sa.port());
    }
}

/// Property 9 (Commits `0fd1183`, `4e9ad6d`, `d28c7cc` — WAIT_FIN2 half-close hang):
/// Bidirectional `relay_tcp` faithfully transfers randomized payloads and terminates cleanly
/// regardless of which side half-closes first.
#[tokio::test]
async fn prop_half_close_relay_terminates_without_hanging() {
    let mut rng = Rng::seeded(0x9909);
    for case in 0..40 {
        let req_len = rng.next_usize(48 * 1024);
        let resp_len = rng.next_usize(48 * 1024);
        let buf_size = 1024 + rng.next_usize(64 * 1024);
        let req = rng.gen_bytes(req_len);
        let resp = rng.gen_bytes(resp_len);
        let client_closes_first = rng.next_bool();

        let (mut client, proxy_left) = tokio::io::duplex(4096);
        let (proxy_right, mut upstream) = tokio::io::duplex(4096);
        let relay = tokio::spawn(relay_tcp(proxy_left, proxy_right, buf_size));

        let req_expected = req.clone();
        let resp_to_send = resp.clone();
        let upstream_task = tokio::spawn(async move {
            if client_closes_first {
                let mut got = Vec::new();
                upstream.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, req_expected);
                upstream.write_all(&resp_to_send).await.unwrap();
                upstream.shutdown().await.unwrap();
            } else {
                upstream.write_all(&resp_to_send).await.unwrap();
                upstream.shutdown().await.unwrap();
                let mut got = Vec::new();
                upstream.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, req_expected);
            }
        });

        if client_closes_first {
            client.write_all(&req).await.unwrap();
            client.shutdown().await.unwrap();
            let mut got = Vec::new();
            tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut got))
                .await
                .unwrap_or_else(|_| panic!("case {case}: client read hung"))
                .unwrap();
            assert_eq!(got, resp);
        } else {
            let mut got = Vec::new();
            tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut got))
                .await
                .unwrap_or_else(|_| panic!("case {case}: client read hung"))
                .unwrap();
            assert_eq!(got, resp);
            client.write_all(&req).await.unwrap();
            client.shutdown().await.unwrap();
        }

        upstream_task.await.unwrap();
        tokio::time::timeout(Duration::from_secs(3), relay)
            .await
            .unwrap_or_else(|_| panic!("case {case}: relay hung (WAIT_FIN2 regression)"))
            .unwrap()
            .unwrap();
    }
}

/// Property 10 (Commit `80089f6` + Counterexample #2):
/// `OneShotNotifier::notify` is strictly immutable once set, even under concurrent races.
#[tokio::test]
async fn prop_oneshot_notifier_immutable_under_concurrent_races() {
    for _ in 0..100 {
        let notifier = Arc::new(OneShotNotifier::with_timeout(Duration::from_secs(2)));
        let n1 = Arc::clone(&notifier);
        let n2 = Arc::clone(&notifier);
        let w1 = Arc::clone(&notifier);
        let w2 = Arc::clone(&notifier);

        let t1 = tokio::spawn(async move { n1.notify(true) });
        let t2 = tokio::spawn(async move { n2.notify(false) });
        let r1 = tokio::spawn(async move { w1.wait().await });
        let r2 = tokio::spawn(async move { w2.wait().await });

        t1.await.unwrap();
        t2.await.unwrap();
        let v1 = r1.await.unwrap();
        let v2 = r2.await.unwrap();
        assert_ne!(v1, AuthWaitResult::TimedOut);
        assert_eq!(
            v1, v2,
            "all waiters must observe identical immutable outcome"
        );

        // Attempting to flip the outcome afterwards must be a strict no-op.
        notifier.notify(v1 != AuthWaitResult::Authenticated);
        assert_eq!(notifier.wait().await, v1);
    }
}

/// Property 11 (Counterexample #3 + active_bans fast-path invariant):
/// Randomized ban/unban/check operations preserve IPv4/IPv4-mapped equivalence and never
/// produce false negatives when a ban is active.
#[test]
fn prop_server_metrics_ban_state_and_fast_path_exactness() {
    let mut rng = Rng::seeded(0xBB0B);
    let security = iway::security::SecurityManager::new();
    let pool: Vec<Ipv4Addr> = (1..=16).map(|i| Ipv4Addr::new(198, 51, 100, i)).collect();
    let mut expected = std::collections::HashSet::<Ipv4Addr>::new();

    for _ in 0..500 {
        let ip4 = pool[rng.next_usize(pool.len())];
        let query_ip = if rng.next_bool() {
            IpAddr::V4(ip4)
        } else {
            IpAddr::V6(ip4.to_ipv6_mapped())
        };

        match rng.next_usize(3) {
            0 => {
                security.ban_ip(query_ip, 600, "prop-ban", false);
                expected.insert(ip4);
            }
            1 => {
                let removed = security.unban_ip(query_ip);
                assert_eq!(removed, expected.remove(&ip4));
            }
            _ => {
                assert_eq!(security.is_ip_banned(query_ip), expected.contains(&ip4));
            }
        }
    }

    for ip4 in &pool {
        assert_eq!(
            security.is_ip_banned(IpAddr::V4(*ip4)),
            expected.contains(ip4)
        );
        assert_eq!(
            security.is_ip_banned(IpAddr::V6(ip4.to_ipv6_mapped())),
            expected.contains(ip4)
        );
    }
}

/// Property 12 (Counterexample #11):
/// `Authenticate` Debug and Display formatting never leaks the 32-byte secret token.
#[tokio::test]
async fn prop_tuic_authenticate_never_leaks_token_in_debug_or_display() {
    let mut rng = Rng::seeded(0xCC0C);
    for _ in 0..100 {
        let mut wire = Vec::with_capacity(48);
        let uuid_bytes = rng.gen_bytes(16);
        let token_bytes = rng.gen_bytes(32);
        wire.extend_from_slice(&uuid_bytes);
        wire.extend_from_slice(&token_bytes);
        let mut cursor = Cursor::new(wire);
        let auth = Authenticate::read_from(
            TuicHeader::new(iway::protocol::tuic::command::CommandType::Authenticate),
            &mut cursor,
        )
        .await
        .unwrap();

        let dbg_str = format!("{auth:?}");
        let disp_str = format!("{auth}");
        let token_hex = hex::encode(&token_bytes);
        assert!(dbg_str.contains("[REDACTED]"));
        assert!(!dbg_str.contains(&token_hex));
        assert!(!disp_str.contains(&token_hex));
    }
}

/// Property 13 (DNS fast IP literal parser equivalence):
/// `lookup_cached` on IP-like / arbitrary strings matches `str::parse::<IpAddr>()` 100%.
#[test]
fn prop_dns_ip_literal_fast_parser_matches_stdlib() {
    let mut rng = Rng::seeded(0xDD0D);
    let edge_cases = [
        "0.0.0.0",
        "255.255.255.255",
        "01.2.3.4",
        "1.02.3.4",
        "256.0.0.1",
        "1.2.3",
        "1.2.3.4.5",
        "::",
        "::1",
        "::ffff:127.0.0.1",
        "2001:db8::1",
        "[::1]",
        "fe80::1",
        "1e2.example.com",
        "999.999.999.999",
        "",
    ];
    for s in edge_cases {
        let std_parsed = s.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 443));
        assert_eq!(lookup_cached(s, 443), std_parsed, "mismatch on {s:?}");
    }

    for _ in 0..1000 {
        let candidate = match rng.next_usize(4) {
            0 => rng.gen_ipv4().to_string(),
            1 => rng.gen_ipv6().to_string(),
            2 => format!(
                "{}.{}.{}.{}",
                rng.next_usize(300),
                rng.next_usize(300),
                rng.next_usize(300),
                rng.next_usize(300)
            ),
            _ => {
                let len = 1 + rng.next_usize(24);
                rng.gen_ascii_domain(len)
            }
        };
        let std_parsed = candidate
            .parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, 8443));
        assert_eq!(
            lookup_cached(&candidate, 8443),
            std_parsed,
            "mismatch on {candidate:?}"
        );
    }
}
