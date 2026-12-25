//! Unprivileged Linux `SO_ATTACH_REUSEPORT_CBPF` + tagged QUIC Connection ID routing.
//!
//! Encodes `(generation_bit << 7) | (shard_idx & 0x7F)` in the first byte of every server-issued
//! 8-byte QUIC Connection ID (which appears at UDP payload byte 1 / offset 9 from the UDP header
//! in RFC 9000 1-RTT Short Header packets):
//! - **Steady state (`udp_endpoints > 1`)**: routes established 1-RTT QUIC packets directly to
//!   their owning `SO_REUSEPORT` shard regardless of client IP/port changes (seamless Wi-Fi <-> 5G
//!   QUIC connection migration).
//! - **Rolling upgrade (Linux)**: while an old worker (`0..K-1`, `old_gen`) and new worker
//!   (`K..2K-1`, `old_gen ^ 1`) share the `SO_REUSEPORT` group, routes Long Header packets (new
//!   connections) to the new worker while keeping 100% of established 1-RTT QUIC connections
//!   pinned to the old worker until they drain naturally.
//! - **Graceful fallback**: on non-Linux OSes or kernels/containers rejecting
//!   `SO_ATTACH_REUSEPORT_CBPF`, callers fall back transparently to graceful `CONNECTION_CLOSE`.

use std::time::Duration;

use quinn_proto::{ConnectionId, ConnectionIdGenerator};

/// Fixed 8-byte server CID length: byte 0 is `(generation << 7) | (shard_idx & 0x7F)`,
/// followed by 7 cryptographically random bytes from `aws-lc-rs`.
pub const TAGGED_CID_LEN: usize = 8;

/// Quinn `ConnectionIdGenerator` embedding the worker generation bit and `SO_REUSEPORT` shard
/// index in byte 0 of every generated server CID.
pub struct TaggedCidGenerator {
    tag: u8,
}

impl TaggedCidGenerator {
    pub fn new(generation: u8, shard_idx: usize) -> Self {
        let gen_bit = (generation & 1) << 7;
        let shard_bits = (shard_idx & 0x7F) as u8;
        Self {
            tag: gen_bit | shard_bits,
        }
    }
}

impl ConnectionIdGenerator for TaggedCidGenerator {
    fn generate_cid(&mut self) -> ConnectionId {
        let mut bytes = [0u8; TAGGED_CID_LEN];
        bytes[0] = self.tag;
        if aws_lc_rs::rand::fill(&mut bytes[1..]).is_err() {
            // Fallback CSPRNG-seeded entropy only if OS RNG unexpectedly fails.
            let fallback = std::collections::hash_map::RandomState::new();
            let mut h = std::hash::BuildHasher::hash_one(&fallback, self.tag);
            for b in &mut bytes[1..] {
                h = h.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = (h >> 32) as u8;
            }
        }
        ConnectionId::new(&bytes)
    }

    fn cid_len(&self) -> usize {
        TAGGED_CID_LEN
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

/// Classic BPF instruction (`struct sock_filter` ABI, identical across all Linux architectures).
#[cfg(any(target_os = "linux", test))]
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

#[cfg(any(target_os = "linux", test))]
const BPF_LD: u16 = 0x00;
#[cfg(any(target_os = "linux", test))]
const BPF_ALU: u16 = 0x04;
#[cfg(any(target_os = "linux", test))]
const BPF_JMP: u16 = 0x05;
#[cfg(any(target_os = "linux", test))]
const BPF_RET: u16 = 0x06;
#[cfg(any(target_os = "linux", test))]
const BPF_W: u16 = 0x00;
#[cfg(any(target_os = "linux", test))]
const BPF_B: u16 = 0x10;
#[cfg(any(target_os = "linux", test))]
const BPF_ABS: u16 = 0x20;
#[cfg(any(target_os = "linux", test))]
const BPF_K: u16 = 0x00;
#[cfg(any(target_os = "linux", test))]
const BPF_A: u16 = 0x10;
#[cfg(any(target_os = "linux", test))]
const BPF_ADD: u16 = 0x00;
#[cfg(any(target_os = "linux", test))]
const BPF_AND: u16 = 0x50;
#[cfg(any(target_os = "linux", test))]
const BPF_MOD: u16 = 0x90;
#[cfg(any(target_os = "linux", test))]
const BPF_JEQ: u16 = 0x10;
#[cfg(any(target_os = "linux", test))]
const BPF_JGE: u16 = 0x30;
#[cfg(any(target_os = "linux", test))]
const BPF_JSET: u16 = 0x40;

/// Linux ancillary data offset for `SKF_AD_RXHASH` (`SKF_AD_OFF + 32`).
#[cfg(any(target_os = "linux", test))]
const SKF_AD_RXHASH: u32 = 0xFFFF_F000u32.wrapping_add(32);

/// In Linux `SO_ATTACH_REUSEPORT_CBPF` on UDP sockets, `skb->data` starts at the 8-byte UDP
/// header (for both IPv4 and IPv6). QUIC byte 0 (header form) is at offset 8; Short Header
/// DCID byte 0 is at offset 9.
#[cfg(any(target_os = "linux", test))]
const QUIC_FIRST_BYTE_OFFSET: u32 = 8;
#[cfg(any(target_os = "linux", test))]
const QUIC_DCID_TAG_OFFSET: u32 = 9;

#[cfg(any(target_os = "linux", test))]
#[inline]
const fn bpf_stmt(code: u16, k: u32) -> SockFilter {
    SockFilter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

#[cfg(any(target_os = "linux", test))]
#[inline]
const fn bpf_jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
    SockFilter { code, jt, jf, k }
}

/// Builds a single-generation cBPF filter for `shards` (`1..=64`) UDP sockets at slots
/// `0..shards-1`. Routes 1-RTT QUIC Short Header packets by DCID shard tag (preserving
/// multi-shard QUIC connections across client IP/port migrations) and hashes Long Header
/// packets across all shards via `SKF_AD_RXHASH`.
#[cfg(any(target_os = "linux", test))]
pub fn build_single_gen_filter(shards: u32) -> Vec<SockFilter> {
    if shards <= 1 {
        return vec![bpf_stmt(BPF_RET | BPF_K, 0)];
    }
    vec![
        // 0: load QUIC byte 0 (bit 0x80 == 1 -> Long Header)
        bpf_stmt(BPF_LD | BPF_B | BPF_ABS, QUIC_FIRST_BYTE_OFFSET),
        // 1: Long Header -> jump to 6 (rxhash % shards)
        bpf_jump(BPF_JMP | BPF_JSET | BPF_K, 0x80, 4, 0),
        // 2: load DCID byte 0
        bpf_stmt(BPF_LD | BPF_B | BPF_ABS, QUIC_DCID_TAG_OFFSET),
        // 3: extract shard index (low 7 bits)
        bpf_stmt(BPF_ALU | BPF_AND | BPF_K, 0x7F),
        // 4: out-of-range shard -> jump to 6 (fallback hash)
        bpf_jump(BPF_JMP | BPF_JGE | BPF_K, shards, 1, 0),
        // 5: return exact owning shard index
        bpf_stmt(BPF_RET | BPF_A, 0),
        // 6: fallback 4-tuple rxhash % shards
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, SKF_AD_RXHASH),
        // 7: modulo shards
        bpf_stmt(BPF_ALU | BPF_MOD | BPF_K, shards),
        // 8: return hashed shard index
        bpf_stmt(BPF_RET | BPF_A, 0),
    ]
}

/// Builds a two-generation cBPF filter during rolling upgrade when old sockets occupy
/// `0..shards-1` (`old_gen`) and new sockets occupy `shards..2*shards-1` (`old_gen ^ 1`).
/// - Long Header (new connections): routed to new worker (`shards + (rxhash % shards)`).
/// - Short Header with `old_gen`: routed to old worker (`shard` in `0..shards-1`).
/// - Short Header with `new_gen`: routed to new worker (`shards + shard`).
#[cfg(any(target_os = "linux", test))]
pub fn build_dual_gen_filter(shards: u32, old_gen: u8) -> Vec<SockFilter> {
    let shards = shards.max(1);
    let old_gen_mask = u32::from(old_gen & 1) << 7;
    vec![
        // 0: load QUIC byte 0
        bpf_stmt(BPF_LD | BPF_B | BPF_ABS, QUIC_FIRST_BYTE_OFFSET),
        // 1: Long Header -> jump to 11 (new worker fallback)
        bpf_jump(BPF_JMP | BPF_JSET | BPF_K, 0x80, 9, 0),
        // 2: load DCID tag byte
        bpf_stmt(BPF_LD | BPF_B | BPF_ABS, QUIC_DCID_TAG_OFFSET),
        // 3: isolate generation bit (bit 7)
        bpf_stmt(BPF_ALU | BPF_AND | BPF_K, 0x80),
        // 4: if old_gen -> fall through to 5; else jump to 8 (new worker)
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, old_gen_mask, 0, 3),
        // 5: old worker branch — reload DCID tag byte
        bpf_stmt(BPF_LD | BPF_B | BPF_ABS, QUIC_DCID_TAG_OFFSET),
        // 6: extract shard index
        bpf_stmt(BPF_ALU | BPF_AND | BPF_K, 0x7F),
        // 7: if shard >= shards -> jump to 11 (new fallback); else jump to 14 (RET A)
        bpf_jump(BPF_JMP | BPF_JGE | BPF_K, shards, 3, 6),
        // 8: new worker branch — reload DCID tag byte
        bpf_stmt(BPF_LD | BPF_B | BPF_ABS, QUIC_DCID_TAG_OFFSET),
        // 9: extract shard index
        bpf_stmt(BPF_ALU | BPF_AND | BPF_K, 0x7F),
        // 10: if shard >= shards -> fall through to 11; else jump to 13 (ADD shards)
        bpf_jump(BPF_JMP | BPF_JGE | BPF_K, shards, 0, 2),
        // 11: fallback — load rxhash
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, SKF_AD_RXHASH),
        // 12: rxhash % shards
        bpf_stmt(BPF_ALU | BPF_MOD | BPF_K, shards),
        // 13: shift into new worker slot range [shards, 2*shards)
        bpf_stmt(BPF_ALU | BPF_ADD | BPF_K, shards),
        // 14: return selected socket index
        bpf_stmt(BPF_RET | BPF_A, 0),
    ]
}

#[cfg(target_os = "linux")]
pub fn attach_reuseport_cbpf(
    fd: std::os::fd::RawFd,
    program: &[SockFilter],
) -> std::io::Result<()> {
    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    let len = u16::try_from(program.len()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "cBPF program exceeds u16 length",
        )
    })?;
    let fprog = SockFprog {
        len,
        filter: program.as_ptr(),
    };
    let optlen = libc::socklen_t::try_from(std::mem::size_of::<SockFprog>()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "SockFprog size exceeds socklen_t",
        )
    })?;
    // SAFETY: `fprog` points to `program` for the duration of `setsockopt(SO_ATTACH_REUSEPORT_CBPF)`.
    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ATTACH_REUSEPORT_CBPF,
            (&fprog as *const SockFprog).cast(),
            optlen,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pure-Rust cBPF interpreter matching Linux `sk_filter` semantics for UDP `SO_REUSEPORT`
    /// so every branch of both programs is verified deterministically on all OSes.
    fn eval_cbpf(prog: &[SockFilter], udp_packet: &[u8], rxhash: u32) -> Option<u32> {
        let mut a: u32 = 0;
        let mut pc: usize = 0;
        while pc < prog.len() {
            let insn = prog[pc];
            match insn.code {
                0x30 => {
                    // BPF_LD | BPF_B | BPF_ABS
                    let off = insn.k as usize;
                    a = u32::from(*udp_packet.get(off)?);
                    pc += 1;
                }
                0x20 => {
                    // BPF_LD | BPF_W | BPF_ABS (ancillary SKF_AD_RXHASH)
                    assert_eq!(insn.k, SKF_AD_RXHASH);
                    a = rxhash;
                    pc += 1;
                }
                0x54 => {
                    // BPF_ALU | BPF_AND | BPF_K
                    a &= insn.k;
                    pc += 1;
                }
                0x04 => {
                    // BPF_ALU | BPF_ADD | BPF_K
                    a = a.wrapping_add(insn.k);
                    pc += 1;
                }
                0x94 => {
                    // BPF_ALU | BPF_MOD | BPF_K
                    assert_ne!(insn.k, 0);
                    a %= insn.k;
                    pc += 1;
                }
                0x15 => {
                    // BPF_JMP | BPF_JEQ | BPF_K
                    pc += 1 + usize::from(if a == insn.k { insn.jt } else { insn.jf });
                }
                0x35 => {
                    // BPF_JMP | BPF_JGE | BPF_K
                    pc += 1 + usize::from(if a >= insn.k { insn.jt } else { insn.jf });
                }
                0x45 => {
                    // BPF_JMP | BPF_JSET | BPF_K
                    pc += 1 + usize::from(if (a & insn.k) != 0 { insn.jt } else { insn.jf });
                }
                0x16 => return Some(a),      // BPF_RET | BPF_A
                0x06 => return Some(insn.k), // BPF_RET | BPF_K
                other => panic!("Unsupported cBPF opcode 0x{other:02x}"),
            }
        }
        None
    }

    fn make_udp_quic(first_byte: u8, dcid_byte0: u8) -> Vec<u8> {
        let mut pkt = vec![0u8; 8]; // 8-byte UDP header
        pkt.push(first_byte);
        pkt.push(dcid_byte0);
        pkt.extend_from_slice(&[0xAA; 16]);
        pkt
    }

    #[test]
    fn tagged_cid_generator_encodes_generation_and_shard_with_random_suffix() {
        let mut g0 = TaggedCidGenerator::new(0, 3);
        let c1 = g0.generate_cid();
        let c2 = g0.generate_cid();
        assert_eq!(c1.len(), TAGGED_CID_LEN);
        assert_eq!(c1[0], 0x03);
        assert_eq!(c2[0], 0x03);
        assert_ne!(&c1[1..], &c2[1..]);

        let mut g1 = TaggedCidGenerator::new(1, 5);
        let c3 = g1.generate_cid();
        assert_eq!(c3[0], 0x80 | 5);
    }

    #[test]
    fn single_gen_cbpf_routes_short_header_by_shard_and_long_header_by_rxhash() {
        let prog = build_single_gen_filter(4);

        // Established 1-RTT Short Header packets route to their exact shard even if rxhash changes.
        for shard in 0u8..4 {
            for gen_bit in [0u8, 1u8] {
                let pkt = make_udp_quic(0x40, (gen_bit << 7) | shard);
                assert_eq!(eval_cbpf(&prog, &pkt, 999), Some(u32::from(shard)));
                assert_eq!(eval_cbpf(&prog, &pkt, 12345), Some(u32::from(shard)));
            }
        }

        // Out-of-range shard falls back cleanly to rxhash % 4.
        let bad_shard = make_udp_quic(0x40, 7);
        assert_eq!(eval_cbpf(&prog, &bad_shard, 10), Some(2));

        // Long Header (Initial / Handshake / 0-RTT) hashes across all 4 shards.
        let long_hdr = make_udp_quic(0xC0, 0x01);
        assert_eq!(eval_cbpf(&prog, &long_hdr, 11), Some(3));

        // Truncated packet returns None (kernel falls back to default hash safely).
        assert_eq!(eval_cbpf(&prog, &[0u8; 8], 1), None);
    }

    #[test]
    fn dual_gen_cbpf_isolates_old_and_new_generations_during_rolling_upgrade() {
        for (shards, old_gen) in [(1u32, 0u8), (1, 1), (4, 0), (4, 1)] {
            let new_gen = old_gen ^ 1;
            let prog = build_dual_gen_filter(shards, old_gen);

            // Long Header (new connections) MUST always go to the NEW worker [shards, 2*shards).
            for rxhash in 0u32..8 {
                let initial = make_udp_quic(0xC0, old_gen << 7);
                assert_eq!(
                    eval_cbpf(&prog, &initial, rxhash),
                    Some(shards + (rxhash % shards))
                );
            }

            // 1-RTT Short Header with `old_gen` MUST stay pinned to OLD worker [0, shards).
            for shard in 0..shards {
                let old_pkt = make_udp_quic(0x40, (old_gen << 7) | (shard as u8));
                assert_eq!(eval_cbpf(&prog, &old_pkt, 777), Some(shard));
            }

            // 1-RTT Short Header with `new_gen` MUST go to NEW worker [shards, 2*shards).
            for shard in 0..shards {
                let new_pkt = make_udp_quic(0x40, (new_gen << 7) | (shard as u8));
                assert_eq!(eval_cbpf(&prog, &new_pkt, 777), Some(shards + shard));
            }

            // Out-of-range shard on either gen falls back to NEW worker.
            let invalid = make_udp_quic(0x40, (old_gen << 7) | 99);
            assert_eq!(eval_cbpf(&prog, &invalid, 5), Some(shards + (5 % shards)));
        }
    }
}
