use anyhow::{Context, Result};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use std::fmt::Display;
use std::net::SocketAddr;

use crate::protocol::tuic::{address::Address, header::Header};
use tokio::io::{AsyncRead, AsyncReadExt};

use super::CommandType;

const MAX_PAYLOAD_PER_PACKET: usize = 1200;
pub const MAX_UDP_PACKET_SIZE: usize = 65_507;
pub const MAX_FRAGMENT_COUNT: u8 = 128;

#[derive(Debug)]
pub struct Packet {
    pub header: Header,
    pub assoc_id: u16,
    pub pkt_id: u16,
    pub frag_total: u8,
    pub frag_id: u8,
    pub size: u16,
    pub address: Address,
    pub payload: Bytes,
}

const FIXED_HEADER_LEN: usize = 10;

fn max_payload_for_mtu(addr_len: usize, max_datagram_size: Option<usize>) -> Result<usize> {
    let base_overhead = FIXED_HEADER_LEN + addr_len;
    match max_datagram_size {
        Some(mtu) if mtu > base_overhead => Ok((mtu - base_overhead).min(MAX_UDP_PACKET_SIZE)),
        Some(mtu) => anyhow::bail!(
            "QUIC max datagram size ({mtu}) is too small for TUIC packet header ({base_overhead})"
        ),
        // QUIC stream mode (`None`) carries packets over a reliable uni-stream with no datagram
        // MTU ceiling, so encode up to `MAX_UDP_PACKET_SIZE` in a single TUIC frame/stream.
        None => Ok(MAX_UDP_PACKET_SIZE),
    }
}

fn compute_frag_total(payload_len: usize, max_payload: usize) -> Result<u8> {
    let frag_total = payload_len.div_ceil(max_payload);
    if frag_total > MAX_FRAGMENT_COUNT as usize {
        anyhow::bail!(
            "TUIC UDP packet requires {frag_total} fragments, exceeding limit of {MAX_FRAGMENT_COUNT}"
        );
    }
    Ok(frag_total as u8)
}

#[allow(clippy::too_many_arguments)]
#[inline]
fn write_frame_header<B: BufMut>(
    buf: &mut B,
    header: &Header,
    assoc_id: u16,
    pkt_id: u16,
    frag_total: u8,
    frag_id: u8,
    size: u16,
    address: &Address,
) {
    header.write_to(buf);
    buf.put_u16(assoc_id);
    buf.put_u16(pkt_id);
    buf.put_u8(frag_total);
    buf.put_u8(frag_id);
    buf.put_u16(size);
    address.write_to_buf(buf);
}

#[inline(always)]
fn parse_fixed_header(fixed: &[u8]) -> Result<(u16, u16, u8, u8, u16)> {
    let assoc_id = u16::from_be_bytes([fixed[0], fixed[1]]);
    let pkt_id = u16::from_be_bytes([fixed[2], fixed[3]]);
    let frag_total = fixed[4];
    let frag_id = fixed[5];
    let size = u16::from_be_bytes([fixed[6], fixed[7]]);
    validate_fragment_metadata(frag_total, frag_id, size as usize)?;
    Ok((assoc_id, pkt_id, frag_total, frag_id, size))
}

impl Packet {
    pub fn get_packets_from(
        full_payload: &[u8],
        assoc_id: u16,
        pkt_id: u16,
        address: &Address,
    ) -> Result<Vec<Packet>> {
        Self::get_packets_with_max_payload(
            full_payload,
            assoc_id,
            pkt_id,
            address,
            MAX_PAYLOAD_PER_PACKET,
        )
    }

    /// Splits `full_payload` into TUIC `Packet`s sized to fit within `max_datagram_size`
    /// (including the TUIC packet header and encoded address) when provided.
    pub fn get_packets_for_mtu(
        full_payload: &[u8],
        assoc_id: u16,
        pkt_id: u16,
        address: &Address,
        max_datagram_size: Option<usize>,
    ) -> Result<Vec<Packet>> {
        let max_payload = max_payload_for_mtu(address.encoded_len(), max_datagram_size)?;
        Self::get_packets_with_max_payload(full_payload, assoc_id, pkt_id, address, max_payload)
    }

    fn get_packets_with_max_payload(
        full_payload: &[u8],
        assoc_id: u16,
        pkt_id: u16,
        address: &Address,
        max_payload: usize,
    ) -> Result<Vec<Packet>> {
        if let Address::Domain(domain, _) = address {
            if domain.is_empty() {
                anyhow::bail!("TUIC packet domain address must not be empty");
            }
            if domain.len() > u8::MAX as usize {
                anyhow::bail!(
                    "TUIC packet domain address exceeds 255 bytes ({} bytes)",
                    domain.len()
                );
            }
        }
        let max_payload = max_payload.max(1);
        if full_payload.is_empty() {
            return Ok(vec![Packet {
                header: Header::new(CommandType::Packet),
                assoc_id,
                pkt_id,
                frag_total: 1,
                frag_id: 0,
                size: 0,
                address: address.clone(),
                payload: Bytes::new(),
            }]);
        }

        let frag_total = compute_frag_total(full_payload.len(), max_payload)?;
        let mut packets = Vec::with_capacity(frag_total as usize);
        for (frag_id, chunk) in full_payload.chunks(max_payload).enumerate() {
            packets.push(Packet {
                header: Header::new(CommandType::Packet),
                assoc_id,
                pkt_id,
                frag_total,
                frag_id: frag_id as u8,
                size: chunk.len() as u16,
                address: if frag_id > 0 {
                    Address::None
                } else {
                    address.clone()
                },
                payload: Bytes::copy_from_slice(chunk),
            });
        }

        Ok(packets)
    }

    /// Directly encodes a UDP payload addressed by `src` into a reusable `BytesMut` slab
    /// as one or more TUIC `Packet` frames sized for `max_datagram_size`, invoking `on_frame`
    /// with each frozen zero-copy `Bytes` slice. Avoids intermediate `Vec<Packet>`, `Arc`,
    /// and double payload copies on the hot UDP receive path.
    #[inline]
    pub fn encode_socket_packets_into<F>(
        full_payload: &[u8],
        assoc_id: u16,
        pkt_id: u16,
        src: SocketAddr,
        max_datagram_size: Option<usize>,
        slab: &mut BytesMut,
        mut on_frame: F,
    ) -> Result<()>
    where
        F: FnMut(Bytes),
    {
        let addr_len = match src {
            SocketAddr::V4(_) => 1 + 4 + 2,
            SocketAddr::V6(_) => 1 + 16 + 2,
        };
        let max_payload = max_payload_for_mtu(addr_len, max_datagram_size)?;
        let assoc_be = assoc_id.to_be_bytes();
        let pkt_be = pkt_id.to_be_bytes();

        // Single-fragment fast path (99% of UDP datagrams): one upfront capacity check,
        // direct header + payload write into `slab` spare capacity, and zero division/chunks loop.
        if full_payload.len() <= max_payload {
            let start = slab.len();
            let hdr_len = FIXED_HEADER_LEN + addr_len;
            let needed = hdr_len + full_payload.len();
            if slab.capacity() - slab.len() < needed {
                slab.reserve(needed.max(64 * 1024));
            }
            let size_be = (full_payload.len() as u16).to_be_bytes();
            let spare = slab.spare_capacity_mut();
            // SAFETY: `reserve` guaranteed `spare.len() >= needed`, and every byte in
            // `0..needed` is written before `advance_mut(needed)`.
            unsafe {
                let dst = spare.as_mut_ptr().cast::<u8>();
                *dst = 0x05;
                *dst.add(1) = CommandType::Packet as u8;
                std::ptr::copy_nonoverlapping(assoc_be.as_ptr(), dst.add(2), 2);
                std::ptr::copy_nonoverlapping(pkt_be.as_ptr(), dst.add(4), 2);
                *dst.add(6) = 1;
                *dst.add(7) = 0;
                std::ptr::copy_nonoverlapping(size_be.as_ptr(), dst.add(8), 2);
                match src {
                    SocketAddr::V4(v4) => {
                        *dst.add(10) = crate::protocol::tuic::address::AddressType::IpV4 as u8;
                        let octets = v4.ip().octets();
                        let port_be = v4.port().to_be_bytes();
                        std::ptr::copy_nonoverlapping(octets.as_ptr(), dst.add(11), 4);
                        std::ptr::copy_nonoverlapping(port_be.as_ptr(), dst.add(15), 2);
                    }
                    SocketAddr::V6(v6) => {
                        *dst.add(10) = crate::protocol::tuic::address::AddressType::IpV6 as u8;
                        let octets = v6.ip().octets();
                        let port_be = v6.port().to_be_bytes();
                        std::ptr::copy_nonoverlapping(octets.as_ptr(), dst.add(11), 16);
                        std::ptr::copy_nonoverlapping(port_be.as_ptr(), dst.add(27), 2);
                    }
                }
                std::ptr::copy_nonoverlapping(
                    full_payload.as_ptr(),
                    dst.add(hdr_len),
                    full_payload.len(),
                );
                slab.advance_mut(needed);
            }
            let frame = if start == 0 {
                // Fast path: preserve remaining tail capacity in `slab` for subsequent packets.
                slab.split().freeze()
            } else {
                slab.split_off(start).freeze()
            };
            on_frame(frame);
            return Ok(());
        }

        let start = slab.len();
        let frag_total = compute_frag_total(full_payload.len(), max_payload)?;
        let total_wire = (FIXED_HEADER_LEN + addr_len)
            + (frag_total as usize - 1) * (FIXED_HEADER_LEN + 1)
            + full_payload.len();
        if slab.capacity() - slab.len() < total_wire {
            slab.reserve(total_wire.max(64 * 1024));
        }

        // Pack all fragments directly into `slab`'s spare capacity in one pass (single
        // capacity check, single `advance_mut`, single freeze) and emit zero-copy slices.
        let mut frame_lens = [0usize; MAX_FRAGMENT_COUNT as usize];
        let spare = slab.spare_capacity_mut();
        // SAFETY: `reserve` guaranteed `spare.len() >= total_wire`, and every byte in
        // `0..total_wire` is written sequentially before `advance_mut(total_wire)`.
        unsafe {
            let mut dst = spare.as_mut_ptr().cast::<u8>();
            for (frag_id, chunk) in full_payload.chunks(max_payload).enumerate() {
                let size_be = (chunk.len() as u16).to_be_bytes();
                *dst = 0x05; // TUIC v5
                *dst.add(1) = CommandType::Packet as u8;
                std::ptr::copy_nonoverlapping(assoc_be.as_ptr(), dst.add(2), 2);
                std::ptr::copy_nonoverlapping(pkt_be.as_ptr(), dst.add(4), 2);
                *dst.add(6) = frag_total;
                *dst.add(7) = frag_id as u8;
                std::ptr::copy_nonoverlapping(size_be.as_ptr(), dst.add(8), 2);
                let hdr_len = if frag_id == 0 {
                    match src {
                        SocketAddr::V4(v4) => {
                            *dst.add(10) = crate::protocol::tuic::address::AddressType::IpV4 as u8;
                            let octets = v4.ip().octets();
                            let port_be = v4.port().to_be_bytes();
                            std::ptr::copy_nonoverlapping(octets.as_ptr(), dst.add(11), 4);
                            std::ptr::copy_nonoverlapping(port_be.as_ptr(), dst.add(15), 2);
                            FIXED_HEADER_LEN + 7
                        }
                        SocketAddr::V6(v6) => {
                            *dst.add(10) = crate::protocol::tuic::address::AddressType::IpV6 as u8;
                            let octets = v6.ip().octets();
                            let port_be = v6.port().to_be_bytes();
                            std::ptr::copy_nonoverlapping(octets.as_ptr(), dst.add(11), 16);
                            std::ptr::copy_nonoverlapping(port_be.as_ptr(), dst.add(27), 2);
                            FIXED_HEADER_LEN + 19
                        }
                    }
                } else {
                    *dst.add(10) = crate::protocol::tuic::address::AddressType::None as u8;
                    FIXED_HEADER_LEN + 1
                };
                std::ptr::copy_nonoverlapping(chunk.as_ptr(), dst.add(hdr_len), chunk.len());
                let frame_len = hdr_len + chunk.len();
                frame_lens[frag_id] = frame_len;
                dst = dst.add(frame_len);
            }
            slab.advance_mut(total_wire);
        }
        let mut block = if start == 0 {
            // Fast path: preserve remaining tail capacity in `slab` for subsequent packets.
            slab.split().freeze()
        } else {
            slab.split_off(start).freeze()
        };
        let last_idx = frag_total as usize - 1;
        for &len in &frame_lens[..last_idx] {
            on_frame(block.split_to(len));
        }
        on_frame(block);

        Ok(())
    }

    /// Zero-copy parser for a TUIC `Packet` already residing in a `Bytes` buffer
    /// (e.g., an incoming QUIC datagram), advancing the owned `Bytes` in place with
    /// zero atomic refcount operations.
    #[inline(always)]
    pub fn parse_bytes(header: Header, mut bytes: Bytes, offset: usize) -> Result<Self> {
        let Some(slice) = bytes.get(offset..) else {
            return Err(err_packet("Packet offset out of bounds"));
        };
        if slice.len() < 8 {
            return Err(err_packet("Truncated TUIC Packet header"));
        }
        let (assoc_id, pkt_id, frag_total, frag_id, size) = parse_fixed_header(&slice[..8])?;

        let (address, addr_consumed) = Address::parse_slice(&slice[8..])?;
        let payload_start = offset + 8 + addr_consumed;
        let payload_end = payload_start + size as usize;
        if payload_end != bytes.len() {
            return Err(err_packet_len(payload_end, bytes.len()));
        }
        bytes.advance(payload_start);

        Ok(Self {
            header,
            assoc_id,
            pkt_id,
            frag_total,
            frag_id,
            size,
            address,
            payload: bytes,
        })
    }

    pub fn write_to_buf<B: BufMut>(&self, buf: &mut B) {
        write_frame_header(
            buf,
            &self.header,
            self.assoc_id,
            self.pkt_id,
            self.frag_total,
            self.frag_id,
            self.size,
            &self.address,
        );
        buf.put_slice(&self.payload);
    }

    pub async fn read_from<R>(header: Header, r: &mut R) -> Result<Self>
    where
        R: AsyncRead + Unpin,
    {
        let mut fixed = [0u8; 8];
        r.read_exact(&mut fixed)
            .await
            .context("Failed to read TUIC Packet fixed header from stream")?;
        let (assoc_id, pkt_id, frag_total, frag_id, size) = parse_fixed_header(&fixed)?;
        let address = Address::read_from(r).await?;

        let target_len = size as usize;
        // Cap initial allocation so an unauthenticated/slow peer cannot trigger a 64 KiB
        // heap allocation with just 17 header bytes; `read_buf` grows incrementally as bytes arrive.
        let mut payload_buf = BytesMut::with_capacity(target_len.min(4096));
        if target_len > 0 {
            let mut limited = r.take(target_len as u64);
            while payload_buf.len() < target_len {
                let n = limited
                    .read_buf(&mut payload_buf)
                    .await
                    .context("Failed to read payload from stream")?;
                if n == 0 {
                    anyhow::bail!("Unexpected EOF while reading TUIC Packet payload");
                }
            }
        }
        let payload = payload_buf.freeze();

        Ok(Self {
            header,
            assoc_id,
            pkt_id,
            frag_total,
            frag_id,
            size,
            address,
            payload,
        })
    }

    pub fn validate_fragmentation(&self) -> Result<()> {
        validate_fragment_metadata(self.frag_total, self.frag_id, self.payload.len())
    }

    pub fn only_one_frag(&self) -> bool {
        1 == self.frag_total
    }

    pub fn estimate_size(&self) -> usize {
        FIXED_HEADER_LEN + self.address.encoded_len() + self.payload.len()
    }
}

#[cold]
#[inline(never)]
fn err_packet(msg: &'static str) -> anyhow::Error {
    anyhow::anyhow!("{msg}")
}

#[cold]
#[inline(never)]
fn err_packet_len(payload_end: usize, actual: usize) -> anyhow::Error {
    if payload_end > actual {
        anyhow::anyhow!("Truncated TUIC Packet payload")
    } else {
        anyhow::anyhow!(
            "Trailing bytes in TUIC Packet datagram ({} unexpected byte(s))",
            actual - payload_end
        )
    }
}

#[cold]
#[inline(never)]
fn err_frag_meta(frag_total: u8, frag_id: u8, payload_size: usize) -> anyhow::Error {
    if frag_total == 0 || frag_id >= frag_total {
        anyhow::anyhow!("Invalid TUIC fragment index {frag_id} for {frag_total} fragments")
    } else if frag_total > MAX_FRAGMENT_COUNT {
        anyhow::anyhow!("TUIC packet exceeds the maximum fragment count")
    } else {
        anyhow::anyhow!(
            "TUIC UDP payload exceeds the maximum size ({payload_size} > {MAX_UDP_PACKET_SIZE})"
        )
    }
}

#[inline(always)]
fn validate_fragment_metadata(frag_total: u8, frag_id: u8, payload_size: usize) -> Result<()> {
    if frag_total == 0
        || frag_id >= frag_total
        || frag_total > MAX_FRAGMENT_COUNT
        || payload_size > MAX_UDP_PACKET_SIZE
    {
        return Err(err_frag_meta(frag_total, frag_id, payload_size));
    }
    Ok(())
}

impl Display for Packet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Header: {} [assoc_id: {} pkt_id: {} frag_total: {} frag_id:{} size: {} addr: {} data_size: {}]",
            self.header,
            self.assoc_id,
            self.pkt_id,
            self.frag_total,
            self.frag_id,
            self.size,
            self.address,
            self.payload.len()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_payload_produces_single_valid_packet() {
        let addr = Address::Socket("198.51.100.1:53".parse().unwrap());
        let packets = Packet::get_packets_from(&[], 7, 42, &addr).unwrap();
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].frag_total, 1);
        assert_eq!(packets[0].frag_id, 0);
        assert_eq!(packets[0].size, 0);
        assert!(packets[0].validate_fragmentation().is_ok());
    }

    #[test]
    fn fragments_respect_tight_quic_mtu() {
        let addr = Address::Socket("[2001:db8::1]:443".parse().unwrap());
        let payload = vec![0xAB; 2500];
        let mtu = 900;
        let packets = Packet::get_packets_for_mtu(&payload, 1, 2, &addr, Some(mtu)).unwrap();
        assert!(packets.len() >= 3);
        for packet in &packets {
            assert!(packet.estimate_size() <= mtu);
            assert!(packet.validate_fragmentation().is_ok());
        }
        assert!(Packet::get_packets_for_mtu(&payload, 1, 2, &addr, Some(10)).is_err());
    }

    #[test]
    fn direct_slab_encoder_matches_zero_copy_parser() {
        let src: SocketAddr = "198.51.100.7:5353".parse().unwrap();
        let payload = vec![0xCD; 2500];
        let mut slab = BytesMut::with_capacity(4096);
        let mut encoded_frames = Vec::new();

        Packet::encode_socket_packets_into(&payload, 9, 42, src, Some(900), &mut slab, |frame| {
            encoded_frames.push(frame)
        })
        .unwrap();

        assert!(encoded_frames.len() >= 3);
        let mut reassembled = Vec::new();
        for (idx, frame) in encoded_frames.into_iter().enumerate() {
            assert!(frame.len() <= 900);
            let parsed = crate::protocol::tuic::command::Command::parse_bytes(frame).unwrap();
            let crate::protocol::tuic::command::Command::Packet(pkt) = parsed else {
                panic!("expected Packet command");
            };
            assert_eq!(pkt.assoc_id, 9);
            assert_eq!(pkt.pkt_id, 42);
            assert_eq!(pkt.frag_id as usize, idx);
            if idx == 0 {
                assert_eq!(pkt.address, Address::Socket(src));
            } else {
                assert_eq!(pkt.address, Address::None);
            }
            reassembled.extend_from_slice(&pkt.payload);
        }
        assert_eq!(reassembled, payload);
    }

    #[test]
    fn encode_socket_packets_into_preserves_existing_slab_prefix() {
        let src: SocketAddr = "198.51.100.12:4433".parse().unwrap();
        let mut slab = BytesMut::with_capacity(4096);
        slab.extend_from_slice(b"existing-prefix");

        // Single-fragment path on non-empty slab.
        let mut single_frames = Vec::new();
        Packet::encode_socket_packets_into(b"hello", 3, 7, src, Some(1200), &mut slab, |f| {
            single_frames.push(f)
        })
        .unwrap();
        assert_eq!(slab.as_ref(), b"existing-prefix");
        assert_eq!(single_frames.len(), 1);
        let crate::protocol::tuic::command::Command::Packet(pkt) =
            crate::protocol::tuic::command::Command::parse_bytes(single_frames.pop().unwrap())
                .unwrap()
        else {
            panic!("expected Packet command");
        };
        assert_eq!(pkt.payload.as_ref(), b"hello");

        // Multi-fragment path on non-empty slab.
        let big = vec![0x7Eu8; 2500];
        let mut multi_frames = Vec::new();
        Packet::encode_socket_packets_into(&big, 3, 8, src, Some(900), &mut slab, |f| {
            multi_frames.push(f)
        })
        .unwrap();
        assert_eq!(slab.as_ref(), b"existing-prefix");
        assert!(multi_frames.len() >= 3);
        let mut joined = Vec::new();
        for frame in multi_frames {
            let crate::protocol::tuic::command::Command::Packet(pkt) =
                crate::protocol::tuic::command::Command::parse_bytes(frame).unwrap()
            else {
                panic!("expected Packet command");
            };
            joined.extend_from_slice(&pkt.payload);
        }
        assert_eq!(joined, big);
    }

    #[test]
    fn encode_socket_packets_into_reuses_remaining_slab_capacity_when_empty() {
        let src: SocketAddr = "198.51.100.12:4433".parse().unwrap();
        let mut slab = BytesMut::with_capacity(64 * 1024);
        let payload = [0x42u8; 1200];

        let mut frames = Vec::new();
        Packet::encode_socket_packets_into(&payload, 1, 1, src, Some(1350), &mut slab, |f| {
            frames.push(f)
        })
        .unwrap();
        assert_eq!(frames.len(), 1);
        assert!(slab.is_empty());
        // `slab.split()` must leave the remaining ~62.8 KiB of the 64 KiB slab reusable so
        // subsequent UDP packets do not allocate a fresh 64 KiB buffer per packet.
        assert!(
            slab.capacity() >= 60 * 1024,
            "expected remaining slab capacity >= 60 KiB, got {}",
            slab.capacity()
        );

        // Multi-fragment path on empty slab must also preserve tail capacity.
        let big = [0x24u8; 2500];
        let cap_before = slab.capacity();
        frames.clear();
        Packet::encode_socket_packets_into(&big, 1, 2, src, Some(1000), &mut slab, |f| {
            frames.push(f)
        })
        .unwrap();
        assert!(frames.len() >= 3);
        assert!(slab.is_empty());
        assert!(
            slab.capacity() >= cap_before - 4096 && slab.capacity() >= 50 * 1024,
            "expected multi-fragment encode to preserve slab tail capacity, got {}",
            slab.capacity()
        );
    }

    #[test]
    fn encode_uses_full_pmtud_mtu_and_single_frame_for_quic_stream_mode() {
        let src: SocketAddr = "198.51.100.12:4433".parse().unwrap();
        let mut slab = BytesMut::with_capacity(64 * 1024);

        // 1380 B UDP payload under 1420 B QUIC datagram MTU must fit in 1 frame (not split at 1200 B).
        let payload_1380 = [0x55u8; 1380];
        let mut frames = Vec::new();
        Packet::encode_socket_packets_into(&payload_1380, 1, 10, src, Some(1420), &mut slab, |f| {
            frames.push(f)
        })
        .unwrap();
        assert_eq!(frames.len(), 1);
        assert!(frames[0].len() <= 1420);

        // QUIC stream mode (`None`) encodes a 4096 B UDP reply as a single TUIC Packet frame.
        let payload_4096 = [0x77u8; 4096];
        frames.clear();
        Packet::encode_socket_packets_into(&payload_4096, 1, 11, src, None, &mut slab, |f| {
            frames.push(f)
        })
        .unwrap();
        assert_eq!(frames.len(), 1);
        let crate::protocol::tuic::command::Command::Packet(pkt) =
            crate::protocol::tuic::command::Command::parse_bytes(frames.pop().unwrap()).unwrap()
        else {
            panic!("expected Packet command");
        };
        assert_eq!(pkt.frag_total, 1);
        assert_eq!(pkt.payload.len(), 4096);
    }
}
