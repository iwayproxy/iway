use anyhow::{Context, Result};

use bytes::{BufMut, Bytes, BytesMut};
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
        Some(mtu) if mtu > base_overhead => Ok((mtu - base_overhead).min(MAX_PAYLOAD_PER_PACKET)),
        Some(mtu) => anyhow::bail!(
            "QUIC max datagram size ({mtu}) is too small for TUIC packet header ({base_overhead})"
        ),
        None => Ok(MAX_PAYLOAD_PER_PACKET),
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

#[inline]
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

        // Pre-pack the full stack header (up to 10 + 19 = 29 bytes) once per fragment so each
        // frame needs only 2 `BytesMut::put_slice` calls instead of 10 individual `BufMut` writes.
        let mut hdr = [0u8; FIXED_HEADER_LEN + 19];
        hdr[0] = 0x05; // TUIC v5
        hdr[1] = CommandType::Packet as u8;
        hdr[2] = assoc_be[0];
        hdr[3] = assoc_be[1];
        hdr[4] = pkt_be[0];
        hdr[5] = pkt_be[1];

        let mut emit = |frag_total: u8, frag_id: u8, chunk: &[u8]| {
            let size_be = (chunk.len() as u16).to_be_bytes();
            hdr[6] = frag_total;
            hdr[7] = frag_id;
            hdr[8] = size_be[0];
            hdr[9] = size_be[1];
            let hdr_len = if frag_id == 0 {
                match src {
                    SocketAddr::V4(v4) => {
                        hdr[10] = crate::protocol::tuic::address::AddressType::IpV4 as u8;
                        hdr[11..15].copy_from_slice(&v4.ip().octets());
                        hdr[15..17].copy_from_slice(&v4.port().to_be_bytes());
                        FIXED_HEADER_LEN + 7
                    }
                    SocketAddr::V6(v6) => {
                        hdr[10] = crate::protocol::tuic::address::AddressType::IpV6 as u8;
                        hdr[11..27].copy_from_slice(&v6.ip().octets());
                        hdr[27..29].copy_from_slice(&v6.port().to_be_bytes());
                        FIXED_HEADER_LEN + 19
                    }
                }
            } else {
                hdr[10] = crate::protocol::tuic::address::AddressType::None as u8;
                FIXED_HEADER_LEN + 1
            };
            let needed = hdr_len + chunk.len();
            if slab.capacity() < needed {
                slab.reserve(needed.max(64 * 1024));
            }
            slab.put_slice(&hdr[..hdr_len]);
            slab.put_slice(chunk);
            on_frame(slab.split().freeze());
        };

        if full_payload.is_empty() {
            emit(1, 0, &[]);
            return Ok(());
        }

        let frag_total = compute_frag_total(full_payload.len(), max_payload)?;
        for (frag_id, chunk) in full_payload.chunks(max_payload).enumerate() {
            emit(frag_total, frag_id as u8, chunk);
        }

        Ok(())
    }

    /// Zero-copy parser for a TUIC `Packet` already residing in a `Bytes` buffer
    /// (e.g., an incoming QUIC datagram), slicing the payload without copying or
    /// heap-allocating an `Arc<Address>`.
    #[inline]
    pub fn parse_bytes(header: Header, bytes: Bytes, offset: usize) -> Result<Self> {
        let slice = bytes
            .get(offset..)
            .ok_or_else(|| anyhow::anyhow!("Packet offset out of bounds"))?;
        if slice.len() < 8 {
            anyhow::bail!("Truncated TUIC Packet header");
        }
        let (assoc_id, pkt_id, frag_total, frag_id, size) = parse_fixed_header(&slice[..8])?;

        let (address, addr_consumed) = Address::parse_slice(&slice[8..])?;
        let payload_start = offset + 8 + addr_consumed;
        let payload_end = payload_start
            .checked_add(size as usize)
            .ok_or_else(|| anyhow::anyhow!("TUIC Packet payload length overflow"))?;
        if payload_end > bytes.len() {
            anyhow::bail!("Truncated TUIC Packet payload");
        }
        if payload_end != bytes.len() {
            anyhow::bail!(
                "Trailing bytes in TUIC Packet datagram ({} unexpected byte(s))",
                bytes.len() - payload_end
            );
        }
        let payload = bytes.slice(payload_start..payload_end);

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

#[inline]
fn validate_fragment_metadata(frag_total: u8, frag_id: u8, payload_size: usize) -> Result<()> {
    if frag_total == 0 || frag_id >= frag_total {
        anyhow::bail!("Invalid TUIC fragment index {frag_id} for {frag_total} fragments");
    }
    if frag_total > MAX_FRAGMENT_COUNT {
        anyhow::bail!("TUIC packet exceeds the maximum fragment count");
    }
    if payload_size > MAX_UDP_PACKET_SIZE {
        anyhow::bail!("TUIC UDP payload exceeds the maximum size");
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
}
