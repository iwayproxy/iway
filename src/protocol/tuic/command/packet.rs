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

fn encoded_address_len(address: &Address) -> usize {
    match address {
        Address::Socket(SocketAddr::V4(_)) => 1 + 4 + 2,
        Address::Socket(SocketAddr::V6(_)) => 1 + 16 + 2,
        Address::Domain(domain, _) => 1 + 1 + domain.len().min(u8::MAX as usize) + 2,
        Address::None => 1,
    }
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
        let base_overhead = 10 + encoded_address_len(address);
        let max_payload = match max_datagram_size {
            Some(mtu) if mtu > base_overhead => (mtu - base_overhead).min(MAX_PAYLOAD_PER_PACKET),
            Some(mtu) => {
                anyhow::bail!(
                    "QUIC max datagram size ({mtu}) is too small for TUIC packet header ({base_overhead})"
                );
            }
            None => MAX_PAYLOAD_PER_PACKET,
        };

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

        let frag_total = full_payload.len().div_ceil(max_payload);
        if frag_total > MAX_FRAGMENT_COUNT as usize {
            anyhow::bail!(
                "TUIC UDP packet requires {frag_total} fragments, exceeding limit of {MAX_FRAGMENT_COUNT}"
            );
        }
        let frag_total_u8 = frag_total as u8;

        let mut packets = Vec::with_capacity(frag_total);
        for (frag_id, chunk) in full_payload.chunks(max_payload).enumerate() {
            packets.push(Packet {
                header: Header::new(CommandType::Packet),
                assoc_id,
                pkt_id,
                frag_total: frag_total_u8,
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
        let base_overhead = 10 + addr_len;
        let max_payload = match max_datagram_size {
            Some(mtu) if mtu > base_overhead => (mtu - base_overhead).min(MAX_PAYLOAD_PER_PACKET),
            Some(mtu) => {
                anyhow::bail!(
                    "QUIC max datagram size ({mtu}) is too small for TUIC packet header ({base_overhead})"
                );
            }
            None => MAX_PAYLOAD_PER_PACKET,
        };

        let header = Header::new(CommandType::Packet);
        if full_payload.is_empty() {
            let needed = base_overhead;
            if slab.capacity() < needed {
                slab.reserve(needed.max(64 * 1024));
            }
            header.write_to(slab);
            slab.put_u16(assoc_id);
            slab.put_u16(pkt_id);
            slab.put_u8(1);
            slab.put_u8(0);
            slab.put_u16(0);
            Address::Socket(src).write_to_buf(slab);
            on_frame(slab.split().freeze());
            return Ok(());
        }

        let frag_total = full_payload.len().div_ceil(max_payload);
        if frag_total > MAX_FRAGMENT_COUNT as usize {
            anyhow::bail!(
                "TUIC UDP packet requires {frag_total} fragments, exceeding limit of {MAX_FRAGMENT_COUNT}"
            );
        }
        let frag_total_u8 = frag_total as u8;

        for (frag_id, chunk) in full_payload.chunks(max_payload).enumerate() {
            let frame_addr_len = if frag_id == 0 { addr_len } else { 1 };
            let needed = 10 + frame_addr_len + chunk.len();
            if slab.capacity() < needed {
                slab.reserve(needed.max(64 * 1024));
            }
            header.write_to(slab);
            slab.put_u16(assoc_id);
            slab.put_u16(pkt_id);
            slab.put_u8(frag_total_u8);
            slab.put_u8(frag_id as u8);
            slab.put_u16(chunk.len() as u16);
            if frag_id == 0 {
                Address::Socket(src).write_to_buf(slab);
            } else {
                Address::None.write_to_buf(slab);
            }
            slab.put_slice(chunk);
            on_frame(slab.split().freeze());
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
        let assoc_id = u16::from_be_bytes([slice[0], slice[1]]);
        let pkt_id = u16::from_be_bytes([slice[2], slice[3]]);
        let frag_total = slice[4];
        let frag_id = slice[5];
        let size = u16::from_be_bytes([slice[6], slice[7]]);
        validate_fragment_metadata(frag_total, frag_id, size as usize)?;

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
        self.header.write_to(buf);
        buf.put_u16(self.assoc_id);
        buf.put_u16(self.pkt_id);
        buf.put_u8(self.frag_total);
        buf.put_u8(self.frag_id);
        buf.put_u16(self.size);
        self.address.write_to_buf(buf);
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
        let assoc_id = u16::from_be_bytes([fixed[0], fixed[1]]);
        let pkt_id = u16::from_be_bytes([fixed[2], fixed[3]]);
        let frag_total = fixed[4];
        let frag_id = fixed[5];
        let size = u16::from_be_bytes([fixed[6], fixed[7]]);
        validate_fragment_metadata(frag_total, frag_id, size as usize)?;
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

        let packet = Self {
            header,
            assoc_id,
            pkt_id,
            frag_total,
            frag_id,
            size,
            address,
            payload,
        };
        packet.validate_fragmentation()?;
        Ok(packet)
    }

    pub fn validate_fragmentation(&self) -> Result<()> {
        validate_fragment_metadata(self.frag_total, self.frag_id, self.payload.len())
    }

    pub fn only_one_frag(&self) -> bool {
        1 == self.frag_total
    }

    pub fn estimate_size(&self) -> usize {
        let base_size = 10;
        let addr_size = match &self.address {
            Address::Socket(socket_addr) => match socket_addr {
                SocketAddr::V4(_) => 1 + 4 + 2,
                SocketAddr::V6(_) => 1 + 16 + 2,
            },
            Address::Domain(domain, _) => 1 + 1 + domain.len() + 2,
            Address::None => 1,
        };
        base_size + addr_size + self.payload.len()
    }
}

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
