use anyhow::{Context, Result};

use bytes::{BufMut, Bytes, BytesMut};
use std::net::SocketAddr;
use std::{fmt::Display, sync::Arc};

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
    pub address: Arc<Address>,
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
        address: &Arc<Address>,
    ) -> Vec<Packet> {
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
        address: &Arc<Address>,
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

        let packets = Self::get_packets_with_max_payload(
            full_payload,
            assoc_id,
            pkt_id,
            address,
            max_payload,
        );
        if packets.len() > MAX_FRAGMENT_COUNT as usize {
            anyhow::bail!(
                "TUIC UDP packet requires {} fragments, exceeding limit of {}",
                packets.len(),
                MAX_FRAGMENT_COUNT
            );
        }
        Ok(packets)
    }

    fn get_packets_with_max_payload(
        full_payload: &[u8],
        assoc_id: u16,
        pkt_id: u16,
        address: &Arc<Address>,
        max_payload: usize,
    ) -> Vec<Packet> {
        let max_payload = max_payload.max(1);
        if full_payload.is_empty() {
            return vec![Packet {
                header: Header::new(CommandType::Packet),
                assoc_id,
                pkt_id,
                frag_total: 1,
                frag_id: 0,
                size: 0,
                address: Arc::clone(address),
                payload: Bytes::new(),
            }];
        }

        let total_len = full_payload.len();
        let frag_total = total_len.div_ceil(max_payload);
        let frag_total_u8 = u8::try_from(frag_total).unwrap_or(u8::MAX);

        let mut packets = Vec::with_capacity(frag_total);
        for (frag_id, chunk) in full_payload.chunks(max_payload).enumerate() {
            packets.push(Packet {
                header: Header::new(CommandType::Packet),
                assoc_id,
                pkt_id,
                frag_total: frag_total_u8,
                frag_id: frag_id as u8,
                size: chunk.len() as u16,
                address: if 0 < frag_id {
                    Arc::new(Address::None)
                } else {
                    Arc::clone(address)
                },
                payload: Bytes::copy_from_slice(chunk),
            });
        }

        packets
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
        let assoc_id = r
            .read_u16()
            .await
            .context("Failed to read ASSOC_ID from stream!")?;
        let pkt_id = r
            .read_u16()
            .await
            .context("Failed to read PKT_ID from stream!")?;
        let frag_total = r
            .read_u8()
            .await
            .context("Failed to read FRAG_TOTAL from stream!")?;
        let frag_id = r
            .read_u8()
            .await
            .context("Failed to read FRAG_ID from stream!")?;
        let size = r
            .read_u16()
            .await
            .context("Failed to read size from stream")?;
        validate_fragment_metadata(frag_total, frag_id, size as usize)?;
        let address = Arc::new(Address::read_from(r).await?);

        let mut payload_buf = BytesMut::with_capacity(size as usize);
        payload_buf.resize(size as usize, 0);
        r.read_exact(&mut payload_buf)
            .await
            .context("Failed to read payload from stream")?;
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
        let addr_size = match &*self.address {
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
        let addr = Arc::new(Address::Socket("198.51.100.1:53".parse().unwrap()));
        let packets = Packet::get_packets_from(&[], 7, 42, &addr);
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].frag_total, 1);
        assert_eq!(packets[0].frag_id, 0);
        assert_eq!(packets[0].size, 0);
        assert!(packets[0].validate_fragmentation().is_ok());
    }

    #[test]
    fn fragments_respect_tight_quic_mtu() {
        let addr = Arc::new(Address::Socket("[2001:db8::1]:443".parse().unwrap()));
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
}
