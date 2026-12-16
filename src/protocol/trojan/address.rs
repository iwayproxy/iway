use anyhow::{Context, Result, bail};
use bytes::BufMut;
use std::{fmt, net::SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::protocol::wire::{
    OwnedWireAddr, WireAddrKind, read_wire_addr_body, write_domain_body, write_socket_addr_body,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AddressType {
    IPv4 = 0x01,
    DomainName = 0x03,
    IPv6 = 0x04,
}

impl AddressType {
    pub fn from_u8(value: u8) -> Result<Self> {
        match value {
            0x01 => Ok(AddressType::IPv4),
            0x03 => Ok(AddressType::DomainName),
            0x04 => Ok(AddressType::IPv6),
            _ => bail!("Invalid address type: 0x{:02x}", value),
        }
    }

    #[inline]
    pub(crate) const fn wire_kind(self) -> WireAddrKind {
        match self {
            AddressType::IPv4 => WireAddrKind::IpV4,
            AddressType::DomainName => WireAddrKind::Domain,
            AddressType::IPv6 => WireAddrKind::IpV6,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Address {
    Socket(SocketAddr),
    Domain(String, u16),
}

impl From<OwnedWireAddr> for Address {
    fn from(value: OwnedWireAddr) -> Self {
        match value {
            OwnedWireAddr::Socket(sa) => Self::Socket(sa),
            OwnedWireAddr::Domain(d, p) => Self::Domain(d, p),
        }
    }
}

impl Address {
    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let addr_type = AddressType::from_u8(
            reader
                .read_u8()
                .await
                .context("Failed to read address type")?,
        )?;
        Ok(read_wire_addr_body(addr_type.wire_kind(), reader)
            .await?
            .into())
    }

    pub fn write_to_buf<B: BufMut>(&self, buf: &mut B) -> Result<()> {
        match self {
            Address::Socket(sa) => {
                let tag = if sa.is_ipv4() {
                    AddressType::IPv4
                } else {
                    AddressType::IPv6
                };
                buf.put_u8(tag as u8);
                write_socket_addr_body(*sa, buf);
            }
            Address::Domain(domain, port) => {
                let domain_bytes = domain.as_bytes();
                if domain_bytes.is_empty() {
                    bail!("Domain name must not be empty");
                }
                u8::try_from(domain_bytes.len()).context("Domain name exceeds 255 bytes")?;
                buf.put_u8(AddressType::DomainName as u8);
                write_domain_body(domain_bytes, *port, buf);
            }
        }
        Ok(())
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Address::Socket(sa) => write!(f, "{sa}"),
            Address::Domain(d, p) => write!(f, "{d}:{p}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BytesMut;
    use std::io::Cursor;

    #[tokio::test]
    async fn round_trips_ipv4_ipv6_and_domain_addresses() {
        let cases = vec![
            Address::Socket("203.0.113.10:443".parse().unwrap()),
            Address::Socket("[2001:db8::1]:8443".parse().unwrap()),
            Address::Domain("example.com".to_string(), 80),
        ];

        for expected in cases {
            let mut buf = BytesMut::new();
            expected.write_to_buf(&mut buf).unwrap();
            let mut cursor = Cursor::new(buf.freeze());
            let decoded = Address::read_from(&mut cursor).await.unwrap();
            assert_eq!(decoded, expected);
        }
    }

    #[tokio::test]
    async fn rejects_empty_domain_on_read_and_write() {
        let mut cursor = Cursor::new(vec![0x03, 0x00, 0x00, 0x50]);
        assert!(Address::read_from(&mut cursor).await.is_err());

        let mut buf = BytesMut::new();
        assert!(
            Address::Domain(String::new(), 80)
                .write_to_buf(&mut buf)
                .is_err()
        );
        assert!(
            Address::Domain("a".repeat(256), 80)
                .write_to_buf(&mut buf)
                .is_err()
        );
    }
}
