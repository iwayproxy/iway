use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    result,
};

use anyhow::{Context, Result, bail};
use bytes::BufMut;
use tokio::io::{AsyncRead, AsyncReadExt};
use tracing::debug;

use crate::net::{
    dns::{lookup_cached, lookup_cached_all, resolve_host},
    util::normalize_local_addr,
};

type Port = u16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Address {
    Socket(SocketAddr),
    Domain(String, Port),
    None,
}

impl Address {
    pub fn write_to_buf<B: BufMut>(&self, buf: &mut B) {
        match self {
            Address::Socket(socket_addr) => match socket_addr {
                SocketAddr::V4(v4) => {
                    buf.put_u8(AddressType::IpV4 as u8);
                    buf.put_slice(&v4.ip().octets());
                    buf.put_u16(v4.port());
                }
                SocketAddr::V6(v6) => {
                    buf.put_u8(AddressType::IpV6 as u8);
                    buf.put_slice(&v6.ip().octets());
                    buf.put_u16(v6.port());
                }
            },
            Address::Domain(domain, port) => {
                let domain_bytes = domain.as_bytes();
                let len = domain_bytes.len().min(u8::MAX as usize);
                buf.put_u8(AddressType::Domain as u8);
                buf.put_u8(len as u8);
                buf.put_slice(&domain_bytes[..len]);
                buf.put_u16(*port);
            }
            Address::None => buf.put_u8(AddressType::None as u8),
        }
    }

    /// Zero-allocation synchronous resolution for IP literals and DNS-cached domains.
    pub fn resolve_cached(&self) -> Option<SocketAddr> {
        match self {
            Address::Socket(addr) => Some(normalize_local_addr(*addr)),
            Address::Domain(domain, port) => lookup_cached(domain, *port),
            Address::None => None,
        }
    }

    /// Synchronous lookup returning all cached `SocketAddr`s for Happy Eyeballs dialing.
    pub fn resolve_cached_all(&self) -> Option<Vec<SocketAddr>> {
        match self {
            Address::Socket(addr) => Some(vec![normalize_local_addr(*addr)]),
            Address::Domain(domain, port) => lookup_cached_all(domain, *port),
            Address::None => None,
        }
    }

    pub async fn to_socket_address(&self) -> Option<SocketAddr> {
        if let Some(addr) = self.resolve_cached() {
            return Some(addr);
        }
        let socket_addr = self
            .resolve_socket_addresses()
            .await
            .ok()?
            .into_iter()
            .next();

        if tracing::enabled!(tracing::Level::DEBUG) {
            debug!("Resolved address to {:?}", socket_addr);
        }
        socket_addr
    }

    pub async fn resolve_socket_addresses(&self) -> Result<Vec<SocketAddr>> {
        match self {
            Address::Socket(addr) => {
                let resolved = normalize_local_addr(*addr);
                if tracing::enabled!(tracing::Level::DEBUG) && resolved != *addr {
                    debug!("Using local address for socket: {:?}", resolved);
                }
                Ok(vec![resolved])
            }
            Address::Domain(domain, port) => resolve_host(domain, *port).await,
            Address::None => bail!("Cannot resolve an empty address"),
        }
    }

    /// Synchronously parses a TUIC address from a byte slice, returning `(Address, bytes_consumed)`.
    #[inline]
    pub fn parse_slice(buf: &[u8]) -> Result<(Self, usize)> {
        let &type_byte = buf
            .first()
            .ok_or_else(|| anyhow::anyhow!("Unexpected EOF reading TUIC address type"))?;
        let address_type = AddressType::try_from(type_byte)?;
        match address_type {
            AddressType::None => Ok((Address::None, 1)),
            AddressType::IpV4 => {
                if buf.len() < 1 + 4 + 2 {
                    bail!("Unexpected EOF reading TUIC IPv4 address");
                }
                let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
                let port = u16::from_be_bytes([buf[5], buf[6]]);
                Ok((Address::Socket(SocketAddr::new(IpAddr::V4(ip), port)), 7))
            }
            AddressType::IpV6 => {
                if buf.len() < 1 + 16 + 2 {
                    bail!("Unexpected EOF reading TUIC IPv6 address");
                }
                let octets: [u8; 16] = buf[1..17].try_into().expect("16 bytes");
                let port = u16::from_be_bytes([buf[17], buf[18]]);
                Ok((
                    Address::Socket(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port)),
                    19,
                ))
            }
            AddressType::Domain => {
                let &len_u8 = buf
                    .get(1)
                    .ok_or_else(|| anyhow::anyhow!("Unexpected EOF reading TUIC domain length"))?;
                let len = len_u8 as usize;
                if len == 0 {
                    bail!("Domain name must not be empty");
                }
                let total = 2 + len + 2;
                if buf.len() < total {
                    bail!("Unexpected EOF reading TUIC domain address");
                }
                let domain = std::str::from_utf8(&buf[2..2 + len])
                    .context("Invalid UTF-8 in TUIC domain name")?
                    .to_string();
                let port = u16::from_be_bytes([buf[2 + len], buf[3 + len]]);
                Ok((Address::Domain(domain, port), total))
            }
        }
    }

    pub async fn read_from<R>(read: &mut R) -> Result<Self>
    where
        R: AsyncRead + Unpin,
    {
        let address_type = AddressType::read_from(read).await?;

        match address_type {
            AddressType::Domain => {
                let len = read.read_u8().await?;
                if len == 0 {
                    bail!("Domain name must not be empty");
                }

                let mut domain_buf = vec![0u8; len as usize + 2];
                read.read_exact(&mut domain_buf).await?;

                let port =
                    u16::from_be_bytes([domain_buf[len as usize], domain_buf[len as usize + 1]]);
                domain_buf.truncate(len as usize);
                let address = String::from_utf8(domain_buf)?;

                Ok(Address::Domain(address, port))
            }
            AddressType::IpV4 => {
                let mut buf = [0u8; 6];
                read.read_exact(&mut buf).await?;
                let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
                let port = u16::from_be_bytes([buf[4], buf[5]]);
                Ok(Address::Socket(SocketAddr::new(IpAddr::V4(ip), port)))
            }
            AddressType::IpV6 => {
                let mut buf = [0u8; 18];
                read.read_exact(&mut buf).await?;
                let octets: [u8; 16] = buf[..16].try_into().expect("16 bytes");
                let port = u16::from_be_bytes([buf[16], buf[17]]);
                Ok(Address::Socket(SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(octets)),
                    port,
                )))
            }
            AddressType::None => Ok(Address::None),
        }
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Domain(addr, port) => write!(f, "{addr}:{port}"),
            Self::Socket(socket_addr) => write!(f, "{socket_addr}"),
            Self::None => write!(f, "None"),
        }
    }
}

impl AddressType {
    pub fn to_byte(self) -> u8 {
        self as u8
    }
}

#[derive(Debug, Eq, PartialEq, Copy, Clone)]
#[repr(u8)]
pub enum AddressType {
    Domain = 0x00,
    IpV4 = 0x01,
    IpV6 = 0x02,
    None = 0xFF,
}

impl AddressType {
    pub async fn read_from<R>(r: &mut R) -> Result<Self>
    where
        R: AsyncRead + Unpin,
    {
        let value: u8 = r
            .read_u8()
            .await
            .context("failed to read address type from stream")?;
        AddressType::try_from(value)
    }

    pub fn from_address(value: &Address) -> Self {
        match value {
            Address::Socket(socket_address) => match socket_address {
                SocketAddr::V4(_) => AddressType::IpV4,
                SocketAddr::V6(_) => AddressType::IpV6,
            },
            Address::Domain(_, _) => AddressType::Domain,
            Address::None => AddressType::None,
        }
    }
}

impl TryFrom<u8> for AddressType {
    type Error = anyhow::Error;

    fn try_from(value: u8) -> result::Result<Self, Self::Error> {
        match value {
            0x00 => Ok(AddressType::Domain),
            0x01 => Ok(AddressType::IpV4),
            0x02 => Ok(AddressType::IpV6),
            0xFF => Ok(AddressType::None),
            _ => bail!(
                "Try to convert Address Type from invalid address type value: {}!",
                value
            ),
        }
    }
}

impl From<AddressType> for u8 {
    fn from(v: AddressType) -> Self {
        v as u8
    }
}

impl fmt::Display for AddressType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AddressType::Domain => write!(f, "Domain"),
            AddressType::IpV4 => write!(f, "IpV4"),
            AddressType::IpV6 => write!(f, "IpV6"),
            AddressType::None => write!(f, "None"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BytesMut;
    use std::io::Cursor;

    #[tokio::test]
    async fn round_trips_all_tuic_address_variants() {
        let cases = vec![
            Address::Socket("198.51.100.7:53".parse().unwrap()),
            Address::Socket("[2001:db8::9]:443".parse().unwrap()),
            Address::Domain("tuic.example".to_string(), 8443),
            Address::None,
        ];

        for expected in cases {
            let mut buf = BytesMut::new();
            expected.write_to_buf(&mut buf);
            let mut cursor = Cursor::new(buf.freeze());
            let decoded = Address::read_from(&mut cursor).await.unwrap();
            assert_eq!(decoded, expected);
        }
    }

    #[tokio::test]
    async fn rejects_empty_tuic_domain() {
        let mut cursor = Cursor::new(vec![0x00, 0x00, 0x00, 0x50]);
        assert!(Address::read_from(&mut cursor).await.is_err());
    }
}
