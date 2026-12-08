use anyhow::{Context, Result, anyhow, bail};
use bytes::BufMut;
use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::net::{
    dns::{lookup_cached, lookup_cached_all, resolve_host},
    util::normalize_local_addr,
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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Address {
    Socket(SocketAddr),
    Domain(String, u16),
}

impl Address {
    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let addr_type_byte = reader
            .read_u8()
            .await
            .context("Failed to read address type")?;
        let addr_type = AddressType::from_u8(addr_type_byte)?;
        let address = match addr_type {
            AddressType::IPv4 => {
                let mut buf = [0u8; 6];
                reader
                    .read_exact(&mut buf)
                    .await
                    .context("Failed to read IPv4 address and port")?;
                let ip = IpAddr::V4(Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]));
                let port = u16::from_be_bytes([buf[4], buf[5]]);
                Address::Socket(SocketAddr::new(ip, port))
            }
            AddressType::DomainName => {
                let len = reader
                    .read_u8()
                    .await
                    .context("Failed to read domain name length")?;
                if len == 0 {
                    bail!("Domain name must not be empty");
                }
                let mut buf = vec![0u8; len as usize + 2];
                reader
                    .read_exact(&mut buf)
                    .await
                    .context("Failed to read domain name and port")?;
                let port = u16::from_be_bytes([buf[len as usize], buf[len as usize + 1]]);
                buf.truncate(len as usize);
                let domain = String::from_utf8(buf).context("Invalid domain name encoding")?;
                Address::Domain(domain, port)
            }
            AddressType::IPv6 => {
                let mut buf = [0u8; 18];
                reader
                    .read_exact(&mut buf)
                    .await
                    .context("Failed to read IPv6 address and port")?;
                let octets: [u8; 16] = buf[..16].try_into().expect("16 bytes");
                let ip = IpAddr::V6(Ipv6Addr::from(octets));
                let port = u16::from_be_bytes([buf[16], buf[17]]);
                Address::Socket(SocketAddr::new(ip, port))
            }
        };

        Ok(address)
    }

    pub fn write_to_buf<B: BufMut>(&self, buf: &mut B) -> Result<()> {
        match self {
            Address::Socket(SocketAddr::V4(address)) => {
                buf.put_u8(AddressType::IPv4 as u8);
                buf.put_slice(&address.ip().octets());
                buf.put_u16(address.port());
            }
            Address::Socket(SocketAddr::V6(address)) => {
                buf.put_u8(AddressType::IPv6 as u8);
                buf.put_slice(&address.ip().octets());
                buf.put_u16(address.port());
            }
            Address::Domain(domain, port) => {
                let domain_bytes = domain.as_bytes();
                if domain_bytes.is_empty() {
                    bail!("Domain name must not be empty");
                }
                let len =
                    u8::try_from(domain_bytes.len()).context("Domain name exceeds 255 bytes")?;
                buf.put_u8(AddressType::DomainName as u8);
                buf.put_u8(len);
                buf.put_slice(domain_bytes);
                buf.put_u16(*port);
            }
        }
        Ok(())
    }

    /// Zero-allocation synchronous resolution for IP literals and DNS-cached domains.
    pub fn resolve_cached(&self) -> Option<SocketAddr> {
        match self {
            Address::Socket(addr) => Some(normalize_local_addr(*addr)),
            Address::Domain(domain, port) => lookup_cached(domain, *port),
        }
    }

    /// Synchronous lookup returning all cached `SocketAddr`s for Happy Eyeballs dialing.
    pub fn resolve_cached_all(&self) -> Option<Vec<SocketAddr>> {
        match self {
            Address::Socket(addr) => Some(vec![normalize_local_addr(*addr)]),
            Address::Domain(domain, port) => lookup_cached_all(domain, *port),
        }
    }

    pub async fn to_socket_addrs(&self) -> Result<SocketAddr> {
        if let Some(addr) = self.resolve_cached() {
            return Ok(addr);
        }
        self.resolve_socket_addrs()
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| anyhow!("no addresses found"))
    }

    pub async fn resolve_socket_addrs(&self) -> Result<Vec<SocketAddr>> {
        match self {
            Address::Socket(addr) => Ok(vec![normalize_local_addr(*addr)]),
            Address::Domain(domain, port) => resolve_host(domain, *port).await,
        }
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
