use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use anyhow::{Context, Result};
use bytes::{BufMut, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt};

type Port = u16;

#[derive(Debug, Clone)]
pub enum Address {
    Socket(SocketAddr),
    Domain(String, Port),
    None,
}

impl Address {
    #[allow(dead_code)]
    pub fn write_to_buf<B: BufMut>(&self, _unused_buf: &mut B) {
        // kept for protocol helpers; might be unused in current build
        match self {
            Address::Socket(socket_addr) => match socket_addr {
                SocketAddr::V4(v4) => {
                    _unused_buf.put_u8(AddressType::IpV4 as u8);
                    let octets = v4.ip().octets();
                    _unused_buf.put_slice(&octets);
                    _unused_buf.put_u16(v4.port());
                }
                SocketAddr::V6(v6) => {
                    _unused_buf.put_u8(AddressType::IpV6 as u8);
                    let segments = v6.ip().octets();
                    _unused_buf.put_slice(&segments);
                    _unused_buf.put_u16(v6.port());
                }
            },
            Address::Domain(domain, port) => {
                _unused_buf.put_u8(AddressType::Domain as u8);
                let domain_bytes = domain.as_bytes();
                _unused_buf.put_u8(domain_bytes.len() as u8);
                _unused_buf.put_slice(domain_bytes);
                _unused_buf.put_u16(*port);
            }
            Address::None => _unused_buf.put_u8(AddressType::None as u8),
        }
    }
    #[allow(dead_code)]
    pub async fn read_from<R>(read: &mut R) -> Result<Self>
    where
        R: AsyncRead + Unpin,
    {
        let address_type = AddressType::read_from(read).await?;

        match address_type {
            AddressType::Domain => {
                let len = read.read_u8().await?;

                let mut domain_buf = BytesMut::with_capacity(len as usize);
                domain_buf.resize(len as usize, 0);
                read.read_exact(&mut domain_buf).await?;

                let address = String::from_utf8(domain_buf.to_vec())?;

                let port = read.read_u16().await?;

                Ok(Address::Domain(address, port))
            }
            AddressType::IpV4 => {
                let mut octets = [0u8; 4];
                read.read_exact(&mut octets).await?;
                let port = read.read_u16().await?;
                let socket_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port);
                Ok(Address::Socket(socket_addr))
            }
            AddressType::IpV6 => {
                let mut octets = [0u8; 16];
                read.read_exact(&mut octets).await?;
                let port = read.read_u16().await?;
                let socket_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port);
                Ok(Address::Socket(socket_addr))
            }
            AddressType::None => Ok(Address::None),
        }
    }

    // Parse from an in-memory byte slice (frame payload).
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        if data.is_empty() {
            return Ok(Address::None);
        }
        let t = data[0];
        match AddressType::try_from(t) {
            Ok(AddressType::Domain) => {
                if data.len() < 2 {
                    return Err(anyhow::anyhow!("invalid domain address"));
                }
                let len = data[1] as usize;
                if data.len() < 2 + len + 2 {
                    return Err(anyhow::anyhow!("invalid domain address length"));
                }
                let domain = String::from_utf8(data[2..2 + len].to_vec())?;
                let port_idx = 2 + len;
                let port = u16::from_be_bytes([data[port_idx], data[port_idx + 1]]);
                Ok(Address::Domain(domain, port))
            }
            Ok(AddressType::IpV4) => {
                if data.len() < 1 + 4 + 2 {
                    return Err(anyhow::anyhow!("invalid ipv4 address"));
                }
                let octets = [data[1], data[2], data[3], data[4]];
                let port = u16::from_be_bytes([data[5], data[6]]);
                Ok(Address::Socket(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::from(octets)),
                    port,
                )))
            }
            Ok(AddressType::IpV6) => {
                if data.len() < 1 + 16 + 2 {
                    return Err(anyhow::anyhow!("invalid ipv6 address"));
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&data[1..17]);
                let port = u16::from_be_bytes([data[17], data[18]]);
                Ok(Address::Socket(SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(octets)),
                    port,
                )))
            }
            Ok(AddressType::None) => Ok(Address::None),
            Err(e) => Err(e),
        }
    }

    // Resolve to a SocketAddr (performs DNS lookup for Domain); returns None if cannot resolve
    pub async fn to_socket_address(&self) -> Option<SocketAddr> {
        match self {
            Address::Socket(s) => Some(*s),
            Address::Domain(domain, port) => {
                let query = format!("{}:{}", domain, port);
                if let Ok(mut addrs) = tokio::net::lookup_host(query).await {
                    return addrs.next();
                }
                None
            }
            Address::None => None,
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
}

impl TryFrom<u8> for AddressType {
    type Error = anyhow::Error;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x00 => Ok(AddressType::Domain),
            0x01 => Ok(AddressType::IpV4),
            0x02 => Ok(AddressType::IpV6),
            0xFF => Ok(AddressType::None),
            _ => Err(anyhow::anyhow!("Invalid address type: {}", value)),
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
