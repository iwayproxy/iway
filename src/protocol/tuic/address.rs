use std::{
    fmt,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    result,
};

use anyhow::{Context, Result};
use bytes::BufMut;
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::protocol::wire::{
    BorrowedWireAddr, OwnedWireAddr, WireAddrKind, parse_wire_addr_body, read_wire_addr_body,
    write_domain_body, write_socket_addr_body,
};

type Port = u16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Address {
    Socket(SocketAddr),
    Domain(String, Port),
    None,
}

#[inline]
fn truncated_domain_len(domain: &str) -> usize {
    // Truncate at a valid UTF-8 char boundary <= 255 bytes so encoded frames
    // always remain valid UTF-8 when decoded.
    let mut len = domain.len().min(u8::MAX as usize);
    while len > 0 && !domain.is_char_boundary(len) {
        len -= 1;
    }
    len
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
    #[inline]
    pub fn encoded_len(&self) -> usize {
        match self {
            Address::Socket(SocketAddr::V4(_)) => 1 + 4 + 2,
            Address::Socket(SocketAddr::V6(_)) => 1 + 16 + 2,
            Address::Domain(domain, _) => {
                let len = truncated_domain_len(domain);
                if len == 0 { 1 } else { 1 + 1 + len + 2 }
            }
            Address::None => 1,
        }
    }

    /// Encodes the address strictly, rejecting empty or `> 255`-byte domains instead of
    /// silently truncating destination hostnames.
    pub fn try_write_to_buf<B: BufMut>(&self, buf: &mut B) -> Result<()> {
        match self {
            Address::Socket(sa) => {
                let tag = if sa.is_ipv4() {
                    AddressType::IpV4
                } else {
                    AddressType::IpV6
                };
                buf.put_u8(tag as u8);
                write_socket_addr_body(*sa, buf);
            }
            Address::Domain(domain, port) => {
                let bytes = domain.as_bytes();
                if bytes.is_empty() {
                    anyhow::bail!("TUIC domain address must not be empty");
                }
                if bytes.len() > u8::MAX as usize {
                    anyhow::bail!(
                        "TUIC domain address exceeds 255 bytes ({} bytes)",
                        bytes.len()
                    );
                }
                buf.put_u8(AddressType::Domain as u8);
                write_domain_body(bytes, *port, buf);
            }
            Address::None => buf.put_u8(AddressType::None as u8),
        }
        Ok(())
    }

    /// Infallible wire encoder that truncates `> 255`-byte domains at a valid UTF-8 boundary
    /// and maps empty domains to `AddressType::None` so it never emits an unparseable frame.
    pub fn write_to_buf<B: BufMut>(&self, buf: &mut B) {
        match self {
            Address::Socket(sa) => {
                let tag = if sa.is_ipv4() {
                    AddressType::IpV4
                } else {
                    AddressType::IpV6
                };
                buf.put_u8(tag as u8);
                write_socket_addr_body(*sa, buf);
            }
            Address::Domain(domain, port) => {
                let len = truncated_domain_len(domain);
                if len == 0 {
                    buf.put_u8(AddressType::None as u8);
                } else {
                    buf.put_u8(AddressType::Domain as u8);
                    write_domain_body(&domain.as_bytes()[..len], *port, buf);
                }
            }
            Address::None => buf.put_u8(AddressType::None as u8),
        }
    }

    /// Synchronously parses a TUIC address from a byte slice, returning `(Address, bytes_consumed)`.
    #[inline(always)]
    pub fn parse_slice(buf: &[u8]) -> Result<(Self, usize)> {
        let Some(&type_byte) = buf.first() else {
            return Err(err_eof_addr_type());
        };
        match type_byte {
            0x01 => {
                if buf.len() < 7 {
                    return Err(err_eof_addr_body("Unexpected EOF reading IPv4 address"));
                }
                let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
                let port = u16::from_be_bytes([buf[5], buf[6]]);
                Ok((
                    Address::Socket(SocketAddr::V4(SocketAddrV4::new(ip, port))),
                    7,
                ))
            }
            0xFF => Ok((Address::None, 1)),
            0x00 => {
                let (wire_addr, consumed) = parse_wire_addr_body(WireAddrKind::Domain, &buf[1..])?;
                let BorrowedWireAddr::Domain(d, p) = wire_addr else {
                    unreachable!()
                };
                Ok((Address::Domain(d.to_owned(), p), 1 + consumed))
            }
            0x02 => {
                if buf.len() < 19 {
                    return Err(err_eof_addr_body("Unexpected EOF reading IPv6 address"));
                }
                let octets: [u8; 16] = buf[1..17].try_into().expect("16 bytes");
                let port = u16::from_be_bytes([buf[17], buf[18]]);
                Ok((
                    Address::Socket(SocketAddr::V6(SocketAddrV6::new(
                        Ipv6Addr::from(octets),
                        port,
                        0,
                        0,
                    ))),
                    19,
                ))
            }
            other => Err(err_invalid_addr_type(other)),
        }
    }

    pub async fn read_from<R>(read: &mut R) -> Result<Self>
    where
        R: AsyncRead + Unpin,
    {
        let Some(kind) = AddressType::read_from(read).await?.wire_kind() else {
            return Ok(Address::None);
        };
        Ok(read_wire_addr_body(kind, read).await?.into())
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
    #[inline]
    pub(crate) const fn wire_kind(self) -> Option<WireAddrKind> {
        match self {
            AddressType::Domain => Some(WireAddrKind::Domain),
            AddressType::IpV4 => Some(WireAddrKind::IpV4),
            AddressType::IpV6 => Some(WireAddrKind::IpV6),
            AddressType::None => None,
        }
    }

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

#[cold]
#[inline(never)]
fn err_eof_addr_type() -> anyhow::Error {
    anyhow::anyhow!("Unexpected EOF reading TUIC address type")
}

#[cold]
#[inline(never)]
fn err_eof_addr_body(msg: &'static str) -> anyhow::Error {
    anyhow::anyhow!("{msg}")
}

#[cold]
#[inline(never)]
fn err_invalid_addr_type(value: u8) -> anyhow::Error {
    anyhow::anyhow!("Try to convert Address Type from invalid address type value: {value}!")
}

impl TryFrom<u8> for AddressType {
    type Error = anyhow::Error;

    #[inline(always)]
    fn try_from(value: u8) -> result::Result<Self, Self::Error> {
        match value {
            0x00 => Ok(AddressType::Domain),
            0x01 => Ok(AddressType::IpV4),
            0x02 => Ok(AddressType::IpV6),
            0xFF => Ok(AddressType::None),
            _ => Err(err_invalid_addr_type(value)),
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

    #[test]
    fn try_write_to_buf_rejects_empty_and_oversized_domains() {
        let mut buf = BytesMut::new();
        assert!(
            Address::Domain(String::new(), 443)
                .try_write_to_buf(&mut buf)
                .is_err()
        );
        assert!(
            Address::Domain("a".repeat(256), 443)
                .try_write_to_buf(&mut buf)
                .is_err()
        );
        assert!(buf.is_empty());

        Address::Domain("a".repeat(255), 443)
            .try_write_to_buf(&mut buf)
            .unwrap();
        let (decoded, consumed) = Address::parse_slice(&buf).unwrap();
        assert_eq!(consumed, buf.len());
        assert_eq!(decoded, Address::Domain("a".repeat(255), 443));
    }

    #[test]
    fn parse_slice_rejects_truncated_and_unknown_variants() {
        assert!(Address::parse_slice(&[]).is_err());
        assert!(Address::parse_slice(&[0x7F]).is_err());
        // Truncated IPv4 (needs 7 bytes)
        assert!(Address::parse_slice(&[0x01, 127, 0, 0, 1, 0]).is_err());
        // Truncated IPv6 (needs 19 bytes)
        assert!(Address::parse_slice(&[0x02; 18]).is_err());
        // Truncated Domain (missing port bytes)
        assert!(Address::parse_slice(&[0x00, 0x03, b'a', b'b', b'c', 0x00]).is_err());
    }
}
