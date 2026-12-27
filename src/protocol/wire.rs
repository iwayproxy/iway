use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{Context, Result, bail};
use bytes::BufMut;
use tokio::io::{AsyncRead, AsyncReadExt};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WireAddrKind {
    IpV4,
    IpV6,
    Domain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BorrowedWireAddr<'a> {
    Socket(SocketAddr),
    Domain(&'a str, u16),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OwnedWireAddr {
    Socket(SocketAddr),
    Domain(String, u16),
}

#[cold]
#[inline(never)]
fn err_wire_addr(msg: &'static str) -> anyhow::Error {
    anyhow::anyhow!("{msg}")
}

#[inline(always)]
fn has_ascii_control(bytes: &[u8]) -> bool {
    bytes.iter().any(|&b| b < 0x20 || b == 0x7f)
}

/// Parses the body of a wire-encoded address (immediately after the 1-byte address type tag)
/// from `body`, returning `(address, bytes_consumed)`.
#[inline(always)]
pub(crate) fn parse_wire_addr_body(
    kind: WireAddrKind,
    body: &[u8],
) -> Result<(BorrowedWireAddr<'_>, usize)> {
    match kind {
        WireAddrKind::IpV4 => {
            if body.len() < 6 {
                return Err(err_wire_addr("Unexpected EOF reading IPv4 address"));
            }
            let ip = Ipv4Addr::new(body[0], body[1], body[2], body[3]);
            let port = u16::from_be_bytes([body[4], body[5]]);
            Ok((
                BorrowedWireAddr::Socket(SocketAddr::new(IpAddr::V4(ip), port)),
                6,
            ))
        }
        WireAddrKind::IpV6 => {
            if body.len() < 18 {
                return Err(err_wire_addr("Unexpected EOF reading IPv6 address"));
            }
            let octets: [u8; 16] = body[..16].try_into().expect("16 bytes");
            let port = u16::from_be_bytes([body[16], body[17]]);
            Ok((
                BorrowedWireAddr::Socket(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port)),
                18,
            ))
        }
        WireAddrKind::Domain => {
            let Some(&len_u8) = body.first() else {
                return Err(err_wire_addr("Unexpected EOF reading domain length"));
            };
            let len = len_u8 as usize;
            if len == 0 {
                return Err(err_wire_addr("Domain name must not be empty"));
            }
            let total = 1 + len + 2;
            if body.len() < total {
                return Err(err_wire_addr("Unexpected EOF reading domain address"));
            }
            let raw = &body[1..1 + len];
            if has_ascii_control(raw) {
                return Err(err_wire_addr("Domain name contains control characters"));
            }
            let domain = match std::str::from_utf8(raw) {
                Ok(s) => s,
                Err(_) => return Err(err_wire_addr("Invalid domain name encoding")),
            };
            let port = u16::from_be_bytes([body[1 + len], body[2 + len]]);
            Ok((BorrowedWireAddr::Domain(domain, port), total))
        }
    }
}

/// Asynchronously reads the body of a wire-encoded address (after the 1-byte address type tag).
pub(crate) async fn read_wire_addr_body<R: AsyncRead + Unpin>(
    kind: WireAddrKind,
    reader: &mut R,
) -> Result<OwnedWireAddr> {
    match kind {
        WireAddrKind::IpV4 => {
            let mut buf = [0u8; 6];
            reader
                .read_exact(&mut buf)
                .await
                .context("Failed to read IPv4 address and port")?;
            let ip = IpAddr::V4(Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]));
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Ok(OwnedWireAddr::Socket(SocketAddr::new(ip, port)))
        }
        WireAddrKind::IpV6 => {
            let mut buf = [0u8; 18];
            reader
                .read_exact(&mut buf)
                .await
                .context("Failed to read IPv6 address and port")?;
            let octets: [u8; 16] = buf[..16].try_into().expect("16 bytes");
            let ip = IpAddr::V6(Ipv6Addr::from(octets));
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            Ok(OwnedWireAddr::Socket(SocketAddr::new(ip, port)))
        }
        WireAddrKind::Domain => {
            let len = reader
                .read_u8()
                .await
                .context("Failed to read domain name length")? as usize;
            if len == 0 {
                bail!("Domain name must not be empty");
            }
            // Read and validate UTF-8 on the stack (max 255 + 2 = 257 bytes) before allocating
            // the exact-sized `String`, avoiding heap allocation on malformed domains.
            let mut stack_buf = [0u8; 257];
            let slice = &mut stack_buf[..len + 2];
            reader
                .read_exact(slice)
                .await
                .context("Failed to read domain name and port")?;
            if has_ascii_control(&slice[..len]) {
                bail!("Domain name contains control characters");
            }
            let domain = std::str::from_utf8(&slice[..len])
                .context("Invalid domain name encoding")?
                .to_owned();
            let port = u16::from_be_bytes([slice[len], slice[len + 1]]);
            Ok(OwnedWireAddr::Domain(domain, port))
        }
    }
}

#[inline]
pub(crate) fn write_socket_addr_body<B: BufMut>(addr: SocketAddr, buf: &mut B) {
    match addr {
        SocketAddr::V4(v4) => {
            buf.put_slice(&v4.ip().octets());
            buf.put_u16(v4.port());
        }
        SocketAddr::V6(v6) => {
            buf.put_slice(&v6.ip().octets());
            buf.put_u16(v6.port());
        }
    }
}

#[inline]
pub(crate) fn write_domain_body<B: BufMut>(domain_bytes: &[u8], port: u16, buf: &mut B) {
    debug_assert!(domain_bytes.len() <= u8::MAX as usize);
    buf.put_u8(domain_bytes.len() as u8);
    buf.put_slice(domain_bytes);
    buf.put_u16(port);
}
