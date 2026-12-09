use anyhow::{Context, Result, bail};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt};

use super::address::{Address, AddressType};
use crate::authenticate::trojan::TrojanAuthenticationManager;

const CRLF: &[u8] = b"\r\n";
const PASSWORD_HASH_LENGTH: usize = 56;
// Maximum Trojan header size is 56 (hash) + 2 (CRLF) + 1 (cmd) + 1 (atyp) + 1 (len) + 255 (domain) + 2 (port) + 2 (CRLF) = 320 bytes.
// A 512-byte uninitialized stack buffer always holds the full header plus common initial request payloads with zero heap allocation and zero stack zero-fill.
const INITIAL_STACK_BUF: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CommandType {
    Connect = 0x01,
    UdpAssociate = 0x03,
}

impl CommandType {
    pub fn from_u8(value: u8) -> Result<Self> {
        match value {
            0x01 => Ok(CommandType::Connect),
            0x03 => Ok(CommandType::UdpAssociate),
            _ => bail!("Invalid command type: 0x{:02x}", value),
        }
    }
}

impl fmt::Display for CommandType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CommandType::Connect => write!(f, "CONNECT"),
            CommandType::UdpAssociate => write!(f, "UDP_ASSOCIATE"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrojanRequest {
    pub command: CommandType,
    pub address: Address,
}

#[derive(Debug)]
pub enum ReadTrojanRequest {
    Request {
        request: TrojanRequest,
        initial_payload: Vec<u8>,
    },
    Fallback(Vec<u8>),
    Eof,
}

#[inline]
async fn read_into_uninit<R: AsyncRead + Unpin>(
    reader: &mut R,
    dst: &mut [std::mem::MaybeUninit<u8>],
) -> std::io::Result<usize> {
    std::future::poll_fn(|cx| {
        let mut read_buf = tokio::io::ReadBuf::uninit(dst);
        match std::pin::Pin::new(&mut *reader).poll_read(cx, &mut read_buf) {
            std::task::Poll::Ready(Ok(())) => std::task::Poll::Ready(Ok(read_buf.filled().len())),
            std::task::Poll::Ready(Err(err)) => std::task::Poll::Ready(Err(err)),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    })
    .await
}

#[inline]
fn initialized_slice(buf: &[std::mem::MaybeUninit<u8>; INITIAL_STACK_BUF], filled: usize) -> &[u8] {
    // SAFETY: Caller guarantees `buf[..filled]` was initialized by `read_into_uninit`.
    unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), filled) }
}

#[inline]
async fn ensure_stack_bytes<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [std::mem::MaybeUninit<u8>; INITIAL_STACK_BUF],
    filled: &mut usize,
    needed: usize,
) -> Result<bool> {
    while *filled < needed {
        let n = read_into_uninit(reader, &mut buf[*filled..])
            .await
            .context("Failed to read Trojan request")?;
        if n == 0 {
            return Ok(false);
        }
        *filled += n;
    }
    Ok(true)
}

impl TrojanRequest {
    /// Reads a Trojan request using an uninitialized stack buffer to avoid upfront heap
    /// allocation and stack zero-fill while buffering any non-Trojan prefix for seamless
    /// HTTPS fallback and preserving trailing payload bytes delivered in the initial read.
    pub async fn read_from_with_fallback<R: AsyncRead + Unpin>(
        reader: &mut R,
        auth_manager: &TrojanAuthenticationManager,
    ) -> Result<ReadTrojanRequest> {
        let mut buf = [std::mem::MaybeUninit::<u8>::uninit(); INITIAL_STACK_BUF];

        let mut filled = read_into_uninit(reader, &mut buf)
            .await
            .context("Failed to read initial Trojan bytes")?;
        if filled == 0 {
            return Ok(ReadTrojanRequest::Eof);
        }

        // Slow path only when fewer than 58 bytes arrived in the first read: fail fast on
        // short non-hex HTTPS probes (e.g. `GET / HTTP/1.1\r\n\r\n`) so they never stall.
        if filled < PASSWORD_HASH_LENGTH + CRLF.len() {
            let check_len = filled.min(PASSWORD_HASH_LENGTH);
            if !initialized_slice(&buf, filled)[..check_len]
                .iter()
                .all(u8::is_ascii_hexdigit)
            {
                return Ok(ReadTrojanRequest::Fallback(
                    initialized_slice(&buf, filled).to_vec(),
                ));
            }
            while filled < PASSWORD_HASH_LENGTH + CRLF.len() {
                let n = read_into_uninit(reader, &mut buf[filled..])
                    .await
                    .context("Failed to read Trojan password hash")?;
                if n == 0 {
                    return Ok(ReadTrojanRequest::Fallback(
                        initialized_slice(&buf, filled).to_vec(),
                    ));
                }
                let prev_check = filled.min(PASSWORD_HASH_LENGTH);
                filled += n;
                let next_check = filled.min(PASSWORD_HASH_LENGTH);
                if !initialized_slice(&buf, filled)[prev_check..next_check]
                    .iter()
                    .all(u8::is_ascii_hexdigit)
                {
                    return Ok(ReadTrojanRequest::Fallback(
                        initialized_slice(&buf, filled).to_vec(),
                    ));
                }
            }
        }

        {
            let data = initialized_slice(&buf, filled);
            if &data[PASSWORD_HASH_LENGTH..PASSWORD_HASH_LENGTH + CRLF.len()] != CRLF
                || !auth_manager.verify_password_hash_bytes(&data[..PASSWORD_HASH_LENGTH])
            {
                return Ok(ReadTrojanRequest::Fallback(data.to_vec()));
            }
        }

        let mut pos = PASSWORD_HASH_LENGTH + CRLF.len();

        if !ensure_stack_bytes(reader, &mut buf, &mut filled, pos + 2).await? {
            return Ok(ReadTrojanRequest::Fallback(
                initialized_slice(&buf, filled).to_vec(),
            ));
        }

        let command = CommandType::from_u8(initialized_slice(&buf, filled)[pos])?;
        pos += 1;

        let addr_type = AddressType::from_u8(initialized_slice(&buf, filled)[pos])?;
        pos += 1;

        let address = match addr_type {
            AddressType::IPv4 => {
                if !ensure_stack_bytes(reader, &mut buf, &mut filled, pos + 6).await? {
                    bail!("Unexpected EOF while reading IPv4 Trojan address");
                }
                let data = initialized_slice(&buf, filled);
                let ip = IpAddr::V4(Ipv4Addr::new(
                    data[pos],
                    data[pos + 1],
                    data[pos + 2],
                    data[pos + 3],
                ));
                let port = u16::from_be_bytes([data[pos + 4], data[pos + 5]]);
                pos += 6;
                Address::Socket(SocketAddr::new(ip, port))
            }
            AddressType::IPv6 => {
                if !ensure_stack_bytes(reader, &mut buf, &mut filled, pos + 18).await? {
                    bail!("Unexpected EOF while reading IPv6 Trojan address");
                }
                let data = initialized_slice(&buf, filled);
                let octets: [u8; 16] = data[pos..pos + 16].try_into().expect("16 bytes");
                let ip = IpAddr::V6(Ipv6Addr::from(octets));
                let port = u16::from_be_bytes([data[pos + 16], data[pos + 17]]);
                pos += 18;
                Address::Socket(SocketAddr::new(ip, port))
            }
            AddressType::DomainName => {
                if !ensure_stack_bytes(reader, &mut buf, &mut filled, pos + 1).await? {
                    bail!("Unexpected EOF while reading Trojan domain length");
                }
                let domain_len = initialized_slice(&buf, filled)[pos] as usize;
                if domain_len == 0 {
                    bail!("Domain name must not be empty");
                }
                pos += 1;
                if !ensure_stack_bytes(reader, &mut buf, &mut filled, pos + domain_len + 2).await? {
                    bail!("Unexpected EOF while reading Trojan domain address");
                }
                let data = initialized_slice(&buf, filled);
                let domain = std::str::from_utf8(&data[pos..pos + domain_len])
                    .context("Invalid domain name encoding")?
                    .to_string();
                let port = u16::from_be_bytes([data[pos + domain_len], data[pos + domain_len + 1]]);
                pos += domain_len + 2;
                Address::Domain(domain, port)
            }
        };

        if !ensure_stack_bytes(reader, &mut buf, &mut filled, pos + CRLF.len()).await? {
            bail!("Unexpected EOF while reading trailing CRLF");
        }
        let data = initialized_slice(&buf, filled);
        if &data[pos..pos + CRLF.len()] != CRLF {
            bail!("Invalid trailing CRLF in Trojan request");
        }
        pos += CRLF.len();

        let initial_payload = if pos < filled {
            data[pos..filled].to_vec()
        } else {
            Vec::new()
        };
        Ok(ReadTrojanRequest::Request {
            request: TrojanRequest { command, address },
            initial_payload,
        })
    }

    pub async fn read_from<R: AsyncRead + Unpin>(
        reader: &mut R,
        auth_manager: &TrojanAuthenticationManager,
    ) -> Result<Option<Self>> {
        let mut hash_buf = [0u8; PASSWORD_HASH_LENGTH];
        match reader.read_exact(&mut hash_buf).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Ok(None);
            }
            Err(e) => {
                return Err(e).context("Failed to read password hash");
            }
        }

        let mut crlf = [0u8; 2];
        match reader.read_exact(&mut crlf).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e).context("Failed to read CRLF after hash"),
        }

        if crlf != *CRLF {
            return Ok(None);
        }

        if !auth_manager.verify_password_hash_bytes(&hash_buf) {
            return Ok(None);
        }

        let cmd_byte = match reader.read_u8().await {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e).context("Failed to read command type"),
        };

        let command = CommandType::from_u8(cmd_byte)?;
        let address = Address::read_from(reader).await?;

        let mut end_crlf = [0u8; 2];
        match reader.read_exact(&mut end_crlf).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e).context("Failed to read CRLF after request"),
        }

        if end_crlf != *CRLF {
            return Ok(None);
        }

        Ok(Some(TrojanRequest { command, address }))
    }
}

impl fmt::Display for TrojanRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TrojanRequest({} -> {})", self.command, self.address)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha224};
    use std::io::Cursor;
    use tokio::io::AsyncWriteExt;

    fn hash_hex(password: &str) -> String {
        let mut hasher = Sha224::new();
        hasher.update(password.as_bytes());
        hex::encode(hasher.finalize())
    }

    #[tokio::test]
    async fn parses_valid_trojan_request_and_preserves_initial_payload() {
        let auth = TrojanAuthenticationManager::new(vec!["secret".to_string()]);
        let mut wire = Vec::new();
        wire.extend_from_slice(hash_hex("secret").as_bytes());
        wire.extend_from_slice(b"\r\n");
        wire.push(CommandType::Connect as u8);
        wire.push(AddressType::DomainName as u8);
        wire.push(11);
        wire.extend_from_slice(b"example.com");
        wire.extend_from_slice(&443u16.to_be_bytes());
        wire.extend_from_slice(b"\r\n");
        wire.extend_from_slice(b"GET / HTTP/1.1\r\n\r\n");

        let mut cursor = Cursor::new(wire);
        match TrojanRequest::read_from_with_fallback(&mut cursor, &auth)
            .await
            .unwrap()
        {
            ReadTrojanRequest::Request {
                request,
                initial_payload,
            } => {
                assert_eq!(request.command, CommandType::Connect);
                assert_eq!(
                    request.address,
                    Address::Domain("example.com".to_string(), 443)
                );
                assert_eq!(initial_payload, b"GET / HTTP/1.1\r\n\r\n");
            }
            other => panic!("Expected Request, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn short_https_probe_falls_back_without_stalling() {
        let auth = TrojanAuthenticationManager::new(vec!["secret".to_string()]);
        let (mut client, mut server) = tokio::io::duplex(256);
        let probe = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
        client.write_all(probe).await.unwrap();

        let result = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            TrojanRequest::read_from_with_fallback(&mut server, &auth),
        )
        .await
        .expect("short HTTPS probe must not stall")
        .unwrap();

        match result {
            ReadTrojanRequest::Fallback(prefix) => assert_eq!(prefix, probe),
            other => panic!("Expected Fallback, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn wrong_password_returns_full_prefix_for_fallback() {
        let auth = TrojanAuthenticationManager::new(vec!["secret".to_string()]);
        let mut wire = Vec::new();
        wire.extend_from_slice(hash_hex("wrong").as_bytes());
        wire.extend_from_slice(b"\r\nextra");

        let mut cursor = Cursor::new(wire.clone());
        match TrojanRequest::read_from_with_fallback(&mut cursor, &auth)
            .await
            .unwrap()
        {
            ReadTrojanRequest::Fallback(prefix) => assert_eq!(prefix, wire),
            other => panic!("Expected Fallback, got {other:?}"),
        }
    }
}
