use anyhow::{Context, Result, bail};
use std::fmt;
use tokio::io::AsyncRead;

use super::address::{Address, AddressType};
use crate::protocol::wire::{BorrowedWireAddr, parse_wire_addr_body};

const CRLF: &[u8] = b"\r\n";
const PASSWORD_HASH_LENGTH: usize = 56;
// Maximum Trojan header size is 56 (hash) + 2 (CRLF) + 1 (cmd) + 1 (atyp) + 1 (len) + 255 (domain) + 2 (port) + 2 (CRLF) = 320 bytes.
// A 4096-byte uninitialized stack buffer captures the full Trojan header plus any pipelined
// inner TLS 1.3 post-quantum ClientHello (~1.8 KiB) or HTTP GET headers in a single read
// (zero heap allocation and zero stack zero-fill) so outbound TCP sends one atomic packet.
const INITIAL_STACK_BUF: usize = 4096;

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

/// Stack-allocated read buffer that tracks the initialized prefix length internally so
/// `as_slice()` can safely expose `&[u8]` without leaking `unsafe` preconditions to callers.
struct StackReadBuf {
    buf: [std::mem::MaybeUninit<u8>; INITIAL_STACK_BUF],
    filled: usize,
}

impl StackReadBuf {
    #[inline]
    fn new() -> Self {
        Self {
            buf: [std::mem::MaybeUninit::<u8>::uninit(); INITIAL_STACK_BUF],
            filled: 0,
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.filled
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        // SAFETY: `self.filled` is initialized to 0 and only incremented by the exact
        // initialized byte count returned by `ReadBuf::uninit(&mut self.buf[self.filled..])`,
        // so `self.filled <= INITIAL_STACK_BUF` and `self.buf[..self.filled]` is initialized.
        unsafe { std::slice::from_raw_parts(self.buf.as_ptr().cast::<u8>(), self.filled) }
    }

    #[inline]
    async fn read_more<R: AsyncRead + Unpin>(&mut self, reader: &mut R) -> std::io::Result<usize> {
        let n = read_into_uninit(reader, &mut self.buf[self.filled..]).await?;
        self.filled += n;
        Ok(n)
    }

    #[inline]
    async fn ensure<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
        needed: usize,
    ) -> Result<bool> {
        while self.filled < needed {
            let n = self
                .read_more(reader)
                .await
                .context("Failed to read Trojan request")?;
            if n == 0 {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

#[inline]
fn is_valid_hash_prefix(slice: &[u8], checked_up_to: usize) -> bool {
    let end = slice.len().min(PASSWORD_HASH_LENGTH);
    slice[checked_up_to..end].iter().all(u8::is_ascii_hexdigit)
        && (slice.len() <= PASSWORD_HASH_LENGTH || slice[PASSWORD_HASH_LENGTH] == CRLF[0])
}

enum FastParseOutcome<F> {
    Complete(Result<ReadTrojanRequest>),
    NeedMore(F),
}

#[inline]
fn try_parse_complete_request<F>(data: &[u8], verify_hash: F) -> FastParseOutcome<F>
where
    F: FnOnce(&[u8]) -> bool,
{
    // Minimum valid Trojan header: 56 (hash) + 2 (CRLF) + 1 (cmd) + 1 (atyp) + 6 (IPv4+port) + 2 (CRLF) = 68 bytes.
    if data.len() < PASSWORD_HASH_LENGTH + CRLF.len() + 2 {
        return FastParseOutcome::NeedMore(verify_hash);
    }
    if &data[PASSWORD_HASH_LENGTH..PASSWORD_HASH_LENGTH + CRLF.len()] != CRLF {
        return FastParseOutcome::Complete(Ok(ReadTrojanRequest::Fallback(data.to_vec())));
    }
    let pos = PASSWORD_HASH_LENGTH + CRLF.len();
    let command = match CommandType::from_u8(data[pos]) {
        Ok(c) => c,
        Err(_) if !verify_hash(&data[..PASSWORD_HASH_LENGTH]) => {
            return FastParseOutcome::Complete(Ok(ReadTrojanRequest::Fallback(data.to_vec())));
        }
        Err(e) => return FastParseOutcome::Complete(Err(e)),
    };
    let addr_type = match AddressType::from_u8(data[pos + 1]) {
        Ok(a) => a,
        Err(_) if !verify_hash(&data[..PASSWORD_HASH_LENGTH]) => {
            return FastParseOutcome::Complete(Ok(ReadTrojanRequest::Fallback(data.to_vec())));
        }
        Err(e) => return FastParseOutcome::Complete(Err(e)),
    };
    let addr_pos = pos + 2;
    let needed_addr_bytes = match addr_type {
        AddressType::IPv4 => 6,
        AddressType::IPv6 => 18,
        AddressType::DomainName => {
            if data.len() < addr_pos + 1 {
                return FastParseOutcome::NeedMore(verify_hash);
            }
            let domain_len = data[addr_pos] as usize;
            if domain_len == 0 {
                return if !verify_hash(&data[..PASSWORD_HASH_LENGTH]) {
                    FastParseOutcome::Complete(Ok(ReadTrojanRequest::Fallback(data.to_vec())))
                } else {
                    FastParseOutcome::Complete(Err(anyhow::anyhow!(
                        "Domain name must not be empty"
                    )))
                };
            }
            1 + domain_len + 2
        }
    };
    let crlf_pos = addr_pos + needed_addr_bytes;
    if data.len() < crlf_pos + CRLF.len() {
        return FastParseOutcome::NeedMore(verify_hash);
    }
    if !verify_hash(&data[..PASSWORD_HASH_LENGTH]) {
        return FastParseOutcome::Complete(Ok(ReadTrojanRequest::Fallback(data.to_vec())));
    }
    let (wire_addr, consumed) = match parse_wire_addr_body(addr_type.wire_kind(), &data[addr_pos..])
    {
        Ok(v) => v,
        Err(e) => return FastParseOutcome::Complete(Err(e)),
    };
    let end_pos = addr_pos + consumed;
    if &data[end_pos..end_pos + CRLF.len()] != CRLF {
        return FastParseOutcome::Complete(Err(anyhow::anyhow!(
            "Invalid trailing CRLF in Trojan request"
        )));
    }
    let payload_start = end_pos + CRLF.len();
    let address = match wire_addr {
        BorrowedWireAddr::Socket(sa) => Address::Socket(sa),
        BorrowedWireAddr::Domain(d, p) => Address::Domain(d.to_string(), p),
    };
    let initial_payload = if payload_start < data.len() {
        data[payload_start..].to_vec()
    } else {
        Vec::new()
    };
    FastParseOutcome::Complete(Ok(ReadTrojanRequest::Request {
        request: TrojanRequest { command, address },
        initial_payload,
    }))
}

#[cold]
async fn read_from_with_verifier_slow<R, F>(
    reader: &mut R,
    buf: &mut StackReadBuf,
    verify_hash: F,
) -> Result<ReadTrojanRequest>
where
    R: AsyncRead + Unpin,
    F: FnOnce(&[u8]) -> bool,
{
    if buf.len() < PASSWORD_HASH_LENGTH + CRLF.len() {
        let mut checked = 0;
        loop {
            let data = buf.as_slice();
            if !is_valid_hash_prefix(data, checked) {
                return Ok(ReadTrojanRequest::Fallback(data.to_vec()));
            }
            if buf.len() >= PASSWORD_HASH_LENGTH + CRLF.len() {
                break;
            }
            checked = buf.len().min(PASSWORD_HASH_LENGTH);
            let n = buf
                .read_more(reader)
                .await
                .context("Failed to read Trojan password hash")?;
            if n == 0 {
                return Ok(ReadTrojanRequest::Fallback(buf.as_slice().to_vec()));
            }
        }
    }

    {
        let data = buf.as_slice();
        if &data[PASSWORD_HASH_LENGTH..PASSWORD_HASH_LENGTH + CRLF.len()] != CRLF
            || !verify_hash(&data[..PASSWORD_HASH_LENGTH])
        {
            return Ok(ReadTrojanRequest::Fallback(data.to_vec()));
        }
    }

    let mut pos = PASSWORD_HASH_LENGTH + CRLF.len();

    if buf.len() < pos + 2 && !buf.ensure(reader, pos + 2).await? {
        bail!("Unexpected EOF while reading Trojan command and address type");
    }

    let command = CommandType::from_u8(buf.as_slice()[pos])?;
    let addr_type = AddressType::from_u8(buf.as_slice()[pos + 1])?;
    pos += 2;

    let needed_addr_bytes = match addr_type {
        AddressType::IPv4 => 6,
        AddressType::IPv6 => 18,
        AddressType::DomainName => {
            if buf.len() < pos + 1 && !buf.ensure(reader, pos + 1).await? {
                bail!("Unexpected EOF while reading Trojan domain length");
            }
            let domain_len = buf.as_slice()[pos] as usize;
            if domain_len == 0 {
                bail!("Domain name must not be empty");
            }
            1 + domain_len + 2
        }
    };
    if buf.len() < pos + needed_addr_bytes && !buf.ensure(reader, pos + needed_addr_bytes).await? {
        bail!("Unexpected EOF while reading Trojan address");
    }
    let (wire_addr, consumed) =
        parse_wire_addr_body(addr_type.wire_kind(), &buf.as_slice()[pos..])?;
    pos += consumed;
    let address = match wire_addr {
        BorrowedWireAddr::Socket(sa) => Address::Socket(sa),
        BorrowedWireAddr::Domain(d, p) => Address::Domain(d.to_string(), p),
    };

    if buf.len() < pos + CRLF.len() && !buf.ensure(reader, pos + CRLF.len()).await? {
        bail!("Unexpected EOF while reading trailing CRLF");
    }
    let data = buf.as_slice();
    if &data[pos..pos + CRLF.len()] != CRLF {
        bail!("Invalid trailing CRLF in Trojan request");
    }
    pos += CRLF.len();

    let initial_payload = if pos < buf.len() {
        data[pos..].to_vec()
    } else {
        Vec::new()
    };
    Ok(ReadTrojanRequest::Request {
        request: TrojanRequest { command, address },
        initial_payload,
    })
}

impl TrojanRequest {
    /// Reads a Trojan request using an uninitialized stack buffer to avoid upfront heap
    /// allocation and stack zero-fill while buffering any non-Trojan prefix for seamless
    /// HTTPS fallback and preserving trailing payload bytes delivered in the initial read.
    ///
    /// Decoupled from concrete authentication stores via the `verify_hash` predicate.
    #[inline]
    pub async fn read_from_with_verifier<R, F>(
        reader: &mut R,
        verify_hash: F,
    ) -> Result<ReadTrojanRequest>
    where
        R: AsyncRead + Unpin,
        F: FnOnce(&[u8]) -> bool,
    {
        let mut buf = StackReadBuf::new();

        let filled = buf
            .read_more(reader)
            .await
            .context("Failed to read initial Trojan bytes")?;
        if filled == 0 {
            return Ok(ReadTrojanRequest::Eof);
        }

        // Fast path (99.9% of connections): complete Trojan header arrived in the first read.
        // Parses synchronously without constructing or polling any extra async sub-futures.
        match try_parse_complete_request(buf.as_slice(), verify_hash) {
            FastParseOutcome::Complete(res) => res,
            FastParseOutcome::NeedMore(verify_hash) => {
                read_from_with_verifier_slow(reader, &mut buf, verify_hash).await
            }
        }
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

    fn verify_secret(hash: &[u8]) -> bool {
        hash.eq_ignore_ascii_case(hash_hex("secret").as_bytes())
    }

    #[tokio::test]
    async fn parses_valid_trojan_request_and_preserves_initial_payload() {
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
        match TrojanRequest::read_from_with_verifier(&mut cursor, verify_secret)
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
        let (mut client, mut server) = tokio::io::duplex(256);
        let probe = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
        client.write_all(probe).await.unwrap();

        let result = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            TrojanRequest::read_from_with_verifier(&mut server, verify_secret),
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
        let mut wire = Vec::new();
        wire.extend_from_slice(hash_hex("wrong").as_bytes());
        wire.extend_from_slice(b"\r\nextra");

        let mut cursor = Cursor::new(wire.clone());
        match TrojanRequest::read_from_with_verifier(&mut cursor, verify_secret)
            .await
            .unwrap()
        {
            ReadTrojanRequest::Fallback(prefix) => assert_eq!(prefix, wire),
            other => panic!("Expected Fallback, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn eof_after_valid_password_hash_errors_instead_of_leaking_hash_to_fallback() {
        let mut wire = Vec::new();
        wire.extend_from_slice(hash_hex("secret").as_bytes());
        wire.extend_from_slice(b"\r\n");

        let mut cursor = Cursor::new(wire);
        let err = TrojanRequest::read_from_with_verifier(&mut cursor, verify_secret)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("Unexpected EOF"));
    }

    #[tokio::test]
    async fn fifty_seven_byte_hex_probe_with_bad_byte_56_falls_back_immediately() {
        let (mut client, mut server) = tokio::io::duplex(256);
        let mut probe = vec![b'a'; PASSWORD_HASH_LENGTH];
        probe.push(b'X'); // byte 56 != '\r'
        client.write_all(&probe).await.unwrap();

        let result = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            TrojanRequest::read_from_with_verifier(&mut server, verify_secret),
        )
        .await
        .expect("57-byte non-CRLF probe must not stall")
        .unwrap();
        match result {
            ReadTrojanRequest::Fallback(prefix) => assert_eq!(prefix, probe),
            other => panic!("Expected Fallback, got {other:?}"),
        }
        drop(client);
    }
}
