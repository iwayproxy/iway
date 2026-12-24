pub mod authenticate;
pub mod connect;
pub mod dissociate;
pub mod heartbeat;
pub mod packet;

use anyhow::{Context, Result};
use bytes::{BufMut, Bytes};
use std::{convert::TryFrom, fmt};
use thiserror::Error;
use tokio::io::AsyncRead;

use crate::protocol::tuic::{
    command::{
        authenticate::Authenticate, connect::Connect, dissociate::Dissociate, heartbeat::Heartbeat,
        packet::Packet,
    },
    header::Header,
};

#[derive(Debug)]
pub enum Command {
    Authenticate(Authenticate),
    Connect(Connect),
    Packet(Packet),
    Heartbeat(Heartbeat),
    Dissociate(Dissociate),
}

#[cold]
#[inline(never)]
fn err_parse_bytes(msg: &'static str) -> anyhow::Error {
    anyhow::anyhow!("{msg}")
}

#[cold]
#[inline(never)]
fn err_invalid_version(v: u8) -> anyhow::Error {
    anyhow::anyhow!("Failed to parse version from value: 0x{v:02X}")
}

#[cold]
#[inline(never)]
fn err_invalid_cmd(c: u8) -> anyhow::Error {
    anyhow::anyhow!("Failed to parse CommandType from byte: 0x{c:02x}")
}

impl Command {
    /// Synchronously parses a TUIC command from an in-memory `Bytes` datagram,
    /// slicing packet payloads zero-copy in place without atomic refcount churn.
    #[inline(always)]
    pub fn parse_bytes(bytes: Bytes) -> Result<Self> {
        if bytes.len() < 2 {
            return Err(err_parse_bytes("Truncated TUIC command header"));
        }
        if bytes[0] != 0x05 {
            return Err(err_invalid_version(bytes[0]));
        }
        match bytes[1] {
            0x02 => {
                Packet::parse_bytes(Header::new(CommandType::Packet), bytes, 2).map(Command::Packet)
            }
            0x03 => {
                if bytes.len() != 4 {
                    return Err(err_parse_bytes("Invalid TUIC Dissociate command length"));
                }
                let assoc_id = u16::from_be_bytes([bytes[2], bytes[3]]);
                Ok(Command::Dissociate(Dissociate::new(
                    Header::new(CommandType::Dissociate),
                    assoc_id,
                )))
            }
            0x04 => {
                if bytes.len() != 2 {
                    return Err(err_parse_bytes("Invalid TUIC Heartbeat command length"));
                }
                Ok(Command::Heartbeat(Heartbeat::new(Header::new(
                    CommandType::Heartbeat,
                ))))
            }
            0x00 | 0x01 => Err(err_parse_bytes("Command is not valid in datagram mode")),
            other => Err(err_invalid_cmd(other)),
        }
    }

    pub async fn read_from<R>(mut read: R) -> Result<Self>
    where
        R: AsyncRead + Unpin,
    {
        let header = Header::read_from(&mut read)
            .await
            .context("Failed to read header")?;
        Self::read_body_from(header, read).await
    }

    pub async fn read_body_from<R>(header: Header, mut read: R) -> Result<Self>
    where
        R: AsyncRead + Unpin,
    {
        match &header.command_type() {
            CommandType::Authenticate => Authenticate::read_from(header, &mut read)
                .await
                .map(Command::Authenticate)
                .context("Failed to parse Authenticate command"),
            CommandType::Connect => Connect::read_from(header, &mut read)
                .await
                .map(Command::Connect)
                .context("Failed to parse Connect command"),
            CommandType::Packet => Packet::read_from(header, &mut read)
                .await
                .map(Command::Packet)
                .context("Failed to parse Packet command"),
            CommandType::Dissociate => Dissociate::read_from(header, &mut read)
                .await
                .map(Command::Dissociate)
                .context("Failed to parse Dissociate command"),
            CommandType::Heartbeat => Heartbeat::read_from(header, &mut read)
                .await
                .map(Command::Heartbeat)
                .context("Failed to parse Heartbeat command"),
        }
    }
}

impl fmt::Display for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Command::Connect(c) => write!(f, "{}", c),
            Command::Authenticate(a) => write!(f, "{}", a),
            Command::Packet(p) => write!(f, "{}", p),
            Command::Heartbeat(_) => write!(f, "Heartbeat"),
            Command::Dissociate(_) => write!(f, "Dissociate"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CommandType {
    Authenticate = 0x00,
    Connect = 0x01,
    Packet = 0x02,
    Dissociate = 0x03,
    Heartbeat = 0x04,
}

impl CommandType {
    pub fn write_to<W: BufMut>(&self, w: &mut W) {
        w.put_u8(*self as u8);
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            CommandType::Authenticate => "Authenticate",
            CommandType::Connect => "Connect",
            CommandType::Packet => "Packet",
            CommandType::Dissociate => "Dissociate",
            CommandType::Heartbeat => "Heartbeat",
        }
    }
}

impl TryFrom<u8> for CommandType {
    type Error = CommandTypeError;

    #[inline]
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x00 => Ok(CommandType::Authenticate),
            0x01 => Ok(CommandType::Connect),
            0x02 => Ok(CommandType::Packet),
            0x03 => Ok(CommandType::Dissociate),
            0x04 => Ok(CommandType::Heartbeat),
            _ => Err(CommandTypeError::UnknownCommandType(value)),
        }
    }
}

impl fmt::Display for CommandType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[Command: {}]", self.as_str())
    }
}

#[derive(Debug, Error)]
pub enum CommandTypeError {
    #[error("Unknown command type: 0x{0:02x}")]
    UnknownCommandType(u8),
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    #[test]
    fn parse_bytes_accepts_exact_heartbeat_and_dissociate_and_rejects_trailing_bytes() {
        let hb = Command::parse_bytes(Bytes::from_static(&[0x05, 0x04])).unwrap();
        assert!(matches!(hb, Command::Heartbeat(_)));
        assert!(Command::parse_bytes(Bytes::from_static(&[0x05, 0x04, 0x00])).is_err());

        let dissoc = Command::parse_bytes(Bytes::from_static(&[0x05, 0x03, 0x00, 0x2A])).unwrap();
        match dissoc {
            Command::Dissociate(d) => assert_eq!(d.assoc_id(), 42),
            other => panic!("expected Dissociate, got {other}"),
        }
        assert!(Command::parse_bytes(Bytes::from_static(&[0x05, 0x03, 0x00, 0x2A, 0xFF])).is_err());
        // Truncated Dissociate
        assert!(Command::parse_bytes(Bytes::from_static(&[0x05, 0x03, 0x00])).is_err());
    }

    #[test]
    fn parse_bytes_rejects_truncated_and_invalid_headers() {
        assert!(Command::parse_bytes(Bytes::new()).is_err());
        assert!(Command::parse_bytes(Bytes::from_static(&[0x05])).is_err());
        // Wrong TUIC version
        assert!(Command::parse_bytes(Bytes::from_static(&[0x04, 0x04])).is_err());
        // Unknown command type
        assert!(Command::parse_bytes(Bytes::from_static(&[0x05, 0x7F])).is_err());
        // Truncated Authenticate (needs 50 bytes)
        assert!(Command::parse_bytes(Bytes::from(vec![0x05, 0x00, 1, 2, 3])).is_err());
    }
}
