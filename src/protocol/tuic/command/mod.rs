pub mod authenticate;
pub mod connect;
pub mod dissociate;
pub mod heartbeat;
pub mod packet;

use anyhow::{Context, Result};
use bytes::{BufMut, Bytes};
use std::{convert::TryFrom, fmt};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::protocol::tuic::{
    command::{
        authenticate::Authenticate, connect::Connect, dissociate::Dissociate, heartbeat::Heartbeat,
        packet::Packet,
    },
    header::Header,
    version::Version,
};

#[derive(Debug)]
pub enum Command {
    Authenticate(Authenticate),
    Connect(Connect),
    Packet(Packet),
    Heartbeat(Heartbeat),
    Dissociate(Dissociate),
}

impl Command {
    /// Synchronously parses a TUIC command from an in-memory `Bytes` datagram,
    /// slicing packet payloads zero-copy without allocating a second buffer.
    pub fn parse_bytes(bytes: Bytes) -> Result<Self> {
        if bytes.len() < 2 {
            anyhow::bail!("Truncated TUIC command header");
        }
        let _version = Version::try_from(bytes[0])
            .with_context(|| format!("Failed to parse version from value: 0x{:02X}", bytes[0]))?;
        let command_type = CommandType::try_from(bytes[1]).with_context(|| {
            format!("Failed to parse CommandType from byte: 0x{:02x}", bytes[1])
        })?;
        let header = Header::new(command_type);

        match header.command_type() {
            CommandType::Packet => Packet::parse_bytes(header, bytes, 2)
                .map(Command::Packet)
                .context("Failed to parse Packet command"),
            CommandType::Dissociate => {
                if bytes.len() < 4 {
                    anyhow::bail!("Truncated TUIC Dissociate command");
                }
                let assoc_id = u16::from_be_bytes([bytes[2], bytes[3]]);
                Ok(Command::Dissociate(Dissociate::new(header, assoc_id)))
            }
            CommandType::Heartbeat => Ok(Command::Heartbeat(Heartbeat::new(header))),
            CommandType::Authenticate | CommandType::Connect => {
                anyhow::bail!(
                    "Command {} is not valid in datagram mode",
                    header.command_type()
                )
            }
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

#[derive(Debug)]
#[repr(u8)]
pub enum CommandType {
    Authenticate = 0x00,
    Connect = 0x01,
    Packet = 0x02,
    Dissociate = 0x03,
    Heartbeat = 0x04,
}

impl CommandType {
    pub async fn read_from<R>(r: &mut R) -> Result<Self>
    where
        R: AsyncRead + Unpin,
    {
        let value = r
            .read_u8()
            .await
            .context("Failed to read command type from stream")?;
        CommandType::try_from(value).context(format!(
            "Failed to parse CommandType from byte: 0x{value:02x}"
        ))
    }

    pub fn write_to<W: BufMut>(&self, w: &mut W) {
        let v = match self {
            CommandType::Authenticate => 0x00,
            CommandType::Connect => 0x01,
            CommandType::Packet => 0x02,
            CommandType::Dissociate => 0x03,
            CommandType::Heartbeat => 0x04,
        };
        w.put_u8(v);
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
