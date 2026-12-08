use anyhow::{Context, Result};
use std::fmt;

use bytes::BufMut;
use tokio::io::{AsyncRead, AsyncReadExt};

use super::{command::CommandType, version::Version};

#[derive(Debug)]
pub struct Header {
    version: Version,
    command_type: CommandType,
}
impl Header {
    pub fn new(command_type: CommandType) -> Self {
        Self {
            version: Version::V5,
            command_type,
        }
    }

    pub fn command_type(&self) -> &CommandType {
        &self.command_type
    }

    pub fn write_to<W: BufMut>(&self, w: &mut W) {
        self.version.write_to(w);
        self.command_type.write_to(w);
    }

    pub async fn read_from<R>(read: &mut R) -> Result<Self>
    where
        R: AsyncRead + Unpin,
    {
        let mut buf = [0u8; 2];
        read.read_exact(&mut buf)
            .await
            .context("Failed to read TUIC header")?;
        let version = Version::try_from(buf[0])
            .with_context(|| format!("Failed to parse version from value: 0x{:02X}", buf[0]))?;
        let command_type = CommandType::try_from(buf[1])
            .with_context(|| format!("Failed to parse command type from byte: 0x{:02x}", buf[1]))?;

        Ok(Self {
            version,
            command_type,
        })
    }
}

impl fmt::Display for Header {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.version, self.command_type)
    }
}
