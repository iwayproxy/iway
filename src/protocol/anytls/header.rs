use anyhow::{Context, Result};
use std::fmt;

use bytes::BufMut;
use tokio::io::AsyncRead;

use super::version::Version;

#[allow(dead_code)]
#[derive(Debug)]
pub struct Header {
    version: Version,
    // simple placeholder for future command type / flags
    pub flags: u8,
}

#[allow(dead_code)]
impl Header {
    pub fn new(flags: u8) -> Self {
        Self {
            version: Version::V1,
            flags,
        }
    }

    pub fn flags(&self) -> u8 {
        self.flags
    }

    pub fn write_to<W: BufMut>(&self, w: &mut W) {
        self.version.write_to(w);
        w.put_u8(self.flags);
    }

    pub async fn read_from<R>(mut read: &mut R) -> Result<Self>
    where
        R: AsyncRead + Unpin,
    {
        let version = Version::read_from(&mut read)
            .await
            .context("Failed to parse anytls version")?;
        let mut buf = [0u8; 1];
        tokio::io::AsyncReadExt::read_exact(&mut read, &mut buf).await?;
        let flags = buf[0];

        Ok(Self { version, flags })
    }
}

impl fmt::Display for Header {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} Flags: 0x{:02X}", self.version, self.flags)
    }
}
