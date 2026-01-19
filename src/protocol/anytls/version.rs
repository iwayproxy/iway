use std::convert::TryFrom;
use std::fmt;

use anyhow::{Context, Result};
use bytes::BufMut;
use tokio::io::{AsyncRead, AsyncReadExt};

#[derive(Debug, Eq, PartialEq, Clone, Copy)]
#[repr(u8)]
pub enum Version {
    V1 = 0x01,
}

impl Version {
    pub async fn read_from<R>(r: &mut R) -> Result<Self>
    where
        R: AsyncRead + Unpin,
    {
        let version_value = r
            .read_u8()
            .await
            .context("Failed to read anytls version from stream")?;
        Version::try_from(version_value).context(format!(
            "Failed to parse anytls version from value: 0x{:02X}",
            version_value
        ))
    }

    pub fn write_to<W: BufMut>(&self, w: &mut W) {
        w.put_u8((*self).into());
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Version::V1 => write!(f, "[AnyTls Version: V1]"),
        }
    }
}

impl From<Version> for u8 {
    fn from(v: Version) -> Self {
        v as u8
    }
}

impl TryFrom<u8> for Version {
    type Error = anyhow::Error;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Version::V1),
            _ => Err(anyhow::anyhow!("Invalid anytls version value: 0x{:02X}", value)),
        }
    }
}
