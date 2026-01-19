use anyhow::{Context, Result};
use bytes::BufMut;
use std::convert::TryFrom;
use std::fmt;
use tokio::io::{AsyncRead, AsyncReadExt};

#[derive(Debug, Eq, PartialEq, Copy, Clone)]
#[repr(u8)]
pub enum CommandType {
    Waste = 0,
    SYN = 1,
    PSH = 2,
    FIN = 3,
    Settings = 4,
    Alert = 5,
    UpdatePaddingScheme = 6,
    SYNACK = 7,
    HeartRequest = 8,
    HeartResponse = 9,
    ServerSettings = 10,
}

impl TryFrom<u8> for CommandType {
    type Error = anyhow::Error;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(CommandType::Waste),
            1 => Ok(CommandType::SYN),
            2 => Ok(CommandType::PSH),
            3 => Ok(CommandType::FIN),
            4 => Ok(CommandType::Settings),
            5 => Ok(CommandType::Alert),
            6 => Ok(CommandType::UpdatePaddingScheme),
            7 => Ok(CommandType::SYNACK),
            8 => Ok(CommandType::HeartRequest),
            9 => Ok(CommandType::HeartResponse),
            10 => Ok(CommandType::ServerSettings),
            _ => Err(anyhow::anyhow!("invalid command type: {}", value)),
        }
    }
}

impl From<CommandType> for u8 {
    fn from(v: CommandType) -> Self {
        v as u8
    }
}

impl fmt::Display for CommandType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CommandType::Waste => write!(f, "Waste"),
            CommandType::SYN => write!(f, "SYN"),
            CommandType::PSH => write!(f, "PSH"),
            CommandType::FIN => write!(f, "FIN"),
            CommandType::Settings => write!(f, "Settings"),
            CommandType::Alert => write!(f, "Alert"),
            CommandType::UpdatePaddingScheme => write!(f, "UpdatePaddingScheme"),
            CommandType::SYNACK => write!(f, "SYNACK"),
            CommandType::HeartRequest => write!(f, "HeartRequest"),
            CommandType::HeartResponse => write!(f, "HeartResponse"),
            CommandType::ServerSettings => write!(f, "ServerSettings"),
        }
    }
}

#[derive(Debug)]
pub struct Frame {
    pub command: CommandType,
    pub stream_id: u32,
    pub data: Vec<u8>,
}

impl Frame {
    pub async fn read_from<R>(r: &mut R) -> Result<Self>
    where
        R: AsyncRead + Unpin,
    {
        let cmd = r.read_u8().await.context("Failed to read command byte")?;

        let command = CommandType::try_from(cmd)?;

        let stream_id = r.read_u32().await.context("Failed to read stream id")?;

        let len = r.read_u16().await.context("Failed to read data length")?;

        let mut data = vec![0u8; len as usize];
        if len > 0 {
            r.read_exact(&mut data)
                .await
                .context("Failed to read frame data")?;
        }

        Ok(Frame {
            command,
            stream_id,
            data,
        })
    }

    pub fn write_to<W: BufMut>(&self, w: &mut W) {
        w.put_u8(self.command.into());
        w.put_u32(self.stream_id);
        let len = self.data.len() as u16;
        w.put_u16(len);
        if len > 0 {
            w.put_slice(&self.data);
        }
    }
}
