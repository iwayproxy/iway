use anyhow::Result;
use crate::protocol::anytls::frame::Frame;

#[allow(dead_code)]
pub struct SynAckCommand {
    pub stream_id: u32,
    pub data: Option<Vec<u8>>,
}

#[allow(dead_code)]
impl SynAckCommand {
    pub fn success(stream_id: u32) -> Self {
        SynAckCommand {
            stream_id,
            data: None,
        }
    }

    pub fn with_error(stream_id: u32, msg: Vec<u8>) -> Self {
        SynAckCommand {
            stream_id,
            data: Some(msg),
        }
    }

    pub fn from_frame(f: Frame) -> Result<Self> {
        Ok(Self {
            stream_id: f.stream_id,
            data: if f.data.is_empty() { None } else { Some(f.data) },
        })
    }
}
