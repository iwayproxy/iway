use anyhow::Result;
use crate::protocol::anytls::frame::Frame;

#[allow(dead_code)]
pub struct PshCommand {
    pub stream_id: u32,
    pub data: Vec<u8>,
}

#[allow(dead_code)]
impl PshCommand {
    pub fn from_bytes(stream_id: u32, data: Vec<u8>) -> Result<Self> {
        Ok(Self { stream_id, data })
    }

    pub fn from_frame(f: Frame) -> Result<Self> {
        Ok(Self {
            stream_id: f.stream_id,
            data: f.data,
        })
    }
}
