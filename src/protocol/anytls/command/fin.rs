use anyhow::Result;
use crate::protocol::anytls::frame::Frame;

#[allow(dead_code)]
pub struct FinCommand {
    pub stream_id: u32,
}

#[allow(dead_code)]
impl FinCommand {
    pub fn from_stream(stream_id: u32) -> Result<Self> {
        Ok(Self { stream_id })
    }

    pub fn from_frame(f: Frame) -> Result<Self> {
        Ok(Self { stream_id: f.stream_id })
    }
}
