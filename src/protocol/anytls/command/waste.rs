use anyhow::Result;
use crate::protocol::anytls::frame::Frame;

#[allow(dead_code)]
pub struct WasteCommand {
    pub data: Vec<u8>,
}

#[allow(dead_code)]
impl WasteCommand {
    pub fn from_bytes(data: Vec<u8>) -> Result<Self> {
        Ok(Self { data })
    }

    pub fn from_frame(f: Frame) -> Result<Self> {
        Ok(Self { data: f.data })
    }
}
