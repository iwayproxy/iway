use crate::protocol::anytls::address::Address;
use crate::protocol::anytls::frame::Frame;
use anyhow::Result;

#[allow(dead_code)]
pub struct SynCommand {
    pub stream_id: u32,
    pub addr: Address,
}

impl SynCommand {
    pub fn from_bytes(stream_id: u32, data: Vec<u8>) -> Result<Self> {
        let addr = match Address::from_bytes(&data) {
            Ok(a) => a,
            Err(_) => Address::None,
        };
        Ok(Self { stream_id, addr })
    }

    pub fn from_frame(f: Frame) -> Result<Self> {
        Self::from_bytes(f.stream_id, f.data)
    }
}
