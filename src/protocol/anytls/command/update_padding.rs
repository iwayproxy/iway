use anyhow::Result;

#[allow(dead_code)]
pub struct UpdatePaddingCommand {
    pub body: String,
}

impl UpdatePaddingCommand {
    pub fn from_bytes(data: Vec<u8>) -> Result<Self> {
        Ok(Self {
            body: String::from_utf8_lossy(&data).into_owned(),
        })
    }
}
