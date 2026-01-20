use anyhow::Result;

#[allow(dead_code)]
pub struct SettingsCommand {
    pub body: String,
}

impl SettingsCommand {
    pub fn from_bytes(data: Vec<u8>) -> Result<Self> {
        Ok(Self {
            body: String::from_utf8_lossy(&data).into_owned(),
        })
    }
}
