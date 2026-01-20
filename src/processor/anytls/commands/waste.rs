use anyhow::Result;

pub struct WasteProcessor {}

impl WasteProcessor {
    pub fn new() -> Self {
        WasteProcessor {}
    }

    pub async fn process(&self) -> Result<()> {
        Ok(())
    }
}
