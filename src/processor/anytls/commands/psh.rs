use anyhow::Result;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::Mutex as AsyncMutex;

use crate::processor::anytls::session::Session;
use crate::protocol::anytls::command::psh::PshCommand;

pub struct PshProcessor {}

impl PshProcessor {
    pub fn new() -> Self {
        PshProcessor {}
    }

    pub async fn process<S>(
        &self,
        session: Arc<AsyncMutex<Session<S>>>,
        cmd: PshCommand,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let stream_id = cmd.stream_id;
        let data = cmd.data;
        let streams = {
            let s = session.lock().await;
            s.streams.clone()
        };
        if let Some(s) = streams.lock().await.get(&stream_id) {
            let mut sw = s.lock().await;
            let _ = sw.write_all(&data).await;
        }
        Ok(())
    }
}
