use anyhow::Result;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::Mutex as AsyncMutex;

use crate::processor::anytls::session::Session;
use crate::protocol::anytls::command::fin::FinCommand;

pub struct FinProcessor {}

impl FinProcessor {
    pub fn new() -> Self {
        FinProcessor {}
    }

    pub async fn process<S>(
        &self,
        session: Arc<AsyncMutex<Session<S>>>,
        cmd: FinCommand,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let stream_id = cmd.stream_id;
        let streams = {
            let s = session.lock().await;
            s.streams.clone()
        };
        if let Some(s) = streams.lock().await.remove(&stream_id) {
            let mut sw = s.lock().await;
            let _ = sw.shutdown().await;
        }
        Ok(())
    }
}
