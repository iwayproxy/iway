use crate::protocol::anytls::frame::{CommandType, Frame};
use anyhow::Result;
use bytes::BytesMut;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Mutex as AsyncMutex;

use crate::processor::anytls::session::Session;
use crate::protocol::anytls::command::settings::SettingsCommand;

pub struct SettingsProcessor {}

impl SettingsProcessor {
    pub fn new() -> Self {
        SettingsProcessor {}
    }

    pub async fn process<S>(
        &self,
        session: Arc<AsyncMutex<Session<S>>>,
        cmd: SettingsCommand,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let body = cmd.body;
        if body.contains("v=2") {
            let (writer, padding_scheme, packet_counter, prng) = {
                let s = session.lock().await;
                (
                    s.writer.clone(),
                    s.padding_scheme.clone(),
                    s.packet_counter.clone(),
                    s.prng.clone(),
                )
            };

            let resp = Frame {
                command: CommandType::ServerSettings,
                stream_id: 0,
                data: b"v=2".to_vec(),
            };
            let mut buf = BytesMut::new();
            resp.write_to(&mut buf);
            crate::processor::anytls::write_serialized_frame(
                writer,
                padding_scheme,
                packet_counter,
                prng,
                &buf,
            )
            .await?;
        }
        Ok(())
    }
}
