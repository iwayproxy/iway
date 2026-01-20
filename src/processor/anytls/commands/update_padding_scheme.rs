use crate::protocol::anytls::frame::{CommandType, Frame};
use crate::protocol::anytls::padding::PaddingScheme;
use anyhow::Result;
use bytes::BytesMut;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Mutex as AsyncMutex;

use crate::processor::anytls::session::Session;
use crate::protocol::anytls::command::update_padding::UpdatePaddingCommand;

pub struct UpdatePaddingSchemeProcessor {}

impl UpdatePaddingSchemeProcessor {
    pub fn new() -> Self {
        UpdatePaddingSchemeProcessor {}
    }

    pub async fn process<S>(
        &self,
        session: Arc<AsyncMutex<Session<S>>>,
        cmd: UpdatePaddingCommand,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (padding_scheme, writer, packet_counter, prng) = {
            let s = session.lock().await;
            (
                s.padding_scheme.clone(),
                s.writer.clone(),
                s.packet_counter.clone(),
                s.prng.clone(),
            )
        };
        let s = cmd.body;
        if let Ok(scheme) = PaddingScheme::parse(&s) {
            let mut ps = padding_scheme.lock().await;
            *ps = Some(scheme);
        }
        // respond with ServerSettings to acknowledge
        let resp = Frame {
            command: CommandType::ServerSettings,
            stream_id: 0,
            data: b"v=2".to_vec(),
        };
        let mut buf = BytesMut::new();
        resp.write_to(&mut buf);
        let _ = crate::processor::anytls::write_serialized_frame(
            writer,
            padding_scheme,
            packet_counter,
            prng,
            &buf,
        )
        .await;
        Ok(())
    }
}
