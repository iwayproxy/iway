use crate::processor::anytls::session::Session;
use crate::protocol::anytls::frame::{CommandType, Frame};
// XorShift64 import unused here
use bytes::BytesMut;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::UdpSocket;
use tokio::sync::Mutex as AsyncMutex;
// tokio_rustls types unused here

// Spawn a task that reads from the provided UDP socket and forwards packets
// to the AnyTls client writer as PSH frames using `write_serialized_frame`.
pub fn spawn_udp_reader<S>(
    session: Arc<AsyncMutex<Session<S>>>,
    sid: u32,
    udp: Arc<AsyncMutex<UdpSocket>>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        // clone necessary per-connection Arcs out of the session to avoid holding the lock
        let (writer, padding_scheme, packet_counter, prng) = {
            let s = session.lock().await;
            (
                s.writer.clone(),
                s.padding_scheme.clone(),
                s.packet_counter.clone(),
                s.prng.clone(),
            )
        };

        let mut buf = vec![0u8; 65535];
        loop {
            let n = match udp.lock().await.recv_from(&mut buf).await {
                Ok((n, _peer)) => n,
                Err(_) => break,
            };
            let f = Frame {
                command: CommandType::PSH,
                stream_id: sid,
                data: buf[..n].to_vec(),
            };
            let mut b = BytesMut::new();
            f.write_to(&mut b);
            let _ = crate::processor::anytls::write_serialized_frame(
                writer.clone(),
                padding_scheme.clone(),
                packet_counter.clone(),
                prng.clone(),
                &b,
            )
            .await;
        }
    });
}
