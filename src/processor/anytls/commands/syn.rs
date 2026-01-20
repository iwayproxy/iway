use crate::protocol::anytls::address::Address;
use crate::protocol::anytls::frame::{CommandType, Frame};
use anyhow::Result;
use bytes::BytesMut;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::sync::Mutex as AsyncMutex;
use tokio::net::{TcpStream, UdpSocket};

use crate::processor::anytls::session::Session;
use crate::protocol::anytls::command::syn::SynCommand;

pub struct SynProcessor {}

impl SynProcessor {
    pub fn new() -> Self {
        SynProcessor {}
    }

    pub async fn process<S>(&self, session: Arc<AsyncMutex<Session<S>>>, cmd: SynCommand) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let stream_id = cmd.stream_id;
        let addr = cmd.addr;

        let is_udp_over_tcp = match &addr {
            Address::Domain(domain, _port) => domain.eq_ignore_ascii_case("sp.v2.udp-over-tcp.arpa"),
            _ => false,
        };

        let (writer, padding_scheme, packet_counter, prng, streams, udp_socks) = {
            let s = session.lock().await;
            (
                s.writer.clone(),
                s.padding_scheme.clone(),
                s.packet_counter.clone(),
                s.prng.clone(),
                s.streams.clone(),
                s.udp_socks.clone(),
            )
        };

        if is_udp_over_tcp {
            match UdpSocket::bind("0.0.0.0:0").await {
                Ok(udp) => {
                    let u = Arc::new(AsyncMutex::new(udp));
                    udp_socks.lock().await.insert(stream_id, u.clone());

                    let ack = Frame {
                        command: CommandType::SYNACK,
                        stream_id,
                        data: vec![],
                    };
                    let mut buf = BytesMut::new();
                    ack.write_to(&mut buf);
                    let _ = crate::processor::anytls::write_serialized_frame(
                        writer.clone(),
                        padding_scheme.clone(),
                        packet_counter.clone(),
                        prng.clone(),
                        &buf,
                    )
                    .await;

                    crate::processor::anytls::udp::spawn_udp_reader(session.clone(), stream_id, u.clone());
                }
                Err(_) => {
                    let ack = Frame {
                        command: CommandType::SYNACK,
                        stream_id,
                        data: b"udp bind failed".to_vec(),
                    };
                    let mut buf = BytesMut::new();
                    ack.write_to(&mut buf);
                    let _ = crate::processor::anytls::write_serialized_frame(
                        writer.clone(),
                        padding_scheme.clone(),
                        packet_counter.clone(),
                        prng.clone(),
                        &buf,
                    )
                    .await;
                }
            }
            return Ok(());
        }

        if let Some(target_addr) = addr.to_socket_address().await {
            match TcpStream::connect(target_addr).await {
                Ok(server_stream) => {
                    let (mut s_reader, s_writer) = tokio::io::split(server_stream);
                    let s_writer = Arc::new(AsyncMutex::new(s_writer));
                    streams.lock().await.insert(stream_id, s_writer.clone());

                    let ack = Frame {
                        command: CommandType::SYNACK,
                        stream_id,
                        data: vec![],
                    };
                    let mut buf = BytesMut::new();
                    ack.write_to(&mut buf);
                    let _ = crate::processor::anytls::write_serialized_frame(
                        writer.clone(),
                        padding_scheme.clone(),
                        packet_counter.clone(),
                        prng.clone(),
                        &buf,
                    )
                    .await;

                    let wtask = Arc::clone(&writer);
                    let sid = stream_id;
                    let ps = padding_scheme.clone();
                    let pc = packet_counter.clone();
                    let pr = prng.clone();
                    tokio::spawn(async move {
                        let mut local_buf = vec![0u8; 4096];
                        loop {
                            match s_reader.read(&mut local_buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    let f = Frame {
                                        command: CommandType::PSH,
                                        stream_id: sid,
                                        data: local_buf[..n].to_vec(),
                                    };
                                    let mut b = BytesMut::new();
                                    f.write_to(&mut b);
                                    let _ = crate::processor::anytls::write_serialized_frame(
                                        wtask.clone(),
                                        ps.clone(),
                                        pc.clone(),
                                        pr.clone(),
                                        &b,
                                    )
                                    .await;
                                }
                            }
                        }
                        let fin = Frame {
                            command: CommandType::FIN,
                            stream_id: sid,
                            data: vec![],
                        };
                        let mut b = BytesMut::new();
                        fin.write_to(&mut b);
                        let _ = crate::processor::anytls::write_serialized_frame(
                            wtask.clone(),
                            ps.clone(),
                            pc.clone(),
                            pr.clone(),
                            &b,
                        )
                        .await;
                    });
                }
                Err(_) => {
                    let ack = Frame {
                        command: CommandType::SYNACK,
                        stream_id,
                        data: b"connect failed".to_vec(),
                    };
                    let mut buf = BytesMut::new();
                    ack.write_to(&mut buf);
                    let _ = crate::processor::anytls::write_serialized_frame(
                        writer.clone(),
                        padding_scheme.clone(),
                        packet_counter.clone(),
                        prng.clone(),
                        &buf,
                    )
                    .await;
                }
            }
        } else {
            let ack = Frame {
                command: CommandType::SYNACK,
                stream_id,
                data: b"invalid addr".to_vec(),
            };
            let mut buf = BytesMut::new();
            ack.write_to(&mut buf);
            let _ = crate::processor::anytls::write_serialized_frame(
                writer.clone(),
                padding_scheme.clone(),
                packet_counter.clone(),
                prng.clone(),
                &buf,
            )
            .await;
        }

        Ok(())
    }
}
