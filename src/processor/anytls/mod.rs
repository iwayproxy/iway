use anyhow::{Context, Result};
use bytes::BytesMut;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, split};
use tokio::net::TcpStream;
use tokio::net::UdpSocket;
use tokio::sync::Mutex as AsyncMutex;
use tokio_rustls::server::TlsStream;

use crate::authenticate::anytls::AnyTlsAuthenticationManager;
use crate::protocol::anytls::auth;
use crate::protocol::anytls::frame::{CommandType, Frame};

use crate::protocol::anytls::padding::{PaddingScheme, XorShift64};
mod commands;
use commands as command_handlers;
mod session;
mod udp;
use session::Session;
// no additional std imports

// Address parsing uses `protocol::anytls::address::Address` helpers.

// PaddingScheme and PRNG are provided by the protocol module `protocol::anytls::padding`.

#[allow(dead_code)]
pub struct RuntimeContext {
    pub client_addr: SocketAddr,
    pub authenticated: bool,
}

impl RuntimeContext {
    pub fn new(client_addr: SocketAddr) -> Self {
        Self {
            client_addr,
            authenticated: false,
        }
    }
}

pub struct AnyTlsConnectionProcessor {
    auth: Arc<AnyTlsAuthenticationManager>,
    padding_scheme: Arc<AsyncMutex<Option<PaddingScheme>>>,
}

pub(crate) async fn write_serialized_frame<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    writer: Arc<AsyncMutex<tokio::io::WriteHalf<TlsStream<S>>>>,
    padding_scheme: Arc<AsyncMutex<Option<PaddingScheme>>>,
    packet_counter: Arc<AsyncMutex<u64>>,
    prng: Arc<AsyncMutex<XorShift64>>,
    buf: &[u8],
) -> Result<()> {
    // snapshot and apply padding for current packet index
    let idx = { *packet_counter.lock().await };
    if let Some(scheme) = padding_scheme.lock().await.clone() {
        // use PRNG to pick sizes
        let mut r = prng.lock().await;
        if let Ok(frames) = scheme.frames_for_packet_with_rng(idx, &mut *r) {
            for b in frames.into_iter() {
                let mut w = writer.lock().await;
                tokio::io::AsyncWriteExt::write_all(&mut *w, &b).await?;
            }
        }
    }

    let mut w = writer.lock().await;
    tokio::io::AsyncWriteExt::write_all(&mut *w, buf).await?;
    // advance packet counter
    *packet_counter.lock().await += 1;
    Ok(())
}

impl AnyTlsConnectionProcessor {
    pub fn new(auth: Arc<AnyTlsAuthenticationManager>) -> Self {
        Self {
            auth,
            padding_scheme: Arc::new(AsyncMutex::new(None)),
        }
    }

    pub async fn process_connection_tls<S>(
        &self,
        tls_stream: TlsStream<S>,
        _context: Arc<RuntimeContext>,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        // First read auth block
        // Use split to allow reads and writes separately
        let (mut _reader, writer) = split(tls_stream);

        let (sha, _padding) = match auth::read_auth(&mut _reader).await {
            Ok(v) => v,
            Err(e) => {
                return Err(e);
            }
        };

        // Verify
        self.auth
            .verify(&sha)
            .context("AnyTls authentication failed")?;

        // Enter frame loop
        let mut settings_received = false;
        // Shared writer for sending frames back to client
        let writer = Arc::new(AsyncMutex::new(writer));

        // packet counter for paddingScheme application
        let packet_counter = Arc::new(AsyncMutex::new(1u64));

        // per-connection PRNG for padding randomness
        let seed = {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0);
            let peer_port = _context.client_addr.port() as u64;
            now ^ (peer_port as u64)
        };
        let prng = Arc::new(AsyncMutex::new(XorShift64::new(seed)));

        // Map from stream_id -> server write-half
        let streams: Arc<
            AsyncMutex<HashMap<u32, Arc<AsyncMutex<tokio::io::WriteHalf<TcpStream>>>>>,
        > = Arc::new(AsyncMutex::new(HashMap::new()));

        // Map for UDP-over-TCP streams
        let udp_socks: Arc<AsyncMutex<HashMap<u32, Arc<AsyncMutex<UdpSocket>>>>> =
            Arc::new(AsyncMutex::new(HashMap::new()));

        // Build a Session to carry per-connection state
        let session = Arc::new(AsyncMutex::new(Session::new(
            _context.client_addr,
            writer.clone(),
            self.padding_scheme.clone(),
            packet_counter.clone(),
            prng.clone(),
            streams.clone(),
            udp_socks.clone(),
        )));

        loop {
            let frame = match Frame::read_from(&mut _reader).await {
                Ok(f) => f,
                Err(e) => {
                    return Err(e);
                }
            };

            // convert to high-level Command using protocol parsers
            let cmd = match crate::protocol::anytls::command::Command::from_frame(frame) {
                Ok(c) => c,
                Err(_) => continue,
            };

            use crate::protocol::anytls::command::Command;

            // instantiate per-command processors (lightweight)
            let settings_processor = command_handlers::SettingsProcessor::new();
            let update_padding_processor = command_handlers::UpdatePaddingSchemeProcessor::new();
            let syn_processor = command_handlers::SynProcessor::new();
            let psh_processor = command_handlers::PshProcessor::new();
            let fin_processor = command_handlers::FinProcessor::new();
            let heart_processor = command_handlers::HeartProcessor::new();
            let waste_processor = command_handlers::WasteProcessor::new();

            match cmd {
                Command::Settings(body) => {
                    settings_received = true;
                    let sc = crate::protocol::anytls::command::settings::SettingsCommand { body };
                    settings_processor.process(session.clone(), sc).await?;
                }
                Command::UpdatePaddingScheme(body) => {
                    let uc =
                        crate::protocol::anytls::command::update_padding::UpdatePaddingCommand {
                            body,
                        };
                    update_padding_processor
                        .process(session.clone(), uc)
                        .await?;
                }
                Command::SYN { stream_id, addr } => {
                    if !settings_received {
                        // protocol violation: send Alert and break
                        let alert = Frame {
                            command: CommandType::Alert,
                            stream_id: stream_id,
                            data: b"Settings required".to_vec(),
                        };
                        let mut buf = BytesMut::new();
                        alert.write_to(&mut buf);
                        let _ = write_serialized_frame(
                            writer.clone(),
                            self.padding_scheme.clone(),
                            packet_counter.clone(),
                            prng.clone(),
                            &buf,
                        )
                        .await;
                        break;
                    }
                    // delegate to command handler with parsed address
                    let scmd =
                        crate::protocol::anytls::command::syn::SynCommand { stream_id, addr };
                    syn_processor.process(session.clone(), scmd).await?;
                }
                Command::PSH { stream_id, data } => {
                    let pc = crate::protocol::anytls::command::psh::PshCommand { stream_id, data };
                    psh_processor.process(session.clone(), pc).await?;
                }
                Command::FIN { stream_id } => {
                    let fc = crate::protocol::anytls::command::fin::FinCommand { stream_id };
                    fin_processor.process(session.clone(), fc).await?;
                }
                Command::HeartRequest => {
                    let hc = crate::protocol::anytls::command::heart::HeartCommand::request();
                    heart_processor.process(session.clone(), hc).await?;
                }
                Command::Waste(_data) => {
                    let _ = waste_processor.process().await;
                }
                _ => {
                    // ignore other high-level commands for now
                }
            }
        }

        // helper to send waste/padding frames (length bytes of zeros)
        #[allow(dead_code)]
        async fn send_waste(
            writer: Arc<
                AsyncMutex<
                    tokio::io::WriteHalf<tokio_rustls::server::TlsStream<tokio::net::TcpStream>>,
                >,
            >,
            len: usize,
        ) -> Result<()> {
            let data = vec![0u8; len];
            let f = Frame {
                command: CommandType::Waste,
                stream_id: 0,
                data,
            };
            let mut b = BytesMut::new();
            f.write_to(&mut b);
            writer.lock().await.write_all(&b).await?;
            Ok(())
        }

        Ok(())
    }
}
