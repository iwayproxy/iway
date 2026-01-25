use anyhow::Result;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::server::TlsStream;
use tracing::{debug, error};

/// Minimal runtime context for AnyTls connections
pub struct RuntimeContext {
    pub _client_addr: SocketAddr,
}

impl RuntimeContext {
    pub fn new(client_addr: SocketAddr) -> Self {
        Self {
            _client_addr: client_addr,
        }
    }
}

/// Minimal AnyTls connection processor placeholder
pub struct AnyTlsConnectionProcessor {
    // Authentication manager used to verify client-supplied SHA256 password
    auth: std::sync::Arc<crate::authenticate::anytls::AnyTlsAuthenticationManager>,
}

impl AnyTlsConnectionProcessor {
    pub fn new(
        _auth: std::sync::Arc<crate::authenticate::anytls::AnyTlsAuthenticationManager>,
    ) -> Self {
        Self { auth: _auth }
    }

    pub async fn process_connection_tls<S>(
        &self,
        _tls_stream: TlsStream<S>,
        _context: Arc<RuntimeContext>,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        // Proper server-side AnyTLS processing:
        // - Split the TLS stream into reader/writer
        // - Create a `Session::new_server` with default padding
        // - Register a stream callback that spawns a `TcpProxyHandler` per stream
        // - Spawn `recv_loop` and `process_stream_data` tasks to handle the session

        use crate::protocol::anytls::padding::PaddingFactory;
        use crate::protocol::anytls::session::Session;
        use crate::server::anytls::handler::StreamHandler;
        use tokio::io::AsyncReadExt;
        use tokio::io::split;

        // Split the TLS stream into separate reader/writer halves
        let (mut reader, writer) = split(_tls_stream);

        // Read authentication token (32-byte SHA256) from the start of the stream
        let mut auth_buf = [0u8; 32];
        match reader.read_exact(&mut auth_buf).await {
            Ok(_) => {
                if let Err(e) = self.auth.verify(&auth_buf) {
                    error!("[AnyTlsProcessor] authentication failed: {}", e);
                    return Err(anyhow::anyhow!("authentication failed"));
                } else {
                    debug!("[AnyTlsProcessor] client authenticated successfully");
                }

                // Read padding0 length (2 bytes, big-endian) and discard padding0
                let mut padding_len_bytes = [0u8; 2];
                if let Err(e) = reader.read_exact(&mut padding_len_bytes).await {
                    error!("[AnyTlsProcessor] failed to read padding length: {}", e);
                    return Err(anyhow::anyhow!(e));
                }
                let padding_len = u16::from_be_bytes(padding_len_bytes) as usize;
                if padding_len > 0 {
                    let mut padding = vec![0u8; padding_len];
                    if let Err(e) = reader.read_exact(&mut padding).await {
                        error!("[AnyTlsProcessor] failed to read padding bytes: {}", e);
                        return Err(anyhow::anyhow!(e));
                    }
                }
            }
            Err(e) => {
                error!(
                    "[AnyTlsProcessor] failed to read authentication token: {}",
                    e
                );
                return Err(anyhow::anyhow!(e));
            }
        }

        // Create session with default padding, set callback while mutable,
        // then wrap in Arc for shared ownership.
        let padding = PaddingFactory::default();
        let mut session = Session::new_server(reader, writer, padding);

        // Create callback channel for new streams and set in session
        let (stream_tx, mut stream_rx) =
            tokio::sync::mpsc::unbounded_channel::<Arc<crate::protocol::anytls::session::Stream>>();
        session.set_stream_callback(stream_tx);

        let session = Arc::new(session);

        // Default: dispatch new streams to the existing TcpProxyHandler
        let session_for_handler = Arc::clone(&session);
        tokio::spawn(async move {
            while let Some(stream) = stream_rx.recv().await {
                let stream_clone = Arc::clone(&stream);
                let session_clone = Arc::clone(&session_for_handler);
                // Create a new handler instance per stream
                let handler = crate::server::anytls::handler::TcpProxyHandler::new();
                tokio::spawn(async move {
                    if let Err(e) = handler.handle_stream(stream_clone, session_clone).await {
                        error!("[AnyTlsProcessor] stream handler error: {}", e);
                    }
                });
            }
            debug!("[AnyTlsProcessor] stream dispatch loop exited");
        });

        // Start session recv loop
        let session_recv = Arc::clone(&session);
        tokio::spawn(async move {
            debug!("[AnyTlsProcessor] spawning session recv_loop task");
            if let Err(e) = session_recv.recv_loop().await {
                debug!("[AnyTlsProcessor] session recv_loop error: {}", e);
                // ensure session is closed on error
                let _ = session_recv.close().await;
            }
            debug!("[AnyTlsProcessor] session recv_loop exited");
        });

        // Start session stream data processing
        let session_proc = Arc::clone(&session);
        tokio::spawn(async move {
            debug!("[AnyTlsProcessor] spawning session process_stream_data task");
            if let Err(e) = session_proc.process_stream_data().await {
                error!("[AnyTlsProcessor] process_stream_data error: {}", e);
                let _ = session_proc.close().await;
            }
            debug!("[AnyTlsProcessor] session process_stream_data exited");
        });

        // Return immediately; background tasks own the session lifecycle
        Ok(())
    }
}
