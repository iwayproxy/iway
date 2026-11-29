use anyhow::{Ok, Result};
use std::net::SocketAddr;
use tokio::net::TcpStream;

pub async fn connect(addr: SocketAddr) -> Result<TcpStream> {
    let stream = TcpStream::connect(addr).await?;
    configure_tcp_stream(&stream);

    Ok(stream)
}

/// Configure a `TcpStream` with reasonable defaults (nodelay, keepalive)
fn configure_tcp_stream(stream: &TcpStream) {
    // Best-effort configuration; ignore errors
    let _ = stream.set_nodelay(true);
}
