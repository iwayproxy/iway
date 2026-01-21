use anyhow::{Ok, Result};
use std::net::SocketAddr;
use tokio::net::TcpStream;

pub async fn connect(addr: SocketAddr) -> Result<TcpStream> {
    let stream = TcpStream::connect(addr).await?;

    Ok(stream)
}

/// Configure a `TcpStream` with reasonable defaults (nodelay, keepalive)
pub fn configure_tcp_stream(stream: &TcpStream, _name: &str) {
    // Best-effort configuration; ignore errors
    let _ = stream.set_nodelay(true);
}
