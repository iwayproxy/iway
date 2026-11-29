use anyhow::{Result, bail};
use std::net::SocketAddr;
use tokio::net::TcpStream;

pub async fn connect(addr: SocketAddr) -> Result<TcpStream> {
    let stream = TcpStream::connect(addr).await?;
    configure_tcp_stream(&stream);

    Ok(stream)
}

pub async fn connect_any(addrs: impl IntoIterator<Item = SocketAddr>) -> Result<TcpStream> {
    let mut last_error = None;
    for addr in addrs {
        match connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(error) => {
                last_error = Some(error.context(format!("Failed to connect to {addr}")));
            }
        }
    }

    match last_error {
        Some(error) => Err(error.context("Failed to connect to any resolved address")),
        None => bail!("No addresses available to connect"),
    }
}

/// Configure a `TcpStream` with reasonable defaults (nodelay, keepalive)
fn configure_tcp_stream(stream: &TcpStream) {
    // Best-effort configuration; ignore errors
    let _ = stream.set_nodelay(true);
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn connect_any_tries_later_addresses() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let valid_addr = listener.local_addr().unwrap();
        let invalid_addr = SocketAddr::from(([127, 0, 0, 1], 0));

        let stream = connect_any([invalid_addr, valid_addr]).await.unwrap();
        let (accepted, _) = listener.accept().await.unwrap();

        assert_eq!(stream.peer_addr().unwrap(), valid_addr);
        assert_eq!(accepted.peer_addr().unwrap(), stream.local_addr().unwrap());
    }
}
