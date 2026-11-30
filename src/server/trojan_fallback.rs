use anyhow::Result;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tracing::{debug, warn};

pub struct FallbackHandler;

impl FallbackHandler {
    pub async fn handle_fallback(
        mut client_stream: TcpStream,
        fallback_addr: SocketAddr,
        connect_timeout: Duration,
    ) -> Result<()> {
        match crate::net::tcp::connect_any([fallback_addr], connect_timeout).await {
            Ok(mut fallback_stream) => {
                tokio::io::copy_bidirectional(&mut client_stream, &mut fallback_stream).await?;
                debug!("[Trojan] Fallback connection closed");
                Ok(())
            }
            Err(error) => {
                warn!(
                    "[Trojan] Failed to connect to fallback server {}: {}",
                    fallback_addr, error
                );

                client_stream
                    .write_all(
                        b"HTTP/1.1 502 Bad Gateway\r\n\
                          Content-Length: 0\r\n\
                          Connection: close\r\n\
                          \r\n",
                    )
                    .await?;
                Err(error.context("Fallback server connection failed"))
            }
        }
    }

    #[allow(dead_code)]
    pub async fn handle_http_probe(mut stream: TcpStream) -> Result<()> {
        debug!("[Trojan] Handling HTTP probe");

        let response = b"HTTP/1.1 404 Not Found\r\n\
                         Content-Type: text/html\r\n\
                         Content-Length: 9\r\n\
                         \r\n\
                         Not Found";

        stream.write_all(response).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn fallback_relay_preserves_response_after_client_half_close() {
        let fallback_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fallback_addr = fallback_listener.local_addr().unwrap();
        let fallback_task = tokio::spawn(async move {
            let (mut fallback, _) = fallback_listener.accept().await.unwrap();
            let mut request = Vec::new();
            fallback.read_to_end(&mut request).await.unwrap();
            assert_eq!(request, b"probe");
            fallback.write_all(b"response").await.unwrap();
            fallback.shutdown().await.unwrap();
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let client_task =
            tokio::spawn(async move { TcpStream::connect(proxy_addr).await.unwrap() });
        let (proxy_client, _) = proxy_listener.accept().await.unwrap();
        let client = client_task.await.unwrap();
        let (mut client_read, mut client_write) = client.into_split();
        let relay_task = tokio::spawn(FallbackHandler::handle_fallback(
            proxy_client,
            fallback_addr,
            Duration::from_secs(1),
        ));

        client_write.write_all(b"probe").await.unwrap();
        client_write.shutdown().await.unwrap();

        let mut response = Vec::new();
        client_read.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"response");
        relay_task.await.unwrap().unwrap();
        fallback_task.await.unwrap();
    }
}
