use crate::net::tcp as net_tcp;
use anyhow::{Context, Result, bail};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, split};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio_rustls::server::TlsStream;
use tokio_util::sync::CancellationToken;

use crate::authenticate::trojan::TrojanAuthenticationManager;
use crate::protocol::trojan::address::Address;
use crate::protocol::trojan::command::{CommandType, TrojanRequest};

const MAX_UDP_DATAGRAM_SIZE: usize = u16::MAX as usize;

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

pub struct TrojanConnectionProcessor {
    auth: Arc<TrojanAuthenticationManager>,
    fallback_addr: std::net::SocketAddr,
    connect_timeout: Duration,
    request_timeout: Duration,
}

impl TrojanConnectionProcessor {
    pub fn new(auth: Arc<TrojanAuthenticationManager>) -> Self {
        Self {
            auth,
            fallback_addr: std::net::SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
                80,
            ),
            connect_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(10),
        }
    }

    pub fn with_fallback_addr(mut self, fallback_addr: std::net::SocketAddr) -> Self {
        self.fallback_addr = fallback_addr;
        self
    }

    pub fn with_timeouts(mut self, connect_timeout: Duration, request_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self.request_timeout = request_timeout;
        self
    }

    pub async fn process_connection_tls<S>(
        &self,
        mut tls_stream: TlsStream<S>,
        context: Arc<RuntimeContext>,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let trojan_request = match tokio::time::timeout(
            self.request_timeout,
            TrojanRequest::read_from(&mut tls_stream, &self.auth),
        )
        .await
        {
            Err(_) => bail!(
                "Timed out waiting for a Trojan request after {:?}",
                self.request_timeout
            ),
            Ok(Ok(Some(req))) => req,
            Ok(Ok(None)) => {
                return Ok(());
            }
            Ok(Err(e)) => {
                return Err(e);
            }
        };

        match trojan_request.command {
            CommandType::Connect => {
                self.handle_connect_tls(tls_stream, trojan_request, context)
                    .await?;
            }
            CommandType::UdpAssociate => {
                self.handle_udp_associate_tls(tls_stream, trojan_request, context)
                    .await?;
            }
        }

        Ok(())
    }

    async fn handle_connect_tls<S>(
        &self,
        tls_stream: TlsStream<S>,
        request: TrojanRequest,
        _context: Arc<RuntimeContext>,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let target_addrs =
            tokio::time::timeout(self.connect_timeout, request.address.resolve_socket_addrs())
                .await
                .context("Timed out resolving Trojan target address")??;

        let server_stream = net_tcp::connect_any(target_addrs, self.connect_timeout)
            .await
            .with_context(|| format!("Failed to connect to {}", request.address))?;

        relay_tcp(tls_stream, server_stream, 32 * 1024).await?;

        Ok(())
    }

    async fn handle_udp_associate_tls<S>(
        &self,
        tls_stream: TlsStream<S>,
        _request: TrojanRequest,
        _context: Arc<RuntimeContext>,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        use socket2::{Domain, Protocol, SockAddr, Socket, Type};
        use tokio_util::sync::CancellationToken;

        let (mut tls_reader, mut tls_writer) = split(tls_stream);

        let (udp_resp_tx, mut udp_resp_rx) = mpsc::channel::<(SocketAddr, bytes::Bytes)>(1024);
        let cancel = CancellationToken::new();
        let _cancel_on_drop = CancelOnDrop(cancel.clone());

        // We'll attempt to create a single dual-stack IPv6 socket (IPV6_V6ONLY = false).
        // If that fails, fall back to separate v4 and v6 sockets.
        let mut recv_handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();
        let udp_dual: Option<Arc<UdpSocket>> = (|| -> Result<Arc<UdpSocket>> {
            let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
            sock.set_only_v6(false)?;
            let bind_addr = std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
                std::net::Ipv6Addr::UNSPECIFIED,
                0,
                0,
                0,
            ));
            sock.bind(&SockAddr::from(bind_addr))?;
            sock.set_nonblocking(true)?;
            let stdsock: std::net::UdpSocket = sock.into();
            Ok(Arc::new(UdpSocket::from_std(stdsock)?))
        })()
        .ok();

        // sockets to use for sending
        let udp_v4_sock: Option<Arc<UdpSocket>>;
        let udp_v6_sock: Option<Arc<UdpSocket>>;

        if let Some(dual) = udp_dual.clone() {
            // spawn single recv task for dual-stack socket
            let tx = udp_resp_tx.clone();
            let cancel_clone = cancel.clone();
            let arc_clone = dual.clone();
            let h = tokio::spawn(receive_udp_packets(arc_clone, tx, cancel_clone));
            recv_handles.push(h);
            udp_v4_sock = Some(dual.clone());
            udp_v6_sock = Some(dual.clone());
        } else {
            // fallback: create separate v4 and v6 sockets
            udp_v4_sock = match UdpSocket::bind("0.0.0.0:0").await {
                Ok(s) => {
                    let tx = udp_resp_tx.clone();
                    let cancel_clone = cancel.clone();
                    let arc = Arc::new(s);
                    let arc_clone = arc.clone();
                    let h = tokio::spawn(receive_udp_packets(arc_clone, tx, cancel_clone));
                    recv_handles.push(h);
                    Some(arc)
                }
                Err(e) => {
                    tracing::error!("Failed to bind IPv4 socket: {}", e);
                    None
                }
            };

            udp_v6_sock = match UdpSocket::bind("[::]:0").await {
                Ok(s) => {
                    let tx = udp_resp_tx.clone();
                    let cancel_clone = cancel.clone();
                    let arc = Arc::new(s);
                    let arc_clone = arc.clone();
                    let h = tokio::spawn(receive_udp_packets(arc_clone, tx, cancel_clone));
                    recv_handles.push(h);
                    Some(arc)
                }
                Err(e) => {
                    tracing::error!("Failed to bind IPv6 socket: {}", e);
                    None
                }
            };
        }

        /* TLS reader → UDP send (use dual socket if available, otherwise select v4/v6) */
        let send_task = {
            let udp_dual = udp_dual.clone();
            let udp_v4_sock = udp_v4_sock.clone();
            let udp_v6_sock = udp_v6_sock.clone();
            let cancel = cancel.clone();

            tokio::spawn(async move {
                let mut payload = Vec::new();
                loop {
                    let frame = tokio::select! {
                        result = read_trojan_udp_frame(&mut tls_reader, &mut payload) => match result {
                            Ok(frame) => frame,
                            Err(error) => {
                                tracing::debug!("Failed to read Trojan UDP frame: {}", error);
                                cancel.cancel();
                                break;
                            }
                        },
                        _ = cancel.cancelled() => break,
                    };

                    let target = match frame.dst.to_socket_addrs().await {
                        Ok(a) => a,
                        Err(_) => continue,
                    };

                    // If we created a dual-stack IPv6 socket, use it for IPv6 targets
                    // and for IPv4 targets send to an IPv4-mapped IPv6 address.
                    if let Some(dual) = udp_dual.as_ref() {
                        if target.is_ipv4() {
                            if let std::net::SocketAddr::V4(sa_v4) = target {
                                let o = sa_v4.ip().octets();
                                let v6_octets: [u8; 16] = [
                                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, o[0], o[1], o[2],
                                    o[3],
                                ];
                                let mapped = std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
                                    std::net::Ipv6Addr::from(v6_octets),
                                    sa_v4.port(),
                                    0,
                                    0,
                                ));
                                if let Err(e) = dual.send_to(&payload, mapped).await {
                                    tracing::error!("Failed to send UDP to {}: {}", mapped, e);
                                }
                            }
                        } else {
                            if let Err(e) = dual.send_to(&payload, target).await {
                                tracing::error!("Failed to send UDP to {}: {}", target, e);
                            }
                        }
                        continue;
                    }

                    // otherwise select based on address family and use v4/v6 sockets
                    if target.is_ipv4() {
                        if let Some(sock) = udp_v4_sock.as_ref()
                            && let Err(e) = sock.send_to(&payload, target).await
                        {
                            tracing::error!("Failed to send UDP to {}: {}", target, e);
                        }
                    } else if let Some(sock) = udp_v6_sock.as_ref()
                        && let Err(e) = sock.send_to(&payload, target).await
                    {
                        tracing::error!("Failed to send UDP to {}: {}", target, e);
                    }
                }
            })
        };

        loop {
            tokio::select! {
                msg = udp_resp_rx.recv() => {
                    let Some((src, payload)) = msg else { break; };

                    let addr = Address::Socket(src);

                    if let Err(e) = write_trojan_udp_frame(&mut tls_writer, &addr, payload.as_ref()).await {
                        tracing::error!("Failed to write UDP frame to TLS: {}", e);
                        break;
                    }
                }

                _ = cancel.cancelled() => {
                    break;
                }
            }
        }

        cancel.cancel();
        drop(udp_resp_tx);
        for h in recv_handles {
            h.abort();
        }
        send_task.abort();

        Ok(())
    }
}

struct CancelOnDrop(CancellationToken);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

#[derive(Debug)]
struct UdpFrame {
    dst: Address,
}

async fn receive_udp_packets(
    socket: Arc<UdpSocket>,
    tx: mpsc::Sender<(SocketAddr, bytes::Bytes)>,
    cancel: CancellationToken,
) {
    let mut buf = bytes::BytesMut::zeroed(MAX_UDP_DATAGRAM_SIZE);

    loop {
        tokio::select! {
            result = socket.recv_from(&mut buf[..]) => {
                match result {
                    Ok((len, src)) => {
                        let data = buf.split_to(len).freeze();
                        buf.reserve(MAX_UDP_DATAGRAM_SIZE);
                        buf.resize(MAX_UDP_DATAGRAM_SIZE, 0);
                        tokio::select! {
                            result = tx.send((src, data)) => {
                                if result.is_err() {
                                    break;
                                }
                            }
                            _ = cancel.cancelled() => break,
                        }
                    }
                    Err(error) => {
                        tracing::error!("Failed to receive UDP response: {}", error);
                        break;
                    }
                }
            }
            _ = cancel.cancelled() => break,
        }
    }
}

async fn read_trojan_udp_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    payload: &mut Vec<u8>,
) -> Result<UdpFrame> {
    let address = Address::read_from(reader).await?;

    let len = reader.read_u16().await?;

    let mut crlf = [0u8; 2];
    reader.read_exact(&mut crlf).await?;

    if crlf != *b"\r\n" {
        bail!("Invalid CRLF");
    }

    payload.resize(len as usize, 0);
    reader.read_exact(payload).await?;

    Ok(UdpFrame { dst: address })
}

pub async fn relay_tcp(
    mut left: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    mut right: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    buf_size: usize,
) -> anyhow::Result<()> {
    let buf_size = buf_size.clamp(1, 16 * 1024);
    tokio::io::copy_bidirectional_with_sizes(&mut left, &mut right, buf_size, buf_size).await?;
    Ok(())
}

async fn write_trojan_udp_frame<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    addr: &Address,
    payload: &[u8],
) -> Result<()> {
    match addr {
        Address::Socket(sa) => match sa {
            std::net::SocketAddr::V4(v4) => {
                writer.write_u8(0x01).await?;
                writer.write_all(&v4.ip().octets()).await?;
                writer.write_u16(v4.port()).await?;
            }
            std::net::SocketAddr::V6(v6) => {
                writer.write_u8(0x04).await?;
                writer.write_all(&v6.ip().octets()).await?;
                writer.write_u16(v6.port()).await?;
            }
        },
        Address::Domain(domain, port) => {
            writer.write_u8(0x03).await?;
            writer.write_u8(domain.len() as u8).await?;
            writer.write_all(domain.as_bytes()).await?;
            writer.write_u16(*port).await?;
        }
    }
    writer.write_u16(payload.len() as u16).await?;
    writer.write_all(b"\r\n").await?;
    writer.write_all(payload).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::{Duration, timeout};

    #[tokio::test]
    async fn receives_large_udp_payload_without_truncation() {
        let receiver = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let payload = vec![0x5a; 8_192];
        let (tx, mut rx) = mpsc::channel(1);
        let cancel = CancellationToken::new();
        let worker = tokio::spawn(receive_udp_packets(
            Arc::clone(&receiver),
            tx,
            cancel.clone(),
        ));

        sender
            .send_to(&payload, receiver.local_addr().unwrap())
            .await
            .unwrap();
        let (_, received) = timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();

        assert_eq!(received.as_ref(), payload.as_slice());

        cancel.cancel();
        worker.await.unwrap();
    }

    #[tokio::test]
    async fn relay_preserves_response_after_client_half_close() {
        let (mut client, proxy_left) = tokio::io::duplex(128);
        let (proxy_right, mut upstream) = tokio::io::duplex(128);
        let relay = tokio::spawn(relay_tcp(proxy_left, proxy_right, 8 * 1024));

        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap();

        let mut request = Vec::new();
        timeout(Duration::from_secs(2), upstream.read_to_end(&mut request))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(request, b"request");

        upstream.write_all(b"response").await.unwrap();
        upstream.shutdown().await.unwrap();

        let mut response = Vec::new();
        timeout(Duration::from_secs(2), client.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response, b"response");
        relay.await.unwrap().unwrap();
    }
}
