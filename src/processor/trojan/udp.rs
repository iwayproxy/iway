use anyhow::{Result, bail};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, split};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio_rustls::server::TlsStream;
use tokio_util::sync::CancellationToken;

use crate::protocol::trojan::address::Address;

const MAX_UDP_DATAGRAM_SIZE: usize = u16::MAX as usize;

pub(super) async fn handle_udp_associate_tls<S>(tls_stream: TlsStream<S>) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};

    let (mut tls_reader, mut tls_writer) = split(tls_stream);
    let (udp_resp_tx, mut udp_resp_rx) = mpsc::channel::<(SocketAddr, bytes::Bytes)>(1024);
    let cancel = CancellationToken::new();
    let _cancel_on_drop = CancelOnDrop(cancel.clone());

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

    let udp_v4_sock: Option<Arc<UdpSocket>>;
    let udp_v6_sock: Option<Arc<UdpSocket>>;

    if let Some(dual) = udp_dual.clone() {
        let tx = udp_resp_tx.clone();
        let cancel_clone = cancel.clone();
        let arc_clone = dual.clone();
        recv_handles.push(tokio::spawn(receive_udp_packets(
            arc_clone,
            tx,
            cancel_clone,
        )));
        udp_v4_sock = Some(dual.clone());
        udp_v6_sock = Some(dual);
    } else {
        udp_v4_sock = match UdpSocket::bind("0.0.0.0:0").await {
            Ok(socket) => {
                let tx = udp_resp_tx.clone();
                let cancel_clone = cancel.clone();
                let socket = Arc::new(socket);
                recv_handles.push(tokio::spawn(receive_udp_packets(
                    Arc::clone(&socket),
                    tx,
                    cancel_clone,
                )));
                Some(socket)
            }
            Err(error) => {
                tracing::error!("Failed to bind IPv4 socket: {}", error);
                None
            }
        };

        udp_v6_sock = match UdpSocket::bind("[::]:0").await {
            Ok(socket) => {
                let tx = udp_resp_tx.clone();
                let cancel_clone = cancel.clone();
                let socket = Arc::new(socket);
                recv_handles.push(tokio::spawn(receive_udp_packets(
                    Arc::clone(&socket),
                    tx,
                    cancel_clone,
                )));
                Some(socket)
            }
            Err(error) => {
                tracing::error!("Failed to bind IPv6 socket: {}", error);
                None
            }
        };
    }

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
                    Ok(address) => address,
                    Err(_) => continue,
                };

                if let Some(dual) = udp_dual.as_ref() {
                    if let SocketAddr::V4(address) = target {
                        let octets = address.ip().octets();
                        let mapped = SocketAddr::V6(std::net::SocketAddrV6::new(
                            std::net::Ipv6Addr::new(
                                0,
                                0,
                                0,
                                0,
                                0,
                                0xffff,
                                u16::from_be_bytes([octets[0], octets[1]]),
                                u16::from_be_bytes([octets[2], octets[3]]),
                            ),
                            address.port(),
                            0,
                            0,
                        ));
                        if let Err(error) = dual.send_to(&payload, mapped).await {
                            tracing::error!("Failed to send UDP to {}: {}", mapped, error);
                        }
                    } else if let Err(error) = dual.send_to(&payload, target).await {
                        tracing::error!("Failed to send UDP to {}: {}", target, error);
                    }
                    continue;
                }

                if target.is_ipv4() {
                    if let Some(socket) = udp_v4_sock.as_ref()
                        && let Err(error) = socket.send_to(&payload, target).await
                    {
                        tracing::error!("Failed to send UDP to {}: {}", target, error);
                    }
                } else if let Some(socket) = udp_v6_sock.as_ref()
                    && let Err(error) = socket.send_to(&payload, target).await
                {
                    tracing::error!("Failed to send UDP to {}: {}", target, error);
                }
            }
        })
    };

    loop {
        tokio::select! {
            msg = udp_resp_rx.recv() => {
                let Some((src, payload)) = msg else { break; };
                let addr = Address::Socket(src);
                if let Err(error) = write_trojan_udp_frame(&mut tls_writer, &addr, payload.as_ref()).await {
                    tracing::error!("Failed to write UDP frame to TLS: {}", error);
                    break;
                }
            }
            _ = cancel.cancelled() => break,
        }
    }

    cancel.cancel();
    drop(udp_resp_tx);
    for handle in recv_handles {
        handle.abort();
    }
    send_task.abort();

    Ok(())
}

struct CancelOnDrop(CancellationToken);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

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

async fn write_trojan_udp_frame<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    addr: &Address,
    payload: &[u8],
) -> Result<()> {
    match addr {
        Address::Socket(SocketAddr::V4(address)) => {
            writer.write_u8(0x01).await?;
            writer.write_all(&address.ip().octets()).await?;
            writer.write_u16(address.port()).await?;
        }
        Address::Socket(SocketAddr::V6(address)) => {
            writer.write_u8(0x04).await?;
            writer.write_all(&address.ip().octets()).await?;
            writer.write_u16(address.port()).await?;
        }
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
}
