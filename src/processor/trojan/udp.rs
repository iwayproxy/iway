use anyhow::{Result, bail};
use bytes::{BufMut, Bytes, BytesMut};
use std::io::Cursor;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, split};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::metrics::{IncomingConnEntry, ServerMetrics};
use crate::net::util::unmap_ipv4_mapped;
use crate::protocol::trojan::address::Address;

const MAX_UDP_DATAGRAM_SIZE: usize = u16::MAX as usize;

#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_udp_associate_stream<S>(
    stream: S,
    initial_payload: Vec<u8>,
    dns_timeout: Duration,
    idle_timeout: Duration,
    shutdown: CancellationToken,
    metrics: Arc<ServerMetrics>,
    client_addr: SocketAddr,
    incoming: Option<Arc<IncomingConnEntry>>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};

    let _udp_guard = metrics.trojan.track_udp_session();
    let outgoing = Arc::new(metrics.track_outgoing(
        "Trojan UDP",
        client_addr.to_string(),
        "UDP Association",
        "Active",
        incoming,
    ));

    let (raw_reader, mut stream_writer) = split(stream);
    let mut stream_reader = Cursor::new(initial_payload).chain(raw_reader);
    let (udp_resp_tx, mut udp_resp_rx) = mpsc::channel::<(SocketAddr, Bytes)>(1024);
    let cancel = shutdown.child_token();
    let _cancel_on_drop = CancelOnDrop(cancel.clone());

    let mut recv_handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    let udp_dual: Option<Arc<UdpSocket>> = (|| -> Result<Arc<UdpSocket>> {
        let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
        sock.set_only_v6(false)?;
        let bind_addr = SocketAddr::V6(std::net::SocketAddrV6::new(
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
        recv_handles.push(tokio::spawn(receive_udp_packets(
            Arc::clone(&dual),
            tx,
            cancel_clone,
        )));
        udp_v4_sock = Some(Arc::clone(&dual));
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
        let metrics = Arc::clone(&metrics);
        let outgoing = Arc::clone(&outgoing);

        tokio::spawn(async move {
            let mut payload = Vec::new();
            loop {
                let frame = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    result = tokio::time::timeout(
                        idle_timeout,
                        read_trojan_udp_frame(&mut stream_reader, &mut payload),
                    ) => match result {
                        Ok(Ok(frame)) => frame,
                        Ok(Err(error)) => {
                            tracing::debug!("Failed to read Trojan UDP frame: {}", error);
                            cancel.cancel();
                            break;
                        }
                        Err(_) => {
                            tracing::debug!("Trojan UDP association timed out after {:?}", idle_timeout);
                            cancel.cancel();
                            break;
                        }
                    },
                };

                let target =
                    match tokio::time::timeout(dns_timeout, frame.dst.to_socket_addrs()).await {
                        Ok(Ok(address)) => address,
                        Ok(Err(error)) => {
                            tracing::debug!(
                                "Failed to resolve Trojan UDP target {}: {}",
                                frame.dst,
                                error
                            );
                            continue;
                        }
                        Err(_) => {
                            tracing::debug!("Timed out resolving Trojan UDP target {}", frame.dst);
                            continue;
                        }
                    };

                outgoing.set_target(frame.dst.to_string());
                outgoing.set_resolved_addr(target);

                if let Some(dual) = udp_dual.as_ref() {
                    let destination = match target {
                        SocketAddr::V4(address) => SocketAddr::V6(std::net::SocketAddrV6::new(
                            address.ip().to_ipv6_mapped(),
                            address.port(),
                            0,
                            0,
                        )),
                        SocketAddr::V6(_) => target,
                    };
                    match dual.send_to(&payload, destination).await {
                        Ok(sent) => {
                            let bytes = sent as u64;
                            metrics.trojan.bytes_tx.fetch_add(bytes, Ordering::Relaxed);
                            outgoing.add_tx(bytes);
                        }
                        Err(error) => {
                            tracing::error!("Failed to send UDP to {}: {}", destination, error);
                        }
                    }
                    continue;
                }

                if target.is_ipv4() {
                    if let Some(socket) = udp_v4_sock.as_ref() {
                        match socket.send_to(&payload, target).await {
                            Ok(sent) => {
                                let bytes = sent as u64;
                                metrics.trojan.bytes_tx.fetch_add(bytes, Ordering::Relaxed);
                                outgoing.add_tx(bytes);
                            }
                            Err(error) => {
                                tracing::error!("Failed to send UDP to {}: {}", target, error);
                            }
                        }
                    }
                } else if let Some(socket) = udp_v6_sock.as_ref() {
                    match socket.send_to(&payload, target).await {
                        Ok(sent) => {
                            let bytes = sent as u64;
                            metrics.trojan.bytes_tx.fetch_add(bytes, Ordering::Relaxed);
                            outgoing.add_tx(bytes);
                        }
                        Err(error) => {
                            tracing::error!("Failed to send UDP to {}: {}", target, error);
                        }
                    }
                }
            }
        })
    };

    let mut frame_buf = BytesMut::with_capacity(2048);
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            msg = tokio::time::timeout(idle_timeout, udp_resp_rx.recv()) => {
                let Ok(Some((src, payload))) = msg else { break; };
                let bytes = payload.len() as u64;
                metrics.trojan.bytes_rx.fetch_add(bytes, Ordering::Relaxed);
                outgoing.add_rx(bytes);
                let addr = Address::Socket(unmap_ipv4_mapped(src));
                if let Err(error) = write_trojan_udp_frame(&mut stream_writer, &mut frame_buf, &addr, payload.as_ref()).await {
                    tracing::debug!("Failed to write UDP frame to TLS: {}", error);
                    break;
                }
            }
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
    tx: mpsc::Sender<(SocketAddr, Bytes)>,
    cancel: CancellationToken,
) {
    let mut buf = vec![0u8; MAX_UDP_DATAGRAM_SIZE];

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            result = socket.recv_from(&mut buf) => {
                match result {
                    Ok((len, src)) => {
                        let data = Bytes::copy_from_slice(&buf[..len]);
                        tokio::select! {
                            biased;
                            _ = cancel.cancelled() => break,
                            result = tx.send((src, data)) => {
                                if result.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    Err(error) => {
                        tracing::error!("Failed to receive UDP response: {}", error);
                        break;
                    }
                }
            }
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
    frame_buf: &mut BytesMut,
    addr: &Address,
    payload: &[u8],
) -> Result<()> {
    let payload_len = u16::try_from(payload.len())
        .map_err(|_| anyhow::anyhow!("UDP payload exceeds u16::MAX"))?;
    frame_buf.clear();
    addr.write_to_buf(frame_buf)?;
    frame_buf.put_u16(payload_len);
    frame_buf.put_slice(b"\r\n");
    frame_buf.put_slice(payload);

    writer.write_all(frame_buf).await?;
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
    async fn encodes_and_decodes_trojan_udp_frame_in_single_buffer() {
        let mut wire = Vec::new();
        let mut frame_buf = BytesMut::new();
        let addr = Address::Socket("192.0.2.5:53".parse().unwrap());
        write_trojan_udp_frame(&mut wire, &mut frame_buf, &addr, b"hello udp")
            .await
            .unwrap();

        let mut cursor = Cursor::new(wire);
        let mut payload = Vec::new();
        let decoded = read_trojan_udp_frame(&mut cursor, &mut payload)
            .await
            .unwrap();
        assert_eq!(decoded.dst, addr);
        assert_eq!(payload, b"hello udp");
    }
}
