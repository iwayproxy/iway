use anyhow::{Result, bail};
use bytes::{BufMut, Bytes, BytesMut};
use std::io::Cursor;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, split};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::metrics::{IncomingConnEntry, ServerMetrics};
use crate::net::io_uring_engine::send_udp_batch_owned;
use crate::net::udp_batch::{UDP_BATCH_SIZE, UdpRecvBatch};
use crate::net::util::{ProxyUdpSockets, bind_proxy_udp_sockets, unmap_ipv4_mapped};
use crate::protocol::trojan::address::{Address, AddressType};

const UDP_PROXY_SOCKET_BUF_BYTES: usize = 4 * 1024 * 1024;
const UDP_FLUSH_BATCH_LIMIT: usize = 128 * 1024;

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
    let _udp_guard = metrics.trojan.track_udp_session();
    let client_addr_str: Arc<str> = incoming
        .as_ref()
        .map(|i| Arc::clone(&i.peer_addr))
        .unwrap_or_else(|| Arc::from(client_addr.to_string()));
    let outgoing = Arc::new(metrics.track_outgoing(
        "Trojan UDP",
        client_addr_str,
        "UDP Association",
        "Active",
        incoming,
    ));

    let (raw_reader, mut stream_writer) = split(stream);
    let mut stream_reader =
        Cursor::new(initial_payload).chain(BufReader::with_capacity(64 * 1024, raw_reader));
    let (udp_resp_tx, mut udp_resp_rx) = mpsc::channel::<(SocketAddr, Bytes)>(1024);
    let cancel = shutdown.child_token();
    let _cancel_on_drop = CancelOnDrop(cancel.clone());

    let mut recv_handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    let (udp_dual, udp_v4_sock, udp_v6_sock) =
        match bind_proxy_udp_sockets(UDP_PROXY_SOCKET_BUF_BYTES)? {
            ProxyUdpSockets::Dual(dual) => {
                recv_handles.push(tokio::spawn(receive_udp_packets(
                    Arc::clone(&dual),
                    udp_resp_tx.clone(),
                    cancel.clone(),
                )));
                (Some(Arc::clone(&dual)), Some(Arc::clone(&dual)), Some(dual))
            }
            ProxyUdpSockets::Split { v4, v6 } => {
                if let Some(socket) = &v4 {
                    recv_handles.push(tokio::spawn(receive_udp_packets(
                        Arc::clone(socket),
                        udp_resp_tx.clone(),
                        cancel.clone(),
                    )));
                }
                if let Some(socket) = &v6 {
                    recv_handles.push(tokio::spawn(receive_udp_packets(
                        Arc::clone(socket),
                        udp_resp_tx.clone(),
                        cancel.clone(),
                    )));
                }
                (None, v4, v6)
            }
        };

    let activity = Arc::new(SharedActivity::new());

    let send_task = {
        let udp_dual = udp_dual.clone();
        let udp_v4_sock = udp_v4_sock.clone();
        let udp_v6_sock = udp_v6_sock.clone();
        let cancel = cancel.clone();
        let metrics = Arc::clone(&metrics);
        let outgoing = Arc::clone(&outgoing);
        let activity = Arc::clone(&activity);

        tokio::spawn(async move {
            let mut payload = Vec::new();
            let mut send_batch: Vec<(SocketAddr, Bytes)> = Vec::new();
            let mut last_dst: Option<Address> = None;
            let mut last_resolved: Option<SocketAddr> = None;
            let idle_sleep = tokio::time::sleep(idle_timeout);
            tokio::pin!(idle_sleep);
            loop {
                // Pin `read_trojan_udp_frame` outside the idle-timer select loop so waking to
                // refresh `idle_sleep` never cancels and desynchronizes an in-flight frame read.
                let frame = {
                    let read_fut = read_trojan_udp_frame(&mut stream_reader, &mut payload);
                    tokio::pin!(read_fut);
                    loop {
                        tokio::select! {
                            biased;
                            _ = cancel.cancelled() => break None,
                            result = &mut read_fut => match result {
                                Ok(frame) => {
                                    activity.touch(idle_timeout);
                                    break Some(frame);
                                }
                                Err(error) => {
                                    tracing::debug!("Failed to read Trojan UDP frame: {}", error);
                                    cancel.cancel();
                                    break None;
                                }
                            },
                            _ = &mut idle_sleep => {
                                match activity.remaining(idle_timeout) {
                                    Some(wait) => {
                                        idle_sleep
                                            .as_mut()
                                            .reset(tokio::time::Instant::now() + wait);
                                    }
                                    None => {
                                        tracing::debug!(
                                            "Trojan UDP association timed out after {:?}",
                                            idle_timeout
                                        );
                                        cancel.cancel();
                                        break None;
                                    }
                                }
                            }
                        }
                    }
                };
                let Some(frame) = frame else {
                    break;
                };

                let target = if let Some(cached) = frame.dst.resolve_cached() {
                    cached
                } else {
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
                    }
                };

                let Some(target) = crate::net::acl::allow_and_normalize(target) else {
                    metrics.record_acl_block(
                        "Trojan",
                        client_addr,
                        format!("Blocked UDP target {target}"),
                    );
                    tracing::debug!("Blocked Trojan UDP destination {} by security ACL", target);
                    continue;
                };

                if last_dst.as_ref() != Some(&frame.dst) {
                    outgoing.set_target(frame.dst.to_string());
                    last_dst = Some(frame.dst);
                }
                if last_resolved != Some(target) {
                    outgoing.set_resolved_addr(target);
                    last_resolved = Some(target);
                }

                if let Some(dual) = udp_dual.as_ref() {
                    let destination = map_for_dual_stack(target);
                    // When additional complete UDP frames are already buffered in the TLS
                    // BufReader, drain up to UDP_BATCH_SIZE cached-target datagrams and flush
                    // them in one io_uring / sendmmsg batch syscall.
                    if has_buffered_frames(&stream_reader) {
                        send_batch.clear();
                        send_batch.push((destination, Bytes::copy_from_slice(&payload)));
                        drain_buffered_dual_frames(
                            &mut stream_reader,
                            destination,
                            &mut send_batch,
                            &metrics,
                            client_addr,
                        );
                        let batch_pkts = send_batch.len() as u64;
                        match send_udp_batch_owned(dual, &send_batch).await {
                            Ok(sent) => {
                                let bytes = sent as u64;
                                metrics
                                    .trojan
                                    .udp_packets_tx
                                    .fetch_add(batch_pkts, Ordering::Relaxed);
                                metrics.trojan.bytes_tx.fetch_add(bytes, Ordering::Relaxed);
                                outgoing.add_tx(bytes);
                            }
                            Err(error) => {
                                if crate::net::util::is_udp_unreachable_io_error(&error)
                                    && let Some(v4_addr) =
                                        lookup_v4_fallback(last_dst.as_ref(), target)
                                {
                                    let v4_dest = map_for_dual_stack(v4_addr);
                                    for (dest, _) in &mut send_batch {
                                        if *dest == destination {
                                            *dest = v4_dest;
                                        }
                                    }
                                    match send_udp_batch_owned(dual, &send_batch).await {
                                        Ok(sent) => {
                                            outgoing.set_resolved_addr(v4_addr);
                                            last_resolved = Some(v4_addr);
                                            let bytes = sent as u64;
                                            metrics
                                                .trojan
                                                .udp_packets_tx
                                                .fetch_add(batch_pkts, Ordering::Relaxed);
                                            metrics
                                                .trojan
                                                .bytes_tx
                                                .fetch_add(bytes, Ordering::Relaxed);
                                            outgoing.add_tx(bytes);
                                        }
                                        Err(fallback_err) => {
                                            tracing::error!(
                                                "Failed to send UDP batch (IPv4 fallback {}): {}",
                                                v4_dest,
                                                fallback_err
                                            );
                                        }
                                    }
                                } else {
                                    tracing::error!("Failed to send UDP batch: {}", error);
                                }
                            }
                        }
                        continue;
                    }
                    match dual.send_to(&payload, destination).await {
                        Ok(sent) => {
                            let bytes = sent as u64;
                            metrics
                                .trojan
                                .udp_packets_tx
                                .fetch_add(1, Ordering::Relaxed);
                            metrics.trojan.bytes_tx.fetch_add(bytes, Ordering::Relaxed);
                            outgoing.add_tx(bytes);
                        }
                        Err(error) => {
                            if crate::net::util::is_udp_unreachable_io_error(&error)
                                && let Some(v4_addr) = lookup_v4_fallback(last_dst.as_ref(), target)
                            {
                                let v4_dest = map_for_dual_stack(v4_addr);
                                match dual.send_to(&payload, v4_dest).await {
                                    Ok(sent) => {
                                        outgoing.set_resolved_addr(v4_addr);
                                        last_resolved = Some(v4_addr);
                                        let bytes = sent as u64;
                                        metrics
                                            .trojan
                                            .udp_packets_tx
                                            .fetch_add(1, Ordering::Relaxed);
                                        metrics.trojan.bytes_tx.fetch_add(bytes, Ordering::Relaxed);
                                        outgoing.add_tx(bytes);
                                    }
                                    Err(fallback_err) => {
                                        tracing::error!(
                                            "Failed to send UDP to {} (IPv4 fallback {}): {}",
                                            destination,
                                            v4_dest,
                                            fallback_err
                                        );
                                    }
                                }
                            } else {
                                tracing::error!("Failed to send UDP to {}: {}", destination, error);
                            }
                        }
                    }
                    continue;
                }

                let target = unmap_ipv4_mapped(target);
                if target.is_ipv4() {
                    if let Some(socket) = udp_v4_sock.as_ref() {
                        match socket.send_to(&payload, target).await {
                            Ok(sent) => {
                                let bytes = sent as u64;
                                metrics
                                    .trojan
                                    .udp_packets_tx
                                    .fetch_add(1, Ordering::Relaxed);
                                metrics.trojan.bytes_tx.fetch_add(bytes, Ordering::Relaxed);
                                outgoing.add_tx(bytes);
                            }
                            Err(error) => {
                                tracing::error!("Failed to send UDP to {}: {}", target, error);
                            }
                        }
                    }
                } else {
                    let unreachable_err = match udp_v6_sock.as_ref() {
                        Some(socket) => match socket.send_to(&payload, target).await {
                            Ok(sent) => {
                                let bytes = sent as u64;
                                metrics
                                    .trojan
                                    .udp_packets_tx
                                    .fetch_add(1, Ordering::Relaxed);
                                metrics.trojan.bytes_tx.fetch_add(bytes, Ordering::Relaxed);
                                outgoing.add_tx(bytes);
                                None
                            }
                            Err(error) if crate::net::util::is_udp_unreachable_io_error(&error) => {
                                Some(Some(error))
                            }
                            Err(error) => {
                                tracing::error!("Failed to send UDP to {}: {}", target, error);
                                None
                            }
                        },
                        None => Some(None),
                    };
                    if let Some(orig_err) = unreachable_err {
                        if let Some(v4_sock) = udp_v4_sock.as_ref()
                            && let Some(v4_addr) = lookup_v4_fallback(last_dst.as_ref(), target)
                        {
                            match v4_sock.send_to(&payload, v4_addr).await {
                                Ok(sent) => {
                                    outgoing.set_resolved_addr(v4_addr);
                                    last_resolved = Some(v4_addr);
                                    let bytes = sent as u64;
                                    metrics
                                        .trojan
                                        .udp_packets_tx
                                        .fetch_add(1, Ordering::Relaxed);
                                    metrics.trojan.bytes_tx.fetch_add(bytes, Ordering::Relaxed);
                                    outgoing.add_tx(bytes);
                                }
                                Err(fallback_err) => {
                                    tracing::error!(
                                        "Failed to send UDP to {} (IPv4 fallback {}): {}",
                                        target,
                                        v4_addr,
                                        fallback_err
                                    );
                                }
                            }
                        } else if let Some(error) = orig_err {
                            tracing::error!("Failed to send UDP to {}: {}", target, error);
                        }
                    }
                }
            }
        })
    };

    let mut frame_buf = BytesMut::with_capacity(8192);
    let idle_sleep = tokio::time::sleep(idle_timeout);
    tokio::pin!(idle_sleep);
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            msg = udp_resp_rx.recv() => {
                match msg {
                    Some((src, payload)) => {
                        activity.touch(idle_timeout);
                        frame_buf.clear();
                        let mut total_rx = payload.len() as u64;
                        let mut rx_packets = 1u64;
                        let addr = Address::Socket(unmap_ipv4_mapped(src));
                        if encode_trojan_udp_frame(&mut frame_buf, &addr, payload.as_ref()).is_err() {
                            continue;
                        }
                        while frame_buf.len() < UDP_FLUSH_BATCH_LIMIT {
                            match udp_resp_rx.try_recv() {
                                Ok((next_src, next_payload)) => {
                                    let next_addr = Address::Socket(unmap_ipv4_mapped(next_src));
                                    if encode_trojan_udp_frame(&mut frame_buf, &next_addr, next_payload.as_ref()).is_ok() {
                                        total_rx += next_payload.len() as u64;
                                        rx_packets += 1;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        metrics
                            .trojan
                            .udp_packets_rx
                            .fetch_add(rx_packets, Ordering::Relaxed);
                        metrics.trojan.bytes_rx.fetch_add(total_rx, Ordering::Relaxed);
                        outgoing.add_rx(total_rx);
                        let write_res = tokio::select! {
                            biased;
                            _ = cancel.cancelled() => break,
                            res = tokio::time::timeout(idle_timeout, async {
                                stream_writer.write_all(&frame_buf).await?;
                                stream_writer.flush().await
                            }) => res,
                        };
                        match write_res {
                            Ok(Ok(())) => {}
                            Ok(Err(error)) => {
                                tracing::debug!("Failed to write UDP frame to TLS: {}", error);
                                break;
                            }
                            Err(_) => {
                                tracing::debug!(
                                    "Timed out writing Trojan UDP response after {:?}",
                                    idle_timeout
                                );
                                break;
                            }
                        }
                    }
                    None => break,
                }
            }
            _ = &mut idle_sleep => {
                match activity.remaining(idle_timeout) {
                    Some(wait) => {
                        idle_sleep.as_mut().reset(tokio::time::Instant::now() + wait);
                    }
                    None => {
                        tracing::debug!("Trojan UDP association timed out after {:?}", idle_timeout);
                        break;
                    }
                }
            }
        }
    }

    cancel.cancel();
    drop(udp_resp_tx);
    for handle in &recv_handles {
        handle.abort();
    }
    send_task.abort();
    for handle in recv_handles {
        let _ = handle.await;
    }
    let _ = send_task.await;
    let _ = tokio::time::timeout(Duration::from_secs(1), stream_writer.shutdown()).await;

    Ok(())
}

struct SharedActivity {
    started_at: Instant,
    last_active_nanos: AtomicU64,
}

impl SharedActivity {
    fn new() -> Self {
        Self {
            started_at: Instant::now(),
            last_active_nanos: AtomicU64::new(0),
        }
    }

    fn touch(&self, idle_timeout: Duration) {
        let elapsed = self.started_at.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        let coalesce = (idle_timeout.as_nanos().min(u64::MAX as u128) as u64 / 4).min(100_000_000);
        let prev = self.last_active_nanos.load(Ordering::Relaxed);
        if elapsed.saturating_sub(prev) >= coalesce {
            self.last_active_nanos.fetch_max(elapsed, Ordering::Relaxed);
        }
    }

    fn remaining(&self, idle_timeout: Duration) -> Option<Duration> {
        let now = self.started_at.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        let last = self.last_active_nanos.load(Ordering::Relaxed);
        let idle = Duration::from_nanos(now.saturating_sub(last));
        idle_timeout.checked_sub(idle).filter(|d| !d.is_zero())
    }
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
    const SLAB_CAPACITY: usize = 64 * 1024;
    const MAX_BATCHES_PER_WAKE: usize = 2;
    let mut slab = BytesMut::new();

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            result = socket.readable() => {
                if let Err(error) = result {
                    tracing::error!("Failed to poll UDP response readiness: {}", error);
                    break;
                }
            }
        }

        let mut batch = UdpRecvBatch::acquire();
        let mut backpressured: std::collections::VecDeque<(SocketAddr, Bytes)> =
            std::collections::VecDeque::new();
        let mut closed = false;

        for _ in 0..MAX_BATCHES_PER_WAKE {
            if cancel.is_cancelled() || closed || !backpressured.is_empty() {
                break;
            }
            let recv_res = batch.recv_batch(&socket, UDP_BATCH_SIZE, |src, payload| {
                if slab.capacity() < payload.len() {
                    slab.reserve(payload.len().max(SLAB_CAPACITY));
                }
                slab.put_slice(payload);
                let data = slab.split().freeze();
                if !backpressured.is_empty() {
                    // Drain all remaining already-dequeued packets from this `recvmmsg` batch
                    // so Linux never discards packets 1..received on channel backpressure.
                    backpressured.push_back((src, data));
                    return !cancel.is_cancelled();
                }
                match tx.try_send((src, data)) {
                    Ok(()) => !cancel.is_cancelled(),
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        closed = true;
                        false
                    }
                    Err(mpsc::error::TrySendError::Full(item)) => {
                        backpressured.push_back(item);
                        !cancel.is_cancelled()
                    }
                }
            });

            match recv_res {
                Ok(n) if n < UDP_BATCH_SIZE => break,
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => {
                    tracing::error!("Failed to receive UDP response: {}", error);
                    return;
                }
            }
        }
        // Return the pooled batch buffer before awaiting backpressure or readiness.
        drop(batch);

        if closed {
            return;
        }

        while let Some(item) = backpressured.pop_front() {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return,
                result = tx.send(item) => {
                    if result.is_err() {
                        return;
                    }
                }
            }
        }
    }
}

#[inline]
fn lookup_v4_fallback(dst: Option<&Address>, failed_target: SocketAddr) -> Option<SocketAddr> {
    if !failed_target.is_ipv6() {
        return None;
    }
    let Address::Domain(host, port) = dst? else {
        return None;
    };
    let v4_raw = crate::net::dns::lookup_cached_v4(host, *port)?;
    crate::net::acl::allow_and_normalize(v4_raw)
}

#[inline]
fn map_for_dual_stack(target: SocketAddr) -> SocketAddr {
    match target {
        SocketAddr::V4(address) => SocketAddr::V6(std::net::SocketAddrV6::new(
            address.ip().to_ipv6_mapped(),
            address.port(),
            0,
            0,
        )),
        SocketAddr::V6(_) => target,
    }
}

#[inline]
fn has_buffered_frames<R: AsyncRead + Unpin>(
    stream_reader: &tokio::io::Chain<Cursor<Vec<u8>>, BufReader<R>>,
) -> bool {
    let (cursor, buf_reader) = stream_reader.get_ref();
    let cursor_done = (cursor.position() as usize) >= cursor.get_ref().len();
    cursor_done && !buf_reader.buffer().is_empty()
}

/// Peeks complete Trojan UDP frames already buffered inside `BufReader` whose targets
/// resolve synchronously to `expected_destination` and appends them to `out` for
/// single-syscall batched sending (`io_uring` / `sendmmsg`). Keeping batches uniform per
/// destination preserves exact IPv6->IPv4 fallback and byte accounting.
fn drain_buffered_dual_frames<R: AsyncRead + Unpin>(
    stream_reader: &mut tokio::io::Chain<Cursor<Vec<u8>>, BufReader<R>>,
    expected_destination: SocketAddr,
    out: &mut Vec<(SocketAddr, Bytes)>,
    metrics: &ServerMetrics,
    client_addr: SocketAddr,
) {
    use tokio::io::AsyncBufRead;

    let (_, buf_reader) = stream_reader.get_mut();
    while out.len() < UDP_BATCH_SIZE {
        let buf = buf_reader.buffer();
        let Some((consumed, target_opt, payload)) = parse_buffered_trojan_udp_frame(buf) else {
            break;
        };
        let Some(target) = target_opt else {
            // Uncached domain: stop batching so the normal async path resolves it.
            break;
        };
        let Some(allowed_target) = crate::net::acl::allow_and_normalize(target) else {
            std::pin::Pin::new(&mut *buf_reader).consume(consumed);
            metrics.record_acl_block(
                "Trojan",
                client_addr,
                format!("Blocked UDP target {target}"),
            );
            continue;
        };
        let mapped = map_for_dual_stack(allowed_target);
        if mapped != expected_destination {
            // Leave frames for other destinations unconsumed so they go through the normal
            // path with their own target tracking and IPv6->IPv4 fallback.
            break;
        }
        let payload_bytes = Bytes::copy_from_slice(payload);
        std::pin::Pin::new(&mut *buf_reader).consume(consumed);
        out.push((mapped, payload_bytes));
    }
}

/// Parses a complete Trojan UDP frame from an in-memory buffer slice without consuming it.
/// Returns `None` if the frame is incomplete or malformed (caller falls back to async reader).
fn parse_buffered_trojan_udp_frame(buf: &[u8]) -> Option<(usize, Option<SocketAddr>, &[u8])> {
    let &atyp_byte = buf.first()?;
    let atyp = AddressType::from_u8(atyp_byte).ok()?;
    let (resolved, pos) = match atyp {
        AddressType::IPv4 => {
            if buf.len() < 1 + 6 {
                return None;
            }
            let ip = std::net::Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            let sa = SocketAddr::new(std::net::IpAddr::V4(ip), port);
            (Some(sa), 7)
        }
        AddressType::IPv6 => {
            if buf.len() < 1 + 18 {
                return None;
            }
            let octets: [u8; 16] = buf[1..17].try_into().ok()?;
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            let sa = SocketAddr::new(std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets)), port);
            (Some(sa), 19)
        }
        AddressType::DomainName => {
            let len = *buf.get(1)? as usize;
            if len == 0 || buf.len() < 2 + len + 2 {
                return None;
            }
            let host = std::str::from_utf8(&buf[2..2 + len]).ok()?;
            let port = u16::from_be_bytes([buf[2 + len], buf[3 + len]]);
            (crate::net::dns::lookup_cached(host, port), 2 + len + 2)
        }
    };
    if buf.len() < pos + 4 || &buf[pos + 2..pos + 4] != b"\r\n" {
        return None;
    }
    let payload_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    let payload_start = pos + 4;
    let payload_end = payload_start.checked_add(payload_len)?;
    let payload = buf.get(payload_start..payload_end)?;
    Some((payload_end, resolved, payload))
}

async fn read_trojan_udp_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    payload: &mut Vec<u8>,
) -> Result<UdpFrame> {
    let address = Address::read_from(reader).await?;
    let mut header = [0u8; 4];
    reader.read_exact(&mut header).await?;
    if &header[2..4] != b"\r\n" {
        bail!("Invalid CRLF");
    }
    let len = u16::from_be_bytes([header[0], header[1]]) as usize;

    payload.clear();
    payload.reserve(len);
    if len > 0 {
        let mut limited = reader.take(len as u64);
        while payload.len() < len {
            let n = limited.read_buf(payload).await?;
            if n == 0 {
                bail!("Unexpected EOF while reading Trojan UDP payload");
            }
        }
    }
    Ok(UdpFrame { dst: address })
}

fn encode_trojan_udp_frame(frame_buf: &mut BytesMut, addr: &Address, payload: &[u8]) -> Result<()> {
    let payload_len = u16::try_from(payload.len())
        .map_err(|_| anyhow::anyhow!("UDP payload exceeds u16::MAX"))?;
    addr.write_to_buf(frame_buf)?;
    frame_buf.put_u16(payload_len);
    frame_buf.put_slice(b"\r\n");
    frame_buf.put_slice(payload);
    Ok(())
}

#[cfg(test)]
async fn write_trojan_udp_frame<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    frame_buf: &mut BytesMut,
    addr: &Address,
    payload: &[u8],
) -> Result<()> {
    frame_buf.clear();
    encode_trojan_udp_frame(frame_buf, addr, payload)?;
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

    #[tokio::test]
    async fn unidirectional_udp_stream_stays_alive_past_idle_timeout() {
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote_addr = remote.local_addr().unwrap();

        let remote_task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let (len, peer) = timeout(Duration::from_secs(2), remote.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..len], b"start");

            // Send 5 replies spaced 40ms apart (200ms total > 120ms idle_timeout)
            // without any further client-to-server packets.
            for idx in 0u8..5 {
                tokio::time::sleep(Duration::from_millis(40)).await;
                remote.send_to(&[idx], peer).await.unwrap();
            }
        });

        let (mut client, server) = tokio::io::duplex(4096);
        let metrics = Arc::new(ServerMetrics::new());
        let shutdown = CancellationToken::new();
        let client_addr: SocketAddr = "127.0.0.1:50000".parse().unwrap();

        let assoc_task = tokio::spawn(handle_udp_associate_stream(
            server,
            Vec::new(),
            Duration::from_secs(1),
            Duration::from_millis(120),
            shutdown,
            metrics,
            client_addr,
            None,
        ));

        let mut frame_buf = BytesMut::new();
        write_trojan_udp_frame(
            &mut client,
            &mut frame_buf,
            &Address::Socket(remote_addr),
            b"start",
        )
        .await
        .unwrap();

        let mut payload = Vec::new();
        for expected_idx in 0u8..5 {
            let frame = timeout(
                Duration::from_secs(2),
                read_trojan_udp_frame(&mut client, &mut payload),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(frame.dst, Address::Socket(remote_addr));
            assert_eq!(payload, vec![expected_idx]);
        }

        remote_task.await.unwrap();
        // Once both directions go quiet, the session should still expire cleanly.
        timeout(Duration::from_secs(2), assoc_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn split_udp_frame_survives_idle_timer_wakeup_without_desync() {
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote_addr = remote.local_addr().unwrap();

        let remote_task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let (len1, peer) = timeout(Duration::from_secs(2), remote.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..len1], b"warm");
            remote.send_to(b"ack1", peer).await.unwrap();

            let (len2, peer2) = timeout(Duration::from_secs(2), remote.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..len2], b"split-payload-ok");
            remote.send_to(b"ack2", peer2).await.unwrap();
        });

        let (mut client, server) = tokio::io::duplex(4096);
        let metrics = Arc::new(ServerMetrics::new());
        let shutdown = CancellationToken::new();
        let client_addr: SocketAddr = "127.0.0.1:50001".parse().unwrap();

        let assoc_task = tokio::spawn(handle_udp_associate_stream(
            server,
            Vec::new(),
            Duration::from_secs(1),
            Duration::from_millis(240),
            shutdown.clone(),
            metrics,
            client_addr,
            None,
        ));

        // Frame 1 at t=120ms refreshes `activity` (new deadline ~360ms) so the initial
        // `idle_sleep` firing at t=240ms will wake and reset with ample Windows timer slack.
        tokio::time::sleep(Duration::from_millis(120)).await;
        let mut frame_buf = BytesMut::new();
        write_trojan_udp_frame(
            &mut client,
            &mut frame_buf,
            &Address::Socket(remote_addr),
            b"warm",
        )
        .await
        .unwrap();
        let mut recv_payload = Vec::new();
        read_trojan_udp_frame(&mut client, &mut recv_payload)
            .await
            .unwrap();
        assert_eq!(recv_payload, b"ack1");

        // Build Frame 2 and split it right across the t=240ms `idle_sleep` wakeup!
        frame_buf.clear();
        encode_trojan_udp_frame(
            &mut frame_buf,
            &Address::Socket(remote_addr),
            b"split-payload-ok",
        )
        .unwrap();
        let split_at = frame_buf.len() - 6;
        client.write_all(&frame_buf[..split_at]).await.unwrap();
        client.flush().await.unwrap();

        // Wait past the initial 240ms idle_sleep firing (~t=280ms) while activity is fresh (~360ms).
        tokio::time::sleep(Duration::from_millis(160)).await;
        client.write_all(&frame_buf[split_at..]).await.unwrap();
        client.flush().await.unwrap();

        // Frame 2 must arrive intact without stream desynchronization.
        timeout(
            Duration::from_secs(2),
            read_trojan_udp_frame(&mut client, &mut recv_payload),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(recv_payload, b"ack2");

        shutdown.cancel();
        remote_task.await.unwrap();
        timeout(Duration::from_secs(2), assoc_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}
