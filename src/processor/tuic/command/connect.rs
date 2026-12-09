use crate::metrics::{ClientEventKind, ServerMetrics};
use crate::net::tcp as net_tcp;
use anyhow::{Context as AnyhowContext, Result, bail};
use bytes::{Buf, Bytes, BytesMut};
use quinn::{Connection, RecvStream, SendStream};
use std::io::IoSlice;
use std::sync::atomic::{AtomicU64, Ordering};
use std::{sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::debug;

use crate::processor::tuic::context::RuntimeContext;
use crate::processor::tuic::notifier::AuthWaitResult;
use crate::protocol::tuic::command::Command;

pub struct ConnectProcessor {
    task_slots: Arc<tokio::sync::Semaphore>,
    connect_timeout: Duration,
    metrics: Arc<ServerMetrics>,
}

impl ConnectProcessor {
    pub fn new(
        task_slots: Arc<tokio::sync::Semaphore>,
        connect_timeout: Duration,
        metrics: Arc<ServerMetrics>,
    ) -> Self {
        Self {
            task_slots,
            connect_timeout,
            metrics,
        }
    }
}

impl ConnectProcessor {
    pub async fn process_bidirectional(
        &self,
        context: Arc<RuntimeContext>,
        connection: Arc<Connection>,
    ) -> Result<()> {
        // Wait for the QUIC/TLS handshake to finish before starting the auth_timeout clock so
        // slow or failed handshakes are never misreported as authentication timeouts.
        let handshake_ok = tokio::select! {
            biased;
            _ = connection.closed() => return Ok(()),
            ok = context.wait_for_handshake() => ok,
        };
        if !handshake_ok {
            return Ok(());
        }

        let auth_result = tokio::select! {
            biased;
            _ = connection.closed() => return Ok(()),
            res = context.wait_for_auth() => res,
        };
        match auth_result {
            AuthWaitResult::Authenticated => {}
            AuthWaitResult::Rejected => {
                connection.close(0u32.into(), b"authentication failed");
                bail!("Authentication rejected");
            }
            AuthWaitResult::TimedOut => {
                if context.mark_auth_recorded() {
                    self.metrics
                        .tuic
                        .auth_failures
                        .fetch_add(1, Ordering::Relaxed);
                    let detail = match context.handshake_meta() {
                        Some(meta) => format!(
                            "Authentication timed out after {:?} [{meta}]",
                            context.auth_timeout()
                        ),
                        None => format!(
                            "Authentication timed out after {:?}",
                            context.auth_timeout()
                        ),
                    };
                    self.metrics.record_client_event(
                        "TUIC v5",
                        ClientEventKind::RequestTimeout,
                        connection.remote_address(),
                        detail,
                    );
                }
                connection.close(0u32.into(), b"authentication timeout");
                bail!("Authentication timed out");
            }
        }

        let conn_task_slots = context.task_slots();
        let incoming = context.incoming();
        let mut relay_tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                biased;
                _ = connection.closed() => break,
                accepted = connection.accept_bi() => {
                    let (send, mut recv) = match accepted {
                        Ok(streams) => streams,
                        Err(_) => break,
                    };
                    let conn_permit = tokio::select! {
                        biased;
                        _ = connection.closed() => break,
                        permit = Arc::clone(&conn_task_slots).acquire_owned() => permit?,
                    };
                    let permit = tokio::select! {
                        biased;
                        _ = connection.closed() => break,
                        permit = Arc::clone(&self.task_slots).acquire_owned() => permit?,
                    };
                    let connection = Arc::clone(&connection);
                    let connect_timeout = self.connect_timeout;
                    let metrics = Arc::clone(&self.metrics);
                    let incoming = incoming.clone();

                    relay_tasks.spawn(async move {
                        let _conn_permit = conn_permit;
                        let _permit = permit;
                        let connect = match tokio::time::timeout(
                            connect_timeout,
                            Command::read_from(&mut recv),
                        )
                        .await
                        {
                            Ok(Ok(Command::Connect(connect))) => connect,
                            Ok(Ok(command)) => bail!(
                                "Expected Connect command from client {} but received {}",
                                connection.remote_address(),
                                command
                            ),
                            Ok(Err(error)) => {
                                return Err(error).context(format!(
                                    "Failed to parse Connect command from {}",
                                    connection.remote_address()
                                ));
                            }
                            Err(_) => {
                                bail!(
                                    "Timed out reading Connect command from {} after {:?}",
                                    connection.remote_address(),
                                    connect_timeout
                                );
                            }
                        };

                        let outgoing = metrics.track_outgoing(
                            "TUIC TCP",
                            connection.remote_address().to_string(),
                            connect.address().to_string(),
                            "Connecting",
                            incoming,
                        );

                        let socket_addrs =
                            if let Some(cached) = connect.address().resolve_cached_all() {
                                cached
                            } else {
                                match tokio::time::timeout(
                                    connect_timeout,
                                    connect.address().resolve_socket_addresses(),
                                )
                                .await
                                {
                                    Ok(Ok(addrs)) => addrs,
                                    Ok(Err(error)) => {
                                        metrics
                                            .tuic
                                            .tcp_dial_failures
                                            .fetch_add(1, Ordering::Relaxed);
                                        outgoing.mark_failed(error.to_string());
                                        return Err(error).with_context(|| {
                                            format!(
                                                "Failed to resolve address {}",
                                                connect.address()
                                            )
                                        });
                                    }
                                    Err(error) => {
                                        metrics
                                            .tuic
                                            .tcp_dial_failures
                                            .fetch_add(1, Ordering::Relaxed);
                                        outgoing.mark_failed("DNS resolution timeout");
                                        bail!(
                                            "Timed out resolving address {}: {}",
                                            connect.address(),
                                            error
                                        );
                                    }
                                }
                            };

                        let socket_addrs = match crate::net::acl::filter_allowed_addrs(socket_addrs)
                        {
                            Ok(addrs) => addrs,
                            Err(error) => {
                                metrics
                                    .tuic
                                    .tcp_dial_failures
                                    .fetch_add(1, Ordering::Relaxed);
                                metrics.record_acl_block(
                                    "TUIC v5",
                                    connection.remote_address(),
                                    format!("Blocked TCP target {}", connect.address()),
                                );
                                outgoing.mark_failed(error.to_string());
                                return Err(error).with_context(|| {
                                    format!("Blocked TUIC TCP target {}", connect.address())
                                });
                            }
                        };

                        let tcp_stream =
                            match net_tcp::connect_any(socket_addrs, connect_timeout).await {
                                Ok(s) => s,
                                Err(e) => {
                                    metrics
                                        .tuic
                                        .tcp_dial_failures
                                        .fetch_add(1, Ordering::Relaxed);
                                    outgoing.mark_failed(format!("{e:#}"));
                                    debug!(
                                        "Failed to connect to {}, error:{:#}",
                                        connect.address(),
                                        e
                                    );
                                    bail!(
                                        "Failed to connect to {}, error:{:#}",
                                        connect.address(),
                                        e
                                    );
                                }
                            };

                        if let Ok(peer) = tcp_stream.peer_addr() {
                            outgoing.set_resolved_addr(peer);
                        }
                        outgoing.set_state("Relaying");

                        let _relay_guard = metrics.tuic.track_tcp_relay();
                        let (mut tcp_read, mut tcp_write) = tcp_stream.into_split();

                        let mut quic_recv = recv;
                        let mut quic_send = send;

                        let mut quic_to_tcp = Box::pin(copy_quic_to_tcp_counted(
                            &mut quic_recv,
                            &mut tcp_write,
                            Arc::clone(&metrics.tuic.bytes_tx),
                            outgoing.tx_counter(),
                            outgoing.parent_tx_counter(),
                        ));
                        let mut tcp_to_quic = Box::pin(copy_tcp_to_quic_counted(
                            &mut tcp_read,
                            &mut quic_send,
                            Arc::clone(&metrics.tuic.bytes_rx),
                            outgoing.rx_counter(),
                            outgoing.parent_rx_counter(),
                        ));

                        tokio::select! {
                            result = &mut quic_to_tcp => {
                                drop(quic_to_tcp);
                                let _ = tcp_write.shutdown().await;
                                match result {
                                    Ok(_) => {
                                        let _ = tcp_to_quic.await;
                                        let _ = quic_send.finish();
                                    }
                                    Err(error) => {
                                        drop(tcp_to_quic);
                                        let _ = quic_send.reset(0u32.into());
                                        debug!("QUIC to TCP relay failed: {}", error);
                                    }
                                }
                            }
                            result = &mut tcp_to_quic => {
                                drop(tcp_to_quic);
                                match result {
                                    Ok(_) => {
                                        let _ = quic_send.finish();
                                        let _ = quic_to_tcp.await;
                                        let _ = tcp_write.shutdown().await;
                                    }
                                    Err(error) => {
                                        drop(quic_to_tcp);
                                        let _ = quic_send.reset(0u32.into());
                                        let _ = tcp_write.shutdown().await;
                                        debug!("TCP to QUIC relay failed: {}", error);
                                    }
                                }
                            }
                        }

                        anyhow::Ok(())
                    });
                }
                Some(result) = relay_tasks.join_next(), if !relay_tasks.is_empty() => {
                    match result {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => debug!("TUIC TCP relay failed: {}", error),
                        Err(error) => debug!("TUIC TCP relay task failed: {}", error),
                    }
                }
            }
        }

        // The QUIC connection has closed; abort lingering TCP relay tasks promptly.
        relay_tasks.abort_all();
        while relay_tasks.join_next().await.is_some() {}

        Ok(())
    }
}

pub async fn copy_with_buf<R, W>(mut reader: R, mut writer: W, buf_size: usize) -> Result<u64>
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    let mut buf = bytes::BytesMut::with_capacity(buf_size);
    let mut total = 0;

    loop {
        let n = reader.read_buf(&mut buf).await?;
        if n == 0 {
            break;
        }

        writer.write_all(&buf).await?;
        buf.clear();
        total += n as u64;
    }

    Ok(total)
}

async fn write_all_vectored<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    chunks: &mut [Bytes],
) -> std::io::Result<usize> {
    let mut total = 0;
    let mut idx = 0;
    while idx < chunks.len() {
        if chunks[idx].is_empty() {
            idx += 1;
            continue;
        }
        let mut slices = [IoSlice::new(&[]); 16];
        let mut count = 0;
        for chunk in &chunks[idx..] {
            if !chunk.is_empty() {
                slices[count] = IoSlice::new(chunk);
                count += 1;
            }
        }
        if count == 0 {
            break;
        }
        let written = writer.write_vectored(&slices[..count]).await?;
        if written == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "failed to write whole buffer",
            ));
        }
        total += written;
        let mut remaining = written;
        while remaining > 0 && idx < chunks.len() {
            let len = chunks[idx].len();
            if remaining >= len {
                remaining -= len;
                chunks[idx] = Bytes::new();
                idx += 1;
            } else {
                chunks[idx].advance(remaining);
                remaining = 0;
            }
        }
    }
    Ok(total)
}

const COUNTER_FLUSH_THRESHOLD: u64 = 64 * 1024;
const INTERACTIVE_CHUNK_THRESHOLD: u64 = 8 * 1024;

struct BatchedCounters {
    global: Arc<AtomicU64>,
    conn: Arc<AtomicU64>,
    parent: Option<Arc<AtomicU64>>,
    pending: u64,
}

impl BatchedCounters {
    fn new(global: Arc<AtomicU64>, conn: Arc<AtomicU64>, parent: Option<Arc<AtomicU64>>) -> Self {
        Self {
            global,
            conn,
            parent,
            pending: 0,
        }
    }

    #[inline]
    fn record(&mut self, delta: u64) {
        self.pending += delta;
        if self.pending >= COUNTER_FLUSH_THRESHOLD || delta < INTERACTIVE_CHUNK_THRESHOLD {
            self.flush();
        }
    }

    #[inline]
    fn flush(&mut self) {
        let pending = self.pending;
        if pending == 0 {
            return;
        }
        self.pending = 0;
        self.global.fetch_add(pending, Ordering::Relaxed);
        self.conn.fetch_add(pending, Ordering::Relaxed);
        if let Some(parent) = &self.parent {
            parent.fetch_add(pending, Ordering::Relaxed);
        }
    }
}

impl Drop for BatchedCounters {
    fn drop(&mut self) {
        self.flush();
    }
}

async fn copy_quic_to_tcp_counted<W: AsyncWriteExt + Unpin>(
    quic_recv: &mut RecvStream,
    tcp_write: &mut W,
    global_counter: Arc<AtomicU64>,
    conn_counter: Arc<AtomicU64>,
    parent_counter: Option<Arc<AtomicU64>>,
) -> Result<u64> {
    let mut chunks = [const { Bytes::new() }; 16];
    let mut counters = BatchedCounters::new(global_counter, conn_counter, parent_counter);
    let mut total = 0u64;

    loop {
        let Some(n) = quic_recv.read_chunks(&mut chunks).await? else {
            break;
        };
        if n == 0 {
            continue;
        }
        let written = write_all_vectored(tcp_write, &mut chunks[..n]).await?;
        if written > 0 {
            let delta = written as u64;
            counters.record(delta);
            total += delta;
        }
    }

    counters.flush();
    Ok(total)
}

async fn copy_tcp_to_quic_counted<R: AsyncReadExt + Unpin>(
    tcp_read: &mut R,
    quic_send: &mut SendStream,
    global_counter: Arc<AtomicU64>,
    conn_counter: Arc<AtomicU64>,
    parent_counter: Option<Arc<AtomicU64>>,
) -> Result<u64> {
    const INITIAL_SLAB_CAPACITY: usize = 16 * 1024;
    const MAX_SLAB_CAPACITY: usize = 256 * 1024;
    const MIN_READ_CAPACITY: usize = 16 * 1024;
    const MAX_READ_CAPACITY: usize = 64 * 1024;

    let mut slab_capacity = INITIAL_SLAB_CAPACITY;
    let mut min_read_capacity = MIN_READ_CAPACITY;
    let mut buf = BytesMut::with_capacity(slab_capacity);
    let mut counters = BatchedCounters::new(global_counter, conn_counter, parent_counter);
    let mut total = 0u64;

    loop {
        if buf.capacity() < min_read_capacity {
            buf.reserve(slab_capacity);
        }
        let n = tcp_read.read_buf(&mut buf).await?;
        if n == 0 {
            break;
        }
        if n >= min_read_capacity {
            slab_capacity = (slab_capacity * 2).min(MAX_SLAB_CAPACITY);
            min_read_capacity = (min_read_capacity * 2).min(MAX_READ_CAPACITY);
        }
        let chunk = buf.split().freeze();
        quic_send.write_chunk(chunk).await?;
        let delta = n as u64;
        counters.record(delta);
        total += delta;
    }

    counters.flush();
    Ok(total)
}
