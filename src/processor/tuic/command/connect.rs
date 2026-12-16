use crate::metrics::{
    BatchedByteCounter, ClientEventKind, IncomingConnEntry, OutgoingConnGuard, ServerMetrics,
};
use crate::net::relay::{DEFAULT_HALF_CLOSE_DRAIN_TIMEOUT, drain_with_idle_timeout};
use crate::processor::outbound::{
    OutboundTarget, TcpDialContext, dial_outbound_tcp, outgoing_client_addr,
};
use anyhow::{Context as AnyhowContext, Result, bail};
use bytes::{Buf, Bytes, BytesMut};
use quinn::{Connection, RecvStream, SendStream};
use std::io::IoSlice;
use std::sync::atomic::{AtomicBool, Ordering};
use std::{sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::debug;

use crate::processor::tuic::context::{RuntimeContext, TaskGroup};
use crate::processor::tuic::notifier::AuthWaitResult;
use crate::protocol::tuic::command::Command;

/// Maximum idle time (with zero bytes transferred) to wait for the upstream server's
/// response after the client half-closes. Active slow downloads reset this timer.
const UPSTREAM_HALF_CLOSE_DRAIN_TIMEOUT: Duration = DEFAULT_HALF_CLOSE_DRAIN_TIMEOUT;
/// Maximum idle time (with zero bytes transferred) to wait for the client's FIN after
/// the upstream server has already closed.
const CLIENT_HALF_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

fn reset_quic_stream_pair(send: &mut SendStream, recv: &mut RecvStream) {
    let _ = send.reset(0u32.into());
    let _ = recv.stop(0u32.into());
}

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

    async fn wait_for_authenticated_connection(
        &self,
        context: &RuntimeContext,
        connection: &Connection,
    ) -> Result<bool> {
        let Some(auth_result) = context.wait_for_handshake_and_auth(connection).await else {
            return Ok(false);
        };
        match auth_result {
            AuthWaitResult::Authenticated => Ok(true),
            AuthWaitResult::Rejected => {
                connection.close(0u32.into(), b"authentication failed");
                bail!("Authentication rejected");
            }
            AuthWaitResult::TimedOut => {
                context
                    .fail_auth_once(
                        connection,
                        &self.metrics,
                        ClientEventKind::RequestTimeout,
                        true,
                        format!(
                            "Authentication timed out after {:?}",
                            context.auth_timeout()
                        ),
                        b"authentication timeout",
                    )
                    .await;
                bail!("Authentication timed out");
            }
        }
    }

    pub async fn process_bidirectional(
        &self,
        context: Arc<RuntimeContext>,
        connection: Arc<Connection>,
    ) -> Result<()> {
        if !self
            .wait_for_authenticated_connection(&context, &connection)
            .await?
        {
            return Ok(());
        }

        let conn_task_slots = context.task_slots();
        let incoming = context.incoming();
        let mut relay_tasks = TaskGroup::new("TUIC TCP relay");
        loop {
            relay_tasks.reap_ready();
            // Reap finished relays first and accept incoming streams WITHOUT hoarding permits
            // while idle so idle connections never starve `max_tasks_per_connection` or the
            // global `connection_tasks` pool.
            let (mut send, mut recv) = tokio::select! {
                biased;
                _ = connection.closed() => break,
                Some(result) = relay_tasks.join_next(), if !relay_tasks.is_empty() => {
                    relay_tasks.log_result(result);
                    continue;
                }
                accepted = connection.accept_bi() => match accepted {
                    Ok(streams) => streams,
                    Err(_) => break,
                },
            };

            let Some((conn_permit, permit)) = relay_tasks
                .acquire_connection_permits(&connection, &self.task_slots, &conn_task_slots)
                .await?
            else {
                reset_quic_stream_pair(&mut send, &mut recv);
                break;
            };

            let cfg = ConnectStreamConfig {
                connection: Arc::clone(&connection),
                connect_timeout: self.connect_timeout,
                metrics: Arc::clone(&self.metrics),
                incoming: incoming.clone(),
            };
            relay_tasks.spawn(async move {
                let _permits = (conn_permit, permit);
                handle_connect_stream(send, recv, cfg).await
            });
        }

        // The QUIC connection has closed; abort lingering TCP relay tasks promptly.
        relay_tasks.abort_and_drain().await;
        Ok(())
    }
}

struct ConnectStreamConfig {
    connection: Arc<Connection>,
    connect_timeout: Duration,
    metrics: Arc<ServerMetrics>,
    incoming: Option<Arc<IncomingConnEntry>>,
}

async fn setup_connect_upstream(
    recv: &mut RecvStream,
    cfg: &ConnectStreamConfig,
) -> Result<Option<(TcpStream, OutgoingConnGuard)>> {
    let remote = cfg.connection.remote_address();
    let connect = match tokio::time::timeout(cfg.connect_timeout, Command::read_from(recv)).await {
        Ok(Ok(Command::Connect(connect))) => connect,
        Ok(Ok(command)) => {
            bail!("Expected Connect command from client {remote} but received {command}");
        }
        Ok(Err(error)) => {
            return Err(error).context(format!("Failed to parse Connect command from {remote}"));
        }
        Err(_) => {
            bail!(
                "Timed out reading Connect command from {remote} after {:?}",
                cfg.connect_timeout
            );
        }
    };

    let client_addr = outgoing_client_addr(cfg.incoming.as_ref(), remote);
    let outgoing = cfg.metrics.track_outgoing(
        "TUIC TCP",
        client_addr,
        connect.address().to_string(),
        "Connecting",
        cfg.incoming.clone(),
    );

    let Some(target) = OutboundTarget::from_tuic(connect.address()) else {
        cfg.metrics
            .tuic
            .tcp_dial_failures
            .fetch_add(1, Ordering::Relaxed);
        outgoing.mark_failed("Empty TUIC Connect address");
        bail!("Cannot connect to an empty TUIC address");
    };

    let dial_ctx = TcpDialContext {
        protocol_label: "TUIC v5",
        client_addr: remote,
        timeout: cfg.connect_timeout,
        metrics: &cfg.metrics,
        dial_failures: &cfg.metrics.tuic.tcp_dial_failures,
        outgoing: &outgoing,
        shutdown: None,
    };
    match dial_outbound_tcp(target, &dial_ctx).await {
        Ok(Some(stream)) => Ok(Some((stream, outgoing))),
        Ok(None) => Ok(None),
        Err(error) => {
            debug!("Failed to connect to {}, error:{:#}", target, error);
            Err(error)
        }
    }
}

async fn handle_connect_stream(
    mut send: SendStream,
    mut recv: RecvStream,
    cfg: ConnectStreamConfig,
) -> Result<()> {
    let (tcp_stream, outgoing) = match setup_connect_upstream(&mut recv, &cfg).await {
        Ok(Some(pair)) => pair,
        Ok(None) => {
            reset_quic_stream_pair(&mut send, &mut recv);
            return Ok(());
        }
        Err(error) => {
            reset_quic_stream_pair(&mut send, &mut recv);
            return Err(error);
        }
    };

    let _relay_guard = cfg.metrics.tuic.track_tcp_relay();
    relay_quic_tcp(send, recv, tcp_stream, &cfg.metrics, &outgoing).await;
    Ok(())
}

async fn relay_quic_tcp(
    mut quic_send: SendStream,
    mut quic_recv: RecvStream,
    tcp_stream: TcpStream,
    metrics: &ServerMetrics,
    outgoing: &OutgoingConnGuard,
) {
    let (mut tcp_read, mut tcp_write) = tcp_stream.into_split();
    let quic_to_tcp_progress = AtomicBool::new(false);
    let tcp_to_quic_progress = AtomicBool::new(false);

    let tx_counters =
        BatchedByteCounter::with_sharded_tx(Arc::clone(&metrics.tuic.bytes_tx), outgoing);
    let rx_counters =
        BatchedByteCounter::with_sharded_rx(Arc::clone(&metrics.tuic.bytes_rx), outgoing);

    let mut quic_to_tcp = Box::pin(copy_quic_to_tcp_counted(
        &mut quic_recv,
        &mut tcp_write,
        tx_counters,
        &quic_to_tcp_progress,
    ));
    let mut tcp_to_quic = Box::pin(copy_tcp_to_quic_counted(
        &mut tcp_read,
        &mut quic_send,
        rx_counters,
        &tcp_to_quic_progress,
    ));

    tokio::select! {
        result = &mut quic_to_tcp => {
            drop(quic_to_tcp);
            let _ = tcp_write.shutdown().await;
            match result {
                Ok(_) => {
                    match drain_with_idle_timeout(
                        tcp_to_quic,
                        &tcp_to_quic_progress,
                        UPSTREAM_HALF_CLOSE_DRAIN_TIMEOUT,
                    )
                    .await
                    {
                        Some(Ok(_)) => {
                            let _ = quic_send.finish();
                        }
                        Some(Err(error)) => {
                            let _ = quic_send.reset(0u32.into());
                            debug!(
                                "TCP to QUIC drain failed after client half-close: {}",
                                error
                            );
                        }
                        None => {
                            let _ = quic_send.reset(0u32.into());
                            debug!(
                                "TCP to QUIC drain idled out after {:?}",
                                UPSTREAM_HALF_CLOSE_DRAIN_TIMEOUT
                            );
                        }
                    }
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
                    if !matches!(
                        drain_with_idle_timeout(
                            quic_to_tcp,
                            &quic_to_tcp_progress,
                            CLIENT_HALF_CLOSE_DRAIN_TIMEOUT,
                        )
                        .await,
                        Some(Ok(_))
                    ) {
                        let _ = quic_recv.stop(0u32.into());
                    }
                    let _ = tcp_write.shutdown().await;
                }
                Err(error) => {
                    drop(quic_to_tcp);
                    let _ = quic_send.reset(0u32.into());
                    let _ = quic_recv.stop(0u32.into());
                    let _ = tcp_write.shutdown().await;
                    debug!("TCP to QUIC relay failed: {}", error);
                }
            }
        }
    }
}

const QUIC_READ_CHUNK_BATCH: usize = 128;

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
        // Single-chunk fast path avoids IoSlice array setup on interactive/small reads.
        if idx + 1 == chunks.len() {
            let len = chunks[idx].len();
            writer.write_all(&chunks[idx]).await?;
            chunks[idx] = Bytes::new();
            total += len;
            break;
        }
        let mut slices = [IoSlice::new(&[]); QUIC_READ_CHUNK_BATCH];
        let mut count = 0;
        for chunk in &chunks[idx..] {
            if !chunk.is_empty() {
                slices[count] = IoSlice::new(chunk);
                count += 1;
                if count == QUIC_READ_CHUNK_BATCH {
                    break;
                }
            }
        }
        if count == 0 {
            break;
        }
        let written = if count == 1 {
            writer.write(&slices[0]).await?
        } else {
            writer.write_vectored(&slices[..count]).await?
        };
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

async fn copy_quic_to_tcp_counted<W: AsyncWriteExt + Unpin>(
    quic_recv: &mut RecvStream,
    tcp_write: &mut W,
    mut counters: BatchedByteCounter,
    progress: &AtomicBool,
) -> Result<u64> {
    let mut chunks = [const { Bytes::new() }; QUIC_READ_CHUNK_BATCH];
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
            progress.store(true, Ordering::Relaxed);
            let delta = written as u64;
            counters.record(delta);
            total += delta;
        }
    }

    counters.flush();
    Ok(total)
}

async fn copy_tcp_to_quic_counted(
    tcp_read: &mut tokio::net::tcp::OwnedReadHalf,
    quic_send: &mut SendStream,
    mut counters: BatchedByteCounter,
    progress: &AtomicBool,
) -> Result<u64> {
    const INITIAL_SLAB_CAPACITY: usize = 256 * 1024;
    const MAX_SLAB_CAPACITY: usize = 2 * 1024 * 1024;
    const MIN_READ_CAPACITY: usize = 64 * 1024;
    const MAX_READ_CAPACITY: usize = 512 * 1024;
    const COALESCE_TARGET: usize = 256 * 1024;

    let mut slab_capacity = INITIAL_SLAB_CAPACITY;
    let mut min_read_capacity = MIN_READ_CAPACITY;
    let mut buf = BytesMut::with_capacity(slab_capacity);
    let mut total = 0u64;

    loop {
        if buf.capacity() < min_read_capacity {
            buf.reserve(slab_capacity);
        }
        let n = tcp_read.read_buf(&mut buf).await?;
        if n == 0 {
            break;
        }
        // Coalesce any immediately-buffered kernel TCP bytes without blocking so bulk
        // downloads submit larger `Bytes` slabs and minimize QUIC connection-mutex wakeups.
        // Break on any non-fatal/read error too so already-buffered bytes in `buf` are
        // delivered to QUIC first; the next `read_buf().await` will surface persistent errors.
        while buf.len() < COALESCE_TARGET && buf.capacity() - buf.len() >= 16 * 1024 {
            match tcp_read.try_read_buf(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
        let chunk_len = buf.len();
        if chunk_len >= min_read_capacity {
            slab_capacity = (slab_capacity * 2).min(MAX_SLAB_CAPACITY);
            min_read_capacity = (min_read_capacity * 2).min(MAX_READ_CAPACITY);
        }
        let chunk = buf.split().freeze();
        quic_send.write_chunk(chunk).await?;
        progress.store(true, Ordering::Relaxed);
        let delta = chunk_len as u64;
        counters.record(delta);
        total += delta;
    }

    counters.flush();
    Ok(total)
}
