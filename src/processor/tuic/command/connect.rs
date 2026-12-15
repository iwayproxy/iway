use crate::metrics::{ClientEventKind, IncomingConnEntry, OutgoingConnGuard, ServerMetrics};
use crate::net::relay::{DEFAULT_HALF_CLOSE_DRAIN_TIMEOUT, drain_with_idle_timeout};
use crate::net::util::ShardedCounter;
use crate::processor::outbound::{
    OutboundTarget, TcpDialContext, dial_outbound_tcp, outgoing_client_addr,
};
use anyhow::{Context as AnyhowContext, Result, bail};
use bytes::{Buf, Bytes, BytesMut};
use quinn::{Connection, RecvStream, SendStream};
use std::io::IoSlice;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::{sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::debug;

use crate::processor::tuic::context::{
    RuntimeContext, acquire_connection_permits, log_join_result,
};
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
}

impl ConnectProcessor {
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
                context.auth_done(false).await;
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
    }

    pub async fn process_bidirectional(
        &self,
        context: Arc<RuntimeContext>,
        connection: Arc<Connection>,
    ) -> Result<()> {
        const LABEL: &str = "TUIC TCP relay";
        if !self
            .wait_for_authenticated_connection(&context, &connection)
            .await?
        {
            return Ok(());
        }

        let conn_task_slots = context.task_slots();
        let incoming = context.incoming();
        let mut relay_tasks = tokio::task::JoinSet::new();
        loop {
            // Reap finished relays first and accept incoming streams WITHOUT hoarding permits
            // while idle so idle connections never starve `max_tasks_per_connection` or the
            // global `connection_tasks` pool.
            let (mut send, mut recv) = tokio::select! {
                biased;
                _ = connection.closed() => break,
                Some(result) = relay_tasks.join_next(), if !relay_tasks.is_empty() => {
                    log_join_result(LABEL, result);
                    continue;
                }
                accepted = connection.accept_bi() => match accepted {
                    Ok(streams) => streams,
                    Err(_) => break,
                },
            };

            let Some((conn_permit, permit)) = acquire_connection_permits(
                &connection,
                &self.task_slots,
                &conn_task_slots,
                &mut relay_tasks,
                LABEL,
            )
            .await?
            else {
                reset_quic_stream_pair(&mut send, &mut recv);
                break;
            };

            relay_tasks.spawn(handle_connect_stream(
                send,
                recv,
                conn_permit,
                permit,
                Arc::clone(&connection),
                self.connect_timeout,
                Arc::clone(&self.metrics),
                incoming.clone(),
            ));
        }

        // The QUIC connection has closed; abort lingering TCP relay tasks promptly.
        relay_tasks.abort_all();
        while relay_tasks.join_next().await.is_some() {}

        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_connect_stream(
    mut send: SendStream,
    mut recv: RecvStream,
    _conn_permit: tokio::sync::OwnedSemaphorePermit,
    _permit: tokio::sync::OwnedSemaphorePermit,
    connection: Arc<Connection>,
    connect_timeout: Duration,
    metrics: Arc<ServerMetrics>,
    incoming: Option<Arc<IncomingConnEntry>>,
) -> Result<()> {
    let connect = match tokio::time::timeout(connect_timeout, Command::read_from(&mut recv)).await {
        Ok(Ok(Command::Connect(connect))) => connect,
        Ok(Ok(command)) => {
            reset_quic_stream_pair(&mut send, &mut recv);
            bail!(
                "Expected Connect command from client {} but received {}",
                connection.remote_address(),
                command
            );
        }
        Ok(Err(error)) => {
            reset_quic_stream_pair(&mut send, &mut recv);
            return Err(error).context(format!(
                "Failed to parse Connect command from {}",
                connection.remote_address()
            ));
        }
        Err(_) => {
            reset_quic_stream_pair(&mut send, &mut recv);
            bail!(
                "Timed out reading Connect command from {} after {:?}",
                connection.remote_address(),
                connect_timeout
            );
        }
    };

    let client_addr = outgoing_client_addr(incoming.as_ref(), connection.remote_address());
    let outgoing = metrics.track_outgoing(
        "TUIC TCP",
        client_addr,
        connect.address().to_string(),
        "Connecting",
        incoming,
    );

    let Some(target) = OutboundTarget::from_tuic(connect.address()) else {
        reset_quic_stream_pair(&mut send, &mut recv);
        metrics
            .tuic
            .tcp_dial_failures
            .fetch_add(1, Ordering::Relaxed);
        outgoing.mark_failed("Empty TUIC Connect address");
        bail!("Cannot connect to an empty TUIC address");
    };

    let dial_ctx = TcpDialContext {
        protocol_label: "TUIC v5",
        client_addr: connection.remote_address(),
        timeout: connect_timeout,
        metrics: &metrics,
        dial_failures: &metrics.tuic.tcp_dial_failures,
        outgoing: &outgoing,
        shutdown: None,
    };
    let tcp_stream = match dial_outbound_tcp(target, &dial_ctx).await {
        Ok(Some(stream)) => stream,
        Ok(None) => {
            reset_quic_stream_pair(&mut send, &mut recv);
            return Ok(());
        }
        Err(error) => {
            reset_quic_stream_pair(&mut send, &mut recv);
            debug!("Failed to connect to {}, error:{:#}", target, error);
            return Err(error);
        }
    };

    let _relay_guard = metrics.tuic.track_tcp_relay();
    relay_quic_tcp(send, recv, tcp_stream, &metrics, &outgoing).await;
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

    let mut quic_to_tcp = Box::pin(copy_quic_to_tcp_counted(
        &mut quic_recv,
        &mut tcp_write,
        Arc::clone(&metrics.tuic.bytes_tx),
        outgoing.tx_counter(),
        outgoing.parent_tx_counter(),
        &quic_to_tcp_progress,
    ));
    let mut tcp_to_quic = Box::pin(copy_tcp_to_quic_counted(
        &mut tcp_read,
        &mut quic_send,
        Arc::clone(&metrics.tuic.bytes_rx),
        outgoing.rx_counter(),
        outgoing.parent_rx_counter(),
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
            let written = writer.write(&chunks[idx]).await?;
            if written == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "failed to write whole buffer",
                ));
            }
            total += written;
            if written >= chunks[idx].len() {
                chunks[idx] = Bytes::new();
                idx += 1;
            } else {
                chunks[idx].advance(written);
            }
            continue;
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

const COUNTER_FLUSH_THRESHOLD: u64 = 256 * 1024;
const INTERACTIVE_CHUNK_THRESHOLD: u64 = 8 * 1024;

struct BatchedCounters {
    global: Arc<ShardedCounter>,
    conn: Arc<AtomicU64>,
    parent: Option<Arc<AtomicU64>>,
    pending: u64,
}

impl BatchedCounters {
    fn new(
        global: Arc<ShardedCounter>,
        conn: Arc<AtomicU64>,
        parent: Option<Arc<AtomicU64>>,
    ) -> Self {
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
        self.global.add(pending);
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
    global_counter: Arc<ShardedCounter>,
    conn_counter: Arc<AtomicU64>,
    parent_counter: Option<Arc<AtomicU64>>,
    progress: &AtomicBool,
) -> Result<u64> {
    let mut chunks = [const { Bytes::new() }; QUIC_READ_CHUNK_BATCH];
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
            progress.store(true, Ordering::Relaxed);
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
    global_counter: Arc<ShardedCounter>,
    conn_counter: Arc<AtomicU64>,
    parent_counter: Option<Arc<AtomicU64>>,
    progress: &AtomicBool,
) -> Result<u64> {
    const INITIAL_SLAB_CAPACITY: usize = 256 * 1024;
    const MAX_SLAB_CAPACITY: usize = 1024 * 1024;
    const MIN_READ_CAPACITY: usize = 64 * 1024;
    const MAX_READ_CAPACITY: usize = 256 * 1024;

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
        progress.store(true, Ordering::Relaxed);
        let delta = n as u64;
        counters.record(delta);
        total += delta;
    }

    counters.flush();
    Ok(total)
}
