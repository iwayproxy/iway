use crate::metrics::{ClientEventKind, ServerMetrics};
use crate::net::tcp as net_tcp;
use crate::net::util::ShardedCounter;
use anyhow::{Context as AnyhowContext, Result, bail};
use bytes::{Buf, Bytes, BytesMut};
use quinn::{Connection, RecvStream, SendStream};
use std::io::IoSlice;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::{sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::debug;

use crate::processor::tuic::context::RuntimeContext;
use crate::processor::tuic::notifier::AuthWaitResult;
use crate::protocol::tuic::address::Address as TuicAddress;
use crate::protocol::tuic::command::Command;

/// Maximum idle time (with zero bytes transferred) to wait for the upstream server's
/// response after the client half-closes. Active slow downloads reset this timer.
const UPSTREAM_HALF_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum idle time (with zero bytes transferred) to wait for the client's FIN after
/// the upstream server has already closed.
const CLIENT_HALF_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

fn reset_quic_stream_pair(send: &mut SendStream, recv: &mut RecvStream) {
    let _ = send.reset(0u32.into());
    let _ = recv.stop(0u32.into());
}

/// Polls `fut` until completion or until `idle_timeout` elapses with no forward progress
/// reported via `progress`. Returns `Ok(output)` if `fut` completed, or `Err(())` if it
/// stalled for an entire idle window without moving any bytes.
async fn drain_with_idle_timeout<F, T>(
    fut: F,
    progress: &AtomicBool,
    idle_timeout: Duration,
) -> std::result::Result<T, ()>
where
    F: std::future::Future<Output = T>,
{
    tokio::pin!(fut);
    progress.store(false, Ordering::Relaxed);
    let sleep = tokio::time::sleep(idle_timeout);
    tokio::pin!(sleep);

    loop {
        tokio::select! {
            biased;
            output = &mut fut => return Ok(output),
            _ = &mut sleep => {
                if progress.swap(false, Ordering::Relaxed) {
                    sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                } else {
                    return Err(());
                }
            }
        }
    }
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
                    match result {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => debug!("TUIC TCP relay failed: {}", error),
                        Err(error) => debug!("TUIC TCP relay task failed: {}", error),
                    }
                    continue;
                }
                accepted = connection.accept_bi() => match accepted {
                    Ok(streams) => streams,
                    Err(_) => break,
                },
            };

            let permits = loop {
                let global_permit = tokio::select! {
                    biased;
                    _ = connection.closed() => {
                        reset_quic_stream_pair(&mut send, &mut recv);
                        break None;
                    }
                    Some(result) = relay_tasks.join_next(), if !relay_tasks.is_empty() => {
                        match result {
                            Ok(Ok(())) => {}
                            Ok(Err(error)) => debug!("TUIC TCP relay failed: {}", error),
                            Err(error) => debug!("TUIC TCP relay task failed: {}", error),
                        }
                        continue;
                    }
                    permit = Arc::clone(&self.task_slots).acquire_owned() => permit?,
                };
                match Arc::clone(&conn_task_slots).try_acquire_owned() {
                    Ok(conn_permit) => break Some((conn_permit, global_permit)),
                    Err(_) => {
                        // Release global permit before awaiting per-connection slot so we never
                        // hold one semaphore across a blocking wait on another.
                        drop(global_permit);
                        tokio::select! {
                            biased;
                            _ = connection.closed() => {
                                reset_quic_stream_pair(&mut send, &mut recv);
                                break None;
                            }
                            Some(result) = relay_tasks.join_next(), if !relay_tasks.is_empty() => {
                                match result {
                                    Ok(Ok(())) => {}
                                    Ok(Err(error)) => debug!("TUIC TCP relay failed: {}", error),
                                    Err(error) => debug!("TUIC TCP relay task failed: {}", error),
                                }
                            }
                            permit = conn_task_slots.acquire() => {
                                if permit.is_err() {
                                    reset_quic_stream_pair(&mut send, &mut recv);
                                    break None;
                                }
                            }
                        }
                    }
                }
            };
            let Some((conn_permit, permit)) = permits else {
                break;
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

                let client_addr: Arc<str> = incoming
                    .as_ref()
                    .map(|i| Arc::clone(&i.peer_addr))
                    .unwrap_or_else(|| Arc::from(connection.remote_address().to_string()));
                let outgoing = metrics.track_outgoing(
                    "TUIC TCP",
                    client_addr,
                    connect.address().to_string(),
                    "Connecting",
                    incoming,
                );

                let dial_deadline = tokio::time::Instant::now() + connect_timeout;
                let (socket_addrs, from_dns_cache) =
                    if let Some(cached) = connect.address().resolve_cached_all() {
                        (cached, matches!(connect.address(), TuicAddress::Domain(..)))
                    } else {
                        match tokio::time::timeout_at(
                            dial_deadline,
                            connect.address().resolve_socket_addresses(),
                        )
                        .await
                        {
                            Ok(Ok(addrs)) => (addrs, false),
                            Ok(Err(error)) => {
                                reset_quic_stream_pair(&mut send, &mut recv);
                                metrics
                                    .tuic
                                    .tcp_dial_failures
                                    .fetch_add(1, Ordering::Relaxed);
                                outgoing.mark_failed(error.to_string());
                                return Err(error).with_context(|| {
                                    format!("Failed to resolve address {}", connect.address())
                                });
                            }
                            Err(error) => {
                                reset_quic_stream_pair(&mut send, &mut recv);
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

                let socket_addrs = match crate::net::acl::filter_allowed_addrs(socket_addrs) {
                    Ok(addrs) => addrs,
                    Err(error) => {
                        reset_quic_stream_pair(&mut send, &mut recv);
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

                let remaining_timeout =
                    dial_deadline.saturating_duration_since(tokio::time::Instant::now());
                let dial_res = match net_tcp::connect_any(
                    socket_addrs.clone(),
                    remaining_timeout.max(Duration::from_millis(1)),
                )
                .await
                {
                    Ok(s) => Ok(s),
                    Err(first_err) if from_dns_cache => {
                        // Cached edge IP may have rotated or gone down; evict and retry once
                        // if fresh DNS returns different addresses within the dial budget.
                        if let TuicAddress::Domain(host, _) = connect.address() {
                            crate::net::dns::invalidate_host(host);
                        }
                        let left =
                            dial_deadline.saturating_duration_since(tokio::time::Instant::now());
                        if left >= Duration::from_millis(200)
                            && let Ok(Ok(fresh_addrs)) = tokio::time::timeout_at(
                                dial_deadline,
                                connect.address().resolve_socket_addresses(),
                            )
                            .await
                            && let Ok(allowed) = crate::net::acl::filter_allowed_addrs(fresh_addrs)
                            && allowed != socket_addrs
                        {
                            let retry_left = dial_deadline
                                .saturating_duration_since(tokio::time::Instant::now())
                                .max(Duration::from_millis(1));
                            net_tcp::connect_any(allowed, retry_left).await
                        } else {
                            Err(first_err)
                        }
                    }
                    Err(err) => Err(err),
                };

                let tcp_stream = match dial_res {
                    Ok(s) => s,
                    Err(e) => {
                        reset_quic_stream_pair(&mut send, &mut recv);
                        metrics
                            .tuic
                            .tcp_dial_failures
                            .fetch_add(1, Ordering::Relaxed);
                        outgoing.mark_failed(format!("{e:#}"));
                        debug!("Failed to connect to {}, error:{:#}", connect.address(), e);
                        bail!("Failed to connect to {}, error:{:#}", connect.address(), e);
                    }
                };

                if let Ok(peer) = tcp_stream.peer_addr() {
                    if let TuicAddress::Domain(host, _) = connect.address() {
                        crate::net::dns::record_tcp_winner(host, peer.ip());
                    }
                    outgoing.set_resolved_addr(peer);
                }
                outgoing.set_state("Relaying");

                let _relay_guard = metrics.tuic.track_tcp_relay();
                let (mut tcp_read, mut tcp_write) = tcp_stream.into_split();

                let mut quic_recv = recv;
                let mut quic_send = send;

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
                                    Ok(Ok(_)) => {
                                        let _ = quic_send.finish();
                                    }
                                    Ok(Err(error)) => {
                                        let _ = quic_send.reset(0u32.into());
                                        debug!(
                                            "TCP to QUIC drain failed after client half-close: {}",
                                            error
                                        );
                                    }
                                    Err(()) => {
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
                                    Ok(Ok(_))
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

                anyhow::Ok(())
            });
        }

        // The QUIC connection has closed; abort lingering TCP relay tasks promptly.
        relay_tasks.abort_all();
        while relay_tasks.join_next().await.is_some() {}

        Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn drain_with_idle_timeout_allows_active_slow_stream_past_single_window() {
        let progress = AtomicBool::new(false);
        let fut = async {
            // 6 chunks spaced 35ms apart = 210ms total, well past the 120ms idle timeout.
            for _ in 0..6 {
                tokio::time::sleep(Duration::from_millis(35)).await;
                progress.store(true, Ordering::Relaxed);
            }
            anyhow::Ok(6u64)
        };

        let result = drain_with_idle_timeout(fut, &progress, Duration::from_millis(120)).await;
        assert_eq!(result.unwrap().unwrap(), 6);
    }

    #[tokio::test]
    async fn drain_with_idle_timeout_reclaims_stalled_stream() {
        let progress = AtomicBool::new(true); // stale flag from pre-half-close traffic
        let fut = std::future::pending::<Result<u64>>();

        let result = tokio::time::timeout(
            Duration::from_secs(1),
            drain_with_idle_timeout(fut, &progress, Duration::from_millis(60)),
        )
        .await
        .expect("stalled drain must time out promptly");
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn drain_with_idle_timeout_propagates_inner_error_distinctly() {
        let progress = AtomicBool::new(false);
        let fut = async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            Err::<u64, _>(anyhow::anyhow!("upstream TCP reset"))
        };

        let result = drain_with_idle_timeout(fut, &progress, Duration::from_millis(200)).await;
        assert!(matches!(result, Ok(Err(_))));
    }
}
