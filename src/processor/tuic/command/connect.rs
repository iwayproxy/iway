use crate::metrics::{
    BatchedByteCounter, ClientEventKind, IncomingConnEntry, OutgoingConnGuard, ServerMetrics,
    UserStats,
};
use crate::net::relay::{DEFAULT_HALF_CLOSE_DRAIN_TIMEOUT, drain_with_idle_timeout};
use crate::processor::outbound::{
    OutboundTarget, TcpDialContext, dial_outbound_tcp, outgoing_client_addr,
};
use anyhow::{Context as AnyhowContext, Result, bail};
use bytes::{Buf, Bytes, BytesMut};
use quinn::{Connection, RecvStream, SendStream};
use std::future::Future;
use std::io::IoSlice;
use std::mem::MaybeUninit;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Wake, Waker};
use std::{sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::debug;

use crate::processor::tuic::context::{RuntimeContext, TaskGroup};
use crate::processor::tuic::notifier::AuthWaitResult;
use crate::protocol::tuic::command::Command;
use crate::runtime::AppContext;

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

struct StoppedWakeBridge {
    woken: AtomicBool,
    waker: Waker,
}

impl Wake for StoppedWakeBridge {
    fn wake(self: Arc<Self>) {
        self.woken.store(true, Ordering::Release);
        self.waker.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.woken.store(true, Ordering::Release);
        self.waker.wake_by_ref();
    }
}

/// Edge-triggered wrapper around `quinn::SendStream::stopped()` that polls the inner future
/// at most ONCE per waker registration, avoiding repeated `conn.state.lock()` acquisitions on
/// every `Poll::Pending` during high-throughput half-closed TUIC downloads while still waking
/// immediately if the peer sends `STOP_SENDING` or closes the QUIC connection.
struct GuardedStopped<F> {
    inner: F,
    bridge: Option<Arc<StoppedWakeBridge>>,
}

impl<F> GuardedStopped<F> {
    fn new(inner: F) -> Self {
        Self {
            inner,
            bridge: None,
        }
    }
}

impl<F: Future> Future for GuardedStopped<F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // SAFETY: `inner` is structurally pinned and never moved; `bridge` is `Unpin`.
        let this = unsafe { self.get_unchecked_mut() };
        let mut inner = unsafe { Pin::new_unchecked(&mut this.inner) };

        if let Some(bridge) = &this.bridge
            && bridge.waker.will_wake(cx.waker())
        {
            if !bridge.woken.load(Ordering::Acquire) {
                return Poll::Pending;
            }
            bridge.woken.store(false, Ordering::Release);
            let bridge_waker = Waker::from(Arc::clone(bridge));
            let mut bridge_cx = Context::from_waker(&bridge_waker);
            return inner.as_mut().poll(&mut bridge_cx);
        }

        let bridge = Arc::new(StoppedWakeBridge {
            woken: AtomicBool::new(false),
            waker: cx.waker().clone(),
        });
        let bridge_waker = Waker::from(Arc::clone(&bridge));
        let mut bridge_cx = Context::from_waker(&bridge_waker);
        match inner.as_mut().poll(&mut bridge_cx) {
            Poll::Ready(out) => Poll::Ready(out),
            Poll::Pending => {
                this.bridge = Some(bridge);
                Poll::Pending
            }
        }
    }
}

pub struct ConnectProcessor {
    task_slots: Arc<tokio::sync::Semaphore>,
    connect_timeout: Duration,
    command_read_timeout: Duration,
    app: Arc<AppContext>,
}

impl ConnectProcessor {
    pub fn new(
        task_slots: Arc<tokio::sync::Semaphore>,
        connect_timeout: Duration,
        command_read_timeout: Duration,
        app: Arc<AppContext>,
    ) -> Self {
        Self {
            task_slots,
            connect_timeout,
            command_read_timeout,
            app,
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
                        &self.app,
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
        let user_stats = context.user_stats();
        let mut relay_tasks = TaskGroup::new("TUIC TCP relay");
        let conn_closed = connection.closed();
        tokio::pin!(conn_closed);
        loop {
            relay_tasks.reap_ready();
            // Reap finished relays first and accept incoming streams WITHOUT hoarding permits
            // while idle so idle connections never starve `max_tasks_per_connection` or the
            // global `connection_tasks` pool.
            let (mut send, mut recv) = tokio::select! {
                biased;
                _ = &mut conn_closed => break,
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
                command_read_timeout: self.command_read_timeout,
                app: Arc::clone(&self.app),
                incoming: incoming.clone(),
                user: user_stats.clone(),
                allow_local: context.allow_local(),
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
    command_read_timeout: Duration,
    app: Arc<AppContext>,
    incoming: Option<Arc<IncomingConnEntry>>,
    user: Option<Arc<UserStats>>,
    allow_local: bool,
}

async fn setup_connect_upstream<F>(
    mut send_stopped: Pin<&mut F>,
    recv: &mut RecvStream,
    cfg: &ConnectStreamConfig,
) -> Result<Option<(TcpStream, OutgoingConnGuard, Bytes)>>
where
    F: Future<Output = std::result::Result<Option<quinn::VarInt>, quinn::StoppedError>>,
{
    use crate::protocol::tuic::address::Address as TuicAddress;
    use crate::protocol::tuic::command::CommandType;

    let remote = cfg.connection.remote_address();
    // Single shared deadline across the fast-path chunk read and any fragmented fallback read
    // so slowloris peers cannot double the command-read window holding task permits.
    let read_deadline = tokio::time::Instant::now() + cfg.command_read_timeout;
    // Single-chunk fast path: read the entire buffered Connect header (plus any pipelined
    // inner TLS ClientHello) in ONE `conn.state.lock()` instead of 4-5 per-field `AsyncRead`s.
    let first_chunk = tokio::select! {
        biased;
        res = tokio::time::timeout_at(read_deadline, recv.read_chunk(usize::MAX, true)) => res,
        stopped = send_stopped.as_mut() => {
            debug!("TUIC client {remote} aborted stream before Connect header completed: {stopped:?}");
            return Ok(None);
        }
    };
    let (connect_addr, initial_payload) = match first_chunk {
        Ok(Ok(Some(chunk))) => {
            let bytes = chunk.bytes;
            if bytes.len() >= 3
                && bytes[0] == 0x05
                && bytes[1] == CommandType::Connect as u8
                && let Ok((addr, addr_len)) = TuicAddress::parse_slice(&bytes[2..])
            {
                let initial = bytes.slice(2 + addr_len..);
                (addr, initial)
            } else {
                // Header was fragmented across packets or non-Connect command: parse seamlessly
                // from `Cursor(bytes).chain(recv)` using the full async reader.
                let mut chained =
                    tokio::io::AsyncReadExt::chain(std::io::Cursor::new(bytes), &mut *recv);
                let connect_read = tokio::select! {
                    biased;
                    res = tokio::time::timeout_at(read_deadline, Command::read_from(&mut chained)) => res,
                    stopped = send_stopped.as_mut() => {
                        debug!("TUIC client {remote} aborted stream before Connect header completed: {stopped:?}");
                        return Ok(None);
                    }
                };
                match connect_read {
                    Ok(Ok(Command::Connect(connect))) => {
                        let (cursor, _) = chained.into_inner();
                        let pos = cursor.position() as usize;
                        let inner = cursor.into_inner();
                        let initial = if pos < inner.len() {
                            inner.slice(pos..)
                        } else {
                            Bytes::new()
                        };
                        (connect.address().clone(), initial)
                    }
                    Ok(Ok(command)) => {
                        bail!(
                            "Expected Connect command from client {remote} but received {command}"
                        );
                    }
                    Ok(Err(error)) => {
                        let is_client_reset = crate::net::relay::is_peer_abort_error(&error)
                            || error.chain().any(|cause| {
                                cause.downcast_ref::<quinn::ReadError>().is_some()
                                    || cause.downcast_ref::<quinn::ReadExactError>().is_some()
                            });
                        if is_client_reset || cfg.connection.close_reason().is_some() {
                            debug!(
                                "TUIC client {remote} aborted stream while reading Connect command: {error}"
                            );
                            return Ok(None);
                        }
                        return Err(error)
                            .context(format!("Failed to parse Connect command from {remote}"));
                    }
                    Err(_) => {
                        bail!(
                            "Timed out reading Connect command from {remote} after {:?}",
                            cfg.connect_timeout
                        );
                    }
                }
            }
        }
        Ok(Ok(None)) => {
            debug!("TUIC client {remote} closed stream before sending Connect command");
            return Ok(None);
        }
        Ok(Err(error)) => {
            debug!("TUIC client {remote} aborted stream while reading Connect command: {error}");
            return Ok(None);
        }
        Err(_) => {
            bail!(
                "Timed out reading Connect command from {remote} after {:?}",
                cfg.connect_timeout
            );
        }
    };

    let outgoing = cfg
        .app
        .metrics()
        .track_outgoing_with("TUIC TCP", cfg.incoming.clone(), || {
            let client_addr = outgoing_client_addr(cfg.incoming.as_ref(), remote);
            (client_addr, connect_addr.to_string(), "Connecting")
        });

    let Some(target) = OutboundTarget::from_tuic(&connect_addr) else {
        cfg.app
            .metrics()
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
        app: &cfg.app,
        dial_failures: &cfg.app.metrics().tuic.tcp_dial_failures,
        outgoing: &outgoing,
        shutdown: None,
        allow_local: cfg.allow_local,
    };
    // Cancel DNS resolution and TCP dialing immediately if the client aborts the stream
    // (`STOP_SENDING`) or closes the QUIC connection, releasing task permits and sockets
    // without waiting for `connect_timeout` or recording a false dial failure.
    let dial_res = tokio::select! {
        biased;
        res = dial_outbound_tcp(target, &dial_ctx) => res,
        stopped = send_stopped.as_mut() => {
            debug!("TUIC client {remote} aborted stream while dialing {target}: {stopped:?}");
            return Ok(None);
        }
    };
    match dial_res {
        Ok(Some(stream)) => Ok(Some((stream, outgoing, initial_payload))),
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
    // Wrap `send.stopped()` in `GuardedStopped` so Quinn's global `conn.state.lock()` is
    // acquired at most once when registering the abort waker, rather than on every chunk of a
    // post-half-close download drain.
    let send_stopped = GuardedStopped::new(send.stopped());
    tokio::pin!(send_stopped);

    let (tcp_stream, outgoing, initial_payload) =
        match setup_connect_upstream(send_stopped.as_mut(), &mut recv, &cfg).await {
            Ok(Some(triple)) => triple,
            Ok(None) => {
                reset_quic_stream_pair(&mut send, &mut recv);
                return Ok(());
            }
            Err(error) => {
                reset_quic_stream_pair(&mut send, &mut recv);
                return Err(error);
            }
        };

    let _relay_guard = cfg.app.metrics().tuic.track_tcp_relay();
    relay_quic_tcp(
        send,
        recv,
        initial_payload,
        send_stopped,
        tcp_stream,
        cfg.app.metrics(),
        &outgoing,
        cfg.user,
    )
    .await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn relay_quic_tcp<F>(
    mut quic_send: SendStream,
    mut quic_recv: RecvStream,
    initial_payload: Bytes,
    mut send_stopped: Pin<&mut F>,
    mut tcp_stream: TcpStream,
    metrics: &ServerMetrics,
    outgoing: &OutgoingConnGuard,
    user: Option<Arc<UserStats>>,
) where
    F: Future<Output = std::result::Result<Option<quinn::VarInt>, quinn::StoppedError>>,
{
    // Borrowed `TcpStream::split()` avoids the per-stream `Arc<TcpStream>` heap allocation
    // and refcount atomics incurred by `into_split()`.
    let (mut tcp_read, mut tcp_write) = tcp_stream.split();
    let quic_to_tcp_progress = AtomicBool::new(false);
    let tcp_to_quic_progress = AtomicBool::new(false);

    let tx_counters =
        BatchedByteCounter::with_sharded_tx(Arc::clone(&metrics.tuic.bytes_tx), outgoing)
            .with_user(user.clone());
    let rx_counters =
        BatchedByteCounter::with_sharded_rx(Arc::clone(&metrics.tuic.bytes_rx), outgoing)
            .with_user(user);

    let mut quic_to_tcp = Box::pin(copy_quic_to_tcp_counted(
        &mut quic_recv,
        initial_payload,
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

    // Keep the active bidirectional relay loop free of `send_stopped` polling so full-rate
    // uploads and downloads pay zero extra lock/waker overhead (a client stream reset or
    // connection drop already wakes `quic_to_tcp` immediately, and active downloads wake on
    // `WriteError::Stopped`). Only race `send_stopped` during the post-half-close drain where
    // `quic_to_tcp` has already finished and an idle upstream would otherwise stall up to 30s.
    tokio::select! {
        result = &mut quic_to_tcp => {
            drop(quic_to_tcp);
            match result {
                Ok(_) => {
                    let _ = tcp_write.shutdown().await;
                    let drain_res = tokio::select! {
                        biased;
                        res = drain_with_idle_timeout(
                            tcp_to_quic,
                            &tcp_to_quic_progress,
                            UPSTREAM_HALF_CLOSE_DRAIN_TIMEOUT,
                        ) => Some(res),
                        stopped = send_stopped.as_mut() => {
                            debug!(
                                "TUIC client aborted stream during upstream drain: {:?}",
                                stopped
                            );
                            None
                        }
                    };
                    match drain_res {
                        Some(Some(Ok(_))) => {
                            let _ = quic_send.finish();
                        }
                        Some(Some(Err(error))) => {
                            let _ = quic_send.reset(0u32.into());
                            debug!(
                                "TCP to QUIC drain ended after client half-close: {}",
                                error
                            );
                        }
                        Some(None) => {
                            let _ = quic_send.reset(0u32.into());
                            debug!(
                                "TCP to QUIC drain idled out after {:?}",
                                UPSTREAM_HALF_CLOSE_DRAIN_TIMEOUT
                            );
                        }
                        None => {
                            let _ = quic_send.reset(0u32.into());
                        }
                    }
                }
                Err(error) => {
                    drop(tcp_to_quic);
                    let _ = quic_send.reset(0u32.into());
                    debug!("QUIC to TCP relay ended: {}", error);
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
                    debug!("TCP to QUIC relay ended: {}", error);
                }
            }
        }
    }
}

const QUIC_READ_CHUNK_BATCH: usize = 128;
const WRITEV_BATCH_SLOTS: usize = 128;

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
        let mut slices = [const { MaybeUninit::<IoSlice<'_>>::uninit() }; WRITEV_BATCH_SLOTS];
        let mut count = 0;
        for chunk in &chunks[idx..] {
            if !chunk.is_empty() {
                slices[count].write(IoSlice::new(chunk));
                count += 1;
                if count == WRITEV_BATCH_SLOTS {
                    break;
                }
            }
        }
        if count == 0 {
            break;
        }
        // SAFETY: `slices[..count]` were initialized in the loop above.
        let init_slices =
            unsafe { std::slice::from_raw_parts(slices.as_ptr().cast::<IoSlice<'_>>(), count) };
        let written = if count == 1 {
            writer.write(&init_slices[0]).await?
        } else {
            writer.write_vectored(init_slices).await?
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

struct PooledCoalesceBuf(Vec<u8>);

impl Drop for PooledCoalesceBuf {
    fn drop(&mut self) {
        if self.0.capacity() > 0 {
            crate::net::relay::release_relay_buf(std::mem::take(&mut self.0));
        }
    }
}

async fn copy_quic_to_tcp_counted<W: AsyncWriteExt + Unpin>(
    quic_recv: &mut RecvStream,
    initial_payload: Bytes,
    tcp_write: &mut W,
    mut counters: BatchedByteCounter,
    progress: &AtomicBool,
) -> Result<u64> {
    const COALESCE_MAX_BYTES: usize = 256 * 1024;
    const COALESCE_AVG_CHUNK_LIMIT: usize = 8 * 1024;
    const RATE_LIMITED_CHUNK_BATCH: usize = 8;
    let mut chunks = [const { Bytes::new() }; QUIC_READ_CHUNK_BATCH];
    let mut coalesce = PooledCoalesceBuf(Vec::new());
    let mut total = 0u64;

    if !initial_payload.is_empty() {
        tcp_write.write_all(&initial_payload).await?;
        progress.store(true, Ordering::Relaxed);
        let delta = initial_payload.len() as u64;
        counters.record(delta);
        counters.pace_user(delta).await;
        total += delta;
    }

    loop {
        let max_chunks = if counters.has_user_rate_limit() {
            RATE_LIMITED_CHUNK_BATCH
        } else {
            QUIC_READ_CHUNK_BATCH
        };
        // When batched bytes are pending, try a non-blocking poll first: bulk bursts return
        // immediately (0 extra locks/flushes), while going idle flushes pending bytes before
        // parking so keep-alive/interactive streams never hide up to 256 KiB from Monitor.
        let n_opt = if counters.has_pending() {
            let quick = {
                let mut fut = std::pin::pin!(quic_recv.read_chunks(&mut chunks[..max_chunks]));
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                std::future::Future::poll(fut.as_mut(), &mut cx)
            };
            match quick {
                std::task::Poll::Ready(res) => res?,
                std::task::Poll::Pending => {
                    counters.flush();
                    quic_recv.read_chunks(&mut chunks[..max_chunks]).await?
                }
            }
        } else {
            quic_recv.read_chunks(&mut chunks[..max_chunks]).await?
        };
        let Some(n) = n_opt else {
            break;
        };
        if n == 0 {
            continue;
        }
        let written = if n >= 2 {
            let batch_bytes: usize = chunks[..n].iter().map(Bytes::len).sum();
            if batch_bytes > 0
                && batch_bytes <= COALESCE_MAX_BYTES
                && batch_bytes < n * COALESCE_AVG_CHUNK_LIMIT
            {
                // Coalesce many small (~1.35 KiB MTU) QUIC packet chunks into a pooled contiguous
                // slab so upstream TCP receives one contiguous `write(2)` instead of a 64-128
                // descriptor `writev(2)` scatter-gather, while releasing Quinn's `Bytes` refs
                // immediately so QUIC flow control advances even if TCP partially blocks.
                coalesce.0.clear();
                if coalesce.0.capacity() < batch_bytes {
                    if coalesce.0.capacity() == 0 {
                        coalesce.0 =
                            crate::net::relay::acquire_relay_buf(batch_bytes.max(64 * 1024));
                    } else {
                        coalesce.0.reserve(batch_bytes);
                    }
                }
                for chunk in &mut chunks[..n] {
                    coalesce.0.extend_from_slice(chunk);
                    *chunk = Bytes::new();
                }
                tcp_write.write_all(&coalesce.0).await?;
                batch_bytes
            } else {
                write_all_vectored(tcp_write, &mut chunks[..n]).await?
            }
        } else {
            write_all_vectored(tcp_write, &mut chunks[..n]).await?
        };
        if written > 0 {
            progress.store(true, Ordering::Relaxed);
            let delta = written as u64;
            counters.record(delta);
            counters.pace_user(delta).await;
            total += delta;
        }
    }

    counters.flush();
    Ok(total)
}

const TUIC_TX_SLAB_POOL_MAX: usize = 8;
const TUIC_TX_SLAB_MIN_RETAIN: usize = 64 * 1024;
const TUIC_TX_SLAB_MAX_RETAIN: usize = 1024 * 1024;

thread_local! {
    static TUIC_TX_SLAB_POOL: std::cell::RefCell<Vec<BytesMut>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

struct PooledBytesMut(BytesMut);

impl PooledBytesMut {
    #[inline]
    fn acquire(min_cap: usize) -> Self {
        let reused = TUIC_TX_SLAB_POOL
            .try_with(|pool| pool.borrow_mut().pop())
            .ok()
            .flatten();
        match reused {
            Some(mut buf) => {
                buf.clear();
                if buf.capacity() < min_cap {
                    buf.reserve(min_cap);
                }
                Self(buf)
            }
            None => Self(BytesMut::with_capacity(min_cap)),
        }
    }
}

impl Drop for PooledBytesMut {
    fn drop(&mut self) {
        let mut buf = std::mem::take(&mut self.0);
        buf.clear();
        let cap = buf.capacity();
        if (TUIC_TX_SLAB_MIN_RETAIN..=TUIC_TX_SLAB_MAX_RETAIN).contains(&cap) {
            let _ = TUIC_TX_SLAB_POOL.try_with(|pool| {
                let mut pool = pool.borrow_mut();
                if pool.len() < TUIC_TX_SLAB_POOL_MAX {
                    pool.push(buf);
                }
            });
        }
    }
}

async fn copy_tcp_to_quic_counted(
    tcp_read: &mut tokio::net::tcp::ReadHalf<'_>,
    quic_send: &mut SendStream,
    mut counters: BatchedByteCounter,
    progress: &AtomicBool,
) -> Result<u64> {
    use bytes::BufMut;

    const START_SLAB_CAPACITY: usize = 64 * 1024;
    const BULK_SLAB_CAPACITY: usize = 256 * 1024;
    const MAX_SLAB_CAPACITY: usize = 1024 * 1024;
    const MIN_READ_CAP: usize = 64 * 1024;
    const MAX_READ_CAP: usize = 256 * 1024;
    const COALESCE_THRESHOLD_BYTES: u64 = 256 * 1024;

    let mut pooled = PooledBytesMut::acquire(START_SLAB_CAPACITY);
    let buf = &mut pooled.0;
    let mut slab_capacity = if buf.capacity() >= BULK_SLAB_CAPACITY {
        BULK_SLAB_CAPACITY
    } else {
        START_SLAB_CAPACITY
    };
    let mut read_cap = if slab_capacity >= BULK_SLAB_CAPACITY {
        MAX_READ_CAP
    } else {
        MIN_READ_CAP
    };
    let mut total = 0u64;

    loop {
        let capped_read = counters.user_max_paced_chunk(read_cap);
        if buf.capacity() < capped_read {
            buf.reserve(slab_capacity.max(capped_read));
        }
        // When batched bytes are pending, try non-blocking `try_read_buf` first: bulk bursts
        // proceed with 0 extra syscalls/flushes, while going idle (`WouldBlock`) flushes pending
        // bytes immediately so keep-alive streams never stall up to 256 KiB unflushed.
        let n = if counters.has_pending() {
            match tcp_read.as_ref().try_read_buf(&mut buf.limit(capped_read)) {
                Ok(n) => n,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    counters.flush();
                    tcp_read.read_buf(&mut buf.limit(capped_read)).await?
                }
                Err(err) => return Err(err.into()),
            }
        } else {
            tcp_read.read_buf(&mut buf.limit(capped_read)).await?
        };
        if n == 0 {
            break;
        }
        let mut read_total = n;
        let mut hit_eof = false;
        // On sustained bulk downloads, opportunistically coalesce additional already-buffered
        // kernel TCP bytes into the same `Bytes` chunk via non-blocking `try_read_buf` (zero
        // added wait latency). Larger chunks sharply reduce Quinn's `O(N)` `SendBuffer::get()`
        // scan depth and `write_chunk` mutex acquisitions on high-BDP links.
        if total >= COALESCE_THRESHOLD_BYTES
            && read_total < capped_read
            && !counters.has_user_rate_limit()
        {
            while read_total < capped_read {
                match tcp_read
                    .as_ref()
                    .try_read_buf(&mut buf.limit(capped_read - read_total))
                {
                    Ok(0) => {
                        hit_eof = true;
                        break;
                    }
                    Ok(more) => {
                        read_total += more;
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
        }
        if read_total >= read_cap {
            slab_capacity = (slab_capacity * 2).clamp(BULK_SLAB_CAPACITY, MAX_SLAB_CAPACITY);
            read_cap = MAX_READ_CAP;
        }
        let chunk = buf.split().freeze();
        quic_send.write_chunk(chunk).await?;
        progress.store(true, Ordering::Relaxed);
        let delta = read_total as u64;
        counters.record(delta);
        counters.pace_user(delta).await;
        total += delta;
        if hit_eof {
            break;
        }
    }

    counters.flush();
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::tuic::address::Address as TuicAddress;
    use bytes::{BufMut, BytesMut};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;
    use tokio::time::timeout;

    #[derive(Debug)]
    struct TestAcceptAnyCert(Arc<rustls::crypto::CryptoProvider>);

    impl rustls::client::danger::ServerCertVerifier for TestAcceptAnyCert {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error>
        {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
        {
            rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
        {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    async fn make_quic_pair() -> (quinn::Endpoint, quinn::Endpoint, Connection, Connection) {
        let cert_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("server.crt");
        let key_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("server.key");
        let certs = crate::server::tls::load_certs(&cert_path).unwrap();
        let key = crate::server::tls::load_key(&key_path).unwrap();
        let resolver = Arc::new(crate::server::resolver::PeerAwareCertResolver::new(
            crate::server::tls::build_certified_key(certs, key).unwrap(),
        ));
        let mut server_tls = crate::server::tls::build_quic_tls_server_config(resolver).unwrap();
        server_tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_server = quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap();
        let server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_server));
        let server_ep =
            quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
        let server_addr = server_ep.local_addr().unwrap();

        let provider = crate::server::tls::build_tls_provider();
        let mut client_tls = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(crate::server::tls::TLS_PROTOCOL_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(TestAcceptAnyCert(provider)))
            .with_no_client_auth();
        client_tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_client = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap();
        let client_cfg = quinn::ClientConfig::new(Arc::new(quic_client));
        let mut client_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client_ep.set_default_client_config(client_cfg);

        let (server_conn, client_conn) = tokio::join!(
            async { server_ep.accept().await.unwrap().await.unwrap() },
            async {
                client_ep
                    .connect(server_addr, "localhost")
                    .unwrap()
                    .await
                    .unwrap()
            }
        );
        (server_ep, client_ep, server_conn, client_conn)
    }

    #[tokio::test]
    async fn client_stop_sending_immediately_aborts_silent_upstream_relay() {
        let (server_ep, client_ep, server_conn, client_conn) = make_quic_pair().await;
        let server_conn = Arc::new(server_conn);
        let app = Arc::new(AppContext::new());

        // Silent upstream that accepts the TCP connection and never sends any bytes.
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream_listener.accept().await.unwrap();
            let _ = accepted_tx.send(());
            // Wait for proxy to close upstream when client aborts.
            let mut buf = [0u8; 16];
            let _ = sock.read(&mut buf).await;
        });

        let (mut client_send, mut client_recv) = client_conn.open_bi().await.unwrap();
        let mut wire = BytesMut::new();
        wire.put_slice(&[0x05, 0x01]); // TUIC v5 Connect
        TuicAddress::Socket(upstream_addr).write_to_buf(&mut wire);
        client_send.write_all(&wire).await.unwrap();
        // Half-close client send side so server enters the 30s UPSTREAM_HALF_CLOSE_DRAIN_TIMEOUT.
        client_send.finish().unwrap();

        let (server_send, server_recv) = server_conn.accept_bi().await.unwrap();
        let handler = tokio::spawn(handle_connect_stream(
            server_send,
            server_recv,
            ConnectStreamConfig {
                connection: Arc::clone(&server_conn),
                connect_timeout: Duration::from_secs(5),
                command_read_timeout: Duration::from_secs(5),
                app: Arc::clone(&app),
                incoming: None,
                user: None,
                allow_local: true,
            },
        ));

        timeout(Duration::from_secs(2), accepted_rx)
            .await
            .unwrap()
            .unwrap();

        // Client aborts stream via STOP_SENDING while upstream is completely silent.
        client_recv.stop(0u32.into()).unwrap();

        // Both the server handler AND the upstream TCP connection must tear down immediately
        // (well under the 30s half-close drain timeout).
        timeout(Duration::from_millis(500), handler)
            .await
            .expect("server relay must abort immediately on client STOP_SENDING")
            .unwrap()
            .unwrap();
        timeout(Duration::from_millis(500), upstream_task)
            .await
            .expect("upstream TCP socket must close promptly on client STOP_SENDING")
            .unwrap();

        client_conn.close(0u32.into(), b"done");
        server_conn.close(0u32.into(), b"done");
        client_ep.wait_idle().await;
        server_ep.wait_idle().await;
    }

    #[tokio::test]
    async fn client_abort_before_connect_header_completes_exits_promptly_without_failure() {
        let (server_ep, client_ep, server_conn, client_conn) = make_quic_pair().await;
        let server_conn = Arc::new(server_conn);
        let app = Arc::new(AppContext::new());

        let (mut client_send, mut client_recv) = client_conn.open_bi().await.unwrap();
        // Send only 1 byte of the TUIC header so the server blocks reading the Connect header.
        client_send.write_all(&[0x05]).await.unwrap();

        let (server_send, server_recv) = server_conn.accept_bi().await.unwrap();
        let handler = tokio::spawn(handle_connect_stream(
            server_send,
            server_recv,
            ConnectStreamConfig {
                connection: Arc::clone(&server_conn),
                connect_timeout: Duration::from_secs(5),
                command_read_timeout: Duration::from_secs(5),
                app: Arc::clone(&app),
                incoming: None,
                user: None,
                allow_local: true,
            },
        ));

        // Client immediately aborts the stream.
        client_recv.stop(0u32.into()).unwrap();
        let _ = client_send.reset(0u32.into());

        timeout(Duration::from_millis(500), handler)
            .await
            .expect("aborted pre-header TUIC Connect must exit immediately")
            .unwrap()
            .unwrap();
        assert_eq!(
            app.metrics().tuic.tcp_dial_failures.load(Ordering::Relaxed),
            0
        );

        client_conn.close(0u32.into(), b"done");
        server_conn.close(0u32.into(), b"done");
        client_ep.wait_idle().await;
        server_ep.wait_idle().await;
    }

    #[tokio::test]
    async fn guarded_stopped_polls_inner_once_until_woken() {
        use std::sync::atomic::AtomicUsize;

        struct CountingPending {
            polls: Arc<AtomicUsize>,
            ready: Arc<AtomicBool>,
            waker: Arc<parking_lot::Mutex<Option<Waker>>>,
        }

        impl Future for CountingPending {
            type Output = ();

            fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
                self.polls.fetch_add(1, Ordering::SeqCst);
                if self.ready.load(Ordering::SeqCst) {
                    Poll::Ready(())
                } else {
                    *self.waker.lock() = Some(cx.waker().clone());
                    Poll::Pending
                }
            }
        }

        let polls = Arc::new(AtomicUsize::new(0));
        let ready = Arc::new(AtomicBool::new(false));
        let stored_waker = Arc::new(parking_lot::Mutex::new(None));

        let guarded = GuardedStopped::new(CountingPending {
            polls: Arc::clone(&polls),
            ready: Arc::clone(&ready),
            waker: Arc::clone(&stored_waker),
        });
        tokio::pin!(guarded);

        // Drive 100 repeated `tokio::select!` polls while pending; the inner future must be
        // polled exactly once (proving zero repeated Quinn `conn.state.lock()` acquisitions).
        let mut yields = 0usize;
        loop {
            tokio::select! {
                biased;
                _ = tokio::task::yield_now() => {
                    yields += 1;
                    if yields == 100 {
                        assert_eq!(polls.load(Ordering::SeqCst), 1);
                        ready.store(true, Ordering::SeqCst);
                        stored_waker.lock().take().unwrap().wake();
                    }
                }
                _ = guarded.as_mut() => break,
            }
        }
        assert_eq!(polls.load(Ordering::SeqCst), 2);
    }
}
