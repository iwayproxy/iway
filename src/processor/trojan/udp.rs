use anyhow::{Result, bail};
use bytes::{BufMut, Bytes, BytesMut};
use std::io::Cursor;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, split};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::common::ActivityTracker;
use crate::metrics::{IncomingConnEntry, OutgoingConnGuard, UserStats};
use crate::net::io_uring_engine::send_udp_batch_owned_with;
use crate::net::udp_batch::{RecvBatchControl, UDP_BATCH_SIZE, UdpRecvBatch};
use crate::net::util::{
    ProxyUdpSockets, UDP_PROXY_SOCKET_BUF_BYTES, bind_proxy_udp_sockets_with_bind,
    is_transient_udp_recv_error, is_udp_unreachable_io_error, unmap_ipv4_mapped,
};
use crate::processor::outbound::{
    CachedUdpTarget, OutboundTarget, outgoing_client_addr, resolve_cached_udp_target,
    resolve_udp_target,
};
use crate::protocol::trojan::address::{Address, AddressType};
use crate::runtime::AppContext;

const UDP_FLUSH_BATCH_LIMIT: usize = 128 * 1024;
const UDP_RESP_CHANNEL_BATCHES: usize = 256;

/// Pre-encoded batch of Trojan UDP wire frames produced by `receive_udp_packets` so each
/// `recvmmsg` wakeup crosses `mpsc` once and writes directly to TLS with zero extra copy.
struct EncodedUdpBatch {
    frames: Bytes,
    packets: u64,
    payload_bytes: u64,
}

pub(super) struct UdpAssociateConfig {
    pub dns_timeout: Duration,
    pub idle_timeout: Duration,
    pub shutdown: CancellationToken,
    pub app: Arc<AppContext>,
    pub client_addr: SocketAddr,
    pub incoming: Option<Arc<IncomingConnEntry>>,
    pub user: Option<Arc<UserStats>>,
    pub allow_local: bool,
}

struct UdpAssocState {
    idle_timeout: Duration,
    cancel: CancellationToken,
    client_aborted: AtomicBool,
    app: Arc<AppContext>,
    outgoing: OutgoingConnGuard,
    user: Option<Arc<UserStats>>,
    allow_local: bool,
    activity: ActivityTracker,
}

impl UdpAssocState {
    #[inline(always)]
    fn allow_local(&self) -> bool {
        self.user
            .as_deref()
            .map_or(self.allow_local, UserStats::is_trojan_admin)
    }
}

struct UdpSendContext {
    sockets: ProxyUdpSockets,
    dns_timeout: Duration,
    client_addr: SocketAddr,
    state: Arc<UdpAssocState>,
}

/// Resets `idle_sleep` if the association is still active, or returns `true` when expired.
#[inline]
fn reset_idle_or_expired(
    idle_sleep: Pin<&mut tokio::time::Sleep>,
    activity: &ActivityTracker,
    idle_timeout: Duration,
) -> bool {
    match activity.remaining(idle_timeout) {
        Some(wait) => {
            idle_sleep.reset(tokio::time::Instant::now() + wait);
            false
        }
        None => {
            tracing::debug!("Trojan UDP association timed out after {:?}", idle_timeout);
            true
        }
    }
}

pub(super) async fn handle_udp_associate_stream<S>(
    stream: S,
    initial_payload: Vec<u8>,
    cfg: UdpAssociateConfig,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let _udp_guard = cfg.app.metrics().trojan.track_udp_session();
    let incoming_for_build = cfg.incoming.clone();
    let client_addr_copy = cfg.client_addr;
    let outgoing = cfg
        .app
        .metrics()
        .track_outgoing_with("Trojan UDP", cfg.incoming, move || {
            let client_addr_str =
                outgoing_client_addr(incoming_for_build.as_ref(), client_addr_copy);
            (client_addr_str, "UDP Association", "Active")
        });

    let (raw_reader, mut stream_writer) = split(stream);
    let stream_reader =
        Cursor::new(initial_payload).chain(BufReader::with_capacity(128 * 1024, raw_reader));
    let (udp_resp_tx, udp_resp_rx) = mpsc::channel::<EncodedUdpBatch>(UDP_RESP_CHANNEL_BATCHES);
    let cancel = cfg.shutdown.child_token();
    let _cancel_on_drop = cancel.clone().drop_guard();

    let sockets =
        bind_proxy_udp_sockets_with_bind(UDP_PROXY_SOCKET_BUF_BYTES, &cfg.app.outbound_bind())?;
    // Track all child UDP recv/send tasks in a `JoinSet` so external cancellation or drop
    // aborts every task automatically rather than leaving detached workers behind.
    let mut assoc_tasks = tokio::task::JoinSet::new();
    sockets.for_each_socket(|sock| {
        assoc_tasks.spawn(receive_udp_packets(
            Arc::clone(sock),
            udp_resp_tx.clone(),
            cancel.clone(),
        ));
    });

    let state = Arc::new(UdpAssocState {
        idle_timeout: cfg.idle_timeout,
        cancel: cancel.clone(),
        client_aborted: AtomicBool::new(false),
        app: cfg.app,
        outgoing,
        user: cfg.user,
        allow_local: cfg.allow_local,
        activity: ActivityTracker::new(),
    });
    let send_ctx = UdpSendContext {
        sockets,
        dns_timeout: cfg.dns_timeout,
        client_addr: cfg.client_addr,
        state: Arc::clone(&state),
    };
    assoc_tasks.spawn(run_udp_send_loop(stream_reader, send_ctx));

    run_udp_write_loop(&mut stream_writer, udp_resp_rx, &state).await;

    cancel.cancel();
    drop(udp_resp_tx);
    assoc_tasks.abort_all();
    while assoc_tasks.join_next().await.is_some() {}
    // Only send a graceful TLS close_notify when the client stream is still healthy; when the
    // client already aborted/disconnected or server shutdown fired, drop immediately instead of
    // blocking up to 1s trying to flush into a dead socket.
    if !state.client_aborted.load(Ordering::Acquire) && !cfg.shutdown.is_cancelled() {
        let _ = tokio::time::timeout(Duration::from_secs(1), stream_writer.shutdown()).await;
    }

    Ok(())
}

async fn run_udp_send_loop<R: AsyncRead + Unpin>(
    mut stream_reader: tokio::io::Chain<Cursor<Vec<u8>>, BufReader<R>>,
    ctx: UdpSendContext,
) {
    use tokio::io::AsyncBufReadExt as _;

    let mut payload = Vec::new();
    let mut send_batch: Vec<(SocketAddr, Bytes)> = Vec::new();
    let mut batch_slab = BytesMut::new();
    let mut last_dst: Option<Address> = None;
    let mut last_resolved: Option<SocketAddr> = None;
    let idle_sleep = tokio::time::sleep(ctx.state.idle_timeout);
    tokio::pin!(idle_sleep);

    loop {
        // Fast path: inspect already-buffered bytes (or perform a single `fill_buf()` read) and
        // parse complete IP/cached-DNS frames zero-copy without per-frame `poll_read` calls,
        // domain `String` allocations, or intermediate payload `Vec` copies.
        let fast_handled = {
            let mut fast_done = false;
            let mut closed = false;
            let fill_ok = {
                let fill_fut = stream_reader.fill_buf();
                tokio::pin!(fill_fut);
                loop {
                    tokio::select! {
                        biased;
                        _ = ctx.state.cancel.cancelled() => {
                            closed = true;
                            break false;
                        }
                        res = &mut fill_fut => match res {
                            Ok([]) => {
                                ctx.state.client_aborted.store(true, Ordering::Release);
                                ctx.state.cancel.cancel();
                                closed = true;
                                break false;
                            }
                            Ok(_) => {
                                ctx.state.activity.touch_coalesced(ctx.state.idle_timeout);
                                break true;
                            }
                            Err(error) => {
                                tracing::debug!("Failed to read Trojan UDP frame: {}", error);
                                ctx.state.client_aborted.store(true, Ordering::Release);
                                ctx.state.cancel.cancel();
                                closed = true;
                                break false;
                            }
                        },
                        _ = &mut idle_sleep => {
                            if reset_idle_or_expired(
                                idle_sleep.as_mut(),
                                &ctx.state.activity,
                                ctx.state.idle_timeout,
                            ) {
                                ctx.state.cancel.cancel();
                                closed = true;
                                break false;
                            }
                        }
                    }
                }
            };
            if closed {
                break;
            }
            if fill_ok {
                let allow_local = ctx.state.allow_local();
                let use_io_uring = ctx.state.app.io_uring_enabled();
                let (cursor, buf_reader) = stream_reader.get_mut();
                let cursor_rem = cursor
                    .get_ref()
                    .len()
                    .saturating_sub(cursor.position() as usize);
                // Only take the direct borrowed-slice fast path when reading from `BufReader`
                // (after any tiny initial payload prefix has drained).
                if cursor_rem == 0 {
                    let buf = buf_reader.buffer();
                    if let Some((first_consumed, raw_target, first_payload)) =
                        parse_buffered_trojan_udp_frame(buf)
                    {
                        match resolve_cached_udp_target(
                            raw_target,
                            "Trojan",
                            || ctx.client_addr,
                            &ctx.state.app,
                            allow_local,
                        ) {
                            CachedUdpTarget::Blocked => {
                                std::pin::Pin::new(&mut *buf_reader).consume(first_consumed);
                                fast_done = true;
                            }
                            CachedUdpTarget::Allowed(target) => {
                                if last_resolved != Some(target) {
                                    ctx.state.outgoing.set_target(raw_target.to_string());
                                    ctx.state.outgoing.set_resolved_addr(target);
                                    last_resolved = Some(target);
                                    last_dst = None;
                                }
                                // On the default `!use_io_uring` (`sendmmsg`) path, coalesce up to
                                // `UDP_BATCH_SIZE` buffered frames targeting the same destination
                                // directly as zero-copy slices out of `buf_reader.buffer()`.
                                let mut total_consumed = first_consumed;
                                if !use_io_uring
                                    && let Some((batch_sock, destination)) =
                                        ctx.sockets.resolve_send_target(target)
                                {
                                    let mut slices = [(destination, first_payload); UDP_BATCH_SIZE];
                                    let mut count = 1usize;
                                    while count < UDP_BATCH_SIZE {
                                        let tail = &buf[total_consumed..];
                                        let Some((c, next_raw, next_payload)) =
                                            parse_buffered_trojan_udp_frame(tail)
                                        else {
                                            break;
                                        };
                                        match resolve_cached_udp_target(
                                            next_raw,
                                            "Trojan",
                                            || ctx.client_addr,
                                            &ctx.state.app,
                                            allow_local,
                                        ) {
                                            CachedUdpTarget::Allowed(next_allowed) => {
                                                if ctx.sockets.format_addr_for_socket(next_allowed)
                                                    != destination
                                                {
                                                    break;
                                                }
                                                slices[count] = (destination, next_payload);
                                                count += 1;
                                                total_consumed += c;
                                            }
                                            CachedUdpTarget::Blocked => {
                                                total_consumed += c;
                                            }
                                            CachedUdpTarget::Uncached => break,
                                        }
                                    }
                                    if count >= 2 {
                                        let outcome = crate::net::udp_batch::send_batch_partial(
                                            batch_sock,
                                            &slices[..count],
                                        )
                                        .await;
                                        if outcome.packets_sent > 0 {
                                            ctx.record_and_pace_sent(
                                                outcome.packets_sent as u64,
                                                outcome.bytes_sent,
                                            )
                                            .await;
                                        }
                                        if let Some(err) = outcome.error {
                                            if crate::net::util::is_udp_unreachable_io_error(&err) {
                                                if let Some(alt) =
                                                    crate::processor::outbound::lookup_allowed_family_fallback(
                                                        raw_target,
                                                        target,
                                                        Some(&ctx.state.app),
                                                        allow_local,
                                                    )
                                                {
                                                    ctx.state.outgoing.set_resolved_addr(alt);
                                                    last_resolved = Some(alt);
                                                    for (_, p) in &slices[outcome.packets_sent..count]
                                                    {
                                                        if let Ok(s) =
                                                            ctx.sockets.send_to(p, alt).await
                                                        {
                                                            ctx.record_and_pace_sent(1, s).await;
                                                        }
                                                    }
                                                }
                                            } else {
                                                tracing::debug!(
                                                    "Failed batched Trojan UDP send to {}: {}",
                                                    target,
                                                    err
                                                );
                                            }
                                        }
                                        std::pin::Pin::new(&mut *buf_reader)
                                            .consume(total_consumed);
                                        fast_done = true;
                                    } else {
                                        match ctx.sockets.send_to(first_payload, target).await {
                                            Ok(sent) => {
                                                ctx.record_and_pace_sent(1, sent).await;
                                            }
                                            Err(err)
                                                if crate::net::util::is_udp_unreachable_io_error(
                                                    &err,
                                                ) =>
                                            {
                                                if let Some(alt) =
                                                    crate::processor::outbound::lookup_allowed_family_fallback(
                                                        raw_target,
                                                        target,
                                                        Some(&ctx.state.app),
                                                        allow_local,
                                                    )
                                                    && let Ok(s) = ctx
                                                        .sockets
                                                        .send_to(first_payload, alt)
                                                        .await
                                                {
                                                    ctx.state.outgoing.set_resolved_addr(alt);
                                                    last_resolved = Some(alt);
                                                    ctx.record_and_pace_sent(1, s).await;
                                                }
                                            }
                                            Err(err) => {
                                                tracing::debug!(
                                                    "Failed to send UDP to {}: {}",
                                                    target,
                                                    err
                                                );
                                            }
                                        }
                                        std::pin::Pin::new(&mut *buf_reader)
                                            .consume(first_consumed);
                                        fast_done = true;
                                    }
                                }
                            }
                            CachedUdpTarget::Uncached => {}
                        }
                    }
                }
            }
            fast_done
        };
        if fast_handled {
            continue;
        }

        // Slow path (frame straddles buffer boundary, initial cursor bytes, `io_uring` batching,
        // or uncached domain DNS lookup): pin `read_trojan_udp_frame` outside the idle-timer select
        // loop so waking to refresh `idle_sleep` never cancels an in-flight frame read.
        let dst = {
            let read_fut = read_trojan_udp_frame(&mut stream_reader, &mut payload);
            tokio::pin!(read_fut);
            loop {
                tokio::select! {
                    biased;
                    _ = ctx.state.cancel.cancelled() => break None,
                    result = &mut read_fut => match result {
                        Ok(dst) => {
                            ctx.state.activity.touch_coalesced(ctx.state.idle_timeout);
                            break Some(dst);
                        }
                        Err(error) => {
                            tracing::debug!("Failed to read Trojan UDP frame: {}", error);
                            ctx.state.client_aborted.store(true, Ordering::Release);
                            ctx.state.cancel.cancel();
                            break None;
                        }
                    },
                    _ = &mut idle_sleep => {
                        if reset_idle_or_expired(
                            idle_sleep.as_mut(),
                            &ctx.state.activity,
                            ctx.state.idle_timeout,
                        ) {
                            ctx.state.cancel.cancel();
                            break None;
                        }
                    }
                }
            }
        };
        let Some(dst) = dst else {
            break;
        };

        let resolved = tokio::select! {
            biased;
            _ = ctx.state.cancel.cancelled() => break,
            res = resolve_udp_target(
                OutboundTarget::from_trojan(&dst),
                ctx.dns_timeout,
                "Trojan",
                || ctx.client_addr,
                Some(&ctx.state.app),
                ctx.state.allow_local(),
            ) => res,
        };
        let target = match resolved {
            Ok(target) => target,
            Err(error) => {
                tracing::debug!("Skipping Trojan UDP target {}: {error:#}", dst);
                continue;
            }
        };

        if last_dst.as_ref() != Some(&dst) {
            ctx.state.outgoing.set_target(dst.to_string());
            last_dst = Some(dst);
        }
        if last_resolved != Some(target) {
            ctx.state.outgoing.set_resolved_addr(target);
            last_resolved = Some(target);
        }

        if let Some((batch_sock, destination)) = ctx.sockets.resolve_send_target(target)
            && has_buffered_frames(&stream_reader)
        {
            ctx.send_dual_batch(
                batch_sock,
                destination,
                &mut stream_reader,
                target,
                &payload,
                &mut send_batch,
                &mut batch_slab,
                last_dst.as_ref(),
                &mut last_resolved,
            )
            .await;
            continue;
        }

        ctx.send_single(target, &payload, last_dst.as_ref(), &mut last_resolved)
            .await;
    }
}

impl UdpSendContext {
    #[inline]
    async fn record_and_pace_sent(&self, packets: u64, bytes: usize) {
        let delta = bytes as u64;
        self.state
            .app
            .metrics()
            .trojan
            .record_udp_tx(packets, delta, Some(&self.state.outgoing));
        if let Some(u) = &self.state.user {
            u.add_tx(delta);
            if u.has_rate_limit() {
                tokio::select! {
                    biased;
                    _ = self.state.cancel.cancelled() => {}
                    _ = u.pace(delta) => {}
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_dual_batch<R: AsyncRead + Unpin>(
        &self,
        batch_sock: &Arc<UdpSocket>,
        destination: SocketAddr,
        stream_reader: &mut tokio::io::Chain<Cursor<Vec<u8>>, BufReader<R>>,
        target: SocketAddr,
        first_payload: &[u8],
        send_batch: &mut Vec<(SocketAddr, Bytes)>,
        batch_slab: &mut BytesMut,
        last_dst: Option<&Address>,
        last_resolved: &mut Option<SocketAddr>,
    ) {
        const SEND_SLAB_CAPACITY: usize = 64 * 1024;
        send_batch.clear();
        if batch_slab.capacity() < first_payload.len() {
            batch_slab.reserve(first_payload.len().max(SEND_SLAB_CAPACITY));
        }
        batch_slab.put_slice(first_payload);
        send_batch.push((destination, batch_slab.split().freeze()));
        drain_buffered_dual_frames(
            stream_reader,
            &self.sockets,
            destination,
            send_batch,
            batch_slab,
            &self.state.app,
            self.client_addr,
            self.state.allow_local(),
        );
        let use_io_uring = self.state.app.io_uring_enabled();
        let outcome = send_udp_batch_owned_with(batch_sock, send_batch, use_io_uring).await;
        if outcome.packets_sent > 0 {
            self.record_and_pace_sent(outcome.packets_sent as u64, outcome.bytes_sent)
                .await;
        }
        if let Some(error) = outcome.error {
            if is_udp_unreachable_io_error(&error)
                && !outcome.failed_indices.is_empty()
                && let Some(dst) = last_dst
                && let Some(alt_addr) = crate::processor::outbound::lookup_allowed_family_fallback(
                    OutboundTarget::from_trojan(dst),
                    target,
                    Some(&self.state.app),
                    self.state.allow_local(),
                )
                && let Some((alt_sock, alt_dest)) = self.sockets.resolve_send_target(alt_addr)
            {
                let retry_batch: Vec<(SocketAddr, Bytes)> = outcome
                    .failed_indices
                    .iter()
                    .filter_map(|&idx| send_batch.get(idx))
                    .map(|(dest, payload)| {
                        let next_dest = if *dest == destination {
                            alt_dest
                        } else {
                            *dest
                        };
                        (next_dest, payload.clone())
                    })
                    .collect();
                let fb = send_udp_batch_owned_with(alt_sock, &retry_batch, use_io_uring).await;
                if fb.packets_sent > 0 {
                    self.state.outgoing.set_resolved_addr(alt_addr);
                    *last_resolved = Some(alt_addr);
                    self.record_and_pace_sent(fb.packets_sent as u64, fb.bytes_sent)
                        .await;
                }
                if let Some(fallback_err) = fb.error {
                    tracing::debug!(
                        "Failed to send UDP batch (alternate-family fallback {}): {}",
                        alt_dest,
                        fallback_err
                    );
                }
            } else {
                tracing::debug!("Failed to send UDP batch: {}", error);
            }
        }
    }

    async fn send_single(
        &self,
        target: SocketAddr,
        payload: &[u8],
        last_dst: Option<&Address>,
        last_resolved: &mut Option<SocketAddr>,
    ) {
        match self.sockets.send_to(payload, target).await {
            Ok(sent) => self.record_and_pace_sent(1, sent).await,
            Err(error)
                if is_udp_unreachable_io_error(&error)
                    && let Some(dst) = last_dst
                    && let Some(alt_addr) =
                        crate::processor::outbound::lookup_allowed_family_fallback(
                            OutboundTarget::from_trojan(dst),
                            target,
                            Some(&self.state.app),
                            self.state.allow_local(),
                        ) =>
            {
                match self.sockets.send_to(payload, alt_addr).await {
                    Ok(sent) => {
                        self.state.outgoing.set_resolved_addr(alt_addr);
                        *last_resolved = Some(alt_addr);
                        self.record_and_pace_sent(1, sent).await;
                    }
                    Err(fallback_err) => {
                        tracing::debug!(
                            "Failed to send UDP to {} (alternate-family fallback {}): {}",
                            target,
                            alt_addr,
                            fallback_err
                        );
                    }
                }
            }
            Err(error) => tracing::debug!("Failed to send UDP to {}: {}", target, error),
        }
    }
}

async fn run_udp_write_loop<W: AsyncWrite + Unpin>(
    stream_writer: &mut W,
    mut udp_resp_rx: mpsc::Receiver<EncodedUdpBatch>,
    state: &UdpAssocState,
) {
    let mut coalesce_buf = BytesMut::new();
    let idle_sleep = tokio::time::sleep(state.idle_timeout);
    tokio::pin!(idle_sleep);
    let write_sleep = tokio::time::sleep(state.idle_timeout);
    tokio::pin!(write_sleep);

    loop {
        tokio::select! {
            biased;
            _ = state.cancel.cancelled() => break,
            msg = udp_resp_rx.recv() => {
                let Some(first) = msg else {
                    break;
                };
                state.activity.touch_coalesced(state.idle_timeout);
                let mut total_rx = first.payload_bytes;
                let mut rx_packets = first.packets;

                // Zero-copy fast path when only one pre-encoded batch is queued; coalesce
                // multiple queued batches into a single TLS write to prevent record fragmentation.
                let write_slice: &[u8] = if first.frames.len() < UDP_FLUSH_BATCH_LIMIT {
                    if let Ok(second) = udp_resp_rx.try_recv() {
                        coalesce_buf.clear();
                        let needed = first.frames.len() + second.frames.len();
                        if coalesce_buf.capacity() < needed {
                            coalesce_buf.reserve(needed.max(16 * 1024));
                        }
                        coalesce_buf.put_slice(&first.frames);
                        coalesce_buf.put_slice(&second.frames);
                        total_rx += second.payload_bytes;
                        rx_packets += second.packets;
                        while coalesce_buf.len() < UDP_FLUSH_BATCH_LIMIT {
                            let Ok(next) = udp_resp_rx.try_recv() else {
                                break;
                            };
                            coalesce_buf.put_slice(&next.frames);
                            total_rx += next.payload_bytes;
                            rx_packets += next.packets;
                        }
                        &coalesce_buf
                    } else {
                        &first.frames
                    }
                } else {
                    &first.frames
                };

                if let Some(u) = &state.user
                    && u.has_rate_limit()
                {
                    tokio::select! {
                        biased;
                        _ = state.cancel.cancelled() => break,
                        _ = u.pace(total_rx) => {}
                    }
                }
                // Fast path: attempt one non-blocking write+flush poll before arming `write_sleep`
                // so synchronous writes skip `Instant::now()` and Tokio timer-wheel mutations.
                let write_fut = async {
                    stream_writer.write_all(write_slice).await?;
                    stream_writer.flush().await
                };
                tokio::pin!(write_fut);
                let quick_res = {
                    let mut quick_cx = std::task::Context::from_waker(std::task::Waker::noop());
                    std::future::Future::poll(write_fut.as_mut(), &mut quick_cx)
                };
                let write_res = match quick_res {
                    std::task::Poll::Ready(res) => Ok(res),
                    std::task::Poll::Pending => {
                        write_sleep
                            .as_mut()
                            .reset(tokio::time::Instant::now() + state.idle_timeout);
                        tokio::select! {
                            biased;
                            _ = state.cancel.cancelled() => break,
                            res = write_fut.as_mut() => Ok(res),
                            _ = &mut write_sleep => Err(()),
                        }
                    }
                };
                match write_res {
                    Ok(Ok(())) => {
                        state.app.metrics().trojan.record_udp_rx(
                            rx_packets,
                            total_rx,
                            Some(&state.outgoing),
                        );
                        if let Some(u) = &state.user {
                            u.add_rx(total_rx);
                        }
                    }
                    Ok(Err(error)) => {
                        tracing::debug!("Failed to write UDP frame to TLS: {}", error);
                        state.client_aborted.store(true, Ordering::Release);
                        break;
                    }
                    Err(()) => {
                        tracing::debug!(
                            "Timed out writing Trojan UDP response after {:?}",
                            state.idle_timeout
                        );
                        state.client_aborted.store(true, Ordering::Release);
                        break;
                    }
                }
            }
            _ = &mut idle_sleep => {
                if reset_idle_or_expired(idle_sleep.as_mut(), &state.activity, state.idle_timeout) {
                    break;
                }
            }
        }
    }
}

async fn receive_udp_packets(
    socket: Arc<UdpSocket>,
    tx: mpsc::Sender<EncodedUdpBatch>,
    cancel: CancellationToken,
) {
    const SLAB_CAPACITY: usize = 256 * 1024;
    const MAX_BATCHES_PER_WAKE: usize = 4;
    let mut slab = BytesMut::new();
    let mut backpressured = std::collections::VecDeque::new();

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

        backpressured.clear();
        let mut closed = false;
        let mut batch_packets = 0u64;
        let mut batch_payload_bytes = 0u64;
        let flush_slab = |slab: &mut BytesMut,
                          packets: &mut u64,
                          payload_bytes: &mut u64,
                          backpressured: &mut std::collections::VecDeque<EncodedUdpBatch>,
                          closed: &mut bool|
         -> RecvBatchControl {
            if *packets == 0 {
                return RecvBatchControl::Continue;
            }
            let batch = EncodedUdpBatch {
                frames: slab.split().freeze(),
                packets: *packets,
                payload_bytes: *payload_bytes,
            };
            *packets = 0;
            *payload_bytes = 0;
            if !backpressured.is_empty() {
                backpressured.push_back(batch);
                return RecvBatchControl::FinishBatch;
            }
            match tx.try_send(batch) {
                Ok(()) => RecvBatchControl::Continue,
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    *closed = true;
                    RecvBatchControl::Stop
                }
                Err(mpsc::error::TrySendError::Full(item)) => {
                    backpressured.push_back(item);
                    RecvBatchControl::FinishBatch
                }
            }
        };

        let drain_res =
            UdpRecvBatch::drain_batches(&socket, MAX_BATCHES_PER_WAKE, |src, payload| {
                // Wire overhead per Trojan UDP frame: <= 23 bytes (IPv6 addr + port + len + CRLF).
                let need = payload.len() + 24;
                if slab.capacity() - slab.len() < need {
                    slab.reserve(need.max(SLAB_CAPACITY));
                }
                if encode_socket_udp_frame(&mut slab, unmap_ipv4_mapped(src), payload).is_ok() {
                    batch_packets += 1;
                    batch_payload_bytes += payload.len() as u64;
                }
                if slab.len() >= UDP_FLUSH_BATCH_LIMIT {
                    flush_slab(
                        &mut slab,
                        &mut batch_packets,
                        &mut batch_payload_bytes,
                        &mut backpressured,
                        &mut closed,
                    )
                } else if !backpressured.is_empty() {
                    RecvBatchControl::FinishBatch
                } else {
                    RecvBatchControl::Continue
                }
            });
        if !closed && batch_packets > 0 {
            let _ = flush_slab(
                &mut slab,
                &mut batch_packets,
                &mut batch_payload_bytes,
                &mut backpressured,
                &mut closed,
            );
        }
        if cancel.is_cancelled() {
            return;
        }
        if let Err(error) = drain_res {
            if is_transient_udp_recv_error(&error) {
                tracing::debug!("Ignoring transient Trojan UDP recv error: {}", error);
                if crate::net::util::is_non_draining_udp_recv_error(&error) {
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => return,
                        _ = tokio::time::sleep(Duration::from_millis(10)) => {}
                    }
                }
            } else {
                tracing::debug!("Failed to receive UDP response: {}", error);
                return;
            }
        }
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
#[allow(clippy::too_many_arguments)]
fn drain_buffered_dual_frames<R: AsyncRead + Unpin>(
    stream_reader: &mut tokio::io::Chain<Cursor<Vec<u8>>, BufReader<R>>,
    sockets: &ProxyUdpSockets,
    expected_destination: SocketAddr,
    out: &mut Vec<(SocketAddr, Bytes)>,
    slab: &mut BytesMut,
    app: &AppContext,
    client_addr: SocketAddr,
    allow_local: bool,
) {
    use tokio::io::AsyncBufRead;
    const SEND_SLAB_CAPACITY: usize = 64 * 1024;

    let (_, buf_reader) = stream_reader.get_mut();
    while out.len() < UDP_BATCH_SIZE {
        let buf = buf_reader.buffer();
        let Some((consumed, raw_target, payload)) = parse_buffered_trojan_udp_frame(buf) else {
            break;
        };
        let allowed_target =
            match resolve_cached_udp_target(raw_target, "Trojan", || client_addr, app, allow_local)
            {
                CachedUdpTarget::Allowed(addr) => addr,
                CachedUdpTarget::Blocked => {
                    std::pin::Pin::new(&mut *buf_reader).consume(consumed);
                    continue;
                }
                CachedUdpTarget::Uncached => {
                    // Uncached domain: stop batching so the normal async path resolves it.
                    break;
                }
            };
        let mapped = sockets.format_addr_for_socket(allowed_target);
        if mapped != expected_destination {
            // Leave frames for other destinations unconsumed so they go through the normal
            // path with their own target tracking and IPv6->IPv4 fallback.
            break;
        }
        if slab.capacity() < payload.len() {
            slab.reserve(payload.len().max(SEND_SLAB_CAPACITY));
        }
        slab.put_slice(payload);
        let payload_bytes = slab.split().freeze();
        std::pin::Pin::new(&mut *buf_reader).consume(consumed);
        out.push((mapped, payload_bytes));
    }
}

/// Parses a complete Trojan UDP frame from an in-memory buffer slice without consuming it.
/// Returns `None` if the frame is incomplete or malformed (caller falls back to async reader).
fn parse_buffered_trojan_udp_frame<'a>(
    buf: &'a [u8],
) -> Option<(usize, OutboundTarget<'a>, &'a [u8])> {
    let atyp = AddressType::from_u8(*buf.first()?).ok()?;
    let (target, body_len) = OutboundTarget::parse_wire_body(atyp.wire_kind(), &buf[1..])?;
    let pos = 1 + body_len;
    if buf.len() < pos + 4 || &buf[pos + 2..pos + 4] != b"\r\n" {
        return None;
    }
    let payload_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    let payload_start = pos + 4;
    let payload_end = payload_start.checked_add(payload_len)?;
    let payload = buf.get(payload_start..payload_end)?;
    Some((payload_end, target, payload))
}

async fn read_trojan_udp_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    payload: &mut Vec<u8>,
) -> Result<Address> {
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
    Ok(address)
}

/// Single-reservation stack-header Trojan UDP frame encoder for resolved socket addresses.
#[inline]
fn encode_socket_udp_frame(
    frame_buf: &mut BytesMut,
    src: SocketAddr,
    payload: &[u8],
) -> Result<()> {
    let payload_len = u16::try_from(payload.len())
        .map_err(|_| anyhow::anyhow!("UDP payload exceeds u16::MAX"))?;
    let len_be = payload_len.to_be_bytes();
    let mut hdr = [0u8; 23]; // max: 1 (atyp) + 16 (IPv6) + 2 (port) + 2 (len) + 2 (CRLF)
    let hdr_len = match src {
        SocketAddr::V4(v4) => {
            hdr[0] = AddressType::IPv4 as u8;
            hdr[1..5].copy_from_slice(&v4.ip().octets());
            hdr[5..7].copy_from_slice(&v4.port().to_be_bytes());
            hdr[7..9].copy_from_slice(&len_be);
            hdr[9] = b'\r';
            hdr[10] = b'\n';
            11
        }
        SocketAddr::V6(v6) => {
            hdr[0] = AddressType::IPv6 as u8;
            hdr[1..17].copy_from_slice(&v6.ip().octets());
            hdr[17..19].copy_from_slice(&v6.port().to_be_bytes());
            hdr[19..21].copy_from_slice(&len_be);
            hdr[21] = b'\r';
            hdr[22] = b'\n';
            23
        }
    };
    frame_buf.reserve(hdr_len + payload.len());
    frame_buf.put_slice(&hdr[..hdr_len]);
    frame_buf.put_slice(payload);
    Ok(())
}

#[cfg(test)]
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
        let batch = timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(batch.packets, 1);
        assert_eq!(batch.payload_bytes, payload.len() as u64);

        let mut cursor = Cursor::new(batch.frames);
        let mut decoded_payload = Vec::new();
        let decoded_addr = read_trojan_udp_frame(&mut cursor, &mut decoded_payload)
            .await
            .unwrap();
        assert_eq!(decoded_addr, Address::Socket(sender.local_addr().unwrap()));
        assert_eq!(decoded_payload, payload);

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
        assert_eq!(decoded, addr);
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
        let app = Arc::new(AppContext::new());
        let shutdown = CancellationToken::new();
        let client_addr: SocketAddr = "127.0.0.1:50000".parse().unwrap();

        let assoc_task = tokio::spawn(handle_udp_associate_stream(
            server,
            Vec::new(),
            UdpAssociateConfig {
                dns_timeout: Duration::from_secs(1),
                idle_timeout: Duration::from_millis(120),
                shutdown,
                app,
                client_addr,
                incoming: None,
                user: None,
                allow_local: true,
            },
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
            assert_eq!(frame, Address::Socket(remote_addr));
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
        let app = Arc::new(AppContext::new());
        let shutdown = CancellationToken::new();
        let client_addr: SocketAddr = "127.0.0.1:50001".parse().unwrap();

        let assoc_task = tokio::spawn(handle_udp_associate_stream(
            server,
            Vec::new(),
            UdpAssociateConfig {
                dns_timeout: Duration::from_secs(1),
                idle_timeout: Duration::from_millis(240),
                shutdown: shutdown.clone(),
                app,
                client_addr,
                incoming: None,
                user: None,
                allow_local: true,
            },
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

    #[tokio::test]
    async fn client_abort_exits_udp_association_immediately_without_shutdown_stall() {
        use std::io;
        use std::task::{Context, Poll};

        /// Wraps a stream whose `poll_shutdown` hangs forever, proving teardown skips
        /// the 1s graceful shutdown wait once the client stream has already aborted.
        struct StallingShutdownStream<S>(S);

        impl<S: AsyncRead + Unpin> AsyncRead for StallingShutdownStream<S> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.0).poll_read(cx, buf)
            }
        }

        impl<S: AsyncWrite + Unpin> AsyncWrite for StallingShutdownStream<S> {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Pin::new(&mut self.0).poll_write(cx, buf)
            }

            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.0).poll_flush(cx)
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }

        let (client, server) = tokio::io::duplex(4096);
        let app = Arc::new(AppContext::new());
        let shutdown = CancellationToken::new();
        let client_addr: SocketAddr = "127.0.0.1:50002".parse().unwrap();

        let assoc_task = tokio::spawn(handle_udp_associate_stream(
            StallingShutdownStream(server),
            Vec::new(),
            UdpAssociateConfig {
                dns_timeout: Duration::from_secs(1),
                idle_timeout: Duration::from_secs(30),
                shutdown,
                app,
                client_addr,
                incoming: None,
                user: None,
                allow_local: true,
            },
        ));

        // Client immediately drops the stream.
        drop(client);

        timeout(Duration::from_millis(300), assoc_task)
            .await
            .expect("aborted Trojan UDP association must not stall for 1s in shutdown()")
            .unwrap()
            .unwrap();
    }

    #[test]
    fn encode_socket_udp_frame_matches_generic_encoder_for_v4_and_v6() {
        let payload = b"fast-trojan-udp-payload";
        for addr_str in ["198.51.100.7:5353", "[2001:db8::42]:443"] {
            let sa: SocketAddr = addr_str.parse().unwrap();
            let mut fast = BytesMut::new();
            let mut generic = BytesMut::new();
            encode_socket_udp_frame(&mut fast, sa, payload).unwrap();
            encode_trojan_udp_frame(&mut generic, &Address::Socket(sa), payload).unwrap();
            assert_eq!(fast, generic);
        }
    }
}
