use anyhow::Result;
#[cfg(test)]
use anyhow::bail;
use bytes::{BufMut, Bytes, BytesMut};
#[cfg(test)]
use std::io::Cursor;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, split};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::common::ActivityTracker;
use crate::metrics::{IncomingConnEntry, OutgoingConnGuard, UserStats};
use crate::net::fast_tls::{acquire_upload_slab, release_upload_slab};
use crate::net::io_uring_engine::send_udp_batch_owned_with;
use crate::net::udp_batch::{BatchRetryAction, RecvBatchControl, UDP_BATCH_SIZE, UdpRecvBatch};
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
const TROJAN_UDP_READ_BUF_CAP: usize = 128 * 1024;
// Max valid Trojan UDP frame: 1 (atyp) + 1 (domain len) + 255 (domain) + 2 (port) + 2 (len) + 2 (CRLF) + 65535 (payload).
const TROJAN_UDP_MAX_FRAME_LEN: usize = 1 + 1 + 255 + 2 + 2 + 2 + u16::MAX as usize;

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
    let read_buf = TrojanUdpReadBuf::new(initial_payload);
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
    // Drop the template sender now so `udp_resp_rx.recv()` returns `None` immediately if
    // every receive loop exits on a fatal socket error.
    drop(udp_resp_tx);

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
    assoc_tasks.spawn(run_udp_send_loop(raw_reader, read_buf, send_ctx));

    run_udp_write_loop(&mut stream_writer, udp_resp_rx, &state).await;

    cancel.cancel();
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

struct TrojanUdpReadBuf {
    buf: Vec<u8>,
    pos: usize,
    filled: usize,
}

impl Drop for TrojanUdpReadBuf {
    fn drop(&mut self) {
        release_upload_slab(std::mem::take(&mut self.buf));
    }
}

impl TrojanUdpReadBuf {
    fn new(initial_payload: Vec<u8>) -> Self {
        let cap = initial_payload.len().max(TROJAN_UDP_READ_BUF_CAP);
        let mut buf = acquire_upload_slab(cap);
        let filled = initial_payload.len();
        buf[..filled].copy_from_slice(&initial_payload);
        Self {
            buf,
            pos: 0,
            filled,
        }
    }

    #[inline]
    fn buffered(&self) -> &[u8] {
        &self.buf[self.pos..self.filled]
    }

    #[inline]
    fn consume(&mut self, n: usize) {
        self.pos += n;
        if self.pos >= self.filled {
            self.pos = 0;
            self.filled = 0;
        }
    }

    #[inline]
    fn compact(&mut self) {
        if self.pos == 0 {
            return;
        }
        let rem = self.filled - self.pos;
        if rem > 0 {
            self.buf.copy_within(self.pos..self.filled, 0);
        }
        self.pos = 0;
        self.filled = rem;
    }

    async fn read_more<R: AsyncRead + Unpin>(&mut self, reader: &mut R) -> std::io::Result<usize> {
        let spare = self.buf.len() - self.filled;
        if self.pos > 0 && (spare < 16 * 1024 || self.filled - self.pos > spare) {
            self.compact();
        }
        if self.filled == self.buf.len() {
            if self.buf.len() < TROJAN_UDP_MAX_FRAME_LEN {
                self.buf.resize(TROJAN_UDP_MAX_FRAME_LEN, 0);
            } else {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Trojan UDP frame exceeds maximum protocol length",
                ));
            }
        }
        // Reading into a pre-initialized slice supplies `init_unfilled > 0` to `ReadBuf`,
        // enabling `DirectTlsEngine::decrypt_into_read_buf` zero-copy out-of-place decryption.
        let n = reader.read(&mut self.buf[self.filled..]).await?;
        self.filled += n;
        Ok(n)
    }
}

#[inline]
fn outbound_target_to_trojan_address(target: OutboundTarget<'_>) -> Address {
    match target {
        OutboundTarget::Socket(sa) => Address::Socket(sa),
        OutboundTarget::Domain(host, port) => Address::Domain(host.to_owned(), port),
    }
}

async fn run_udp_send_loop<R: AsyncRead + Unpin>(
    mut raw_reader: R,
    mut read_buf: TrojanUdpReadBuf,
    ctx: UdpSendContext,
) {
    const SEND_SLAB_CAPACITY: usize = 64 * 1024;
    let mut slow_payload = Vec::new();
    let mut send_batch: Vec<(SocketAddr, Bytes)> = Vec::new();
    let mut batch_slab = BytesMut::new();
    let mut last_dst: Option<Address> = None;
    let mut last_resolved: Option<SocketAddr> = None;
    let idle_sleep = tokio::time::sleep(ctx.state.idle_timeout);
    tokio::pin!(idle_sleep);

    loop {
        let allow_local = ctx.state.allow_local();
        let use_io_uring = ctx.state.app.io_uring_enabled();

        enum NextAction {
            NeedMore,
            Malformed(&'static str),
            Consumed(usize),
            ResolveUncached { consumed: usize, dst: Address },
        }

        let action = {
            let buf = read_buf.buffered();
            match parse_buffered_trojan_udp_frame(buf) {
                FrameParse::Incomplete => NextAction::NeedMore,
                FrameParse::Malformed(reason) => NextAction::Malformed(reason),
                FrameParse::Complete {
                    consumed: first_consumed,
                    target: first_raw,
                    payload: first_payload,
                } => match resolve_cached_udp_target(
                    first_raw,
                    "Trojan",
                    || ctx.client_addr,
                    &ctx.state.app,
                    allow_local,
                ) {
                    CachedUdpTarget::Blocked => NextAction::Consumed(first_consumed),
                    CachedUdpTarget::Uncached => {
                        slow_payload.clear();
                        slow_payload.extend_from_slice(first_payload);
                        NextAction::ResolveUncached {
                            consumed: first_consumed,
                            dst: outbound_target_to_trojan_address(first_raw),
                        }
                    }
                    CachedUdpTarget::Allowed(first_target) => 'allowed: {
                        let Some(batch_target) = ctx.sockets.resolve_send_target(first_target)
                        else {
                            // Missing local socket for this address family (e.g. IPv4-only host
                            // with a cached IPv6-first dual-stack domain): fall back lazily
                            // instead of silently black-holing subsequent cached packets.
                            ctx.retry_alternate_family(
                                first_raw,
                                first_target,
                                first_payload,
                                allow_local,
                                &mut last_resolved,
                            )
                            .await;
                            break 'allowed NextAction::Consumed(first_consumed);
                        };
                        let batch_sock = batch_target.socket;
                        let first_dest = batch_target.dest;
                        let mut total_consumed = first_consumed;
                        let mut prev_raw = first_raw;
                        let mut prev_allowed = first_target;
                        let mut prev_dest = first_dest;

                        // Peek for a second batchable frame on the same socket before touching
                        // any multi-slot batch array or io_uring slab so single interactive
                        // packets pay zero batch setup overhead.
                        let mut second_item: Option<(
                            OutboundTarget<'_>,
                            SocketAddr,
                            SocketAddr,
                            &[u8],
                        )> = None;
                        while total_consumed < buf.len() {
                            let FrameParse::Complete {
                                consumed: c,
                                target: next_raw,
                                payload: next_payload,
                            } = parse_buffered_trojan_udp_frame(&buf[total_consumed..])
                            else {
                                break;
                            };
                            if next_raw == prev_raw {
                                total_consumed += c;
                                second_item =
                                    Some((next_raw, prev_allowed, prev_dest, next_payload));
                                break;
                            }
                            match resolve_cached_udp_target(
                                next_raw,
                                "Trojan",
                                || ctx.client_addr,
                                &ctx.state.app,
                                allow_local,
                            ) {
                                CachedUdpTarget::Blocked => {
                                    total_consumed += c;
                                }
                                CachedUdpTarget::Allowed(next_allowed) => {
                                    let Some(next_target) =
                                        ctx.sockets.resolve_send_target(next_allowed)
                                    else {
                                        break;
                                    };
                                    if !next_target.same_batch_as(&batch_target) {
                                        break;
                                    }
                                    total_consumed += c;
                                    second_item = Some((
                                        next_raw,
                                        next_allowed,
                                        next_target.dest,
                                        next_payload,
                                    ));
                                    break;
                                }
                                CachedUdpTarget::Uncached => break,
                            }
                        }

                        if let Some((sec_raw, sec_allowed, sec_dest, sec_payload)) = second_item {
                            let mut slices = [(first_dest, first_payload); UDP_BATCH_SIZE];
                            let mut origs = [(first_raw, first_target); UDP_BATCH_SIZE];
                            slices[1] = (sec_dest, sec_payload);
                            origs[1] = (sec_raw, sec_allowed);
                            let mut count = 2usize;
                            prev_raw = sec_raw;
                            prev_allowed = sec_allowed;
                            prev_dest = sec_dest;

                            while count < UDP_BATCH_SIZE && total_consumed < buf.len() {
                                let FrameParse::Complete {
                                    consumed: c,
                                    target: next_raw,
                                    payload: next_payload,
                                } = parse_buffered_trojan_udp_frame(&buf[total_consumed..])
                                else {
                                    break;
                                };
                                if next_raw == prev_raw {
                                    slices[count] = (prev_dest, next_payload);
                                    origs[count] = (prev_raw, prev_allowed);
                                    count += 1;
                                    total_consumed += c;
                                    continue;
                                }
                                match resolve_cached_udp_target(
                                    next_raw,
                                    "Trojan",
                                    || ctx.client_addr,
                                    &ctx.state.app,
                                    allow_local,
                                ) {
                                    CachedUdpTarget::Blocked => {
                                        total_consumed += c;
                                    }
                                    CachedUdpTarget::Allowed(next_allowed) => {
                                        let Some(next_target) =
                                            ctx.sockets.resolve_send_target(next_allowed)
                                        else {
                                            break;
                                        };
                                        if !next_target.same_batch_as(&batch_target) {
                                            break;
                                        }
                                        slices[count] = (next_target.dest, next_payload);
                                        origs[count] = (next_raw, next_allowed);
                                        prev_raw = next_raw;
                                        prev_allowed = next_allowed;
                                        prev_dest = next_target.dest;
                                        count += 1;
                                        total_consumed += c;
                                    }
                                    CachedUdpTarget::Uncached => break,
                                }
                            }

                            if last_resolved != Some(prev_allowed) {
                                ctx.state.outgoing.set_target(prev_raw.to_string());
                                ctx.state.outgoing.set_resolved_addr(prev_allowed);
                                last_resolved = Some(prev_allowed);
                                last_dst = None;
                            }

                            if use_io_uring {
                                send_batch.clear();
                                for &(dest, slice) in &slices[..count] {
                                    if batch_slab.capacity() < slice.len() {
                                        batch_slab.reserve(slice.len().max(SEND_SLAB_CAPACITY));
                                    }
                                    batch_slab.put_slice(slice);
                                    send_batch.push((dest, batch_slab.split().freeze()));
                                }
                                let outcome =
                                    send_udp_batch_owned_with(batch_sock, &send_batch, true).await;
                                if outcome.packets_sent > 0 {
                                    ctx.record_and_pace_sent(
                                        outcome.packets_sent as u64,
                                        outcome.bytes_sent,
                                    )
                                    .await;
                                }
                                if let Some(err) = outcome.error.as_ref()
                                    && !is_udp_unreachable_io_error(err)
                                {
                                    tracing::debug!(
                                        "Failed batched Trojan UDP io_uring send: {}",
                                        err
                                    );
                                }
                                for action in outcome.plan_retries(count) {
                                    match action {
                                        BatchRetryAction::RetryAlternateFamily(idx) => {
                                            let (orig_raw, orig_allowed) = origs[idx];
                                            ctx.retry_alternate_family(
                                                orig_raw,
                                                orig_allowed,
                                                slices[idx].1,
                                                allow_local,
                                                &mut last_resolved,
                                            )
                                            .await;
                                        }
                                        BatchRetryAction::RetryPrimary(idx) => {
                                            let (orig_raw, orig_allowed) = origs[idx];
                                            ctx.send_on_socket(
                                                batch_sock,
                                                slices[idx].0,
                                                orig_raw,
                                                orig_allowed,
                                                slices[idx].1,
                                                allow_local,
                                                &mut last_resolved,
                                            )
                                            .await;
                                        }
                                    }
                                }
                            } else {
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
                                if let Some(err) = outcome.error.as_ref()
                                    && !is_udp_unreachable_io_error(err)
                                    && outcome.packets_sent < count
                                {
                                    tracing::debug!(
                                        "Failed batched Trojan UDP send to {}: {}",
                                        origs[outcome.packets_sent].1,
                                        err
                                    );
                                }
                                for action in outcome.plan_retries(count) {
                                    match action {
                                        BatchRetryAction::RetryAlternateFamily(idx) => {
                                            let (orig_raw, orig_allowed) = origs[idx];
                                            ctx.retry_alternate_family(
                                                orig_raw,
                                                orig_allowed,
                                                slices[idx].1,
                                                allow_local,
                                                &mut last_resolved,
                                            )
                                            .await;
                                        }
                                        BatchRetryAction::RetryPrimary(idx) => {
                                            let (orig_raw, orig_allowed) = origs[idx];
                                            ctx.send_on_socket(
                                                batch_sock,
                                                slices[idx].0,
                                                orig_raw,
                                                orig_allowed,
                                                slices[idx].1,
                                                allow_local,
                                                &mut last_resolved,
                                            )
                                            .await;
                                        }
                                    }
                                }
                            }
                        } else {
                            if last_resolved != Some(first_target) {
                                ctx.state.outgoing.set_target(first_raw.to_string());
                                ctx.state.outgoing.set_resolved_addr(first_target);
                                last_resolved = Some(first_target);
                                last_dst = None;
                            }
                            ctx.send_on_socket(
                                batch_sock,
                                first_dest,
                                first_raw,
                                first_target,
                                first_payload,
                                allow_local,
                                &mut last_resolved,
                            )
                            .await;
                        }
                        NextAction::Consumed(total_consumed)
                    }
                },
            }
        };

        match action {
            NextAction::Consumed(n) => {
                read_buf.consume(n);
            }
            NextAction::Malformed(reason) => {
                tracing::debug!("Failed to read Trojan UDP frame: {}", reason);
                ctx.state.client_aborted.store(true, Ordering::Release);
                ctx.state.cancel.cancel();
                break;
            }
            NextAction::NeedMore => {
                let had_partial = !read_buf.buffered().is_empty();
                let read_fut = read_buf.read_more(&mut raw_reader);
                tokio::pin!(read_fut);
                let ok = loop {
                    tokio::select! {
                        biased;
                        _ = ctx.state.cancel.cancelled() => break false,
                        res = &mut read_fut => match res {
                            Ok(0) => {
                                if had_partial {
                                    tracing::debug!("Unexpected EOF while reading Trojan UDP frame");
                                }
                                ctx.state.client_aborted.store(true, Ordering::Release);
                                ctx.state.cancel.cancel();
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
                                break false;
                            }
                        }
                    }
                };
                if !ok {
                    break;
                }
            }
            NextAction::ResolveUncached { consumed, dst } => {
                read_buf.consume(consumed);
                let resolved = tokio::select! {
                    biased;
                    _ = ctx.state.cancel.cancelled() => break,
                    res = resolve_udp_target(
                        OutboundTarget::from_trojan(&dst),
                        ctx.dns_timeout,
                        "Trojan",
                        || ctx.client_addr,
                        Some(&ctx.state.app),
                        allow_local,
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
                ctx.send_single(target, &slow_payload, last_dst.as_ref(), &mut last_resolved)
                    .await;
            }
        }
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
    async fn send_on_socket(
        &self,
        sock: &Arc<UdpSocket>,
        dest: SocketAddr,
        raw_target: OutboundTarget<'_>,
        allowed_target: SocketAddr,
        payload: &[u8],
        allow_local: bool,
        last_resolved: &mut Option<SocketAddr>,
    ) {
        match sock.send_to(payload, dest).await {
            Ok(sent) => {
                self.record_and_pace_sent(1, sent).await;
            }
            Err(err) if is_udp_unreachable_io_error(&err) => {
                self.retry_alternate_family(
                    raw_target,
                    allowed_target,
                    payload,
                    allow_local,
                    last_resolved,
                )
                .await;
            }
            Err(err) => {
                tracing::debug!("Failed to send UDP to {}: {}", allowed_target, err);
            }
        }
    }

    #[cold]
    async fn retry_alternate_family(
        &self,
        raw_target: OutboundTarget<'_>,
        failed_target: SocketAddr,
        payload: &[u8],
        allow_local: bool,
        last_resolved: &mut Option<SocketAddr>,
    ) {
        if let Some(alt_addr) = crate::processor::outbound::lookup_allowed_family_fallback(
            raw_target,
            failed_target,
            Some(&self.state.app),
            allow_local,
        ) {
            match self.sockets.send_to(payload, alt_addr).await {
                Ok(sent) => {
                    self.state.outgoing.set_resolved_addr(alt_addr);
                    *last_resolved = Some(alt_addr);
                    self.record_and_pace_sent(1, sent).await;
                }
                Err(fallback_err) => {
                    tracing::debug!(
                        "Failed to send UDP to {} (alternate-family fallback {}): {}",
                        failed_target,
                        alt_addr,
                        fallback_err
                    );
                }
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
                    && let Some(dst) = last_dst =>
            {
                self.retry_alternate_family(
                    OutboundTarget::from_trojan(dst),
                    target,
                    payload,
                    self.state.allow_local(),
                    last_resolved,
                )
                .await;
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
                    cancel.cancel();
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
                cancel.cancel();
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

enum FrameParse<'a> {
    Complete {
        consumed: usize,
        target: OutboundTarget<'a>,
        payload: &'a [u8],
    },
    Incomplete,
    Malformed(&'static str),
}

/// Parses a complete Trojan UDP frame from an in-memory buffer slice without consuming it,
/// distinguishing incomplete frames (need more bytes) from protocol-malformed frames.
fn parse_buffered_trojan_udp_frame(buf: &[u8]) -> FrameParse<'_> {
    let Some(&atyp_byte) = buf.first() else {
        return FrameParse::Incomplete;
    };
    let Ok(atyp) = AddressType::from_u8(atyp_byte) else {
        return FrameParse::Malformed("Invalid Trojan UDP address type");
    };
    let addr_total = match atyp {
        AddressType::IPv4 => 1 + 4 + 2,
        AddressType::IPv6 => 1 + 16 + 2,
        AddressType::DomainName => {
            let Some(&dlen) = buf.get(1) else {
                return FrameParse::Incomplete;
            };
            if dlen == 0 {
                return FrameParse::Malformed("Empty Trojan UDP domain name");
            }
            1 + 1 + (dlen as usize) + 2
        }
    };
    if buf.len() < addr_total + 4 {
        return FrameParse::Incomplete;
    }
    let Some((target, body_len)) = OutboundTarget::parse_wire_body(atyp.wire_kind(), &buf[1..])
    else {
        return FrameParse::Malformed("Invalid Trojan UDP address");
    };
    let pos = 1 + body_len;
    if &buf[pos + 2..pos + 4] != b"\r\n" {
        return FrameParse::Malformed("Invalid CRLF");
    }
    let payload_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    let payload_start = pos + 4;
    let payload_end = payload_start + payload_len;
    if buf.len() < payload_end {
        return FrameParse::Incomplete;
    }
    FrameParse::Complete {
        consumed: payload_end,
        target,
        payload: &buf[payload_start..payload_end],
    }
}

#[cfg(test)]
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

    #[tokio::test]
    async fn heterogeneous_multi_destination_burst_relays_all_peers() {
        let mut echo_addrs = Vec::new();
        let mut echo_tasks = Vec::new();
        for _ in 0..4 {
            let sock = UdpSocket::from_std(
                crate::net::util::bind_tuned_udp_socket(
                    "127.0.0.1:0".parse().unwrap(),
                    UDP_PROXY_SOCKET_BUF_BYTES,
                )
                .unwrap(),
            )
            .unwrap();
            echo_addrs.push(sock.local_addr().unwrap());
            echo_tasks.push(tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                loop {
                    let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                        break;
                    };
                    let _ = sock.send_to(&buf[..n], peer).await;
                }
            }));
        }

        let (mut client, server) = tokio::io::duplex(256 * 1024);
        let app = Arc::new(AppContext::new());
        let shutdown = CancellationToken::new();
        let assoc_task = tokio::spawn(handle_udp_associate_stream(
            server,
            Vec::new(),
            UdpAssociateConfig {
                dns_timeout: Duration::from_secs(1),
                idle_timeout: Duration::from_secs(5),
                shutdown: shutdown.clone(),
                app,
                client_addr: "127.0.0.1:50010".parse().unwrap(),
                incoming: None,
                user: None,
                allow_local: true,
            },
        ));

        let mut wire = BytesMut::new();
        let mut expected = std::collections::HashSet::new();
        for idx in 0..32usize {
            let dst = echo_addrs[idx % echo_addrs.len()];
            let msg = format!("peer-{idx:02}-payload");
            encode_trojan_udp_frame(&mut wire, &Address::Socket(dst), msg.as_bytes()).unwrap();
            expected.insert((dst, msg));
        }
        client.write_all(&wire).await.unwrap();
        client.flush().await.unwrap();

        let mut got = std::collections::HashSet::new();
        let mut recv_payload = Vec::new();
        for _ in 0..32 {
            let addr = timeout(
                Duration::from_secs(3),
                read_trojan_udp_frame(&mut client, &mut recv_payload),
            )
            .await
            .unwrap()
            .unwrap();
            let Address::Socket(sa) = addr else {
                panic!("expected socket addr");
            };
            got.insert((sa, String::from_utf8(recv_payload.clone()).unwrap()));
        }
        assert_eq!(got, expected);

        shutdown.cancel();
        for t in echo_tasks {
            t.abort();
        }
        timeout(Duration::from_secs(2), assoc_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn frame_straddling_read_buffer_boundary_relays_intact() {
        // Tune the echo socket's kernel buffers well above the ~155 KiB burst so Windows'
        // 64 KiB default UDP SO_RCVBUF cannot drop datagrams under tight synchronous blasts.
        let echo = UdpSocket::from_std(
            crate::net::util::bind_tuned_udp_socket(
                "127.0.0.1:0".parse().unwrap(),
                UDP_PROXY_SOCKET_BUF_BYTES,
            )
            .unwrap(),
        )
        .unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let Ok((n, peer)) = echo.recv_from(&mut buf).await else {
                    break;
                };
                let _ = echo.send_to(&buf[..n], peer).await;
            }
        });

        let (mut client, server) = tokio::io::duplex(256 * 1024);
        let app = Arc::new(AppContext::new());
        let shutdown = CancellationToken::new();
        let assoc_task = tokio::spawn(handle_udp_associate_stream(
            server,
            Vec::new(),
            UdpAssociateConfig {
                dns_timeout: Duration::from_secs(1),
                idle_timeout: Duration::from_secs(5),
                shutdown: shutdown.clone(),
                app,
                client_addr: "127.0.0.1:50011".parse().unwrap(),
                incoming: None,
                user: None,
                allow_local: true,
            },
        ));

        // 150 frames × ~1035 B (~155 KiB > 128 KiB read buffer) guarantees at least one frame
        // straddles the 128 KiB compaction boundary.
        const COUNT: usize = 150;
        let mut wire = BytesMut::with_capacity(COUNT * 1040);
        for idx in 0..COUNT {
            let mut payload = vec![(idx & 0xFF) as u8; 1024];
            payload[0..2].copy_from_slice(&(idx as u16).to_be_bytes());
            encode_trojan_udp_frame(&mut wire, &Address::Socket(echo_addr), &payload).unwrap();
        }
        let writer = tokio::spawn(async move {
            // Write in odd chunks (1300 B) so frames straddle both read and buffer boundaries.
            for chunk in wire.chunks(1300) {
                client.write_all(chunk).await.unwrap();
            }
            client.flush().await.unwrap();
            client
        });
        let mut client = writer.await.unwrap();

        let mut seen = vec![false; COUNT];
        let mut recv_payload = Vec::new();
        for _ in 0..COUNT {
            let addr = timeout(
                Duration::from_secs(3),
                read_trojan_udp_frame(&mut client, &mut recv_payload),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(addr, Address::Socket(echo_addr));
            assert_eq!(recv_payload.len(), 1024);
            let idx = u16::from_be_bytes([recv_payload[0], recv_payload[1]]) as usize;
            assert!(recv_payload[2..].iter().all(|&b| b == (idx & 0xFF) as u8));
            seen[idx] = true;
        }
        assert!(seen.into_iter().all(|v| v));

        shutdown.cancel();
        echo_task.abort();
        timeout(Duration::from_secs(2), assoc_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn batch_unreachable_and_emsgsize_preserve_subsequent_reachable_packets() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, peer)) = echo.recv_from(&mut buf).await else {
                    break;
                };
                let _ = echo.send_to(&buf[..n], peer).await;
            }
        });

        let (mut client, server) = tokio::io::duplex(256 * 1024);
        let app = Arc::new(AppContext::new());
        let shutdown = CancellationToken::new();
        let assoc_task = tokio::spawn(handle_udp_associate_stream(
            server,
            Vec::new(),
            UdpAssociateConfig {
                dns_timeout: Duration::from_secs(1),
                idle_timeout: Duration::from_secs(5),
                shutdown: shutdown.clone(),
                app,
                client_addr: "127.0.0.1:50020".parse().unwrap(),
                incoming: None,
                user: None,
                allow_local: true,
            },
        ));

        // Burst 1: unreachable packet 0 (`0.0.0.0:0`) followed by 3 reachable packets.
        let mut wire = BytesMut::new();
        let bad_addr: SocketAddr = "0.0.0.0:0".parse().unwrap();
        encode_trojan_udp_frame(&mut wire, &Address::Socket(bad_addr), b"bad").unwrap();
        for i in 0..3 {
            let msg = format!("reach-{i}");
            encode_trojan_udp_frame(&mut wire, &Address::Socket(echo_addr), msg.as_bytes())
                .unwrap();
        }
        client.write_all(&wire).await.unwrap();
        client.flush().await.unwrap();

        let mut recv_payload = Vec::new();
        let mut got = std::collections::HashSet::new();
        for _ in 0..3 {
            let _ = timeout(
                Duration::from_secs(2),
                read_trojan_udp_frame(&mut client, &mut recv_payload),
            )
            .await
            .expect("reachable packets after unreachable packet 0 must be delivered")
            .unwrap();
            got.insert(String::from_utf8(recv_payload.clone()).unwrap());
        }
        assert_eq!(got.len(), 3);

        // Burst 2: oversized EMSGSIZE packet 0 (65508 B) followed by 3 valid packets.
        wire.clear();
        let jumbo = vec![0xEE; 65_508];
        encode_trojan_udp_frame(&mut wire, &Address::Socket(echo_addr), &jumbo).unwrap();
        for i in 0..3 {
            let msg = format!("after-jumbo-{i}");
            encode_trojan_udp_frame(&mut wire, &Address::Socket(echo_addr), msg.as_bytes())
                .unwrap();
        }
        client.write_all(&wire).await.unwrap();
        client.flush().await.unwrap();

        let mut got2 = std::collections::HashSet::new();
        for _ in 0..3 {
            let _ = timeout(
                Duration::from_secs(2),
                read_trojan_udp_frame(&mut client, &mut recv_payload),
            )
            .await
            .expect("valid packets after EMSGSIZE packet 0 must be delivered")
            .unwrap();
            got2.insert(String::from_utf8(recv_payload.clone()).unwrap());
        }
        assert_eq!(got2.len(), 3);

        shutdown.cancel();
        echo_task.abort();
        timeout(Duration::from_secs(2), assoc_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn trojan_udp_read_buf_passes_initialized_slice_for_zero_copy_tls_decrypt() {
        use std::task::{Context, Poll};
        use tokio::io::ReadBuf;

        struct ProbeReader {
            observed_init_unfilled: usize,
            sent: bool,
        }
        impl AsyncRead for ProbeReader {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                self.observed_init_unfilled = buf.initialized().len() - buf.filled().len();
                if !self.sent {
                    self.sent = true;
                    buf.put_slice(b"probe");
                }
                Poll::Ready(Ok(()))
            }
        }

        let mut read_buf = TrojanUdpReadBuf::new(Vec::new());
        let mut reader = ProbeReader {
            observed_init_unfilled: 0,
            sent: false,
        };
        let n = read_buf.read_more(&mut reader).await.unwrap();
        assert_eq!(n, 5);
        assert!(
            reader.observed_init_unfilled >= TROJAN_UDP_READ_BUF_CAP,
            "TrojanUdpReadBuf must supply pre-initialized ReadBuf tail (got {})",
            reader.observed_init_unfilled
        );
    }
}
