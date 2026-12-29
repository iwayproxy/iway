pub(crate) mod command;

pub(crate) mod context;
pub mod notifier;
mod reassembly;
pub mod session;

use anyhow::Result;
use bytes::Bytes;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use quinn::Connection;
use tracing::debug;

use crate::authenticate::tuic::TuicAuthenticationManager;
use crate::metrics::ClientEventKind;
use crate::net::io_uring_engine::send_udp_batch_owned_with;
use crate::net::udp_batch::UDP_BATCH_SIZE;
use crate::net::util::is_udp_unreachable_io_error;
use crate::processor::outbound::{
    CachedUdpTarget, OutboundTarget, lookup_allowed_family_fallback, resolve_cached_udp_target,
};
use crate::processor::tuic::command::CommandUniprocessor;
use crate::processor::tuic::context::{RuntimeContext, TaskGroup};
use crate::processor::tuic::session::{UdpRelayMode, UdpSession};
use crate::protocol::tuic::address::AddressType as TuicAddressType;
use crate::protocol::tuic::command::{Command, CommandType};
use crate::protocol::tuic::header::Header;
use crate::runtime::AppContext;

struct FastDatagramPacket<'a> {
    assoc_id: u16,
    target: OutboundTarget<'a>,
    payload: &'a [u8],
}

/// Zero-allocation parser for single-fragment TUIC v5 `Packet` datagrams.
/// Returns `None` for non-Packet commands, fragmented packets, or malformed frames so
/// the caller falls back to full `Command::parse_bytes`.
fn parse_fast_datagram_packet(bytes: &[u8]) -> Option<FastDatagramPacket<'_>> {
    // Fixed header: version (1) + cmd (1) + assoc_id (2) + pkt_id (2) + frag_total (1) + frag_id (1) + size (2)
    if bytes.len() < 11 || bytes[0] != 0x05 || bytes[1] != 0x02 {
        return None;
    }
    if bytes[6] != 1 || bytes[7] != 0 {
        return None;
    }
    let assoc_id = u16::from_be_bytes([bytes[2], bytes[3]]);
    let size = u16::from_be_bytes([bytes[8], bytes[9]]) as usize;
    if size > crate::protocol::tuic::command::packet::MAX_UDP_PACKET_SIZE {
        return None;
    }
    let addr_slice = &bytes[10..];
    let addr_kind = TuicAddressType::try_from(*addr_slice.first()?)
        .ok()?
        .wire_kind()?;
    let (target, body_len) = OutboundTarget::parse_wire_body(addr_kind, &addr_slice[1..])?;
    let payload_start = 10 + 1 + body_len;
    let payload_end = payload_start.checked_add(size)?;
    if payload_end != bytes.len() {
        return None;
    }
    let payload = bytes.get(payload_start..payload_end)?;
    Some(FastDatagramPacket {
        assoc_id,
        target,
        payload,
    })
}

pub(crate) struct TuicConnectionProcessor {
    command_processor: Arc<CommandUniprocessor>,
    connection_tasks: Arc<tokio::sync::Semaphore>,
    max_datagrams_per_connection: usize,
    command_read_timeout: Duration,
    app: Arc<AppContext>,
}

impl TuicConnectionProcessor {
    pub async fn process_uni(
        &self,
        context: Arc<RuntimeContext>,
        connection: Arc<Connection>,
    ) -> Result<()> {
        let conn_task_slots = context.task_slots();
        let uni_ctx = Arc::new(UniStreamContext {
            command_read_timeout: self.command_read_timeout,
            context: Arc::clone(&context),
            command_processor: Arc::clone(&self.command_processor),
            connection: Arc::clone(&connection),
            app: Arc::clone(&self.app),
            global_slots: Arc::clone(&self.connection_tasks),
            pre_auth_wait_slots: Arc::new(tokio::sync::Semaphore::new(16)),
        });
        let auth_probe_slots = Arc::new(tokio::sync::Semaphore::new(4));
        let mut command_tasks = TaskGroup::new("TUIC unidirectional command");
        let mut cached_session: Option<(u16, session::UdpSessionWeak)> = None;
        let conn_closed = connection.closed();
        tokio::pin!(conn_closed);
        loop {
            command_tasks.reap_ready();
            tokio::select! {
                biased;
                _ = &mut conn_closed => break,
                Some(result) = command_tasks.join_next(), if !command_tasks.is_empty() => {
                    command_tasks.log_result(result);
                }
                accepted = connection.accept_uni() => {
                    let mut recv_stream = match accepted {
                        Ok(recv_stream) => recv_stream,
                        Err(quinn::ConnectionError::ApplicationClosed(_)
                            | quinn::ConnectionError::ConnectionClosed(_)) => break,
                        Err(error) => {
                            debug!("Failed to accept unidirectional stream: {}", error);
                            break;
                        }
                    };
                    // Strictly isolate pre-auth uni-streams to `auth_probe_slots` (4 header-read
                    // slots per connection) so unauthenticated peers can NEVER exhaust global
                    // `connection_tasks` or allocate 64 KiB packet buffers before auth succeeds,
                    // while valid `Authenticate` commands remain immune to global saturation.
                    let authenticated = context.is_authenticated();
                    let prefetched = if authenticated {
                        // Zero-spawn inline fast path for single-packet QUIC-mode UDP datagrams:
                        // a single `read_chunks` acquires `conn.state.lock()` once (and marks
                        // `all_data_read = true` on FIN so `RecvStream::drop` takes 0 locks).
                        let mut chunks = [const { Bytes::new() }; 2];
                        match try_read_uni_chunks_nowait(&mut recv_stream, &mut chunks) {
                            Some(Ok(Some(1))) => {
                                let chunk = std::mem::take(&mut chunks[0]);
                                if self.try_handle_fast_datagram(
                                    &chunk,
                                    &context,
                                    &connection,
                                    &mut cached_session,
                                ) {
                                    continue;
                                }
                                Some(chunk)
                            }
                            Some(Ok(Some(2))) => {
                                let mut combined =
                                    bytes::BytesMut::with_capacity(chunks[0].len() + chunks[1].len());
                                combined.extend_from_slice(&chunks[0]);
                                combined.extend_from_slice(&chunks[1]);
                                let combined = combined.freeze();
                                if self.try_handle_fast_datagram(
                                    &combined,
                                    &context,
                                    &connection,
                                    &mut cached_session,
                                ) {
                                    continue;
                                }
                                Some(combined)
                            }
                            Some(Ok(Some(_))) | Some(Ok(None)) | Some(Err(_)) => continue,
                            None => None,
                        }
                    } else {
                        None
                    };
                    let (conn_permit, global_permit, pre_auth) = if authenticated {
                        let Some((cp, gp)) = command_tasks
                            .acquire_connection_permits(
                                &connection,
                                &self.connection_tasks,
                                &conn_task_slots,
                            )
                            .await?
                        else {
                            break;
                        };
                        (cp, Some(gp), false)
                    } else {
                        let Some(probe_permit) = command_tasks
                            .acquire_one_permit(&connection, &auth_probe_slots)
                            .await?
                        else {
                            break;
                        };
                        (probe_permit, None, true)
                    };
                    command_tasks.spawn(handle_uni_stream(
                        recv_stream,
                        prefetched,
                        conn_permit,
                        global_permit,
                        pre_auth,
                        Arc::clone(&uni_ctx),
                    ));
                }
            }
        }

        command_tasks.abort_and_drain().await;
        Ok(())
    }

    pub async fn process_bidirectional(
        &self,
        context: Arc<RuntimeContext>,
        connection: Arc<Connection>,
    ) -> Result<()> {
        self.command_processor
            .process_bidirectional(context, connection)
            .await
    }

    pub async fn process_datagram(
        &self,
        context: Arc<RuntimeContext>,
        connection: Arc<Connection>,
    ) -> Result<()> {
        // Wait for the QUIC/TLS handshake and authentication before processing datagrams so
        // pre-auth datagrams cannot starve Authenticate or trigger premature timeouts.
        let Some(auth_result) = context.wait_for_handshake_and_auth(&connection).await else {
            return Ok(());
        };
        if !auth_result.is_authenticated() {
            return Ok(());
        }

        let datagram_slots = Arc::new(tokio::sync::Semaphore::new(
            self.max_datagrams_per_connection,
        ));
        let conn_task_slots = context.task_slots();
        let connection_tasks = Arc::clone(&self.connection_tasks);
        let mut command_tasks = TaskGroup::new("TUIC datagram command");
        let mut cached_session: Option<(u16, session::UdpSessionWeak)> = None;
        let mut burst: Vec<Bytes> = Vec::with_capacity(UDP_BATCH_SIZE);
        let mut send_batch: Vec<(SocketAddr, Bytes)> = Vec::with_capacity(UDP_BATCH_SIZE);
        let mut send_meta: Vec<TuicUdpBatchMeta> = Vec::with_capacity(UDP_BATCH_SIZE);
        let conn_closed = connection.closed();
        tokio::pin!(conn_closed);

        loop {
            command_tasks.reap_ready();
            burst.clear();
            let first = tokio::select! {
                biased;
                _ = &mut conn_closed => break,
                Some(result) = command_tasks.join_next(), if !command_tasks.is_empty() => {
                    command_tasks.log_result(result);
                    continue;
                }
                received = connection.read_datagram() => match received {
                    Ok(bytes) => bytes,
                    Err(_) => break,
                },
            };

            // Drain any additional already-queued QUIC datagrams without re-entering
            // `tokio::select!`. Single interactive datagrams bypass batching completely.
            let mut conn_closed = false;
            if let Some(next_res) = try_read_datagram_nowait(&connection) {
                burst.push(first);
                match next_res {
                    Ok(bytes) => {
                        burst.push(bytes);
                        while burst.len() < UDP_BATCH_SIZE {
                            match try_read_datagram_nowait(&connection) {
                                Some(Ok(bytes)) => burst.push(bytes),
                                Some(Err(_)) => {
                                    conn_closed = true;
                                    break;
                                }
                                None => break,
                            }
                        }
                    }
                    Err(_) => conn_closed = true,
                }
            } else {
                // Zero-allocation single-packet fast path (0 added latency for interactive UDP).
                if !self.try_handle_fast_datagram(
                    &first,
                    &context,
                    &connection,
                    &mut cached_session,
                ) {
                    self.handle_slow_datagram(
                        first,
                        &context,
                        &connection,
                        &mut cached_session,
                        &datagram_slots,
                        &conn_task_slots,
                        &connection_tasks,
                        &mut command_tasks,
                    );
                }
                continue;
            }

            // Burst path (2..=64 datagrams): coalesce fast-path packets targeting the same
            // initialized dual-stack session and address family into a single `sendmmsg`/`io_uring`
            // submission. On the default `sendmmsg` path, forward borrowed slices directly from
            // `burst` to avoid per-packet `Bytes` refcount atomics.
            let use_io_uring = self.app.io_uring_enabled();
            let allow_local = context.allow_local();
            let mut batch_session: Option<(u16, UdpSession, SocketAddr, bool)> = None;
            let mut last_ip_allowed: Option<(SocketAddr, SocketAddr)> = None;
            send_batch.clear();
            send_meta.clear();

            for (burst_idx, bytes) in burst.iter().enumerate() {
                if let Some(fast) = parse_fast_datagram_packet(bytes) {
                    let remote_addr = if let OutboundTarget::Socket(raw_ip) = fast.target
                        && let Some((cached_raw, cached_allowed)) = last_ip_allowed
                        && cached_raw == raw_ip
                    {
                        Some(cached_allowed)
                    } else {
                        match resolve_cached_udp_target(
                            fast.target,
                            "TUIC v5",
                            || connection.remote_address(),
                            &self.app,
                            allow_local,
                        ) {
                            CachedUdpTarget::Allowed(addr) => {
                                if let OutboundTarget::Socket(raw_ip) = fast.target {
                                    last_ip_allowed = Some((raw_ip, addr));
                                }
                                Some(addr)
                            }
                            CachedUdpTarget::Blocked => {
                                debug!("Blocked TUIC fast-path UDP destination {}", fast.target);
                                continue;
                            }
                            CachedUdpTarget::Uncached => None,
                        }
                    };
                    if let Some(remote_addr) = remote_addr {
                        let resolved_session = match &cached_session {
                            Some((id, weak)) if *id == fast.assoc_id => {
                                weak.upgrade().filter(|s| !s.is_closed())
                            }
                            _ => None,
                        };
                        let session = match resolved_session {
                            Some(s) => s,
                            None => match context.get_session(fast.assoc_id) {
                                Ok(s) => {
                                    cached_session = Some((fast.assoc_id, s.downgrade()));
                                    s
                                }
                                Err(error) => {
                                    debug!("Dropped TUIC fast-path UDP datagram: {}", error);
                                    continue;
                                }
                            },
                        };
                        // Skip inline burst coalescing for rate-limited users so per-user GCRA
                        // sleeps never head-of-line block `process_datagram` (heartbeats,
                        // dissociations, and sibling UDP associations).
                        if !session.has_tx_rate_limit()
                            && let Some((_, send_addr)) = session.batch_socket_if_ready(remote_addr)
                        {
                            let send_is_v6 = send_addr.is_ipv6();
                            if let Some((cur_id, _, _, cur_send_v6)) = &batch_session
                                && (*cur_id != fast.assoc_id || *cur_send_v6 != send_is_v6)
                            {
                                let (prev_assoc_id, prev_session, prev_remote, _) =
                                    batch_session.take().expect("checked above");
                                flush_tuic_udp_batch(
                                    prev_assoc_id,
                                    &prev_session,
                                    prev_remote,
                                    &burst,
                                    &mut send_batch,
                                    &mut send_meta,
                                    &connection,
                                    &self.app,
                                    use_io_uring,
                                    allow_local,
                                )
                                .await;
                            }
                            session.set_last_target_if_changed(remote_addr, || {
                                fast.target.to_string()
                            });
                            if batch_session.is_none() {
                                batch_session =
                                    Some((fast.assoc_id, session, remote_addr, send_is_v6));
                            } else if let Some((_, _, last_remote, last_send_v6)) =
                                &mut batch_session
                            {
                                *last_remote = remote_addr;
                                *last_send_v6 = send_is_v6;
                            }
                            let payload_start =
                                fast.payload.as_ptr() as usize - bytes.as_ptr() as usize;
                            let payload_end = payload_start + fast.payload.len();
                            if use_io_uring {
                                send_batch.push((send_addr, bytes.slice_ref(fast.payload)));
                            }
                            send_meta.push(TuicUdpBatchMeta {
                                send_addr,
                                orig_remote: remote_addr,
                                burst_idx,
                                payload_start,
                                payload_end,
                            });
                            continue;
                        }
                    }
                }

                // Flush any pending fast-path batch before handling a slow/control datagram so
                // packet ordering stays exact.
                if let Some((prev_assoc_id, prev_session, prev_remote, _)) = batch_session.take() {
                    flush_tuic_udp_batch(
                        prev_assoc_id,
                        &prev_session,
                        prev_remote,
                        &burst,
                        &mut send_batch,
                        &mut send_meta,
                        &connection,
                        &self.app,
                        use_io_uring,
                        allow_local,
                    )
                    .await;
                }
                if !self.try_handle_fast_datagram(bytes, &context, &connection, &mut cached_session)
                {
                    self.handle_slow_datagram(
                        bytes.clone(),
                        &context,
                        &connection,
                        &mut cached_session,
                        &datagram_slots,
                        &conn_task_slots,
                        &connection_tasks,
                        &mut command_tasks,
                    );
                }
            }

            if let Some((prev_assoc_id, prev_session, prev_remote, _)) = batch_session.take() {
                flush_tuic_udp_batch(
                    prev_assoc_id,
                    &prev_session,
                    prev_remote,
                    &burst,
                    &mut send_batch,
                    &mut send_meta,
                    &connection,
                    &self.app,
                    use_io_uring,
                    allow_local,
                )
                .await;
            }
            burst.clear();
            if conn_closed {
                break;
            }
        }

        command_tasks.abort_and_drain().await;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_slow_datagram(
        &self,
        bytes: Bytes,
        context: &Arc<RuntimeContext>,
        connection: &Arc<Connection>,
        cached_session: &mut Option<(u16, session::UdpSessionWeak)>,
        datagram_slots: &Arc<tokio::sync::Semaphore>,
        conn_task_slots: &Arc<tokio::sync::Semaphore>,
        connection_tasks: &Arc<tokio::sync::Semaphore>,
        command_tasks: &mut TaskGroup,
    ) {
        let Ok(command) = Command::parse_bytes(bytes) else {
            debug!("Failed to parse command from QUIC datagram");
            return;
        };
        match command {
            Command::Heartbeat(_) => {
                debug!("Processing heartbeat from {}", connection.remote_address());
            }
            Command::Dissociate(dissociate) => {
                if cached_session
                    .as_ref()
                    .is_some_and(|(id, _)| *id == dissociate.assoc_id())
                {
                    *cached_session = None;
                }
                context.remove_session(dissociate.assoc_id());
            }
            Command::Authenticate(_) | Command::Connect(_) => {
                debug!("Rejected non-datagram TUIC command received via QUIC datagram");
            }
            Command::Packet(packet) => {
                // Never block the datagram receive loop on slow-path task saturation:
                // UDP datagrams are unreliable, and blocking here would head-of-line
                // stall fast-path UDP, Heartbeat, and Dissociate on this connection.
                let Ok(permit) = Arc::clone(datagram_slots).try_acquire_owned() else {
                    debug!("Dropped TUIC slow-path UDP datagram (per-connection datagram cap)");
                    return;
                };
                let Ok(conn_permit) = Arc::clone(conn_task_slots).try_acquire_owned() else {
                    debug!("Dropped TUIC slow-path UDP datagram (per-connection task cap)");
                    return;
                };
                let Ok(task_permit) = Arc::clone(connection_tasks).try_acquire_owned() else {
                    debug!("Dropped TUIC slow-path UDP datagram (global task cap)");
                    return;
                };

                let context = Arc::clone(context);
                let command_processor = Arc::clone(&self.command_processor);
                let connection = Arc::clone(connection);
                command_tasks.spawn(async move {
                    let _permits = (permit, conn_permit, task_permit);
                    command_processor
                        .process(
                            context,
                            connection,
                            Command::Packet(packet),
                            UdpRelayMode::Native,
                        )
                        .await
                });
            }
        }
    }

    /// Zero-allocation, zero-spawn fast path for single-fragment IP or DNS-cached domain UDP
    /// datagrams whose persistent socket is already initialized.
    /// Returns `true` if the datagram was handled (sent, blocked, or dropped), or `false`
    /// when the caller should fall back to the async slow path.
    fn try_handle_fast_datagram(
        &self,
        bytes: &[u8],
        context: &RuntimeContext,
        connection: &Connection,
        cached_session: &mut Option<(u16, session::UdpSessionWeak)>,
    ) -> bool {
        let Some(fast) = parse_fast_datagram_packet(bytes) else {
            return false;
        };
        let allow_local = context.allow_local();
        let remote_addr = match resolve_cached_udp_target(
            fast.target,
            "TUIC v5",
            || connection.remote_address(),
            &self.app,
            allow_local,
        ) {
            CachedUdpTarget::Allowed(addr) => addr,
            CachedUdpTarget::Blocked => {
                debug!("Blocked TUIC fast-path UDP destination {}", fast.target);
                return true;
            }
            CachedUdpTarget::Uncached => return false,
        };
        let session = match cached_session {
            Some((id, weak)) if *id == fast.assoc_id => match weak.upgrade() {
                Some(s) if !s.is_closed() => s,
                _ => match context.get_session(fast.assoc_id) {
                    Ok(s) => {
                        *cached_session = Some((fast.assoc_id, s.downgrade()));
                        s
                    }
                    Err(error) => {
                        debug!("Dropped TUIC fast-path UDP datagram: {}", error);
                        return true;
                    }
                },
            },
            slot => match context.get_session(fast.assoc_id) {
                Ok(s) => {
                    *slot = Some((fast.assoc_id, s.downgrade()));
                    s
                }
                Err(error) => {
                    debug!("Dropped TUIC fast-path UDP datagram: {}", error);
                    return true;
                }
            },
        };
        let session_ref = &session;
        session_ref.set_last_target_if_changed(remote_addr, || fast.target.to_string());
        match session_ref.try_send_packet_fast(remote_addr, fast.payload) {
            Ok(true) => true,
            Ok(false) => false,
            Err(error) => {
                if crate::net::util::is_udp_unreachable_error(&error)
                    && let Some(alt_addr) = lookup_allowed_family_fallback(
                        fast.target,
                        remote_addr,
                        Some(&self.app),
                        allow_local,
                    )
                {
                    session_ref.set_last_target_if_changed(alt_addr, || fast.target.to_string());
                    match session_ref.try_send_packet_fast(alt_addr, fast.payload) {
                        Ok(true) => return true,
                        Ok(false) => return false,
                        Err(fallback_err) => {
                            debug!(
                                "TUIC fast-path UDP alternate-family fallback send failed: {}",
                                fallback_err
                            );
                            return true;
                        }
                    }
                }
                debug!("TUIC fast-path UDP send failed: {}", error);
                true
            }
        }
    }

    pub fn with_auth(
        authentication_manager: Arc<TuicAuthenticationManager>,
        max_connection_tasks: usize,
        max_datagrams_per_connection: usize,
        tcp_connect_timeout: Duration,
        command_read_timeout: Duration,
        app: Arc<AppContext>,
    ) -> Self {
        let connection_tasks = Arc::new(tokio::sync::Semaphore::new(max_connection_tasks));

        let command_processor = Arc::new(CommandUniprocessor::new(
            authentication_manager,
            Arc::clone(&connection_tasks),
            tcp_connect_timeout,
            Arc::clone(&app),
        ));

        Self {
            command_processor,
            connection_tasks,
            max_datagrams_per_connection,
            command_read_timeout,
            app,
        }
    }
}

/// Polls `connection.read_datagram()` once with a zero-cost noop waker to drain
/// already-queued QUIC datagrams without re-entering `tokio::select!`.
#[inline]
fn try_read_uni_chunks_nowait(
    recv_stream: &mut quinn::RecvStream,
    bufs: &mut [Bytes],
) -> Option<std::result::Result<Option<usize>, quinn::ReadError>> {
    let mut fut = std::pin::pin!(recv_stream.read_chunks(bufs));
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    match std::future::Future::poll(fut.as_mut(), &mut cx) {
        std::task::Poll::Ready(res) => Some(res),
        std::task::Poll::Pending => None,
    }
}

#[inline]
fn try_read_datagram_nowait(
    connection: &Connection,
) -> Option<std::result::Result<Bytes, quinn::ConnectionError>> {
    let mut fut = std::pin::pin!(connection.read_datagram());
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    match std::future::Future::poll(fut.as_mut(), &mut cx) {
        std::task::Poll::Ready(res) => Some(res),
        std::task::Poll::Pending => None,
    }
}

#[derive(Clone, Copy)]
struct TuicUdpBatchMeta {
    send_addr: SocketAddr,
    orig_remote: SocketAddr,
    burst_idx: usize,
    payload_start: usize,
    payload_end: usize,
}

/// Lazily resolves an alternate-family (IPv6→IPv4 or IPv4→IPv6) fallback ONLY after a UDP
/// send has actually returned an unreachable error; calling `lookup_allowed_family_fallback`
/// speculatively on the hot path would mutate the DNS cache and invalidate thread-local caches.
#[cold]
fn resolve_lazy_family_fallback(
    burst: &[Bytes],
    meta: TuicUdpBatchMeta,
    app: &AppContext,
    allow_local: bool,
) -> Option<SocketAddr> {
    let raw_frame = burst.get(meta.burst_idx)?;
    let fast = parse_fast_datagram_packet(raw_frame)?;
    lookup_allowed_family_fallback(fast.target, meta.orig_remote, Some(app), allow_local)
}

#[allow(clippy::too_many_arguments)]
async fn send_single_tuic_udp_with_fallback(
    assoc_id: u16,
    session: &UdpSession,
    burst: &[Bytes],
    meta: TuicUdpBatchMeta,
    payload: &[u8],
    connection: &Arc<Connection>,
    app: &AppContext,
    allow_local: bool,
) {
    match session.try_send_packet_fast(meta.orig_remote, payload) {
        Ok(true) => {}
        Ok(false) => {
            // Socket temporarily backpressured (`WouldBlock`); await writability instead of dropping.
            if let Err(err) = session
                .send_packet(
                    assoc_id,
                    meta.orig_remote,
                    payload,
                    UdpRelayMode::Native,
                    Arc::clone(connection),
                )
                .await
            {
                if crate::net::util::is_udp_unreachable_error(&err)
                    && let Some(alt) = resolve_lazy_family_fallback(burst, meta, app, allow_local)
                {
                    let _ = session
                        .send_packet(
                            assoc_id,
                            alt,
                            payload,
                            UdpRelayMode::Native,
                            Arc::clone(connection),
                        )
                        .await;
                } else {
                    debug!("TUIC fast-path UDP async fallback send failed: {}", err);
                }
            }
        }
        Err(err) => {
            if crate::net::util::is_udp_unreachable_error(&err)
                && let Some(alt) = resolve_lazy_family_fallback(burst, meta, app, allow_local)
            {
                match session.try_send_packet_fast(alt, payload) {
                    Ok(true) => {}
                    Ok(false) => {
                        let _ = session
                            .send_packet(
                                assoc_id,
                                alt,
                                payload,
                                UdpRelayMode::Native,
                                Arc::clone(connection),
                            )
                            .await;
                    }
                    Err(fb_err) => {
                        debug!(
                            "TUIC fast-path UDP alternate-family fallback send failed: {}",
                            fb_err
                        );
                    }
                }
            } else {
                debug!("TUIC fast-path UDP send failed: {}", err);
            }
        }
    }
}

/// Flushes a coalesced batch of fast-path TUIC native UDP datagrams via `sendmmsg`/`io_uring`
/// when `>= 2` packets are queued, or direct `try_send_packet_fast` (with `WouldBlock` + lazy
/// IPv4 fallback) for a single packet or on batch unreachable errors.
#[allow(clippy::too_many_arguments)]
async fn flush_tuic_udp_batch(
    assoc_id: u16,
    session: &UdpSession,
    last_remote: SocketAddr,
    burst: &[Bytes],
    send_batch: &mut Vec<(SocketAddr, Bytes)>,
    send_meta: &mut Vec<TuicUdpBatchMeta>,
    connection: &Arc<Connection>,
    app: &AppContext,
    use_io_uring: bool,
    allow_local: bool,
) {
    if send_meta.is_empty() {
        send_batch.clear();
        return;
    }
    if send_meta.len() == 1 {
        let meta = send_meta[0];
        let payload = &burst[meta.burst_idx][meta.payload_start..meta.payload_end];
        send_single_tuic_udp_with_fallback(
            assoc_id,
            session,
            burst,
            meta,
            payload,
            connection,
            app,
            allow_local,
        )
        .await;
        send_batch.clear();
        send_meta.clear();
        return;
    }
    let Some((sock, _)) = session.batch_socket_if_ready(last_remote) else {
        send_batch.clear();
        send_meta.clear();
        return;
    };
    if use_io_uring {
        let outcome = send_udp_batch_owned_with(sock, send_batch, true).await;
        if outcome.packets_sent > 0 {
            let sent_u64 = outcome.bytes_sent as u64;
            session.record_tx_batch(last_remote, outcome.packets_sent as u64, sent_u64);
            session.pace_tx_or_closed(sent_u64, connection).await;
        }
        if let Some(err) = outcome.error {
            if is_udp_unreachable_io_error(&err) {
                debug!(
                    "TUIC batched UDP send unreachable ({err}); retrying {} unsent packet(s) with IPv4 fallback",
                    outcome.failed_indices.len()
                );
                for idx in outcome.failed_indices {
                    if let Some(&meta) = send_meta.get(idx) {
                        let payload = &burst[meta.burst_idx][meta.payload_start..meta.payload_end];
                        send_single_tuic_udp_with_fallback(
                            assoc_id,
                            session,
                            burst,
                            meta,
                            payload,
                            connection,
                            app,
                            allow_local,
                        )
                        .await;
                    }
                }
            } else {
                debug!("TUIC batched UDP send failed: {}", err);
            }
        }
    } else {
        // Default `sendmmsg` path: pass zero-copy borrowed slices directly from `burst`
        // without per-packet `Bytes` atomic refcount RMWs, and track exact partial sends so
        // an error mid-batch neither loses counts nor double-sends already-transmitted packets.
        let mut slices = [(last_remote, &[][..]); UDP_BATCH_SIZE];
        let count = send_meta.len().min(UDP_BATCH_SIZE);
        for (slot, meta) in slices[..count].iter_mut().zip(send_meta.iter()) {
            *slot = (
                meta.send_addr,
                &burst[meta.burst_idx][meta.payload_start..meta.payload_end],
            );
        }
        let outcome = crate::net::udp_batch::send_batch_partial(sock, &slices[..count]).await;
        if outcome.packets_sent > 0 {
            let sent_u64 = outcome.bytes_sent as u64;
            session.record_tx_batch(last_remote, outcome.packets_sent as u64, sent_u64);
            session.pace_tx_or_closed(sent_u64, connection).await;
        }
        if let Some(err) = outcome.error {
            if is_udp_unreachable_io_error(&err) {
                debug!(
                    "TUIC batched UDP send unreachable ({err}); retrying remaining {} packet(s) with alternate-family fallback",
                    count.saturating_sub(outcome.packets_sent)
                );
                for &meta in send_meta[outcome.packets_sent..count].iter() {
                    let payload = &burst[meta.burst_idx][meta.payload_start..meta.payload_end];
                    send_single_tuic_udp_with_fallback(
                        assoc_id,
                        session,
                        burst,
                        meta,
                        payload,
                        connection,
                        app,
                        allow_local,
                    )
                    .await;
                }
            } else {
                debug!("TUIC batched UDP send failed: {}", err);
            }
        }
    }
    send_batch.clear();
    send_meta.clear();
}

async fn read_uni_with_timeout<T>(
    timeout: Duration,
    label: &str,
    context: &RuntimeContext,
    connection: &Connection,
    app: &AppContext,
    fut: impl std::future::Future<Output = Result<T>>,
) -> Option<T> {
    match tokio::time::timeout(timeout, fut).await {
        Ok(Ok(val)) => Some(val),
        Ok(Err(error)) => {
            handle_pre_auth_read_error(context, connection, app, error).await;
            None
        }
        Err(_) => {
            debug!("Timed out reading unidirectional {label} after {timeout:?}");
            None
        }
    }
}

struct UniStreamContext {
    command_read_timeout: Duration,
    context: Arc<RuntimeContext>,
    command_processor: Arc<CommandUniprocessor>,
    connection: Arc<Connection>,
    app: Arc<AppContext>,
    global_slots: Arc<tokio::sync::Semaphore>,
    pre_auth_wait_slots: Arc<tokio::sync::Semaphore>,
}

async fn handle_uni_stream(
    recv_stream: quinn::RecvStream,
    prefetched: Option<Bytes>,
    conn_permit: tokio::sync::OwnedSemaphorePermit,
    global_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    pre_auth: bool,
    uni_ctx: Arc<UniStreamContext>,
) -> Result<()> {
    use tokio::io::AsyncReadExt as _;

    let mut _conn_permit = conn_permit;
    let mut _global_permit = global_permit;
    let mut reader = std::io::Cursor::new(prefetched.unwrap_or_default()).chain(recv_stream);

    let Some(header) = read_uni_with_timeout(
        uni_ctx.command_read_timeout,
        "header",
        &uni_ctx.context,
        &uni_ctx.connection,
        &uni_ctx.app,
        Header::read_from(&mut reader),
    )
    .await
    else {
        return Ok(());
    };

    // For non-Authenticate commands arriving before auth completes (e.g., 0-RTT early streams),
    // wait for authentication BEFORE reading the command body or touching normal task pools so
    // unauthenticated peers cannot trigger 64 KiB Packet allocations or exhaust global task permits.
    if pre_auth && !matches!(header.command_type(), CommandType::Authenticate) {
        // Release the `auth_probe_slots` permit BEFORE awaiting auth by transferring onto
        // `pre_auth_wait_slots` so 4+ pipelined/reordered pre-auth streams can never deadlock
        // `process_uni` waiting for `Authenticate`.
        let Ok(wait_permit) = Arc::clone(&uni_ctx.pre_auth_wait_slots).try_acquire_owned() else {
            debug!("Dropped excess pre-auth non-Authenticate uni stream");
            return Ok(());
        };
        _conn_permit = wait_permit;

        let Some(auth) = uni_ctx
            .context
            .wait_for_auth_or_closed(&uni_ctx.connection)
            .await
        else {
            return Ok(());
        };
        if !auth.is_authenticated() {
            return Ok(());
        }
        let Ok(gp) = Arc::clone(&uni_ctx.global_slots).try_acquire_owned() else {
            debug!("Dropped pre-auth 0-RTT uni command while global task slots are full");
            return Ok(());
        };
        let Ok(cp) = uni_ctx.context.task_slots().try_acquire_owned() else {
            debug!("Dropped pre-auth 0-RTT uni command while connection task slots are full");
            return Ok(());
        };
        _conn_permit = cp;
        _global_permit = Some(gp);
    }

    let Some(command) = read_uni_with_timeout(
        uni_ctx.command_read_timeout,
        "command",
        &uni_ctx.context,
        &uni_ctx.connection,
        &uni_ctx.app,
        Command::read_body_from(header, &mut reader),
    )
    .await
    else {
        return Ok(());
    };
    // Perform a single non-blocking poll to consume an already-buffered stream FIN so
    // `quinn::RecvStream::drop` sees `all_data_read == true` and does not queue a spurious
    // `STOP_SENDING(0)` wire frame on every TUIC QUIC-mode UDP packet / Authenticate stream.
    {
        let (_, recv_stream) = reader.get_mut();
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let mut eof_buf = [0u8; 1];
        let mut rb = tokio::io::ReadBuf::new(&mut eof_buf);
        let _ = tokio::io::AsyncRead::poll_read(std::pin::Pin::new(recv_stream), &mut cx, &mut rb);
    }
    uni_ctx
        .command_processor
        .process(
            Arc::clone(&uni_ctx.context),
            Arc::clone(&uni_ctx.connection),
            command,
            UdpRelayMode::Quic,
        )
        .await
}

async fn handle_pre_auth_read_error(
    context: &RuntimeContext,
    connection: &Connection,
    app: &AppContext,
    error: anyhow::Error,
) {
    debug!("Failed to read unidirectional command: {}", error);
    let is_transport_abort = error.chain().any(|cause| {
        cause.downcast_ref::<std::io::Error>().is_some()
            || cause.downcast_ref::<quinn::ReadError>().is_some()
    });
    if !is_transport_abort && !context.is_authenticated() && connection.close_reason().is_none() {
        context
            .fail_auth_once(
                connection,
                app,
                ClientEventKind::TlsFallback,
                false,
                format!("Invalid pre-auth TUIC stream: {error}"),
                b"invalid command",
            )
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BytesMut;
    use std::net::SocketAddr;

    #[test]
    fn fast_datagram_parser_handles_ip_and_domain_and_rejects_fragments() {
        let mut buf = BytesMut::new();
        let src: SocketAddr = "198.51.100.7:5353".parse().unwrap();
        crate::protocol::tuic::command::packet::Packet::encode_socket_packets_into(
            b"hello",
            42,
            1,
            src,
            Some(1200),
            &mut buf,
            |frame| {
                let fast = parse_fast_datagram_packet(&frame).expect("single IPv4 frame");
                assert_eq!(fast.assoc_id, 42);
                assert_eq!(fast.payload, b"hello");
                assert!(matches!(fast.target, OutboundTarget::Socket(addr) if addr == src));
            },
        )
        .unwrap();

        // Domain-addressed single-fragment packet
        let mut domain_frame = vec![0x05, 0x02, 0x00, 0x07, 0x00, 0x01, 0x01, 0x00, 0x00, 0x04];
        domain_frame.push(0x00); // AddressType::Domain
        domain_frame.push(11);
        domain_frame.extend_from_slice(b"example.com");
        domain_frame.extend_from_slice(&443u16.to_be_bytes());
        domain_frame.extend_from_slice(b"ping");
        let fast = parse_fast_datagram_packet(&domain_frame).expect("single domain frame");
        assert_eq!(fast.assoc_id, 7);
        assert_eq!(fast.payload, b"ping");
        assert!(matches!(
            fast.target,
            OutboundTarget::Domain("example.com", 443)
        ));

        // Multi-fragment packet must return None so full parser + reassembly handles it.
        let mut padded_frame = domain_frame.clone();
        padded_frame.extend_from_slice(b"trailing");
        assert!(parse_fast_datagram_packet(&padded_frame).is_none());
        assert!(Command::parse_bytes(bytes::Bytes::from(padded_frame)).is_err());

        domain_frame[6] = 2; // frag_total = 2
        assert!(parse_fast_datagram_packet(&domain_frame).is_none());

        // Heartbeat command must return None.
        assert!(parse_fast_datagram_packet(&[0x05, 0x04]).is_none());
    }
}
