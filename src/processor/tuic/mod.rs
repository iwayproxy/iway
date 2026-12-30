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
use crate::net::udp_batch::{BatchRetryAction, UDP_BATCH_SIZE};
use crate::net::util::is_udp_unreachable_io_error;
use crate::processor::outbound::{
    CachedUdpTarget, OutboundTarget, lookup_allowed_family_fallback, resolve_cached_udp_target,
};
use crate::processor::tuic::command::CommandUniprocessor;
use crate::processor::tuic::context::{RuntimeContext, TaskGroup};
use crate::processor::tuic::session::{UdpRelayMode, UdpSession};
use crate::protocol::tuic::address::{Address as TuicAddress, AddressType as TuicAddressType};
use crate::protocol::tuic::command::packet::{MAX_FRAGMENT_COUNT, MAX_UDP_PACKET_SIZE, Packet};
use crate::protocol::tuic::command::{Command, CommandType};
use crate::protocol::tuic::header::Header;
use crate::runtime::AppContext;

struct FastDatagramPacket<'a> {
    assoc_id: u16,
    pkt_id: u16,
    frag_total: u8,
    frag_id: u8,
    target: Option<OutboundTarget<'a>>,
    payload: &'a [u8],
}

enum FastDatagramOutcome {
    Handled,
    FallbackRaw,
    FallbackAssembled(Packet),
}

#[inline]
fn outbound_target_to_tuic_address(target: OutboundTarget<'_>) -> TuicAddress {
    match target {
        OutboundTarget::Socket(sa) => TuicAddress::Socket(sa),
        OutboundTarget::Domain(host, port) => TuicAddress::Domain(host.to_owned(), port),
    }
}

#[inline]
fn assembled_single_packet(
    assoc_id: u16,
    pkt_id: u16,
    address: TuicAddress,
    payload: Bytes,
) -> Packet {
    Packet {
        header: Header::new(CommandType::Packet),
        assoc_id,
        pkt_id,
        frag_total: 1,
        frag_id: 0,
        size: payload.len() as u16,
        address,
        payload,
    }
}

/// Zero-allocation parser for single- and multi-fragment TUIC v5 `Packet` datagrams.
/// Returns `None` for non-Packet commands or malformed frames so the caller falls back
/// to full `Command::parse_bytes`.
fn parse_fast_datagram_packet(bytes: &[u8]) -> Option<FastDatagramPacket<'_>> {
    // Fixed header: version (1) + cmd (1) + assoc_id (2) + pkt_id (2) + frag_total (1) + frag_id (1) + size (2)
    if bytes.len() < 11 || bytes[0] != 0x05 || bytes[1] != 0x02 {
        return None;
    }
    let assoc_id = u16::from_be_bytes([bytes[2], bytes[3]]);
    let pkt_id = u16::from_be_bytes([bytes[4], bytes[5]]);
    let frag_total = bytes[6];
    let frag_id = bytes[7];
    if frag_total == 0 || frag_total > MAX_FRAGMENT_COUNT || frag_id >= frag_total {
        return None;
    }
    let size = u16::from_be_bytes([bytes[8], bytes[9]]) as usize;
    if size > MAX_UDP_PACKET_SIZE {
        return None;
    }
    let addr_slice = &bytes[10..];
    let addr_type = TuicAddressType::try_from(*addr_slice.first()?).ok()?;
    let (target, body_len) = match addr_type {
        TuicAddressType::None => {
            if frag_total == 1 {
                return None;
            }
            (None, 0)
        }
        other => {
            let addr_kind = other.wire_kind()?;
            let (target, len) = OutboundTarget::parse_wire_body(addr_kind, &addr_slice[1..])?;
            (Some(target), len)
        }
    };
    let payload_start = 10 + 1 + body_len;
    let payload_end = payload_start.checked_add(size)?;
    if payload_end != bytes.len() {
        return None;
    }
    let payload = bytes.get(payload_start..payload_end)?;
    Some(FastDatagramPacket {
        assoc_id,
        pkt_id,
        frag_total,
        frag_id,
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
                    let mut prefetched_assembled: Option<Packet> = None;
                    let prefetched = if authenticated {
                        // Zero-spawn inline fast path for single-packet QUIC-mode UDP datagrams:
                        // a single `read_chunks` acquires `conn.state.lock()` once (and marks
                        // `all_data_read = true` on FIN so `RecvStream::drop` takes 0 locks).
                        let mut chunks = [const { Bytes::new() }; 2];
                        match try_read_uni_chunks_nowait(&mut recv_stream, &mut chunks) {
                            Some(Ok(Some(1))) => {
                                let chunk = std::mem::take(&mut chunks[0]);
                                match self.try_handle_fast_datagram(
                                    &chunk,
                                    &context,
                                    &connection,
                                    &mut cached_session,
                                ) {
                                    FastDatagramOutcome::Handled => continue,
                                    FastDatagramOutcome::FallbackRaw => Some(chunk),
                                    FastDatagramOutcome::FallbackAssembled(packet) => {
                                        prefetched_assembled = Some(packet);
                                        None
                                    }
                                }
                            }
                            Some(Ok(Some(2))) => {
                                let mut combined =
                                    bytes::BytesMut::with_capacity(chunks[0].len() + chunks[1].len());
                                combined.extend_from_slice(&chunks[0]);
                                combined.extend_from_slice(&chunks[1]);
                                let combined = combined.freeze();
                                match self.try_handle_fast_datagram(
                                    &combined,
                                    &context,
                                    &connection,
                                    &mut cached_session,
                                ) {
                                    FastDatagramOutcome::Handled => continue,
                                    FastDatagramOutcome::FallbackRaw => Some(combined),
                                    FastDatagramOutcome::FallbackAssembled(packet) => {
                                        prefetched_assembled = Some(packet);
                                        None
                                    }
                                }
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
                    if let Some(packet) = prefetched_assembled {
                        let uni_ctx = Arc::clone(&uni_ctx);
                        command_tasks.spawn(async move {
                            let _permits = (conn_permit, global_permit);
                            uni_ctx
                                .command_processor
                                .process(
                                    Arc::clone(&uni_ctx.context),
                                    Arc::clone(&uni_ctx.connection),
                                    Command::Packet(packet),
                                    UdpRelayMode::Quic,
                                )
                                .await
                        });
                    } else {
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
        let mut assembled: Vec<(TuicAddress, Bytes)> = Vec::with_capacity(UDP_BATCH_SIZE);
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
                match self.try_handle_fast_datagram(
                    &first,
                    &context,
                    &connection,
                    &mut cached_session,
                ) {
                    FastDatagramOutcome::Handled => {}
                    FastDatagramOutcome::FallbackRaw => {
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
                    FastDatagramOutcome::FallbackAssembled(packet) => {
                        self.try_spawn_slow_packet(
                            packet,
                            &context,
                            &connection,
                            &datagram_slots,
                            &conn_task_slots,
                            &connection_tasks,
                            &mut command_tasks,
                        );
                    }
                }
                continue;
            }

            // Burst path (2..=64 datagrams): reassemble multi-fragment packets inline in arrival
            // order and coalesce fast-path packets targeting the same initialized session and
            // address family into a single `sendmmsg`/`io_uring` submission.
            let use_io_uring = self.app.io_uring_enabled();
            let allow_local = context.allow_local();
            let mut batch_session: Option<(u16, UdpSession, SocketAddr, bool)> = None;
            let mut last_target_allowed: Option<(OutboundTarget<'_>, SocketAddr)> = None;
            assembled.clear();
            send_batch.clear();
            send_meta.clear();

            struct BurstReadyItem<'a> {
                assoc_id: u16,
                owned_session: Option<UdpSession>,
                remote_addr: SocketAddr,
                send_addr: SocketAddr,
                original_is_v6: bool,
                assembled_item: Option<(TuicAddress, Bytes)>,
                slice_payload: &'a [u8],
            }

            for (burst_idx, bytes) in burst.iter().enumerate() {
                let mut slow_assembled: Option<Packet> = None;
                let ready: Option<BurstReadyItem<'_>> = if let Some(fast) =
                    parse_fast_datagram_packet(bytes)
                {
                    if fast.frag_total > 1 {
                        let owned_session = if batch_session
                            .as_ref()
                            .is_some_and(|(id, s, _, _)| *id == fast.assoc_id && !s.is_closed())
                        {
                            None
                        } else {
                            match resolve_or_get_session(
                                &context,
                                fast.assoc_id,
                                &mut cached_session,
                            ) {
                                Some(s) => Some(s),
                                None => continue,
                            }
                        };
                        let session_ref = owned_session
                            .as_ref()
                            .unwrap_or_else(|| &batch_session.as_ref().expect("checked above").1);
                        let owned_addr = fast.target.map(outbound_target_to_tuic_address);
                        let (assembled_payload, address) = match session_ref.accept_parts_and_take(
                            fast.pkt_id,
                            fast.frag_total,
                            fast.frag_id,
                            fast.payload,
                            owned_addr,
                        ) {
                            Ok(Some((payload, Some(address)))) => (payload, address),
                            Ok(Some((_, None))) => {
                                debug!(
                                    "No address stored for fragmented TUIC packet: associate_id={}, packet_id={}",
                                    fast.assoc_id, fast.pkt_id
                                );
                                continue;
                            }
                            Ok(None) => continue,
                            Err(error) => {
                                debug!("Dropped TUIC fragmented UDP datagram: {}", error);
                                continue;
                            }
                        };
                        let Some(target) = OutboundTarget::from_tuic(&address) else {
                            debug!(
                                "Dropped TUIC fragmented UDP packet with empty address: associate_id={}, packet_id={}",
                                fast.assoc_id, fast.pkt_id
                            );
                            continue;
                        };
                        let remote_addr = if let OutboundTarget::Socket(raw_ip) = target
                            && let Some((OutboundTarget::Socket(cached_raw), cached_allowed)) =
                                last_target_allowed
                            && cached_raw == raw_ip
                        {
                            Some(cached_allowed)
                        } else {
                            match resolve_cached_udp_target(
                                target,
                                "TUIC v5",
                                || connection.remote_address(),
                                &self.app,
                                allow_local,
                            ) {
                                CachedUdpTarget::Allowed(addr) => {
                                    if let OutboundTarget::Socket(raw_ip) = target {
                                        last_target_allowed =
                                            Some((OutboundTarget::Socket(raw_ip), addr));
                                    }
                                    Some(addr)
                                }
                                CachedUdpTarget::Blocked => {
                                    debug!("Blocked TUIC fast-path UDP destination {}", target);
                                    continue;
                                }
                                CachedUdpTarget::Uncached => None,
                            }
                        };
                        if let Some(remote_addr) = remote_addr
                            && !session_ref.has_tx_rate_limit()
                            && let Some(target_sock) =
                                session_ref.batch_socket_if_ready(remote_addr)
                        {
                            let send_addr = target_sock.dest;
                            let original_is_v6 = target_sock.is_original_ipv6();
                            Some(BurstReadyItem {
                                assoc_id: fast.assoc_id,
                                owned_session,
                                remote_addr,
                                send_addr,
                                original_is_v6,
                                assembled_item: Some((address, assembled_payload)),
                                slice_payload: &[][..],
                            })
                        } else {
                            slow_assembled = Some(assembled_single_packet(
                                fast.assoc_id,
                                fast.pkt_id,
                                address,
                                assembled_payload,
                            ));
                            None
                        }
                    } else {
                        let target = fast.target.expect("single-fragment packet has target");
                        let remote_addr = if let Some((cached_target, cached_allowed)) =
                            last_target_allowed
                            && cached_target == target
                        {
                            Some(cached_allowed)
                        } else {
                            match resolve_cached_udp_target(
                                target,
                                "TUIC v5",
                                || connection.remote_address(),
                                &self.app,
                                allow_local,
                            ) {
                                CachedUdpTarget::Allowed(addr) => {
                                    last_target_allowed = Some((target, addr));
                                    Some(addr)
                                }
                                CachedUdpTarget::Blocked => {
                                    debug!("Blocked TUIC fast-path UDP destination {}", target);
                                    continue;
                                }
                                CachedUdpTarget::Uncached => None,
                            }
                        };
                        if let Some(remote_addr) = remote_addr {
                            let owned_session = if batch_session
                                .as_ref()
                                .is_some_and(|(id, s, _, _)| *id == fast.assoc_id && !s.is_closed())
                            {
                                None
                            } else {
                                match resolve_or_get_session(
                                    &context,
                                    fast.assoc_id,
                                    &mut cached_session,
                                ) {
                                    Some(s) => Some(s),
                                    None => continue,
                                }
                            };
                            let session_ref = owned_session.as_ref().unwrap_or_else(|| {
                                &batch_session.as_ref().expect("checked above").1
                            });
                            // Skip inline burst coalescing for rate-limited users so per-user
                            // GCRA sleeps never head-of-line block `process_datagram`.
                            if !session_ref.has_tx_rate_limit()
                                && let Some(target_sock) =
                                    session_ref.batch_socket_if_ready(remote_addr)
                            {
                                let send_addr = target_sock.dest;
                                let original_is_v6 = target_sock.is_original_ipv6();
                                Some(BurstReadyItem {
                                    assoc_id: fast.assoc_id,
                                    owned_session,
                                    remote_addr,
                                    send_addr,
                                    original_is_v6,
                                    assembled_item: None,
                                    slice_payload: fast.payload,
                                })
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    }
                } else {
                    None
                };

                if let Some(BurstReadyItem {
                    assoc_id,
                    owned_session,
                    remote_addr,
                    send_addr,
                    original_is_v6,
                    assembled_item,
                    slice_payload,
                }) = ready
                {
                    let need_flush =
                        batch_session
                            .as_ref()
                            .is_some_and(|(cur_id, _, _, cur_v6)| {
                                *cur_id != assoc_id || *cur_v6 != original_is_v6
                            });
                    let next_owned = if need_flush {
                        let reused = owned_session
                            .or_else(|| batch_session.as_ref().map(|(_, s, _, _)| s.clone()));
                        let (prev_assoc_id, prev_session, prev_remote, _) =
                            batch_session.take().expect("checked above");
                        flush_tuic_udp_batch(
                            prev_assoc_id,
                            &prev_session,
                            prev_remote,
                            &burst,
                            &mut assembled,
                            &mut send_batch,
                            &mut send_meta,
                            &connection,
                            &self.app,
                            use_io_uring,
                            allow_local,
                        )
                        .await;
                        reused
                    } else {
                        owned_session
                    };
                    if let Some((_, _, last_remote, last_v6)) = &mut batch_session {
                        *last_remote = remote_addr;
                        *last_v6 = original_is_v6;
                    } else {
                        batch_session = Some((
                            assoc_id,
                            next_owned.expect("session available when batch_session is None"),
                            remote_addr,
                            original_is_v6,
                        ));
                    }
                    let source = if let Some((address, assembled_payload)) = assembled_item {
                        if use_io_uring {
                            send_batch.push((send_addr, assembled_payload.clone()));
                        }
                        let assembled_idx = assembled.len();
                        assembled.push((address, assembled_payload));
                        BatchPayloadSource::Assembled(assembled_idx)
                    } else {
                        let payload_start =
                            slice_payload.as_ptr() as usize - bytes.as_ptr() as usize;
                        let payload_end = payload_start + slice_payload.len();
                        if use_io_uring {
                            send_batch.push((send_addr, bytes.slice_ref(slice_payload)));
                        }
                        BatchPayloadSource::Burst {
                            burst_idx,
                            payload_start,
                            payload_end,
                        }
                    };
                    send_meta.push(TuicUdpBatchMeta {
                        send_addr,
                        orig_remote: remote_addr,
                        source,
                    });
                    continue;
                }

                // Flush any pending fast-path batch before handling a slow/control datagram so
                // packet ordering stays exact.
                if let Some((prev_assoc_id, prev_session, prev_remote, _)) = batch_session.take() {
                    flush_tuic_udp_batch(
                        prev_assoc_id,
                        &prev_session,
                        prev_remote,
                        &burst,
                        &mut assembled,
                        &mut send_batch,
                        &mut send_meta,
                        &connection,
                        &self.app,
                        use_io_uring,
                        allow_local,
                    )
                    .await;
                }
                if let Some(packet) = slow_assembled {
                    self.try_spawn_slow_packet(
                        packet,
                        &context,
                        &connection,
                        &datagram_slots,
                        &conn_task_slots,
                        &connection_tasks,
                        &mut command_tasks,
                    );
                } else {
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
                    &mut assembled,
                    &mut send_batch,
                    &mut send_meta,
                    &connection,
                    &self.app,
                    use_io_uring,
                    allow_local,
                )
                .await;
            }
            assembled.clear();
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
                self.try_spawn_slow_packet(
                    packet,
                    context,
                    connection,
                    datagram_slots,
                    conn_task_slots,
                    connection_tasks,
                    command_tasks,
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn try_spawn_slow_packet(
        &self,
        packet: Packet,
        context: &Arc<RuntimeContext>,
        connection: &Arc<Connection>,
        datagram_slots: &Arc<tokio::sync::Semaphore>,
        conn_task_slots: &Arc<tokio::sync::Semaphore>,
        connection_tasks: &Arc<tokio::sync::Semaphore>,
        command_tasks: &mut TaskGroup,
    ) {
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

    /// Zero-spawn inline fast path for single- and multi-fragment TUIC UDP datagrams.
    /// Fragments are reassembled inline in arrival order, and completed payloads on
    /// initialized sockets are sent immediately without spawning tasks.
    fn try_handle_fast_datagram(
        &self,
        bytes: &[u8],
        context: &RuntimeContext,
        connection: &Connection,
        cached_session: &mut Option<(u16, session::UdpSessionWeak)>,
    ) -> FastDatagramOutcome {
        let Some(fast) = parse_fast_datagram_packet(bytes) else {
            return FastDatagramOutcome::FallbackRaw;
        };
        let allow_local = context.allow_local();

        if fast.frag_total > 1 {
            let Some(session) = resolve_or_get_session(context, fast.assoc_id, cached_session)
            else {
                return FastDatagramOutcome::Handled;
            };
            let owned_addr = fast.target.map(outbound_target_to_tuic_address);
            let (assembled_payload, address) = match session.accept_parts_and_take(
                fast.pkt_id,
                fast.frag_total,
                fast.frag_id,
                fast.payload,
                owned_addr,
            ) {
                Ok(Some((payload, Some(address)))) => (payload, address),
                Ok(Some((_, None))) => {
                    debug!(
                        "No address stored for fragmented TUIC packet: associate_id={}, packet_id={}",
                        fast.assoc_id, fast.pkt_id
                    );
                    return FastDatagramOutcome::Handled;
                }
                Ok(None) => return FastDatagramOutcome::Handled,
                Err(error) => {
                    debug!("Dropped TUIC fragmented UDP datagram: {}", error);
                    return FastDatagramOutcome::Handled;
                }
            };
            let Some(target) = OutboundTarget::from_tuic(&address) else {
                debug!(
                    "Dropped TUIC fragmented UDP packet with empty address: associate_id={}, packet_id={}",
                    fast.assoc_id, fast.pkt_id
                );
                return FastDatagramOutcome::Handled;
            };
            let remote_addr = match resolve_cached_udp_target(
                target,
                "TUIC v5",
                || connection.remote_address(),
                &self.app,
                allow_local,
            ) {
                CachedUdpTarget::Allowed(addr) => addr,
                CachedUdpTarget::Blocked => {
                    debug!("Blocked TUIC fast-path UDP destination {}", target);
                    return FastDatagramOutcome::Handled;
                }
                CachedUdpTarget::Uncached => {
                    return FastDatagramOutcome::FallbackAssembled(assembled_single_packet(
                        fast.assoc_id,
                        fast.pkt_id,
                        address,
                        assembled_payload,
                    ));
                }
            };
            session.set_last_target_if_changed(remote_addr, || address.to_string());
            return match session.try_send_packet_fast(remote_addr, &assembled_payload) {
                Ok(true) => FastDatagramOutcome::Handled,
                Ok(false) => FastDatagramOutcome::FallbackAssembled(assembled_single_packet(
                    fast.assoc_id,
                    fast.pkt_id,
                    address,
                    assembled_payload,
                )),
                Err(error) => {
                    if crate::net::util::is_udp_unreachable_error(&error)
                        && let Some(alt_addr) = lookup_allowed_family_fallback(
                            target,
                            remote_addr,
                            Some(&self.app),
                            allow_local,
                        )
                    {
                        session.set_last_target_if_changed(alt_addr, || address.to_string());
                        match session.try_send_packet_fast(alt_addr, &assembled_payload) {
                            Ok(true) => return FastDatagramOutcome::Handled,
                            Ok(false) => {
                                return FastDatagramOutcome::FallbackAssembled(
                                    assembled_single_packet(
                                        fast.assoc_id,
                                        fast.pkt_id,
                                        address,
                                        assembled_payload,
                                    ),
                                );
                            }
                            Err(fallback_err) => {
                                debug!(
                                    "TUIC fast-path UDP alternate-family fallback send failed: {}",
                                    fallback_err
                                );
                                return FastDatagramOutcome::Handled;
                            }
                        }
                    }
                    debug!("TUIC fast-path UDP send failed: {}", error);
                    FastDatagramOutcome::Handled
                }
            };
        }

        let target = fast.target.expect("single-fragment packet has target");
        let remote_addr = match resolve_cached_udp_target(
            target,
            "TUIC v5",
            || connection.remote_address(),
            &self.app,
            allow_local,
        ) {
            CachedUdpTarget::Allowed(addr) => addr,
            CachedUdpTarget::Blocked => {
                debug!("Blocked TUIC fast-path UDP destination {}", target);
                return FastDatagramOutcome::Handled;
            }
            CachedUdpTarget::Uncached => return FastDatagramOutcome::FallbackRaw,
        };
        let Some(session) = resolve_or_get_session(context, fast.assoc_id, cached_session) else {
            return FastDatagramOutcome::Handled;
        };
        session.set_last_target_if_changed(remote_addr, || target.to_string());
        match session.try_send_packet_fast(remote_addr, fast.payload) {
            Ok(true) => FastDatagramOutcome::Handled,
            Ok(false) => FastDatagramOutcome::FallbackRaw,
            Err(error) => {
                if crate::net::util::is_udp_unreachable_error(&error)
                    && let Some(alt_addr) = lookup_allowed_family_fallback(
                        target,
                        remote_addr,
                        Some(&self.app),
                        allow_local,
                    )
                {
                    session.set_last_target_if_changed(alt_addr, || target.to_string());
                    match session.try_send_packet_fast(alt_addr, fast.payload) {
                        Ok(true) => return FastDatagramOutcome::Handled,
                        Ok(false) => return FastDatagramOutcome::FallbackRaw,
                        Err(fallback_err) => {
                            debug!(
                                "TUIC fast-path UDP alternate-family fallback send failed: {}",
                                fallback_err
                            );
                            return FastDatagramOutcome::Handled;
                        }
                    }
                }
                debug!("TUIC fast-path UDP send failed: {}", error);
                FastDatagramOutcome::Handled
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
            command_read_timeout,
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

#[inline]
fn resolve_or_get_session(
    context: &RuntimeContext,
    assoc_id: u16,
    cached_session: &mut Option<(u16, session::UdpSessionWeak)>,
) -> Option<UdpSession> {
    if let Some((id, weak)) = cached_session
        && *id == assoc_id
        && let Some(s) = weak.upgrade().filter(|s| !s.is_closed())
    {
        return Some(s);
    }
    match context.get_session(assoc_id) {
        Ok(s) => {
            *cached_session = Some((assoc_id, s.downgrade()));
            Some(s)
        }
        Err(error) => {
            debug!("Dropped TUIC fast-path UDP datagram: {}", error);
            None
        }
    }
}

#[derive(Clone, Copy)]
enum BatchPayloadSource {
    Burst {
        burst_idx: usize,
        payload_start: usize,
        payload_end: usize,
    },
    Assembled(usize),
}

#[derive(Clone, Copy)]
struct TuicUdpBatchMeta {
    send_addr: SocketAddr,
    orig_remote: SocketAddr,
    source: BatchPayloadSource,
}

impl TuicUdpBatchMeta {
    #[inline]
    fn payload<'a>(&self, burst: &'a [Bytes], assembled: &'a [(TuicAddress, Bytes)]) -> &'a [u8] {
        match self.source {
            BatchPayloadSource::Burst {
                burst_idx,
                payload_start,
                payload_end,
            } => &burst[burst_idx][payload_start..payload_end],
            BatchPayloadSource::Assembled(idx) => &assembled[idx].1,
        }
    }

    fn format_target(&self, burst: &[Bytes], assembled: &[(TuicAddress, Bytes)]) -> String {
        match self.source {
            BatchPayloadSource::Burst { burst_idx, .. } => burst
                .get(burst_idx)
                .and_then(|raw| parse_fast_datagram_packet(raw))
                .and_then(|fast| fast.target)
                .map(|target| target.to_string())
                .unwrap_or_else(|| self.orig_remote.to_string()),
            BatchPayloadSource::Assembled(idx) => assembled
                .get(idx)
                .map(|(addr, _)| addr.to_string())
                .unwrap_or_else(|| self.orig_remote.to_string()),
        }
    }
}

/// Lazily resolves an alternate-family (IPv6→IPv4 or IPv4→IPv6) fallback ONLY after a UDP
/// send has actually returned an unreachable error; calling `lookup_allowed_family_fallback`
/// speculatively on the hot path would mutate the DNS cache and invalidate thread-local caches.
#[cold]
fn resolve_lazy_family_fallback(
    burst: &[Bytes],
    assembled: &[(TuicAddress, Bytes)],
    meta: TuicUdpBatchMeta,
    app: &AppContext,
    allow_local: bool,
) -> Option<SocketAddr> {
    match meta.source {
        BatchPayloadSource::Burst { burst_idx, .. } => {
            let raw_frame = burst.get(burst_idx)?;
            let fast = parse_fast_datagram_packet(raw_frame)?;
            lookup_allowed_family_fallback(fast.target?, meta.orig_remote, Some(app), allow_local)
        }
        BatchPayloadSource::Assembled(idx) => {
            let (addr, _) = assembled.get(idx)?;
            let target = OutboundTarget::from_tuic(addr)?;
            lookup_allowed_family_fallback(target, meta.orig_remote, Some(app), allow_local)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_single_tuic_udp_with_fallback(
    assoc_id: u16,
    session: &UdpSession,
    burst: &[Bytes],
    assembled: &[(TuicAddress, Bytes)],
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
                    && let Some(alt) =
                        resolve_lazy_family_fallback(burst, assembled, meta, app, allow_local)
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
                && let Some(alt) =
                    resolve_lazy_family_fallback(burst, assembled, meta, app, allow_local)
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
    assembled: &mut Vec<(TuicAddress, Bytes)>,
    send_batch: &mut Vec<(SocketAddr, Bytes)>,
    send_meta: &mut Vec<TuicUdpBatchMeta>,
    connection: &Arc<Connection>,
    app: &AppContext,
    use_io_uring: bool,
    allow_local: bool,
) {
    let Some(&last_meta) = send_meta.last() else {
        send_batch.clear();
        assembled.clear();
        return;
    };
    session.set_last_target_if_changed(last_remote, || last_meta.format_target(burst, assembled));

    if send_meta.len() == 1 {
        let meta = send_meta[0];
        let payload = meta.payload(burst, assembled);
        send_single_tuic_udp_with_fallback(
            assoc_id,
            session,
            burst,
            assembled,
            meta,
            payload,
            connection,
            app,
            allow_local,
        )
        .await;
        send_batch.clear();
        send_meta.clear();
        assembled.clear();
        return;
    }
    let Some(target_sock) = session.batch_socket_if_ready(last_remote) else {
        send_batch.clear();
        send_meta.clear();
        assembled.clear();
        return;
    };
    let sock = target_sock.socket;
    if use_io_uring {
        let outcome = send_udp_batch_owned_with(sock, send_batch, true).await;
        if outcome.packets_sent > 0 {
            let sent_u64 = outcome.bytes_sent as u64;
            session.record_tx_batch(last_remote, outcome.packets_sent as u64, sent_u64);
            session.pace_tx_or_closed(sent_u64, connection).await;
        }
        if let Some(err) = outcome.error.as_ref()
            && !is_udp_unreachable_io_error(err)
        {
            debug!("TUIC batched UDP send failed: {}", err);
        }
        for action in outcome.plan_retries(send_meta.len()) {
            match action {
                BatchRetryAction::RetryAlternateFamily(idx) => {
                    if let Some(&meta) = send_meta.get(idx)
                        && let Some(alt) =
                            resolve_lazy_family_fallback(burst, assembled, meta, app, allow_local)
                    {
                        let payload = meta.payload(burst, assembled);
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
                }
                BatchRetryAction::RetryPrimary(idx) => {
                    if let Some(&meta) = send_meta.get(idx) {
                        let payload = meta.payload(burst, assembled);
                        send_single_tuic_udp_with_fallback(
                            assoc_id,
                            session,
                            burst,
                            assembled,
                            meta,
                            payload,
                            connection,
                            app,
                            allow_local,
                        )
                        .await;
                    }
                }
            }
        }
    } else {
        // Default `sendmmsg` path: pass zero-copy borrowed slices directly from `burst`
        // and `assembled` without per-packet `Bytes` atomic refcount RMWs, tracking exact
        // partial sends so mid-batch errors neither lose counts nor double-send packets.
        let mut slices = [(last_remote, &[][..]); UDP_BATCH_SIZE];
        let count = send_meta.len().min(UDP_BATCH_SIZE);
        for (slot, meta) in slices[..count].iter_mut().zip(send_meta.iter()) {
            *slot = (meta.send_addr, meta.payload(burst, assembled));
        }
        let outcome = crate::net::udp_batch::send_batch_partial(sock, &slices[..count]).await;
        if outcome.packets_sent > 0 {
            let sent_u64 = outcome.bytes_sent as u64;
            session.record_tx_batch(last_remote, outcome.packets_sent as u64, sent_u64);
            session.pace_tx_or_closed(sent_u64, connection).await;
        }
        if let Some(err) = outcome.error.as_ref()
            && !is_udp_unreachable_io_error(err)
        {
            debug!("TUIC batched UDP send failed: {}", err);
        }
        for action in outcome.plan_retries(count) {
            match action {
                BatchRetryAction::RetryAlternateFamily(idx) => {
                    if let Some(&meta) = send_meta.get(idx)
                        && let Some(alt) =
                            resolve_lazy_family_fallback(burst, assembled, meta, app, allow_local)
                    {
                        let payload = meta.payload(burst, assembled);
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
                }
                BatchRetryAction::RetryPrimary(idx) => {
                    if let Some(&meta) = send_meta.get(idx) {
                        let payload = meta.payload(burst, assembled);
                        send_single_tuic_udp_with_fallback(
                            assoc_id,
                            session,
                            burst,
                            assembled,
                            meta,
                            payload,
                            connection,
                            app,
                            allow_local,
                        )
                        .await;
                    }
                }
            }
        }
    }
    send_batch.clear();
    send_meta.clear();
    assembled.clear();
}

async fn read_uni_with_timeout<T>(
    deadline: tokio::time::Instant,
    timeout: Duration,
    label: &str,
    context: &RuntimeContext,
    connection: &Connection,
    app: &AppContext,
    fut: impl std::future::Future<Output = Result<T>>,
) -> Option<T> {
    match tokio::time::timeout_at(deadline, fut).await {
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

    let read_deadline = tokio::time::Instant::now() + uni_ctx.command_read_timeout;
    let Some(header) = read_uni_with_timeout(
        read_deadline,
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
        read_deadline,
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
    fn fast_datagram_parser_handles_single_and_fragmented_frames_and_rejects_invalid() {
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
                assert_eq!(fast.pkt_id, 1);
                assert_eq!(fast.frag_total, 1);
                assert_eq!(fast.frag_id, 0);
                assert_eq!(fast.payload, b"hello");
                assert!(matches!(
                    fast.target,
                    Some(OutboundTarget::Socket(addr)) if addr == src
                ));
            },
        )
        .unwrap();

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
            Some(OutboundTarget::Domain("example.com", 443))
        ));

        let mut padded_frame = domain_frame.clone();
        padded_frame.extend_from_slice(b"trailing");
        assert!(parse_fast_datagram_packet(&padded_frame).is_none());
        assert!(Command::parse_bytes(bytes::Bytes::from(padded_frame)).is_err());

        // Multi-fragment frame 0 with domain address parses inline.
        domain_frame[6] = 2; // frag_total = 2, frag_id = 0
        let frag0 = parse_fast_datagram_packet(&domain_frame).expect("frag 0 parses inline");
        assert_eq!(frag0.frag_total, 2);
        assert_eq!(frag0.frag_id, 0);
        assert!(matches!(
            frag0.target,
            Some(OutboundTarget::Domain("example.com", 443))
        ));

        // Continuation fragment (frag_id = 1) with AddressType::None parses inline.
        let mut frag1_frame = vec![0x05, 0x02, 0x00, 0x07, 0x00, 0x01, 0x02, 0x01, 0x00, 0x04];
        frag1_frame.push(0xFF); // AddressType::None
        frag1_frame.extend_from_slice(b"pong");
        let frag1 = parse_fast_datagram_packet(&frag1_frame).expect("frag 1 parses inline");
        assert_eq!(frag1.frag_total, 2);
        assert_eq!(frag1.frag_id, 1);
        assert!(frag1.target.is_none());
        assert_eq!(frag1.payload, b"pong");

        // Single-fragment frame with AddressType::None must return None.
        let mut invalid_single_none = frag1_frame.clone();
        invalid_single_none[6] = 1;
        invalid_single_none[7] = 0;
        assert!(parse_fast_datagram_packet(&invalid_single_none).is_none());

        // Invalid fragmentation metadata (frag_id >= frag_total) must return None.
        let mut invalid_frag_id = frag1_frame;
        invalid_frag_id[7] = 2;
        assert!(parse_fast_datagram_packet(&invalid_frag_id).is_none());

        // Heartbeat command must return None.
        assert!(parse_fast_datagram_packet(&[0x05, 0x04]).is_none());
    }

    #[tokio::test]
    async fn flush_tuic_udp_batch_preserves_valid_packets_after_emsgsize() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, _)) = echo.recv_from(&mut buf).await else {
                    break;
                };
                if n > 0 {
                    hits_bg.fetch_add(1, Ordering::Relaxed);
                }
            }
        });

        #[derive(Debug)]
        struct AcceptAnyCert(Arc<rustls::crypto::CryptoProvider>);

        impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
            fn verify_server_cert(
                &self,
                _end_entity: &rustls::pki_types::CertificateDer<'_>,
                _intermediates: &[rustls::pki_types::CertificateDer<'_>],
                _server_name: &rustls::pki_types::ServerName<'_>,
                _ocsp_response: &[u8],
                _now: rustls::pki_types::UnixTime,
            ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            }

            fn verify_tls12_signature(
                &self,
                message: &[u8],
                cert: &rustls::pki_types::CertificateDer<'_>,
                dss: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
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
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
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

        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let certs = crate::server::tls::load_certs(&dir.join("server.crt")).unwrap();
        let key = crate::server::tls::load_key(&dir.join("server.key")).unwrap();
        let provider = crate::server::tls::build_tls_provider();
        let server_tls = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        let server_cfg = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap(),
        ));
        let client_tls = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert(provider)))
            .with_no_client_auth();
        let client_cfg = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap(),
        ));

        let server_ep =
            quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
        let server_addr = server_ep.local_addr().unwrap();
        let mut client_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client_ep.set_default_client_config(client_cfg);

        let (server_conn, _client_conn) = tokio::join!(
            async { server_ep.accept().await.unwrap().await.unwrap() },
            async {
                client_ep
                    .connect(server_addr, "localhost")
                    .unwrap()
                    .await
                    .unwrap()
            }
        );
        let conn = Arc::new(server_conn);
        let session = UdpSession::new();
        // Warm session socket initialization with one small packet first.
        session
            .send_packet(
                1,
                echo_addr,
                b"warm",
                UdpRelayMode::Native,
                Arc::clone(&conn),
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        hits.store(0, Ordering::Relaxed);

        let send_addr = session.batch_socket_if_ready(echo_addr).unwrap().dest;
        let mut assembled = vec![
            (
                TuicAddress::Socket(echo_addr),
                Bytes::from(vec![0xAA; 65_508]),
            ),
            (
                TuicAddress::Socket(echo_addr),
                Bytes::from_static(b"valid-1"),
            ),
            (
                TuicAddress::Socket(echo_addr),
                Bytes::from_static(b"valid-2"),
            ),
            (
                TuicAddress::Socket(echo_addr),
                Bytes::from_static(b"valid-3"),
            ),
        ];
        let mut send_meta: Vec<TuicUdpBatchMeta> = (0..assembled.len())
            .map(|idx| TuicUdpBatchMeta {
                send_addr,
                orig_remote: echo_addr,
                source: BatchPayloadSource::Assembled(idx),
            })
            .collect();
        let mut send_batch = Vec::new();
        let app = AppContext::new();
        flush_tuic_udp_batch(
            1,
            &session,
            echo_addr,
            &[],
            &mut assembled,
            &mut send_batch,
            &mut send_meta,
            &conn,
            &app,
            false,
            true,
        )
        .await;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        while hits.load(Ordering::Relaxed) < 3 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            hits.load(Ordering::Relaxed),
            3,
            "EMSGSIZE on packet 0 must not drop subsequent valid packets in TUIC batch"
        );
        session.close();
        echo_task.abort();
    }
}
