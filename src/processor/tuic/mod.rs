pub(crate) mod command;

pub(crate) mod context;
pub mod notifier;
mod reassembly;
pub mod session;

use anyhow::Result;
use std::sync::Arc;
use std::time::Duration;

use quinn::Connection;
use tracing::debug;

use crate::authenticate::tuic::TuicAuthenticationManager;
use crate::metrics::{ClientEventKind, ServerMetrics};
use crate::processor::outbound::{OutboundTarget, allow_udp_target, lookup_allowed_v4_fallback};
use crate::processor::tuic::command::CommandUniprocessor;
use crate::processor::tuic::context::{RuntimeContext, TaskGroup};
use crate::processor::tuic::session::{UdpRelayMode, UdpSession};
use crate::protocol::tuic::address::AddressType as TuicAddressType;
use crate::protocol::tuic::command::{Command, CommandType};
use crate::protocol::tuic::header::Header;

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
    metrics: Arc<ServerMetrics>,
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
            metrics: Arc::clone(&self.metrics),
            global_slots: Arc::clone(&self.connection_tasks),
            pre_auth_wait_slots: Arc::new(tokio::sync::Semaphore::new(16)),
        });
        let auth_probe_slots = Arc::new(tokio::sync::Semaphore::new(4));
        let mut command_tasks = TaskGroup::new("TUIC unidirectional command");
        loop {
            command_tasks.reap_ready();
            tokio::select! {
                biased;
                _ = connection.closed() => break,
                Some(result) = command_tasks.join_next(), if !command_tasks.is_empty() => {
                    command_tasks.log_result(result);
                }
                accepted = connection.accept_uni() => {
                    let recv_stream = match accepted {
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
                    let (conn_permit, global_permit, pre_auth) = if context.is_authenticated() {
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
        let mut cached_session: Option<(u16, UdpSession)> = None;

        loop {
            command_tasks.reap_ready();
            tokio::select! {
                biased;
                _ = connection.closed() => break,
                Some(result) = command_tasks.join_next(), if !command_tasks.is_empty() => {
                    command_tasks.log_result(result);
                }
                received = connection.read_datagram() => {
                    let bytes = match received {
                        Ok(bytes) => bytes,
                        Err(_) => break,
                    };
                    if self.try_handle_fast_datagram(
                        &bytes,
                        &context,
                        &connection,
                        &mut cached_session,
                    ) {
                        continue;
                    }

                    let Ok(command) = Command::parse_bytes(bytes) else {
                        debug!("Failed to parse command from QUIC datagram");
                        continue;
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
                                cached_session = None;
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
                            let Ok(permit) = Arc::clone(&datagram_slots).try_acquire_owned() else {
                                debug!("Dropped TUIC slow-path UDP datagram (per-connection datagram cap)");
                                continue;
                            };
                            let Ok(conn_permit) = Arc::clone(&conn_task_slots).try_acquire_owned() else {
                                debug!("Dropped TUIC slow-path UDP datagram (per-connection task cap)");
                                continue;
                            };
                            let Ok(task_permit) = Arc::clone(&connection_tasks).try_acquire_owned() else {
                                debug!("Dropped TUIC slow-path UDP datagram (global task cap)");
                                continue;
                            };

                            let context = Arc::clone(&context);
                            let command_processor = Arc::clone(&self.command_processor);
                            let connection = Arc::clone(&connection);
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
            }
        }

        command_tasks.abort_and_drain().await;
        Ok(())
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
        cached_session: &mut Option<(u16, UdpSession)>,
    ) -> bool {
        let Some(fast) = parse_fast_datagram_packet(bytes) else {
            return false;
        };
        let Some(raw_addr) = fast.target.resolve_cached() else {
            return false;
        };
        let Some(remote_addr) = allow_udp_target(
            raw_addr,
            "TUIC v5",
            connection.remote_address(),
            Some(&self.metrics),
        ) else {
            debug!("Blocked TUIC fast-path UDP destination {}", raw_addr);
            return true;
        };
        let session_ref: &UdpSession = match cached_session {
            Some((id, session)) if *id == fast.assoc_id && !session.is_closed() => session,
            slot => match context.get_session(fast.assoc_id) {
                Ok(session) => &slot.insert((fast.assoc_id, session)).1,
                Err(error) => {
                    debug!("Dropped TUIC fast-path UDP datagram: {}", error);
                    return true;
                }
            },
        };
        session_ref.set_last_target_if_changed(remote_addr, || fast.target.to_string());
        match session_ref.try_send_packet_fast(remote_addr, fast.payload) {
            Ok(true) => true,
            Ok(false) => false,
            Err(error) => {
                if crate::net::util::is_udp_unreachable_error(&error)
                    && let Some(v4_addr) =
                        lookup_allowed_v4_fallback(fast.target, remote_addr, Some(&self.metrics))
                {
                    session_ref.set_last_target_if_changed(v4_addr, || fast.target.to_string());
                    match session_ref.try_send_packet_fast(v4_addr, fast.payload) {
                        Ok(true) => return true,
                        Ok(false) => return false,
                        Err(fallback_err) => {
                            debug!(
                                "TUIC fast-path UDP IPv4 fallback send failed: {}",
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
        metrics: Arc<ServerMetrics>,
    ) -> Self {
        let connection_tasks = Arc::new(tokio::sync::Semaphore::new(max_connection_tasks));

        let command_processor = Arc::new(CommandUniprocessor::new(
            authentication_manager,
            Arc::clone(&connection_tasks),
            tcp_connect_timeout,
            Arc::clone(&metrics),
        ));

        Self {
            command_processor,
            connection_tasks,
            max_datagrams_per_connection,
            command_read_timeout,
            metrics,
        }
    }
}

async fn read_uni_with_timeout<T>(
    timeout: Duration,
    label: &str,
    context: &RuntimeContext,
    connection: &Connection,
    metrics: &ServerMetrics,
    fut: impl std::future::Future<Output = Result<T>>,
) -> Option<T> {
    match tokio::time::timeout(timeout, fut).await {
        Ok(Ok(val)) => Some(val),
        Ok(Err(error)) => {
            handle_pre_auth_read_error(context, connection, metrics, error).await;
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
    metrics: Arc<ServerMetrics>,
    global_slots: Arc<tokio::sync::Semaphore>,
    pre_auth_wait_slots: Arc<tokio::sync::Semaphore>,
}

async fn handle_uni_stream(
    mut recv_stream: quinn::RecvStream,
    conn_permit: tokio::sync::OwnedSemaphorePermit,
    global_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    pre_auth: bool,
    uni_ctx: Arc<UniStreamContext>,
) -> Result<()> {
    let mut _conn_permit = conn_permit;
    let mut _global_permit = global_permit;

    let Some(header) = read_uni_with_timeout(
        uni_ctx.command_read_timeout,
        "header",
        &uni_ctx.context,
        &uni_ctx.connection,
        &uni_ctx.metrics,
        Header::read_from(&mut recv_stream),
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
        &uni_ctx.metrics,
        Command::read_body_from(header, recv_stream),
    )
    .await
    else {
        return Ok(());
    };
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
    metrics: &ServerMetrics,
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
                metrics,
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
