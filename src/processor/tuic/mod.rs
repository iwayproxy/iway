pub mod command;

pub mod context;
pub mod notifier;
mod reassembly;
pub mod session;

use anyhow::Result;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

use quinn::Connection;
use tracing::debug;

use crate::authenticate::tuic::{SecretBytes, TuicAuthenticationManager};
use crate::metrics::{ClientEventKind, ServerMetrics};
use crate::processor::outbound::{OutboundTarget, lookup_allowed_v4_fallback};
use crate::processor::tuic::command::CommandUniprocessor;
use crate::processor::tuic::context::{
    RuntimeContext, acquire_connection_permits, log_join_result,
};
use crate::processor::tuic::session::UdpRelayMode;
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
    let (target, addr_len) = match *addr_slice.first()? {
        // IPv4
        0x01 => {
            if addr_slice.len() < 7 {
                return None;
            }
            let ip = Ipv4Addr::new(addr_slice[1], addr_slice[2], addr_slice[3], addr_slice[4]);
            let port = u16::from_be_bytes([addr_slice[5], addr_slice[6]]);
            (
                OutboundTarget::Socket(SocketAddr::new(IpAddr::V4(ip), port)),
                7,
            )
        }
        // IPv6
        0x02 => {
            if addr_slice.len() < 19 {
                return None;
            }
            let octets: [u8; 16] = addr_slice[1..17].try_into().ok()?;
            let port = u16::from_be_bytes([addr_slice[17], addr_slice[18]]);
            (
                OutboundTarget::Socket(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port)),
                19,
            )
        }
        // Domain
        0x00 => {
            let len = *addr_slice.get(1)? as usize;
            if len == 0 || addr_slice.len() < 2 + len + 2 {
                return None;
            }
            let domain = std::str::from_utf8(&addr_slice[2..2 + len]).ok()?;
            let port = u16::from_be_bytes([addr_slice[2 + len], addr_slice[3 + len]]);
            (OutboundTarget::Domain(domain, port), 2 + len + 2)
        }
        _ => return None,
    };

    let payload_start = 10 + addr_len;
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

pub struct TuicConnectionProcessor {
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
        const LABEL: &str = "TUIC unidirectional command";
        let conn_task_slots = context.task_slots();
        let auth_probe_slots = Arc::new(tokio::sync::Semaphore::new(4));
        let command_read_timeout = self.command_read_timeout;
        let mut command_tasks = tokio::task::JoinSet::new();
        loop {
            while let Some(result) = command_tasks.try_join_next() {
                log_join_result(LABEL, result);
            }
            tokio::select! {
                biased;
                _ = connection.closed() => break,
                Some(result) = command_tasks.join_next(), if !command_tasks.is_empty() => {
                    log_join_result(LABEL, result);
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
                    // Strictly isolate pre-auth uni-streams to `auth_probe_slots` (4 slots per
                    // connection) so unauthenticated peers can NEVER exhaust global
                    // `connection_tasks` or allocate 64 KiB packet buffers before auth succeeds,
                    // while valid `Authenticate` commands remain immune to global saturation.
                    let (conn_permit, global_permit, pre_auth) = if context.is_authenticated() {
                        let Some((cp, gp)) = acquire_connection_permits(
                            &connection,
                            &self.connection_tasks,
                            &conn_task_slots,
                            &mut command_tasks,
                            LABEL,
                        )
                        .await?
                        else {
                            break;
                        };
                        (cp, Some(gp), false)
                    } else {
                        let probe_permit = tokio::select! {
                            biased;
                            _ = connection.closed() => break,
                            Some(result) = command_tasks.join_next(), if !command_tasks.is_empty() => {
                                log_join_result(LABEL, result);
                                continue;
                            }
                            permit = Arc::clone(&auth_probe_slots).acquire_owned() => permit?,
                        };
                        (probe_permit, None, true)
                    };
                    command_tasks.spawn(handle_uni_stream(
                        recv_stream,
                        conn_permit,
                        global_permit,
                        pre_auth,
                        command_read_timeout,
                        Arc::clone(&context),
                        Arc::clone(&self.command_processor),
                        Arc::clone(&connection),
                        Arc::clone(&self.metrics),
                        Arc::clone(&conn_task_slots),
                        Arc::clone(&self.connection_tasks),
                    ));
                }
            }
        }

        command_tasks.abort_all();
        while command_tasks.join_next().await.is_some() {}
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
        const LABEL: &str = "TUIC datagram command";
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
        let mut command_tasks = tokio::task::JoinSet::new();

        loop {
            while let Some(result) = command_tasks.try_join_next() {
                log_join_result(LABEL, result);
            }
            tokio::select! {
                biased;
                _ = connection.closed() => break,
                Some(result) = command_tasks.join_next(), if !command_tasks.is_empty() => {
                    log_join_result(LABEL, result);
                }
                received = connection.read_datagram() => {
                    let bytes = match received {
                        Ok(bytes) => bytes,
                        Err(_) => break,
                    };
                    if self.try_handle_fast_datagram(&bytes, &context, &connection) {
                        continue;
                    }

                    let Ok(command) = Command::parse_bytes(bytes) else {
                        debug!("Failed to parse command from QUIC datagram");
                        continue;
                    };
                    match command {
                        Command::Heartbeat(_) => {
                            if tracing::enabled!(tracing::Level::DEBUG) {
                                debug!("Processing heartbeat from {}", connection.remote_address());
                            }
                        }
                        Command::Dissociate(dissociate) => {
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
                                let _permit = permit;
                                let _conn_permit = conn_permit;
                                let _task_permit = task_permit;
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

        command_tasks.abort_all();
        while command_tasks.join_next().await.is_some() {}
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
    ) -> bool {
        let Some(fast) = parse_fast_datagram_packet(bytes) else {
            return false;
        };
        let Some(raw_addr) = fast.target.resolve_cached() else {
            return false;
        };
        let Some(remote_addr) = crate::net::acl::allow_and_normalize(raw_addr) else {
            self.metrics.record_acl_block(
                "TUIC v5",
                connection.remote_address(),
                format!("Blocked UDP target {raw_addr}"),
            );
            debug!("Blocked TUIC fast-path UDP destination {}", raw_addr);
            return true;
        };
        let session = match context.get_session(fast.assoc_id) {
            Ok(session) => session,
            Err(error) => {
                debug!("Dropped TUIC fast-path UDP datagram: {}", error);
                return true;
            }
        };
        session.set_last_target_if_changed(remote_addr, || fast.target.to_string());
        match session.try_send_packet_fast(remote_addr, fast.payload) {
            Ok(true) => true,
            Ok(false) => false,
            Err(error) => {
                if crate::net::util::is_udp_unreachable_error(&error)
                    && let Some(v4_addr) = lookup_allowed_v4_fallback(fast.target, remote_addr)
                {
                    session.set_last_target_if_changed(v4_addr, || fast.target.to_string());
                    match session.try_send_packet_fast(v4_addr, fast.payload) {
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

    pub fn new<I>(
        user_entries: I,
        max_connection_tasks: usize,
        max_datagrams_per_connection: usize,
        tcp_connect_timeout: Duration,
        command_read_timeout: Duration,
        metrics: Arc<ServerMetrics>,
    ) -> Self
    where
        I: IntoIterator<Item = (Uuid, Arc<SecretBytes>)>,
    {
        let authentication_manager = Arc::new(TuicAuthenticationManager::new(user_entries));
        Self::with_auth(
            authentication_manager,
            max_connection_tasks,
            max_datagrams_per_connection,
            tcp_connect_timeout,
            command_read_timeout,
            metrics,
        )
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_uni_stream(
    mut recv_stream: quinn::RecvStream,
    conn_permit: tokio::sync::OwnedSemaphorePermit,
    global_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    pre_auth: bool,
    command_read_timeout: Duration,
    context: Arc<RuntimeContext>,
    command_processor: Arc<CommandUniprocessor>,
    connection: Arc<Connection>,
    metrics: Arc<ServerMetrics>,
    conn_slots_for_task: Arc<tokio::sync::Semaphore>,
    global_slots_for_task: Arc<tokio::sync::Semaphore>,
) -> Result<()> {
    let mut _conn_permit = conn_permit;
    let mut _global_permit = global_permit;

    let header =
        match tokio::time::timeout(command_read_timeout, Header::read_from(&mut recv_stream)).await
        {
            Ok(Ok(header)) => header,
            Ok(Err(error)) => {
                handle_pre_auth_read_error(&context, &connection, &metrics, error).await;
                return Ok(());
            }
            Err(_) => {
                debug!(
                    "Timed out reading unidirectional header after {:?}",
                    command_read_timeout
                );
                return Ok(());
            }
        };

    // For non-Authenticate commands arriving before auth completes (e.g., 0-RTT early streams),
    // wait for authentication BEFORE reading the command body or touching normal task pools so
    // unauthenticated peers cannot trigger 64 KiB Packet allocations or exhaust global task permits.
    if pre_auth && !matches!(header.command_type(), CommandType::Authenticate) {
        let auth = tokio::select! {
            biased;
            _ = connection.closed() => return Ok(()),
            res = context.wait_for_auth() => res,
        };
        if !auth.is_authenticated() {
            return Ok(());
        }
        let Ok(gp) = global_slots_for_task.try_acquire_owned() else {
            debug!("Dropped pre-auth 0-RTT uni command while global task slots are full");
            return Ok(());
        };
        let Ok(cp) = conn_slots_for_task.try_acquire_owned() else {
            debug!("Dropped pre-auth 0-RTT uni command while connection task slots are full");
            return Ok(());
        };
        _conn_permit = cp;
        _global_permit = Some(gp);
    }

    let command = match tokio::time::timeout(
        command_read_timeout,
        Command::read_body_from(header, recv_stream),
    )
    .await
    {
        Ok(Ok(command)) => command,
        Ok(Err(error)) => {
            handle_pre_auth_read_error(&context, &connection, &metrics, error).await;
            return Ok(());
        }
        Err(_) => {
            debug!(
                "Timed out reading unidirectional command after {:?}",
                command_read_timeout
            );
            return Ok(());
        }
    };
    command_processor
        .process(context, connection, command, UdpRelayMode::Quic)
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
        if context.mark_auth_recorded() {
            let detail = match context.handshake_meta() {
                Some(meta) => format!("Invalid pre-auth TUIC stream: {error} [{meta}]"),
                None => format!("Invalid pre-auth TUIC stream: {error}"),
            };
            metrics.record_client_event(
                "TUIC v5",
                ClientEventKind::TlsFallback,
                connection.remote_address(),
                detail,
            );
        }
        context.auth_done(false).await;
        connection.close(0u32.into(), b"invalid command");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BytesMut;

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
